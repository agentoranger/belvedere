package auth

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// This file is the only code of the service that speaks LDAP.

const (
	// Every step of a conversation with the directory gets this long.
	ldapTimeout = 5 * time.Second
	// MaxPeople is how many members of one group are read. A group with
	// more is not read at all.
	MaxPeople = 1000

	// Active Directory's rule that follows nested groups, and its rule that
	// tests a bit of a number.
	inChain = "1.2.840.113556.1.4.1941"
	bitAnd  = "1.2.840.113556.1.4.803"
	// A person's account that is not disabled.
	enabledPerson = "(objectCategory=person)(objectClass=user)(!(userAccountControl:" + bitAnd + ":=2))"
)

// Person is someone a source names.
type Person struct {
	// Subject is the source's own lasting name for the person, which a
	// change of their name or address does not change.
	Subject string
	// Name is what the pages and the log call them.
	Name string
	// SignIn is the name they sign in with at the source, where it says one.
	SignIn string
	// UPN is their user principal name and SID the security identifier of
	// their account in Active Directory, in its text form. Entra ID repeats
	// both for an account it was synchronized from, which is how one person
	// is known under both sources. Either is empty where the source says none.
	UPN, SID string
	// Mail is the address a message for them goes to, where the source says
	// one.
	Mail string
	// Was is the subject an earlier version knew the person by at this
	// source, where the source still says it.
	Was string
}

// What is read of a person's entry.
var personAttributes = []string{"objectGUID", "displayName", "sAMAccountName", "userPrincipalName", "objectSid", "mail"}

// sidText writes a security identifier as Windows and Entra ID write it,
// S-1-5-21-..., from the bytes a directory keeps: a revision, the count of
// the numbers that follow, an authority of six bytes with the highest
// first, and the numbers, four bytes each with the lowest first. Bytes that
// are no identifier give no text.
func sidText(b []byte) string {
	if len(b) < 8 || len(b) != 8+4*int(b[1]) {
		return ""
	}
	text := fmt.Sprintf("S-%d-%d", b[0], binary.BigEndian.Uint64(append([]byte{0, 0}, b[2:8]...)))
	for at := 8; at < len(b); at += 4 {
		text += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[at:])), 10)
	}
	return text
}

// servers lists the directory's servers in the order they are asked. The
// one that answered last is first, so that a server that is gone costs one
// conversation its wait and not every one after it.
func (s *Sources) servers(l LDAP) []string {
	switch {
	case l.Secondary == "":
		return []string{l.Host}
	case s.second.Load():
		return []string{l.Secondary, l.Host}
	}
	return []string{l.Host, l.Secondary}
}

// connect reaches the directory by the first of its servers that answers,
// bound as the reading account. Where none does, the error is every
// server's.
func (s *Sources) connect(l LDAP) (*ldap.Conn, error) {
	var errs []error
	for _, host := range s.servers(l) {
		conn, err := s.dial(l, host)
		if err == nil {
			s.second.Store(host != l.Host)
			return conn, nil
		}
		errs = append(errs, err)
		// An account that one server refuses is refused by the directory.
		if errors.Is(err, ErrReader) {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// Silent asks each server of the directory by itself and returns, under its
// name, why one does not answer. A sign-in and a read are answered while
// either server is there, so only this says that one of the two is gone.
func (s *Sources) Silent(context.Context) map[string]error {
	l := s.Settings().LDAP
	silent := map[string]error{}
	if !l.On {
		return silent
	}
	for _, host := range s.servers(l) {
		conn, err := s.dial(l, host)
		if err != nil {
			silent[host] = err
			continue
		}
		conn.Close()
	}
	return silent
}

// dial reaches one server of the directory and binds as the reading
// account.
func (s *Sources) dial(l LDAP, host string) (*ldap.Conn, error) {
	address := net.JoinHostPort(host, strconv.Itoa(l.Port))
	dialer := ldap.DialWithDialer(&net.Dialer{Timeout: ldapTimeout})
	var conn *ldap.Conn
	var err error
	if l.Plain {
		conn, err = ldap.DialURL("ldap://"+address, dialer)
	} else {
		// The directory's certificate is checked against the authority the
		// Administrator pasted and against nothing else, and there is no
		// setting that skips the check.
		authorities := x509.NewCertPool()
		authorities.AppendCertsFromPEM([]byte(l.CA))
		conn, err = ldap.DialURL("ldaps://"+address, dialer,
			ldap.DialWithTLSConfig(&tls.Config{RootCAs: authorities, ServerName: host, MinVersion: tls.VersionTLS12}))
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		err = fmt.Errorf("%w: %w", ErrCertificate, err)
	}
	if err != nil {
		return nil, unavailable(err)
	}
	conn.SetTimeout(ldapTimeout)
	if err := conn.Bind(l.BindDN, s.secret(passwordFile)); err != nil {
		conn.Close()
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			err = fmt.Errorf("%w: %w", ErrReader, err)
		}
		return nil, unavailable(err)
	}
	return conn, nil
}

// search asks for at most limit entries. Whether there were more is the
// second answer, which a directory gives as an error of its own.
func search(conn *ldap.Conn, base string, scope, limit int, filter string, attributes ...string) ([]*ldap.Entry, bool, error) {
	result, err := conn.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases,
		limit, int(ldapTimeout.Seconds()), false, filter, attributes, nil))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, unavailable(err)
	}
	return result.Entries, false, nil
}

// person reads what the service keeps of a directory entry. The subject is
// the entry's objectGUID, which a rename or a move does not change.
func person(entry *ldap.Entry) Person {
	subject := hex.EncodeToString(entry.GetEqualFoldRawAttributeValue("objectGUID"))
	account := entry.GetEqualFoldAttributeValue("sAMAccountName")
	return Person{
		Subject: cmp.Or(subject, strings.ToLower(entry.DN)),
		Name:    cmp.Or(entry.GetEqualFoldAttributeValue("displayName"), account, entry.DN),
		SignIn:  account,
		UPN:     entry.GetEqualFoldAttributeValue("userPrincipalName"),
		SID:     sidText(entry.GetEqualFoldRawAttributeValue("objectSid")),
		Mail:    entry.GetEqualFoldAttributeValue("mail"),
	}
}

// Directory checks a name and a password against Active Directory. The
// service binds as the reading account, finds exactly one enabled person
// whose sAMAccountName or userPrincipalName is the name, binds as that
// person with the password, and asks which of the two groups holds them,
// nested groups included. Someone in both is an Administrator. With
// ErrNoRole the identity still names who was refused.
//
// A person answers to two names, so the tries at one person's password are
// counted by who was found and not by what was typed: try is asked with the
// person's subject before their password is sent, and its no is ErrLimited.
func (s *Sources) Directory(ctx context.Context, name, password string, try func(subject string) bool) (Identity, error) {
	l := s.Settings().LDAP
	if !l.On {
		return Identity{}, ErrOff
	}
	// A directory takes an empty password as an anonymous bind and answers
	// success: it is refused before anything is sent.
	if name == "" || password == "" || len(name) > 254 {
		return Identity{}, ErrRefused
	}
	conn, err := s.connect(l)
	if err != nil {
		return Identity{}, err
	}
	// A stop of the service, or of the request, ends the conversation.
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	defer conn.Close()

	typed := ldap.EscapeFilter(name)
	entries, more, err := search(conn, l.BaseDN, ldap.ScopeWholeSubtree, 2,
		"(&"+enabledPerson+"(|(sAMAccountName="+typed+")(userPrincipalName="+typed+")))", personAttributes...)
	if err != nil {
		return Identity{}, err
	}
	if more || len(entries) != 1 {
		return Identity{}, ErrRefused
	}
	found := person(entries[0])
	id := Identity{Person: found}
	if !try(found.Subject) {
		return Identity{}, ErrLimited
	}

	if err := conn.Bind(entries[0].DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return Identity{}, ErrRefused
		}
		return Identity{}, unavailable(err)
	}
	// The groups are asked for as the reading account again.
	if err := conn.Bind(l.BindDN, s.secret(passwordFile)); err != nil {
		return Identity{}, unavailable(err)
	}
	for _, group := range []string{l.AdminGroup, l.HostGroup} {
		if group == "" {
			continue
		}
		in, _, err := search(conn, entries[0].DN, ldap.ScopeBaseObject, 1,
			"(memberOf:"+inChain+":="+ldap.EscapeFilter(group)+")", "1.1")
		if err != nil {
			return Identity{}, err
		}
		if len(in) == 1 {
			id.Administrator = group == l.AdminGroup
			return id, nil
		}
	}
	return id, ErrNoRole
}

// Members lists the enabled people of a group, nested groups included.
func (s *Sources) Members(ctx context.Context, group string) ([]Person, error) {
	l := s.Settings().LDAP
	if !l.On {
		return nil, ErrOff
	}
	conn, err := s.connect(l)
	if err != nil {
		return nil, err
	}
	// A stop of the service, or of the request, ends the conversation.
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	defer conn.Close()
	// One more than is taken, to tell a group of exactly that many from a
	// larger one. Active Directory itself answers a search without paging
	// with 1,000 entries at most, and says so when there were more.
	entries, more, err := search(conn, l.BaseDN, ldap.ScopeWholeSubtree, MaxPeople+1,
		"(&"+enabledPerson+"(memberOf:"+inChain+":="+ldap.EscapeFilter(group)+"))", personAttributes...)
	if err != nil {
		return nil, err
	}
	if more || len(entries) > MaxPeople {
		return nil, ErrTooMany
	}
	people := make([]Person, 0, len(entries))
	for _, entry := range entries {
		people = append(people, person(entry))
	}
	return people, nil
}
