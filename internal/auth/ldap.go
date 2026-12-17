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

// This file contains all of the service's LDAP code.

const (
	// ldapTimeout is the timeout for each operation with the directory.
	ldapTimeout = 5 * time.Second
	// MaxPeople is the maximum number of members read from one group. A
	// group with more members is not read at all.
	MaxPeople = 1000

	// Active Directory's matching rules: LDAP_MATCHING_RULE_IN_CHAIN, which
	// follows nested groups, and LDAP_MATCHING_RULE_BIT_AND, which tests
	// bits of a number.
	inChain = "1.2.840.113556.1.4.1941"
	bitAnd  = "1.2.840.113556.1.4.803"
	// enabledPerson matches a person's user account that is not disabled.
	enabledPerson = "(objectCategory=person)(objectClass=user)(!(userAccountControl:" + bitAnd + ":=2))"
)

// Person is a person as reported by a source.
type Person struct {
	// Subject is the source's stable identifier for the person. It does not
	// change when their name or email address changes.
	Subject string
	// Name is the display name used on the pages and in the log.
	Name string
	// SignIn is the person's sign-in name at the source, if the source
	// provides one.
	SignIn string
	// UPN is the person's user principal name, and SID is the security
	// identifier of their Active Directory account in text form. Entra ID
	// reports both for an account synchronized from Active Directory, which
	// is how one person is matched across both sources. Either is empty if
	// the source does not provide it.
	UPN, SID string
	// Mail is the person's email address, if the source provides one.
	Mail string
	// Was is the subject that an earlier version used for the person at this
	// source, if the source still provides it.
	Was string
}

// personAttributes are the attributes read from a person's entry.
var personAttributes = []string{"objectGUID", "displayName", "sAMAccountName", "userPrincipalName", "objectSid", "mail"}

// sidText converts a security identifier from the binary form a directory
// stores to the text form Windows and Entra ID use, S-1-5-21-.... The binary
// form is a revision byte, a count of the subauthorities that follow, a
// 6-byte big-endian authority, and the subauthorities, 4 bytes each,
// little-endian. Bytes that are not a valid identifier return "".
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

// servers lists the directory's servers in the order they are tried. The one
// that responded last comes first, so a server that is down costs one
// connection its timeout, not every later connection.
func (s *Sources) servers(l LDAP) []string {
	switch {
	case l.Secondary == "":
		return []string{l.Host}
	case s.second.Load():
		return []string{l.Secondary, l.Host}
	}
	return []string{l.Host, l.Secondary}
}

// connect connects to the first of the directory's servers that responds,
// bound as the service account. If none responds, the error combines the
// errors of every server.
func (s *Sources) connect(l LDAP) (*ldap.Conn, error) {
	var errs []error
	for _, host := range s.servers(l) {
		conn, err := s.dial(l, host)
		if err == nil {
			s.second.Store(host != l.Host)
			return conn, nil
		}
		errs = append(errs, err)
		// If one server rejects the service account, the whole directory
		// does, so the other server is not tried.
		if errors.Is(err, ErrReader) {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// Silent connects to each of the directory's servers separately and returns
// the error of each server that does not respond, keyed by host name. Sign-ins
// and reads succeed while either server is up, so only this check reveals
// that one of the two is down.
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

// dial connects to one of the directory's servers and binds as the service
// account.
func (s *Sources) dial(l LDAP, host string) (*ldap.Conn, error) {
	address := net.JoinHostPort(host, strconv.Itoa(l.Port))
	dialer := ldap.DialWithDialer(&net.Dialer{Timeout: ldapTimeout})
	var conn *ldap.Conn
	var err error
	if l.Plain {
		conn, err = ldap.DialURL("ldap://"+address, dialer)
	} else {
		// The directory's certificate is verified only against the CA
		// certificate that the Administrator pasted. No setting skips the
		// check.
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

// search returns at most limit entries. The second result reports whether
// there were more, which the directory signals with a size-limit error.
func search(conn *ldap.Conn, base string, scope, limit int, filter string, attributes ...string) ([]*ldap.Entry, bool, error) {
	result, err := conn.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases,
		limit, int(ldapTimeout.Seconds()), false, filter, attributes, nil))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrSearch, unavailable(err))
	}
	return result.Entries, false, nil
}

// person extracts the fields the service stores from a directory entry. The
// subject is the entry's objectGUID, which does not change when the entry is
// renamed or moved.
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

// Directory checks a name and a password against Active Directory. It binds
// as the service account, finds exactly one enabled person whose
// sAMAccountName or userPrincipalName equals the name, binds as that person
// with the password, and then checks which of the two groups the person
// belongs to, including nested groups. A member of both is an
// Administrator. Once the name has matched one person, the returned
// identity names that person also when the sign-in is refused: with
// ErrRefused for a rejected password, with ErrLimited and with ErrNoRole.
// The log of a guessing attack then says which account it was for. With
// ErrRefused for a name that matched nobody, the identity is empty.
//
// A person has two sign-in names, so attempts at one person's password are
// counted per person found, not per name typed: try is called with the
// person's subject before the password is sent, and if it returns false,
// Directory returns ErrLimited.
func (s *Sources) Directory(ctx context.Context, name, password string, try func(subject string) bool) (Identity, error) {
	l := s.Settings().LDAP
	if !l.On {
		return Identity{}, ErrOff
	}
	// A directory treats an empty password as an anonymous bind and returns
	// success, so an empty password is refused before anything is sent.
	if name == "" || password == "" || len(name) > 254 {
		return Identity{}, ErrRefused
	}
	conn, err := s.connect(l)
	if err != nil {
		return Identity{}, err
	}
	// Closing the connection when the context ends aborts the LDAP
	// operation if the service stops or the request is canceled.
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
		return id, ErrLimited
	}

	if err := conn.Bind(entries[0].DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return id, ErrRefused
		}
		return Identity{}, unavailable(err)
	}
	// Group membership is queried as the service account again.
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

// Members lists the enabled people in a group, including nested groups. For
// a group that the directory does not have, Members returns ErrNoGroup.
func (s *Sources) Members(ctx context.Context, group string) ([]Person, error) {
	l := s.Settings().LDAP
	if !l.On {
		return nil, ErrOff
	}
	conn, err := s.connect(l)
	if err != nil {
		return nil, err
	}
	// Closing the connection when the context ends aborts the LDAP
	// operation if the service stops or the request is canceled.
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	defer conn.Close()
	// The member search below matches nobody for a distinguished name that
	// names nothing, and answers as it does for an empty group. A group that
	// was renamed, moved or deleted would then empty its list without an
	// error. So the group's own entry is read first, by its name and not
	// under the Base DN, because a group may lie outside it. Only the answer
	// that there is no such object is used: any other failure of this read
	// is left to the member search, which then reports it.
	if _, _, err := search(conn, group, ldap.ScopeBaseObject, 1, "(objectClass=*)", "1.1"); ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return nil, ErrNoGroup
	}
	// The limit is one more than MaxPeople, to tell a group of exactly
	// MaxPeople members from a larger one. Active Directory itself returns
	// at most 1,000 entries for a search without paging, and signals when
	// there were more.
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
