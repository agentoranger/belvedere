package auth

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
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

// Person is someone the directory lists.
type Person struct {
	Subject string
	Name    string
	// SignIn is the short name the person signs in with.
	SignIn string
}

// connect reaches the directory and binds as the reading account.
func (s *Sources) connect(l LDAP) (*ldap.Conn, error) {
	address := net.JoinHostPort(l.Host, strconv.Itoa(l.Port))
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
			ldap.DialWithTLSConfig(&tls.Config{RootCAs: authorities, ServerName: l.Host, MinVersion: tls.VersionTLS12}))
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
func (s *Sources) Directory(_ context.Context, name, password string, try func(subject string) bool) (Identity, error) {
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
	defer conn.Close()

	typed := ldap.EscapeFilter(name)
	entries, more, err := search(conn, l.BaseDN, ldap.ScopeWholeSubtree, 2,
		"(&"+enabledPerson+"(|(sAMAccountName="+typed+")(userPrincipalName="+typed+")))",
		"objectGUID", "displayName", "sAMAccountName")
	if err != nil {
		return Identity{}, err
	}
	if more || len(entries) != 1 {
		return Identity{}, ErrRefused
	}
	found := person(entries[0])
	id := Identity{Subject: found.Subject, Name: found.Name, SignIn: found.SignIn}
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
func (s *Sources) Members(_ context.Context, group string) ([]Person, error) {
	l := s.Settings().LDAP
	if !l.On {
		return nil, ErrOff
	}
	conn, err := s.connect(l)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// One more than is taken, to tell a group of exactly that many from a
	// larger one. Active Directory itself answers a search without paging
	// with 1,000 entries at most, and says so when there were more.
	entries, more, err := search(conn, l.BaseDN, ldap.ScopeWholeSubtree, MaxPeople+1,
		"(&"+enabledPerson+"(memberOf:"+inChain+":="+ldap.EscapeFilter(group)+"))",
		"objectGUID", "displayName", "sAMAccountName")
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
