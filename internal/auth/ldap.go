package auth

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/agentoranger/belvedere/internal/certs"
)

const (
	// ldapTimeout bounds each operation with the directory.
	ldapTimeout = 5 * time.Second
	// maxAnswers caps the bytes one connection reads; a group of MaxPeople
	// members is well under 1 MiB.
	maxAnswers = 16 << 20
	// MaxPeople is the most members read from one group; a larger group is
	// not read at all.
	MaxPeople = 1000

	// Active Directory's LDAP_MATCHING_RULE_IN_CHAIN (nested groups) and
	// LDAP_MATCHING_RULE_BIT_AND.
	inChain = "1.2.840.113556.1.4.1941"
	bitAnd  = "1.2.840.113556.1.4.803"
	// enabledPerson matches a user account that is not disabled.
	enabledPerson = "(objectCategory=person)(objectClass=user)(!(userAccountControl:" + bitAnd + ":=2))"
)

// Person is a person as reported by a source.
type Person struct {
	// Subject is the source's stable identifier, unchanged by a rename.
	Subject string
	// Name is the display name used on the pages and in the log.
	Name string
	// SignIn is the sign-in name at the source, if it provides one.
	SignIn string
	// UPN and SID (text form) match one person across both sources: Entra
	// ID reports both for an account synchronized from Active Directory.
	// Either is empty if the source does not provide it.
	UPN, SID string
	// Mail is the email address, if the source provides one.
	Mail string
	// Was is the subject an earlier version used for the person at this
	// source, if the source still provides it.
	Was string
}

// personAttributes are the attributes read from a person's entry.
var personAttributes = []string{"objectGUID", "displayName", "sAMAccountName", "userPrincipalName", "objectSid", "mail"}

// sidText converts a binary security identifier (revision byte, subauthority
// count, 6-byte big-endian authority, 4-byte little-endian subauthorities) to
// the text form S-1-5-21-... that Entra ID uses. Invalid bytes return "".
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

// servers lists the directory's servers in the order they are tried, the one
// that responded last first, so a server that is down costs its timeout once.
func (s *Sources) servers(l LDAP) []string {
	switch {
	case l.Secondary == "":
		return []string{l.Host}
	case s.second.Load():
		return []string{l.Secondary, l.Host}
	}
	return []string{l.Host, l.Secondary}
}

// connect returns a connection to the first server that responds, bound as
// the service account, or the errors of every server.
func (s *Sources) connect(ctx context.Context, l LDAP) (*ldap.Conn, error) {
	var errs []error
	for _, host := range s.servers(l) {
		conn, err := s.dial(ctx, l, host)
		if err == nil {
			s.second.Store(host != l.Host)
			return conn, nil
		}
		errs = append(errs, err)
		// A rejected service account is rejected by both servers.
		if errors.Is(err, ErrReader) {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// Silent connects to each directory server and returns the error of each that
// does not respond, keyed by host. Only this check reveals one server down,
// since sign-ins and reads succeed while either is up.
func (s *Sources) Silent(ctx context.Context) map[string]error {
	l := s.Settings().LDAP
	silent := map[string]error{}
	if !l.On {
		return silent
	}
	// The caller raises or clears the alert from this result, so a check
	// is not cut short by the context; ldapTimeout bounds it.
	ctx = context.WithoutCancel(ctx)
	for _, host := range s.servers(l) {
		conn, err := s.dial(ctx, l, host)
		if err != nil {
			silent[host] = err
			continue
		}
		conn.Close()
	}
	return silent
}

// dial connects to one server and binds as the service account; the end of the
// context aborts both.
func (s *Sources) dial(ctx context.Context, l LDAP, host string) (*ldap.Conn, error) {
	address := net.JoinHostPort(host, strconv.Itoa(l.Port))
	dialer := &net.Dialer{Timeout: ldapTimeout}
	var raw net.Conn
	var err error
	if l.Plain {
		raw, err = dialer.DialContext(ctx, "tcp", address)
	} else {
		// The certificate is verified only against the CA the Administrator
		// pasted, never the system's CAs, and no setting skips the check.
		// No pasted CA, or an unusable one (expired), fails before sending.
		secure, problem := certs.ClientTLS(host, l.CA, s.now())
		switch {
		case problem != nil:
			return nil, unavailable(fmt.Errorf("%w: %w", ErrCertificate, problem))
		case secure.RootCAs == nil:
			return nil, unavailable(fmt.Errorf("%w: no CA certificate is stored", ErrCertificate))
		}
		raw, err = (&tls.Dialer{NetDialer: dialer, Config: secure}).DialContext(ctx, "tcp", address)
	}
	if certs.Untrusted(err) {
		err = fmt.Errorf("%w: %w", ErrCertificate, err)
	}
	if err != nil {
		return nil, unavailable(err)
	}
	conn := ldap.NewConn(&certs.Metered{Conn: raw, Left: maxAnswers}, !l.Plain)
	conn.Start()
	conn.SetTimeout(ldapTimeout)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	err = conn.Bind(l.BindDN, s.secret())
	stop()
	if err != nil {
		conn.Close()
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			err = fmt.Errorf("%w: %w", ErrReader, err)
		}
		return nil, unavailable(err)
	}
	return conn, nil
}

// search returns at most limit entries, and whether there were more (the
// directory's size-limit error).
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

// person reads a directory entry. The subject is its objectGUID, which
// survives a rename or move.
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

// Directory checks a name and password against Active Directory: it finds the
// one enabled person whose sAMAccountName or userPrincipalName equals the
// name, binds as them, and reads their group, nested groups included. A
// member of both groups is an Administrator.
//
// A refusal after the name matched one person (ErrRefused, ErrLimited,
// ErrNoRole) still returns the identity, so the log of a guessing attack names
// the account; an unmatched name returns ErrRefused alone. Attempts are
// counted per person, not per name typed: try gets the subject before the
// password is sent, and false makes Directory return ErrLimited.
func (s *Sources) Directory(ctx context.Context, name, password string, try func(subject string) bool) (Identity, error) {
	l := s.Settings().LDAP
	if !l.On {
		return Identity{}, ErrOff
	}
	// A directory takes an empty password as an anonymous bind and succeeds.
	if name == "" || password == "" || len(name) > 254 {
		return Identity{}, ErrRefused
	}
	conn, err := s.connect(ctx, l)
	if err != nil {
		return Identity{}, err
	}
	// The end of the context closes the connection, aborting the operation.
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
	// Group membership is read as the service account.
	if err := conn.Bind(l.BindDN, s.secret()); err != nil {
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

// Members lists the enabled people in a group, nested groups included, or
// returns ErrNoGroup for a group the directory does not have.
func (s *Sources) Members(ctx context.Context, group string) ([]Person, error) {
	l := s.Settings().LDAP
	if !l.On {
		return nil, ErrOff
	}
	conn, err := s.connect(ctx, l)
	if err != nil {
		return nil, err
	}
	// As in Directory, the end of the context closes the connection.
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	defer conn.Close()
	// The member search answers a DN that names nothing as an empty group,
	// so a renamed or deleted group would silently empty its list. Read the
	// group's entry by name first (it may lie outside the Base DN); the
	// member search reports any failure other than no such object.
	if _, _, err := search(conn, group, ldap.ScopeBaseObject, 1, "(objectClass=*)", "1.1"); ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return nil, ErrNoGroup
	}
	// One more than MaxPeople tells a full group from a larger one. Active
	// Directory returns at most 1,000 entries without paging, and says so.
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
