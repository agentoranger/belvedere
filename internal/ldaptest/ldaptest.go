// Package ldaptest is a stand-in for Active Directory, for the tests and for
// the lab's end-to-end run. It is never part of a release.
//
// It implements the subset of LDAP that the service uses: a simple bind,
// and a search with the filters the service builds, including Active
// Directory's two extensible matching rules (one follows nested groups, the
// other tests bits). Like a real directory, it treats a bind with an empty
// password as an unauthenticated bind and returns success. That is why the
// service must never send one.
package ldaptest

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Entry is one object in the directory.
type Entry struct {
	DN string
	// Attributes maps lower-case attribute names to their values.
	Attributes map[string][]string
	// Password is the password the entry binds with. An entry without a
	// password cannot bind.
	Password string
	// MemberOf are the groups the entry is a direct member of.
	MemberOf []string
}

// sid returns the subauthorities of the security identifier for the account
// at a distinguished name: 21, as for a domain account, followed by four
// numbers derived from a hash of the name.
func sid(dn string) []uint32 {
	sum := sha256.Sum256([]byte("sid " + strings.ToLower(dn)))
	numbers := []uint32{21}
	for at := 0; at < 16; at += 4 {
		numbers = append(numbers, binary.LittleEndian.Uint32(sum[at:]))
	}
	return numbers
}

// SID returns the security identifier of the user at a distinguished name
// in the string form that Windows and Entra ID use (S-1-5-...).
func SID(dn string) string {
	text := "S-1-5"
	for _, number := range sid(dn) {
		text += "-" + strconv.FormatUint(uint64(number), 10)
	}
	return text
}

// User returns an enabled user account that can sign in.
func User(dn, account, display, password string, memberOf ...string) Entry {
	guid := sha256.Sum256([]byte(strings.ToLower(dn)))
	// The binary form of a SID, as the directory stores objectSid: revision
	// 1, the subauthority count, identifier authority 5, and each
	// subauthority in little-endian order.
	numbers := sid(dn)
	identifier := []byte{1, byte(len(numbers)), 0, 0, 0, 0, 0, 5}
	for _, number := range numbers {
		identifier = binary.LittleEndian.AppendUint32(identifier, number)
	}
	return Entry{DN: dn, Password: password, MemberOf: memberOf, Attributes: map[string][]string{
		"objectsid":          {string(identifier)},
		"objectclass":        {"top", "person", "organizationalPerson", "user"},
		"objectcategory":     {"person"},
		"samaccountname":     {account},
		"userprincipalname":  {account + "@lab.test"},
		"mail":               {account + "@lab.test"},
		"displayname":        {display},
		"objectguid":         {string(guid[:16])},
		"useraccountcontrol": {"512"},
	}}
}

// Disabled returns a copy of the entry marked as a disabled account.
func (e Entry) Disabled() Entry {
	e.Attributes = maps.Clone(e.Attributes)
	e.Attributes["useraccountcontrol"] = []string{"514"}
	return e
}

// Group returns a group entry. A group can itself be a member of other
// groups.
func Group(dn string, memberOf ...string) Entry {
	return Entry{DN: dn, MemberOf: memberOf, Attributes: map[string][]string{
		"objectclass":    {"top", "group"},
		"objectcategory": {"group"},
	}}
}

// Server is a directory that serves one listener.
type Server struct {
	mu      sync.Mutex
	entries []Entry
	// binds records the name used in each bind, for tests that check what
	// the client sent.
	binds []string

	listener net.Listener
}

// Serve serves a directory on a listener until the listener is closed.
func Serve(listener net.Listener, entries ...Entry) *Server {
	s := &Server{entries: entries, listener: listener}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

// Authority creates a certificate for a directory that is reached under the
// given host names and IP addresses, valid for three days.
func Authority(names ...string) (tls.Certificate, string, error) {
	return Certificate("the stand-in directory", 72*time.Hour, names...)
}

// Certificate creates a self-signed certificate for a stand-in that is
// reached under the given host names and IP addresses: the directory, and
// the mail server and the syslog collector, which import it from here. It
// has the common name that the pages show for it, and is valid for the
// given time from now. The returned PEM is the CA certificate that an
// Administrator would paste into the service.
func Certificate(common string, valid time.Duration, names ...string) (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: common},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(valid),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, name)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// Start serves a directory over TLS on a free port of 127.0.0.1. It returns
// the server and the CA certificate (PEM) to trust.
func Start(entries ...Entry) (*Server, string, error) {
	certificate, authority, err := Authority("127.0.0.1")
	if err != nil {
		return nil, "", err
	}
	server, err := Listen("127.0.0.1:0", certificate, entries...)
	return server, authority, err
}

// Listen serves a directory over TLS at an address, with a certificate
// supplied by the caller. This lets two servers of one directory listen on
// the same port number at different addresses, under one CA.
func Listen(address string, certificate tls.Certificate, entries ...Entry) (*Server, error) {
	listener, err := tls.Listen("tcp", address, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
	if err != nil {
		return nil, err
	}
	return Serve(listener, entries...), nil
}

// StartPlain serves a directory without TLS on a free port of 127.0.0.1.
func StartPlain(entries ...Entry) (*Server, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return Serve(listener, entries...), nil
}

// Port returns the port the directory listens on.
func (s *Server) Port() int {
	return s.listener.Addr().(*net.TCPAddr).Port
}

// Close stops accepting connections. New connections then fail.
func (s *Server) Close() {
	s.listener.Close()
}

// Set replaces the directory's entries.
func (s *Server) Set(entries ...Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = entries
}

// Binds returns the name used in every bind so far. A bind with an empty
// password is recorded with the suffix " with an empty password".
func (s *Server) Binds() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.binds)
}

// The LDAP result codes the stand-in returns.
const (
	success            = 0
	operationsError    = 1
	sizeLimitExceeded  = 4
	noSuchObject       = 32
	invalidCredentials = 49
	unwillingToPerform = 53
)

// The LDAP protocol operations, by their application tags.
const (
	bindRequest   = 0
	bindResponse  = 1
	unbindRequest = 2
	searchRequest = 3
	searchEntry   = 4
	searchDone    = 5
)

func (s *Server) serve(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	bound := false // bound as an account, not anonymously
	for {
		message, err := read(reader)
		if err != nil || len(message.children) < 2 {
			return
		}
		id, op := message.children[0].integer(), message.children[1]
		answer := func(nodes ...node) bool {
			for _, n := range nodes {
				if _, err := conn.Write(sequence(integer(id), n).encode()); err != nil {
					return false
				}
			}
			return true
		}
		switch op.tag {
		case bindRequest:
			code := s.bind(op)
			bound = code == success && len(op.children[2].value) > 0
			if !answer(result(bindResponse, code)) {
				return
			}
		case searchRequest:
			if !bound {
				// Active Directory returns this to a search without a bind.
				if !answer(result(searchDone, operationsError)) {
					return
				}
				continue
			}
			found, code := s.search(op)
			if !answer(append(found, result(searchDone, code))...) {
				return
			}
		case unbindRequest:
			return
		default:
			if !answer(result(searchDone, unwillingToPerform)) {
				return
			}
		}
	}
}

// bind checks a simple bind request: version, name, and the password with
// context tag 0.
func (s *Server) bind(op node) int {
	if len(op.children) != 3 || op.children[2].class != classContext || op.children[2].tag != 0 {
		return unwillingToPerform
	}
	name, password := string(op.children[1].value), string(op.children[2].value)
	s.mu.Lock()
	defer s.mu.Unlock()
	if password == "" {
		// An unauthenticated bind succeeds but binds to no account.
		s.binds = append(s.binds, name+" with an empty password")
		return success
	}
	s.binds = append(s.binds, name)
	for _, entry := range s.entries {
		if strings.EqualFold(entry.DN, name) && entry.Password != "" && entry.Password == password {
			return success
		}
	}
	return invalidCredentials
}

// search returns the entries in scope of the base that match the filter,
// with the requested attributes, up to the size limit.
func (s *Server) search(op node) ([]node, int) {
	if len(op.children) != 8 {
		return nil, unwillingToPerform
	}
	base, scope, limit := string(op.children[0].value), op.children[1].integer(), op.children[3].integer()
	filter := op.children[6]
	var wanted []string
	for _, attribute := range op.children[7].children {
		wanted = append(wanted, strings.ToLower(string(attribute.value)))
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var found []node
	inBase := false
	for _, entry := range s.entries {
		dn := strings.ToLower(entry.DN)
		lowBase := strings.ToLower(base)
		if dn == lowBase {
			inBase = true
		}
		// Scope 0 is the base object only; scope 2 is the whole subtree.
		under := dn == lowBase || scope == 2 && strings.HasSuffix(dn, ","+lowBase)
		if scope == 0 && dn != lowBase || !under || !s.matches(filter, entry) {
			continue
		}
		if limit > 0 && len(found) == limit {
			return found, sizeLimitExceeded
		}
		var attributes []node
		for name, values := range entry.Attributes {
			if len(wanted) > 0 && !slices.Contains(wanted, name) {
				continue
			}
			var set []node
			for _, value := range values {
				set = append(set, octets(value))
			}
			attributes = append(attributes, sequence(octets(name), node{tag: tagSet, constructed: true, children: set}))
		}
		found = append(found, node{class: classApplication, tag: searchEntry, constructed: true,
			children: []node{octets(entry.DN), sequence(attributes...)}})
	}
	if scope == 0 && !inBase {
		return nil, noSuchObject
	}
	return found, success
}

// The filter types, by their context tags, and the OIDs of the two Active
// Directory matching rules.
const (
	filterAnd        = 0
	filterOr         = 1
	filterNot        = 2
	filterEquality   = 3
	filterPresent    = 7
	filterExtensible = 9

	ruleInChain = "1.2.840.113556.1.4.1941"
	ruleBitAnd  = "1.2.840.113556.1.4.803"
)

// matches evaluates a filter against an entry. An unsupported filter
// matches nothing.
func (s *Server) matches(filter node, entry Entry) bool {
	switch filter.tag {
	case filterAnd:
		for _, part := range filter.children {
			if !s.matches(part, entry) {
				return false
			}
		}
		return true
	case filterOr:
		for _, part := range filter.children {
			if s.matches(part, entry) {
				return true
			}
		}
		return false
	case filterNot:
		return len(filter.children) == 1 && !s.matches(filter.children[0], entry)
	case filterPresent:
		name := strings.ToLower(string(filter.value))
		return name == "objectclass" || len(entry.Attributes[name]) > 0
	case filterEquality:
		if len(filter.children) != 2 {
			return false
		}
		name, value := strings.ToLower(string(filter.children[0].value)), string(filter.children[1].value)
		if name == "memberof" {
			return has(entry.MemberOf, value)
		}
		return has(entry.Attributes[name], value)
	case filterExtensible:
		var rule, name, value string
		for _, part := range filter.children {
			switch part.tag {
			case 1:
				rule = string(part.value)
			case 2:
				name = strings.ToLower(string(part.value))
			case 3:
				value = string(part.value)
			}
		}
		switch {
		case rule == ruleInChain && name == "memberof":
			return s.inChain(entry.MemberOf, value, 0)
		case rule == ruleBitAnd:
			have, err1 := strconv.Atoi(strings.Join(entry.Attributes[name], ""))
			want, err2 := strconv.Atoi(value)
			return err1 == nil && err2 == nil && have&want == want
		}
	}
	return false
}

func has(values []string, value string) bool {
	return slices.ContainsFunc(values, func(v string) bool { return strings.EqualFold(v, value) })
}

// inChain reports whether a group is among the given groups or, through
// nested membership, among the groups they belong to. The search stops at a
// depth of 16, which also ends a cycle of groups.
func (s *Server) inChain(groups []string, group string, depth int) bool {
	if depth > 16 {
		return false
	}
	for _, g := range groups {
		if strings.EqualFold(g, group) {
			return true
		}
		for _, entry := range s.entries {
			if strings.EqualFold(entry.DN, g) && s.inChain(entry.MemberOf, group, depth+1) {
				return true
			}
		}
	}
	return false
}

// The rest of the file implements the subset of BER that LDAP messages use:
// tags below 31 and lengths of up to four bytes.

const (
	classApplication = 1
	classContext     = 2

	tagInteger    = 2
	tagOctets     = 4
	tagEnumerated = 10
	tagSequence   = 16
	tagSet        = 17
)

// node is one BER element: either a primitive value or a constructed
// element with children.
type node struct {
	class       byte
	tag         int
	constructed bool
	value       []byte
	children    []node
}

func read(r *bufio.Reader) (node, error) {
	header, err := r.ReadByte()
	if err != nil {
		return node{}, err
	}
	n := node{class: header >> 6, constructed: header&0x20 != 0, tag: int(header & 0x1f)}
	if n.tag == 0x1f {
		return node{}, errors.New("ldaptest: a long tag")
	}
	first, err := r.ReadByte()
	if err != nil {
		return node{}, err
	}
	length := int(first)
	if first&0x80 != 0 {
		count := int(first & 0x7f)
		if count == 0 || count > 4 {
			return node{}, errors.New("ldaptest: a length of that form")
		}
		length = 0
		for range count {
			b, err := r.ReadByte()
			if err != nil {
				return node{}, err
			}
			length = length<<8 | int(b)
		}
	}
	if length > 1<<20 {
		return node{}, errors.New("ldaptest: an element of more than a megabyte")
	}
	n.value = make([]byte, length)
	if _, err := io.ReadFull(r, n.value); err != nil {
		return node{}, err
	}
	if n.constructed {
		inner := bufio.NewReader(bytes.NewReader(n.value))
		for {
			child, err := read(inner)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return node{}, err
			}
			n.children = append(n.children, child)
		}
	}
	return n, nil
}

// integer decodes an element's value as a signed integer.
func (n node) integer() int {
	value := 0
	for i, b := range n.value {
		if i == 0 && b&0x80 != 0 {
			value = -1
		}
		value = value<<8 | int(b)
	}
	return value
}

func (n node) encode() []byte {
	body := n.value
	if n.constructed {
		body = nil
		for _, child := range n.children {
			body = append(body, child.encode()...)
		}
	}
	header := n.class<<6 | byte(n.tag)
	if n.constructed {
		header |= 0x20
	}
	out := []byte{header}
	switch length := len(body); {
	case length < 0x80:
		out = append(out, byte(length))
	case length < 1<<8:
		out = append(out, 0x81, byte(length))
	case length < 1<<16:
		out = append(out, 0x82, byte(length>>8), byte(length))
	default:
		out = append(out, 0x83, byte(length>>16), byte(length>>8), byte(length))
	}
	return append(out, body...)
}

func sequence(children ...node) node {
	return node{tag: tagSequence, constructed: true, children: children}
}

func octets(s string) node {
	return node{tag: tagOctets, value: []byte(s)}
}

// integer encodes a non-negative integer.
func integer(v int) node {
	return number(tagInteger, v)
}

func number(tag, v int) node {
	value := []byte{byte(v)}
	for rest := v >> 8; rest > 0; rest >>= 8 {
		value = append([]byte{byte(rest)}, value...)
	}
	if value[0]&0x80 != 0 {
		value = append([]byte{0}, value...)
	}
	return node{tag: tag, value: value}
}

// result builds the response that ends an operation: a result code, and the
// matched DN and diagnostic message, which the stand-in leaves empty.
func result(operation, code int) node {
	return node{class: classApplication, tag: operation, constructed: true,
		children: []node{number(tagEnumerated, code), octets(""), octets("")}}
}
