// Package ldaptest is a stand-in for Active Directory, for the tests and for
// the lab's end-to-end run. It is never part of a release.
//
// It speaks as much LDAP as the service asks of a directory: a simple bind,
// and a search with the filters the service writes, among them Active
// Directory's two matching rules, the one that follows nested groups and
// the one that tests a bit. Like a real directory it takes a bind with an
// empty password as an anonymous one and answers success, which is why the
// service must never send one.
package ldaptest

import (
	"bufio"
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
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Entry is one object of the directory.
type Entry struct {
	DN string
	// Attributes are the entry's values, under their names in lower case.
	Attributes map[string][]string
	// Password lets the entry bind. An entry without one cannot.
	Password string
	// MemberOf are the groups the entry is a direct member of.
	MemberOf []string
}

// sid makes the security identifier of the account at a distinguished name:
// the numbers of an account of a domain, of which the last four follow from
// the name.
func sid(dn string) []uint32 {
	sum := sha256.Sum256([]byte("sid " + strings.ToLower(dn)))
	numbers := []uint32{21}
	for at := 0; at < 16; at += 4 {
		numbers = append(numbers, binary.LittleEndian.Uint32(sum[at:]))
	}
	return numbers
}

// SID returns the security identifier of the user at a distinguished name
// as Windows and Entra ID write one.
func SID(dn string) string {
	text := "S-1-5"
	for _, number := range sid(dn) {
		text += "-" + strconv.FormatUint(uint64(number), 10)
	}
	return text
}

// User is an enabled person who can sign in.
func User(dn, account, display, password string, memberOf ...string) Entry {
	guid := sha256.Sum256([]byte(strings.ToLower(dn)))
	// As a directory keeps an identifier: revision 1, the count of its
	// numbers, the authority 5, and the numbers with their lowest byte first.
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

// Disabled returns the entry as a disabled account.
func (e Entry) Disabled() Entry {
	attributes := map[string][]string{}
	for name, values := range e.Attributes {
		attributes[name] = values
	}
	attributes["useraccountcontrol"] = []string{"514"}
	e.Attributes = attributes
	return e
}

// Group is a group, which may itself be a member of others.
func Group(dn string, memberOf ...string) Entry {
	return Entry{DN: dn, MemberOf: memberOf, Attributes: map[string][]string{
		"objectclass":    {"top", "group"},
		"objectcategory": {"group"},
	}}
}

// Server is a directory that answers on one listener.
type Server struct {
	mu      sync.Mutex
	entries []Entry
	// binds lists the name each bind was made with, for a test that has to
	// know what was sent.
	binds []string

	listener net.Listener
}

// Serve answers on a listener until it is closed.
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

// Authority makes a certificate for a directory that answers under the
// given names and addresses, signed by itself: its PEM is the authority an
// Administrator would paste.
func Authority(names ...string) (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "the stand-in directory"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(72 * time.Hour),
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

// Start serves a directory over TLS on a port of this machine. It returns
// the server and the authority to trust.
func Start(entries ...Entry) (*Server, string, error) {
	certificate, authority, err := Authority("127.0.0.1")
	if err != nil {
		return nil, "", err
	}
	server, err := Listen("127.0.0.1:0", certificate, entries...)
	return server, authority, err
}

// Listen serves a directory over TLS at an address, with a certificate of
// the caller's: two servers of one directory answer at one port under one
// authority.
func Listen(address string, certificate tls.Certificate, entries ...Entry) (*Server, error) {
	listener, err := tls.Listen("tcp", address, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
	if err != nil {
		return nil, err
	}
	return Serve(listener, entries...), nil
}

// StartPlain serves a directory without TLS on a port of this machine.
func StartPlain(entries ...Entry) (*Server, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return Serve(listener, entries...), nil
}

// Port is the port the directory answers on.
func (s *Server) Port() int {
	return s.listener.Addr().(*net.TCPAddr).Port
}

// Close stops the directory. Whoever asks it afterwards gets no answer.
func (s *Server) Close() {
	s.listener.Close()
}

// Set replaces the directory's entries.
func (s *Server) Set(entries ...Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = entries
}

// Binds returns the names every bind so far was made with, an empty
// password marked as such.
func (s *Server) Binds() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.binds...)
}

// The result codes the stand-in answers with.
const (
	success            = 0
	operationsError    = 1
	sizeLimitExceeded  = 4
	noSuchObject       = 32
	invalidCredentials = 49
	unwillingToPerform = 53
)

// The protocol's operations, by their application tags.
const (
	bindRequest   = 0
	bindResponse  = 1
	unbindRequest = 2
	searchRequest = 3
	searchEntry   = 4
	searchDone    = 5
)

// serve answers one connection.
func (s *Server) serve(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	bound := false // as an account, and not anonymously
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
				// What Active Directory says to a search without a bind.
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

// bind checks a simple bind: version, name, and the password under the
// context tag 0.
func (s *Server) bind(op node) int {
	if len(op.children) != 3 || op.children[2].class != classContext || op.children[2].tag != 0 {
		return unwillingToPerform
	}
	name, password := string(op.children[1].value), string(op.children[2].value)
	s.mu.Lock()
	defer s.mu.Unlock()
	if password == "" {
		// An unauthenticated bind: success, and bound as nobody.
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

// search answers a search: the entries under the base that the filter
// matches, with the attributes asked for, up to the size limit.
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
		// Scope 0 is the base itself; 2 is everything under it.
		under := dn == lowBase || scope == 2 && strings.HasSuffix(dn, ","+lowBase)
		if scope == 0 && dn != lowBase || !under || !s.matches(filter, entry) {
			continue
		}
		if limit > 0 && len(found) == limit {
			return found, sizeLimitExceeded
		}
		var attributes []node
		for name, values := range entry.Attributes {
			if len(wanted) > 0 && !contains(wanted, name) {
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

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// The filters, by their context tags.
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

// matches evaluates a filter against an entry. A filter it does not know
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
	for _, v := range values {
		if strings.EqualFold(v, value) {
			return true
		}
	}
	return false
}

// inChain reports whether a group is among the given ones or among the
// groups those are members of, to a depth of 16, where a loop of groups
// ends.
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

// What follows is as much of BER as LDAP's messages take: tags below 31,
// lengths of up to four bytes.

const (
	classApplication = 1
	classContext     = 2

	tagInteger    = 2
	tagOctets     = 4
	tagEnumerated = 10
	tagSequence   = 16
	tagSet        = 17
)

// node is one element: a value, or other elements.
type node struct {
	class       byte
	tag         int
	constructed bool
	value       []byte
	children    []node
}

// read takes one element off a connection.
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
		inner := bufio.NewReader(strings.NewReader(string(n.value)))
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

// integer reads an element's value as a number.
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

// encode writes an element as bytes.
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

// integer writes a number that is not negative.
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

// result is the answer that ends an operation: a code, and the two texts a
// directory may add, which the stand-in leaves empty.
func result(operation, code int) node {
	return node{class: classApplication, tag: operation, constructed: true,
		children: []node{number(tagEnumerated, code), octets(""), octets("")}}
}
