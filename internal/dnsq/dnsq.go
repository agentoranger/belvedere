// Package dnsq makes the read-only DNS queries of the ACME DNS-01
// preflight: it asks resolvers for the CNAME, TXT, CAA, SOA and NS records
// of a name and reads their replies. It never sends an update.
//
// Every reply is treated as hostile. Each read is bounds-checked, a
// compression pointer must point to an earlier part of the message, and a
// reply whose id, question or QR bit does not match the query is ignored as
// another sender's. A malformed reply is an error, never a panic.
package dnsq

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

// The record types the package reads. A record of any other type in a reply
// is skipped.
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeCAA   uint16 = 257
)

// The response codes that count as an answer. With any other code the
// server could not answer, and the helpers ask the next server.
const (
	RCodeSuccess  = 0
	RCodeNXDomain = 3
)

const (
	typeOPT   = 41
	classIN   = 1
	headerLen = 12
	// udpPayload is the size of the DNS flag day 2020, which keeps a reply
	// out of IP fragments that a firewall may drop.
	udpPayload = 1232
	// maxMessage bounds every reply: the UDP read buffer has this size, and
	// a TCP reply's two-byte length cannot say more.
	maxMessage = 65535
	// maxHops bounds a CNAME chain, as resolvers do, so that a loop of
	// aliases ends.
	maxHops = 8
	// attempts is one UDP query and two retries.
	attempts = 3
	// attemptTimeout bounds one UDP attempt, and the TCP exchange, when the
	// context leaves more time or sets no deadline.
	attemptTimeout = 2 * time.Second
)

// resolvConf is the system's resolver configuration.
const resolvConf = "/etc/resolv.conf"

var typeNames = map[uint16]string{TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA", TypeTXT: "TXT", TypeAAAA: "AAAA", TypeCAA: "CAA"}

var rcodeNames = []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}

// errMismatch marks a reply that does not answer the query. Over UDP such a
// reply may come from another sender, so it is ignored, not believed.
var errMismatch = errors.New("the reply does not answer the query")

var errShort = errors.New("the message ends early")

// CAARecord is one CAA record (RFC 8659): its flags, its tag in lower case,
// and its value.
type CAARecord struct {
	Flags uint8
	Tag   string
	Value string
}

// SOARecord holds the fields of an SOA record that the preflight reads.
type SOARecord struct {
	MName, RName    string
	Serial, Minimum uint32
}

// Record is one resource record of a type the package reads. Name is its
// owner in lower case without the final dot, and only the field for its
// Type is set.
type Record struct {
	Name string
	Type uint16
	// Target is a CNAME record's target or an NS record's host.
	Target string
	// Address is an A or AAAA record's address.
	Address netip.Addr
	// TXT holds one TXT record's character-strings in order. The value of an
	// ACME challenge record is their concatenation.
	TXT []string
	CAA CAARecord
	SOA SOARecord
}

// Answer is a parsed reply: its response code, its AA flag, and the records
// of its answer and authority sections that the package reads.
type Answer struct {
	RCode         int
	Authoritative bool
	Answers       []Record
	Authority     []Record
}

// question is what a reply must repeat to answer a query.
type question struct {
	id    uint16
	name  string
	qtype uint16
}

// Query asks server (host:port) for the records of qtype at name, with
// recursion desired. It sends one UDP query and up to two retries within
// ctx, and asks again over TCP when the UDP reply is truncated.
func Query(ctx context.Context, server, name string, qtype uint16) (Answer, error) {
	name, err := canonical(name)
	if err != nil {
		return Answer{}, err
	}
	var random [2]byte
	// Read never fails: crypto/rand ends the program instead.
	rand.Read(random[:])
	q := question{id: binary.BigEndian.Uint16(random[:]), name: name, qtype: qtype}
	query := buildQuery(q, true)
	answer, truncated, err := overUDP(ctx, server, q, query)
	if err == nil && truncated {
		answer, truncated, err = overTCP(ctx, server, q, query)
		if err == nil && truncated {
			err = errors.New("the reply over TCP is truncated too")
		}
	}
	if err != nil {
		return Answer{}, fmt.Errorf("%s %s at %s: %w", typeName(qtype), name, server, err)
	}
	return answer, nil
}

// buildQuery returns a query with one question and an OPT record that
// advertises the UDP payload size (EDNS0, RFC 6891).
func buildQuery(q question, recurse bool) []byte {
	msg := make([]byte, headerLen, headerLen+len(q.name)+2+4+11)
	binary.BigEndian.PutUint16(msg[0:], q.id)
	if recurse {
		msg[2] = 0x01
	}
	binary.BigEndian.PutUint16(msg[4:], 1)
	binary.BigEndian.PutUint16(msg[10:], 1)
	for label := range strings.SplitSeq(q.name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, q.qtype)
	msg = binary.BigEndian.AppendUint16(msg, classIN)
	// The OPT record: the root name, its type, the payload size in place of
	// a class, and a zero extended code, version, flags and length.
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, typeOPT)
	msg = binary.BigEndian.AppendUint16(msg, udpPayload)
	return append(msg, 0, 0, 0, 0, 0, 0)
}

// overUDP sends the query and waits for its reply, sending it again when an
// attempt's share of the time passes. The id stays the same, so a late reply
// to an earlier attempt still answers.
func overUDP(ctx context.Context, server string, q question, query []byte) (Answer, bool, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp", server)
	if err != nil {
		return Answer{}, false, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })()
	buf := make([]byte, maxMessage)
	var last, ignored error
	for attempt := range attempts {
		wait := attemptTimeout
		if deadline, ok := ctx.Deadline(); ok {
			wait = min(wait, time.Until(deadline)/time.Duration(attempts-attempt))
		}
		_ = conn.SetDeadline(time.Now().Add(wait))
		// Checked after the deadline is set, so that a cancellation that came
		// first is not undone by the new deadline.
		if ctx.Err() != nil {
			break
		}
		if _, err := conn.Write(query); err != nil {
			last = err
			continue
		}
		for {
			n, err := conn.Read(buf)
			if err != nil {
				// Why a reply was ignored says more than the timeout after it.
				last = cmp.Or(ignored, err)
				break
			}
			answer, truncated, err := parseReply(buf[:n], q)
			if !errors.Is(err, errMismatch) {
				return answer, truncated, err
			}
			ignored = err
		}
	}
	if err := late(ctx, last); err != nil {
		return Answer{}, false, err
	}
	return Answer{}, false, fmt.Errorf("no answer after %d attempts: %w", attempts, last)
}

// overTCP sends the query over TCP with its two-byte length (RFC 1035
// section 4.2.2). The connection is the query's own, so a reply that does
// not match is an error.
func overTCP(ctx context.Context, server string, q question, query []byte) (Answer, bool, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", server)
	if err != nil {
		return Answer{}, false, err
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(attemptTimeout)
	}
	// The deadline is set before the cancellation hook, which may replace it
	// at once.
	_ = conn.SetDeadline(deadline)
	defer context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })()
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	var size [2]byte
	var reply []byte
	_, err = conn.Write(append(framed, query...))
	if err == nil {
		_, err = io.ReadFull(conn, size[:])
	}
	if err == nil {
		reply = make([]byte, binary.BigEndian.Uint16(size[:]))
		_, err = io.ReadFull(conn, reply)
	}
	if err != nil {
		return Answer{}, false, cmp.Or(late(ctx, err), err)
	}
	return parseReply(reply, q)
}

// late returns nil while ctx is live, and otherwise its error with what went
// wrong last before it ended, which says more than the timeout alone. A
// deadline that has passed counts before its timer fires.
func late(ctx context.Context, last error) error {
	err := ctx.Err()
	if deadline, ok := ctx.Deadline(); err == nil && ok && !time.Now().Before(deadline) {
		err = context.DeadlineExceeded
	}
	if err == nil || last == nil {
		return err
	}
	return fmt.Errorf("%w (before that: %v)", err, last)
}

// parseReply reads a reply to the query q. It reports whether the reply is
// truncated, in which case its records are not read. An error that wraps
// errMismatch means that the reply answers another query.
func parseReply(msg []byte, q question) (Answer, bool, error) {
	r := &reader{msg: msg}
	head := r.bytes(headerLen)
	switch {
	case r.err != nil:
		return Answer{}, false, fmt.Errorf("%w: it is shorter than a header", errMismatch)
	case binary.BigEndian.Uint16(head) != q.id:
		return Answer{}, false, fmt.Errorf("%w: its id differs", errMismatch)
	case head[2]&0x80 == 0:
		return Answer{}, false, fmt.Errorf("%w: it is not a reply", errMismatch)
	case binary.BigEndian.Uint16(head[4:]) != 1:
		return Answer{}, false, fmt.Errorf("%w: it does not hold one question", errMismatch)
	}
	if r.name() != q.name || r.u16() != q.qtype || r.u16() != classIN || r.err != nil {
		return Answer{}, false, fmt.Errorf("%w: its question differs", errMismatch)
	}
	answer := Answer{RCode: int(head[3] & 0x0F), Authoritative: head[2]&0x04 != 0}
	if head[2]&0x02 != 0 {
		return answer, true, nil
	}
	answers := int(binary.BigEndian.Uint16(head[6:]))
	// The additional section is not read: the preflight needs nothing in it.
	for i := range answers + int(binary.BigEndian.Uint16(head[8:])) {
		record, known := r.record()
		switch {
		case r.err != nil:
			return Answer{}, false, fmt.Errorf("record %d of the reply: %w", i+1, r.err)
		case !known:
		case i < answers:
			answer.Answers = append(answer.Answers, record)
		default:
			answer.Authority = append(answer.Authority, record)
		}
	}
	return answer, false, nil
}

// reader reads a message from an offset and checks every read against the
// end of the message. The first failure is kept in err, and every read after
// it returns a zero value.
type reader struct {
	msg []byte
	off int
	err error
}

func (r *reader) fail(err error) {
	if r.err == nil {
		r.err = err
	}
}

func (r *reader) bytes(n int) []byte {
	if r.err == nil && n > len(r.msg)-r.off {
		r.fail(errShort)
	}
	if r.err != nil {
		return make([]byte, n)
	}
	r.off += n
	return r.msg[r.off-n : r.off]
}

func (r *reader) u8() byte { return r.bytes(1)[0] }

func (r *reader) u16() uint16 { return binary.BigEndian.Uint16(r.bytes(2)) }

func (r *reader) u32() uint32 { return binary.BigEndian.Uint32(r.bytes(4)) }

// name reads a possibly compressed name and returns it in lower case
// without the final dot. A pointer must point before the start of the run
// of labels it ends, so every jump goes further back and a loop cannot
// happen.
func (r *reader) name() string {
	var text strings.Builder
	off, run, resume, length := r.off, r.off, -1, 0
	for r.err == nil {
		if off >= len(r.msg) {
			r.fail(errShort)
			break
		}
		size := int(r.msg[off])
		switch {
		case size == 0:
			if resume < 0 {
				resume = off + 1
			}
			r.off = resume
			return text.String()
		case size&0xC0 == 0xC0:
			if off+1 >= len(r.msg) {
				r.fail(errShort)
				break
			}
			pointer := int(binary.BigEndian.Uint16(r.msg[off:]) & 0x3FFF)
			if pointer >= run {
				r.fail(errors.New("a compression pointer does not point back"))
			}
			if resume < 0 {
				resume = off + 2
			}
			off, run = pointer, pointer
		case size&0xC0 != 0:
			r.fail(errors.New("a name uses an unknown label type"))
		case off+1+size > len(r.msg):
			r.fail(errShort)
		default:
			if length += size + 1; length > 254 {
				r.fail(errors.New("a name is longer than 255 bytes"))
			}
			if text.Len() > 0 {
				text.WriteByte('.')
			}
			writeLabel(&text, r.msg[off+1:off+1+size])
			off += 1 + size
		}
	}
	return ""
}

// writeLabel writes a label in lower case, with each byte that is not a
// letter, digit, hyphen or underscore escaped as \DDD (RFC 1035 section
// 5.1). An escaped dot then cannot split a label, and a name with an escape
// fails the name check if it is ever asked about.
func writeLabel(text *strings.Builder, label []byte) {
	for _, c := range label {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if nameByte(c) {
			text.WriteByte(c)
		} else {
			fmt.Fprintf(text, "\\%03d", c)
		}
	}
}

// record reads one resource record. known is false for a record of a type
// or class that the package does not read.
func (r *reader) record() (record Record, known bool) {
	record.Name = r.name()
	fixed := r.bytes(10)
	record.Type = binary.BigEndian.Uint16(fixed)
	start := r.off
	r.bytes(int(binary.BigEndian.Uint16(fixed[8:])))
	if r.err != nil || binary.BigEndian.Uint16(fixed[2:]) != classIN {
		return Record{}, false
	}
	// The data has its own reader that ends where the data ends, so that a
	// name in it cannot run on into the next record.
	data := &reader{msg: r.msg[:r.off], off: start}
	switch record.Type {
	case TypeCNAME, TypeNS:
		record.Target = data.name()
	case TypeA, TypeAAAA:
		// An A record holds 4 bytes and an AAAA record 16; any other length,
		// or the other type's, is malformed.
		size := map[uint16]int{TypeA: 4, TypeAAAA: 16}[record.Type]
		if address, ok := netip.AddrFromSlice(data.bytes(r.off - data.off)); data.err == nil && (!ok || address.BitLen() != size*8) {
			data.fail(errors.New("the address has the wrong length"))
		} else {
			record.Address = address
		}
	case TypeSOA:
		record.SOA.MName = data.name()
		record.SOA.RName = data.name()
		record.SOA.Serial = data.u32()
		// Refresh, retry and expire are not read.
		data.bytes(12)
		record.SOA.Minimum = data.u32()
	case TypeTXT:
		for data.off < r.off && data.err == nil {
			record.TXT = append(record.TXT, string(data.bytes(int(data.u8()))))
		}
	case TypeCAA:
		record.CAA.Flags = data.u8()
		tag := string(data.bytes(int(data.u8())))
		// RFC 8659 section 4.1: a tag is 1 to 15 letters and digits.
		if data.err == nil && (tag == "" || len(tag) > 15 || strings.IndexFunc(tag, notAlphanumeric) >= 0) {
			data.fail(fmt.Errorf("the tag %q is not 1 to 15 letters and digits", tag))
		}
		record.CAA.Tag = strings.ToLower(tag)
		record.CAA.Value = string(data.bytes(r.off - data.off))
	default:
		return Record{}, false
	}
	if data.err == nil && data.off != r.off {
		data.fail(errors.New("the data is longer than its fields"))
	}
	if data.err != nil {
		r.fail(fmt.Errorf("%s record: %w", typeName(record.Type), data.err))
		return Record{}, false
	}
	return record, true
}

func notAlphanumeric(c rune) bool {
	return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9')
}

// nameByte reports whether c may appear in a name the package asks about:
// lower-case letters, digits, hyphens, and underscores for labels such as
// _acme-challenge.
func nameByte(c byte) bool {
	return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_'
}

// canonical returns name in lower case without a final dot, or an error
// when it is not a name the preflight can ask about.
func canonical(name string) (string, error) {
	clean := strings.ToLower(strings.TrimSuffix(name, "."))
	if clean == "" || len(clean) > 253 {
		return "", fmt.Errorf("%q is not a valid name: a name has 1 to 253 characters", name)
	}
	for label := range strings.SplitSeq(clean, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("%q is not a valid name: each label has 1 to 63 characters", name)
		}
		if strings.ContainsFunc(label, func(c rune) bool { return c > 0x7F || !nameByte(byte(c)) }) {
			return "", fmt.Errorf("%q is not a valid name: it may hold only letters, digits, hyphens, underscores and dots", name)
		}
	}
	return clean, nil
}

// parent returns the name one label up, or "" above a top-level domain.
func parent(name string) string {
	_, up, _ := strings.Cut(name, ".")
	return up
}

func typeName(qtype uint16) string {
	if name, ok := typeNames[qtype]; ok {
		return name
	}
	return fmt.Sprintf("TYPE%d", qtype)
}

// Resolvers returns the system's name servers from /etc/resolv.conf as
// host:53, in the file's order, or nil when the file cannot be read or
// names none.
func Resolvers() []string {
	return resolversIn(resolvConf)
}

func resolversIn(path string) []string {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var servers []string
	for line := range strings.Lines(string(body)) {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if addr, err := netip.ParseAddr(fields[1]); err == nil {
			servers = append(servers, net.JoinHostPort(addr.String(), "53"))
		}
	}
	return servers
}

// ask sends the query to each server in turn and returns the first reply
// that answers it with NOERROR or NXDOMAIN.
func ask(ctx context.Context, servers []string, name string, qtype uint16) (Answer, error) {
	if len(servers) == 0 {
		return Answer{}, errors.New("no DNS servers to ask")
	}
	var errs []error
	for _, server := range servers {
		answer, err := Query(ctx, server, name, qtype)
		if err == nil && answer.RCode != RCodeSuccess && answer.RCode != RCodeNXDomain {
			code := fmt.Sprintf("RCODE%d", answer.RCode)
			if answer.RCode < len(rcodeNames) {
				code = rcodeNames[answer.RCode]
			}
			err = fmt.Errorf("%s %s at %s: the server answered %s", typeName(qtype), name, server, code)
		}
		if err == nil {
			return answer, nil
		}
		if errs = append(errs, err); ctx.Err() != nil {
			break
		}
	}
	return Answer{}, errors.Join(errs...)
}

// follow walks the CNAME chain from name through a reply's answer section.
// It returns the records of qtype where the chain ends and the name there.
func follow(records []Record, name string, qtype uint16) ([]Record, string, error) {
	for range maxHops {
		var found []Record
		alias := ""
		for _, record := range records {
			switch {
			case record.Name != name:
			case record.Type == qtype:
				found = append(found, record)
			case record.Type == TypeCNAME:
				alias = record.Target
			}
		}
		if len(found) > 0 || alias == "" {
			return found, name, nil
		}
		name = alias
	}
	return nil, "", fmt.Errorf("a CNAME chain is longer than %d aliases", maxHops)
}

// lookup returns the records of qtype at name, following CNAME records as a
// resolver does. When a reply names an alias without the alias's records,
// as a server that does not recurse may, the alias is asked about itself.
func lookup(ctx context.Context, servers []string, name string, qtype uint16) ([]Record, error) {
	for range maxHops {
		answer, err := ask(ctx, servers, name, qtype)
		if err != nil {
			return nil, err
		}
		found, end, err := follow(answer.Answers, name, qtype)
		if err != nil || len(found) > 0 || end == name || answer.RCode != RCodeSuccess {
			return found, err
		}
		name = end
	}
	return nil, fmt.Errorf("a CNAME chain is longer than %d aliases", maxHops)
}

// CNAME returns the target of the CNAME record at name, or "" when name has
// none or does not exist.
func CNAME(ctx context.Context, servers []string, name string) (string, error) {
	name, err := canonical(name)
	if err != nil {
		return "", err
	}
	answer, err := ask(ctx, servers, name, TypeCNAME)
	for _, record := range answer.Answers {
		if record.Type == TypeCNAME && record.Name == name {
			return record.Target, nil
		}
	}
	return "", err
}

// TXT returns the TXT records at name, following CNAME records, with each
// record's character-strings in order.
func TXT(ctx context.Context, servers []string, name string) ([][]string, error) {
	name, err := canonical(name)
	if err != nil {
		return nil, err
	}
	records, err := lookup(ctx, servers, name, TypeTXT)
	var values [][]string
	for _, record := range records {
		values = append(values, record.TXT)
	}
	return values, err
}

// Addresses returns the IPv4 and IPv6 addresses of name, following CNAME
// records. A name with neither is no error: the list is empty.
func Addresses(ctx context.Context, servers []string, name string) ([]netip.Addr, error) {
	name, err := canonical(name)
	if err != nil {
		return nil, err
	}
	var addresses []netip.Addr
	for _, qtype := range []uint16{TypeA, TypeAAAA} {
		records, err := lookup(ctx, servers, name, qtype)
		if err != nil {
			return nil, err
		}
		for _, record := range records {
			addresses = append(addresses, record.Address)
		}
	}
	return addresses, nil
}

// SOA finds the zone that holds name: it asks for the SOA record at name
// and then at each parent, until a reply has an SOA record in its answer or
// its authority section. It returns the record and the zone's apex.
func SOA(ctx context.Context, servers []string, name string) (SOARecord, string, error) {
	name, err := canonical(name)
	if err != nil {
		return SOARecord{}, "", err
	}
	for at := name; at != ""; at = parent(at) {
		answer, err := ask(ctx, servers, at, TypeSOA)
		if err != nil {
			return SOARecord{}, "", err
		}
		for _, record := range answer.Answers {
			if record.Type == TypeSOA && record.Name == at {
				return record.SOA, at, nil
			}
		}
		// An authority SOA names the zone that holds the name. One for a zone
		// that cannot hold it is not believed.
		for _, record := range answer.Authority {
			if record.Type == TypeSOA && (record.Name == at || strings.HasSuffix(at, "."+record.Name)) {
				return record.SOA, record.Name, nil
			}
		}
	}
	return SOARecord{}, "", fmt.Errorf("no SOA record was found for %s or a parent", name)
}

// CAA finds the CAA records that apply to name (RFC 8659 section 3): it
// asks at name and then at each parent, up to and excluding the root, and
// the first name with records wins. at is that name, or "" when no name has
// any, which permits every CA.
func CAA(ctx context.Context, servers []string, name string) (records []CAARecord, at string, err error) {
	if name, err = canonical(name); err != nil {
		return nil, "", err
	}
	for at = name; at != ""; at = parent(at) {
		found, err := lookup(ctx, servers, at, TypeCAA)
		if err != nil {
			return nil, "", err
		}
		for _, record := range found {
			records = append(records, record.CAA)
		}
		if len(records) > 0 {
			return records, at, nil
		}
	}
	return nil, "", nil
}

// knownTags are the property tags a CA understands. A critical property
// with any other tag forbids issuance (RFC 8659 section 4.1).
var knownTags = []string{"issue", "issuewild", "iodef", "contactemail", "contactphone"}

// Permits reports whether CAA records let issuer (a CA's domain, such as
// letsencrypt.org) issue a certificate for a name that is not a wildcard to
// the ACME account accountURI, validated by method, such as "dns-01" (RFC
// 8659 and RFC 8657). When they do not, the text says why in plain words.
func Permits(records []CAARecord, issuer string, accountURI string, method string) (bool, string) {
	for _, record := range records {
		if record.Flags&0x80 != 0 && !slices.Contains(knownTags, record.Tag) {
			return false, fmt.Sprintf("CAA has the critical property %q, which the CA does not know, so no CA may issue", record.Tag)
		}
	}
	issues := 0
	var others []string
	restriction, unreadable := "", ""
	for _, record := range records {
		if record.Tag != "issue" {
			continue
		}
		issues++
		domain, params, ok := parseIssue(record.Value)
		switch {
		case !ok:
			unreadable = fmt.Sprintf("CAA has an issue value that cannot be read: %q", record.Value)
		case domain == "":
			// An empty domain lets no CA issue, which matters only when no
			// other record names one.
		case !strings.EqualFold(domain, issuer):
			if !slices.Contains(others, domain) {
				others = append(others, domain)
			}
		default:
			why := restrict(params, issuer, accountURI, method)
			if why == "" {
				return true, ""
			}
			if restriction == "" {
				restriction = why
			}
		}
	}
	switch {
	case issues == 0:
		return true, ""
	case restriction != "":
		return false, restriction
	case len(others) > 0:
		return false, "CAA allows only " + quoteList(others)
	case unreadable != "":
		return false, unreadable
	}
	return false, "CAA allows no CA to issue"
}

// restrict checks the parameters of an issue record that names the issuer,
// and returns why they rule the request out, or "".
func restrict(params map[string]string, issuer, accountURI, method string) string {
	if want, ok := params["accounturi"]; ok {
		if accountURI == "" {
			return fmt.Sprintf("CAA allows %q only for the ACME account %s, and the account is not known yet, so this cannot be confirmed", issuer, want)
		}
		if want != accountURI {
			return fmt.Sprintf("CAA allows %q only for the ACME account %s, not for %s", issuer, want, accountURI)
		}
	}
	if list, ok := params["validationmethods"]; ok && !slices.Contains(strings.Split(list, ","), method) {
		return fmt.Sprintf("CAA allows %q only with the validation methods %s, not with %s", issuer, list, method)
	}
	return ""
}

// parseIssue reads an issue value (RFC 8659 section 4.2): an optional
// issuer domain, then parameters as tag=value separated by semicolons. ok
// is false for a value that does not follow the grammar, which authorizes
// no CA.
func parseIssue(value string) (domain string, params map[string]string, ok bool) {
	domain, rest, _ := strings.Cut(value, ";")
	if domain = strings.Trim(domain, " \t"); domain != "" && !isDomain(domain) {
		return "", nil, false
	}
	params = map[string]string{}
	for part := range strings.SplitSeq(rest, ";") {
		if part = strings.Trim(part, " \t"); part == "" {
			continue
		}
		tag, val, found := strings.Cut(part, "=")
		tag, val = strings.Trim(tag, " \t"), strings.Trim(val, " \t")
		if !found || !isWord(tag) || strings.ContainsFunc(val, func(c rune) bool { return c < 0x21 || c > 0x7E }) {
			return "", nil, false
		}
		params[strings.ToLower(tag)] = val
	}
	return strings.ToLower(domain), params, true
}

// isDomain reports whether s is labels of letters, digits and hyphens
// joined by dots.
func isDomain(s string) bool {
	for label := range strings.SplitSeq(s, ".") {
		if !isWord(label) {
			return false
		}
	}
	return true
}

// isWord reports whether s is letters, digits and hyphens and begins and
// ends with a letter or digit, as a label and a parameter tag do.
func isWord(s string) bool {
	if s == "" || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	return !strings.ContainsFunc(s, func(c rune) bool { return c != '-' && notAlphanumeric(c) })
}

// quoteList writes names as "a", "b" and "c".
func quoteList(names []string) string {
	quoted := make([]string, len(names))
	for i, name := range names {
		quoted[i] = fmt.Sprintf("%q", name)
	}
	if len(quoted) == 1 {
		return quoted[0]
	}
	return strings.Join(quoted[:len(quoted)-1], ", ") + " and " + quoted[len(quoted)-1]
}
