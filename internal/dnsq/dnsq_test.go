package dnsq

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// rr is one record of the fake server's zone data, with its data already in
// wire form. A zero class means IN.
type rr struct {
	name  string
	typ   uint16
	class uint16
	data  []byte
}

// reply is what the fake server answers for one name and type.
type reply struct {
	rcode     int
	answer    []rr
	authority []rr
}

// fake is a DNS server on 127.0.0.1, UDP and TCP on one port. A name the
// table lacks is NXDOMAIN, one held only with other types an empty
// NOERROR. The other fields choose a misbehaviour and are set before start.
type fake struct {
	zone        map[string]reply
	notAA       bool
	truncate    bool          // UDP replies hold only the question, with TC set
	truncateTCP bool          // TCP replies do too
	noTCP       bool          // nothing listens on TCP
	wrongID     bool          // each UDP reply is sent first with another id
	loop        bool          // each owner name is a compression pointer to itself
	garbage     bool          // UDP replies are bytes that are no DNS message
	drop        int           // the first drop UDP queries get no reply
	delay       time.Duration // every UDP reply waits this long
	slowTCP     time.Duration // every TCP reply waits this long

	mu       sync.Mutex
	udp, tcp int // the queries received
}

func key(name string, qtype uint16) string {
	return name + "/" + strconv.Itoa(int(qtype))
}

// start serves the zone until the test ends and returns the address.
func (f *fake) start(t *testing.T) string {
	t.Helper()
	for range 20 {
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tcp, err := net.Listen("tcp", udp.LocalAddr().String())
		if err != nil {
			udp.Close()
			continue
		}
		t.Cleanup(func() { udp.Close(); tcp.Close() })
		go f.serveUDP(udp)
		if f.noTCP {
			tcp.Close()
		} else {
			go f.serveTCP(tcp)
		}
		return udp.LocalAddr().String()
	}
	t.Fatal("no port was free for both UDP and TCP")
	return ""
}

func (f *fake) serveUDP(conn net.PacketConn) {
	buf := make([]byte, maxMessage)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		query := slices.Clone(buf[:n])
		f.mu.Lock()
		f.udp++
		lost := f.udp <= f.drop
		f.mu.Unlock()
		if lost {
			continue
		}
		go func() {
			time.Sleep(f.delay)
			replies := [][]byte{f.answer(query, f.truncate)}
			switch {
			case f.garbage:
				replies = [][]byte{[]byte("this is no DNS message"), {0xFF}}
			case f.wrongID:
				wrong := slices.Clone(replies[0])
				wrong[1] ^= 0xFF
				replies = append([][]byte{wrong}, replies...)
			}
			for _, out := range replies {
				conn.WriteTo(out, from)
			}
		}()
	}
}

func (f *fake) serveTCP(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			var size [2]byte
			for {
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				f.mu.Lock()
				f.tcp++
				f.mu.Unlock()
				time.Sleep(f.slowTCP)
				out := f.answer(query, f.truncateTCP)
				conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			}
		}()
	}
}

func (f *fake) counts() (udp, tcp int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.udp, f.tcp
}

// answer compresses an owner name that is the question's, as real servers
// do.
func (f *fake) answer(query []byte, truncated bool) []byte {
	off := headerLen
	var labels []string
	for query[off] != 0 {
		size := int(query[off])
		labels = append(labels, strings.ToLower(string(query[off+1:off+1+size])))
		off += 1 + size
	}
	name, qtype := strings.Join(labels, "."), binary.BigEndian.Uint16(query[off+1:])
	found, ok := f.zone[key(name, qtype)]
	if !ok && !f.holds(name) {
		found.rcode = RCodeNXDomain
	}
	flags := 0x80 | query[2]&0x01
	if !f.notAA {
		flags |= 0x04
	}
	if truncated {
		flags |= 0x02
		found.answer, found.authority = nil, nil
	}
	msg := append(slices.Clone(query[:2]), flags, 0x80|byte(found.rcode), 0, 1)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(found.answer)))
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(found.authority)))
	msg = append(msg, 0, 0)
	msg = append(msg, query[headerLen:off+5]...)
	for _, record := range slices.Concat(found.answer, found.authority) {
		switch {
		case f.loop:
			msg = binary.BigEndian.AppendUint16(msg, 0xC000|uint16(len(msg)))
		case record.name == name:
			msg = append(msg, 0xC0, headerLen)
		default:
			msg = append(msg, wire(record.name)...)
		}
		msg = binary.BigEndian.AppendUint16(msg, record.typ)
		msg = binary.BigEndian.AppendUint16(msg, cmp.Or(record.class, classIN))
		msg = append(msg, 0, 0, 1, 44)
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(record.data)))
		msg = append(msg, record.data...)
	}
	return msg
}

// holds reports whether the zone has records of any type at name.
func (f *fake) holds(name string) bool {
	for k := range f.zone {
		if strings.HasPrefix(k, name+"/") {
			return true
		}
	}
	return false
}

func wire(name string) []byte {
	var out []byte
	for label := range strings.SplitSeq(name, ".") {
		out = append(append(out, byte(len(label))), label...)
	}
	return append(out, 0)
}

func cname(owner, target string) rr { return rr{name: owner, typ: TypeCNAME, data: wire(target)} }

func ns(owner, host string) rr { return rr{name: owner, typ: TypeNS, data: wire(host)} }

func address(owner string) rr { return rr{name: owner, typ: 1, data: []byte{192, 0, 2, 1}} }

func txt(owner string, parts ...string) rr {
	var data []byte
	for _, part := range parts {
		data = append(append(data, byte(len(part))), part...)
	}
	return rr{name: owner, typ: TypeTXT, data: data}
}

func caa(owner string, flags byte, tag, value string) rr {
	data := append([]byte{flags, byte(len(tag))}, tag...)
	return rr{name: owner, typ: TypeCAA, data: append(data, value...)}
}

func soa(owner, mname, rname string, serial, minimum uint32) rr {
	data := append(wire(mname), wire(rname)...)
	data = binary.BigEndian.AppendUint32(data, serial)
	data = append(data, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3)
	return rr{name: owner, typ: TypeSOA, data: binary.BigEndian.AppendUint32(data, minimum)}
}

// named returns a name whose labels have the given lengths.
func named(sizes ...int) string {
	labels := make([]string, len(sizes))
	for i, size := range sizes {
		labels[i] = strings.Repeat(string(rune('a'+i)), size)
	}
	return strings.Join(labels, ".")
}

// within returns a context that ends after d, for a test that waits on
// purpose.
func within(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), d)
	t.Cleanup(cancel)
	return ctx
}

// closedPort returns a local address where nothing listens, which refuses
// a query at once.
func closedPort(t *testing.T) string {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	return conn.LocalAddr().String()
}

func TestQueryParsesEachRecordType(t *testing.T) {
	t.Parallel()
	f := &fake{zone: map[string]reply{
		key("example.com", TypeNS):  {answer: []rr{ns("example.com", "ns1.example.net"), ns("example.com", "NS2.Example.Net")}},
		key("example.com", TypeCAA): {answer: []rr{caa("example.com", 0, "ISSUE", "letsencrypt.org"), caa("example.com", 128, "iodef", "mailto:security@example.com")}},
		key("example.com", TypeA):   {answer: []rr{address("example.com")}},
		key("example.com", TypeAAAA): {answer: []rr{{name: "example.com", typ: TypeAAAA,
			data: []byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}}}},
		key("example.com", TypeTXT): {answer: []rr{
			{name: "example.com", typ: 99, data: []byte{2, 'n', 'o'}},
			{name: "example.com", typ: TypeTXT, class: 3, data: []byte{2, 'c', 'h'}},
			txt("example.com", "v=spf1", " -all"),
			txt("example.com"),
		}},
		key("www.example.com", TypeCNAME): {answer: []rr{cname("www.example.com", "web.example.net")}},
	}}
	server := f.start(t)
	cases := []struct {
		name  string
		qtype uint16
		want  []Record
	}{
		{"Example.COM.", TypeNS, []Record{
			{Name: "example.com", Type: TypeNS, Target: "ns1.example.net"},
			{Name: "example.com", Type: TypeNS, Target: "ns2.example.net"},
		}},
		{"example.com", TypeCAA, []Record{
			{Name: "example.com", Type: TypeCAA, CAA: CAARecord{Tag: "issue", Value: "letsencrypt.org"}},
			{Name: "example.com", Type: TypeCAA, CAA: CAARecord{Flags: 128, Tag: "iodef", Value: "mailto:security@example.com"}},
		}},
		{"example.com", TypeA, []Record{{Name: "example.com", Type: TypeA, Address: netip.MustParseAddr("192.0.2.1")}}},
		{"example.com", TypeAAAA, []Record{{Name: "example.com", Type: TypeAAAA, Address: netip.MustParseAddr("2001:db8::1")}}},
		// The record of a type the package does not read and the record of
		// another class are skipped.
		{"example.com", TypeTXT, []Record{
			{Name: "example.com", Type: TypeTXT, TXT: []string{"v=spf1", " -all"}},
			{Name: "example.com", Type: TypeTXT},
		}},
		{"www.example.com", TypeCNAME, []Record{{Name: "www.example.com", Type: TypeCNAME, Target: "web.example.net"}}},
	}
	for _, c := range cases {
		answer, err := Query(t.Context(), server, c.name, c.qtype)
		if err != nil {
			t.Fatalf("%s %s: %v", c.name, typeName(c.qtype), err)
		}
		if answer.RCode != RCodeSuccess || !answer.Authoritative || !reflect.DeepEqual(answer.Answers, c.want) {
			t.Errorf("%s %s: got %+v, want the records %+v", c.name, typeName(c.qtype), answer, c.want)
		}
	}
	// A resolver may be reachable over UDP only, so a reply that came whole
	// is not asked for again.
	if udp, tcp := f.counts(); udp != len(cases) || tcp != 0 {
		t.Errorf("the server saw %d UDP and %d TCP queries, want %d and none", udp, tcp, len(cases))
	}
}

func TestQueryReportsNXDOMAINAndSkipsTheAuthoritySection(t *testing.T) {
	t.Parallel()
	f := &fake{notAA: true, zone: map[string]reply{
		key("missing.example.com", TypeTXT): {rcode: RCodeNXDomain, authority: []rr{soa("example.com", "ns1.example.net", "hostmaster.example.com", 7, 60)}},
	}}
	answer, err := Query(t.Context(), f.start(t), "missing.example.com", TypeTXT)
	want := Answer{RCode: RCodeNXDomain}
	if err != nil || !reflect.DeepEqual(answer, want) {
		t.Errorf("got %+v and %v, want %+v", answer, err, want)
	}
}

// The query carries one question, the RD flag, and an OPT record that
// advertises 1232 bytes.
func TestQueryIsBuiltAsRFC1035AndRFC6891Describe(t *testing.T) {
	t.Parallel()
	q := question{id: 0xBEEF, name: "a.example", qtype: TypeTXT}
	want := []byte{
		0xBE, 0xEF, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1,
		1, 'a', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 16, 0, 1,
		0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0,
	}
	if got := buildQuery(q); !slices.Equal(got, want) {
		t.Errorf("got % x, want % x", got, want)
	}
}

func TestTruncatedReplyIsAskedAgainOverTCP(t *testing.T) {
	t.Parallel()
	f := &fake{truncate: true, zone: map[string]reply{
		key("example.com", TypeTXT): {answer: []rr{txt("example.com", strings.Repeat("x", 255), "end")}},
	}}
	// A context without a deadline takes the attempt timeout's bound.
	answer, err := Query(context.Background(), f.start(t), "example.com", TypeTXT)
	if err != nil || len(answer.Answers) != 1 || answer.Answers[0].TXT[1] != "end" {
		t.Fatalf("got %+v and %v, want the whole record over TCP", answer, err)
	}
	if udp, tcp := f.counts(); udp != 1 || tcp != 1 {
		t.Errorf("the server saw %d UDP and %d TCP queries, want one of each", udp, tcp)
	}
}

func TestTruncatedReplyFailsWhenTCPFails(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		f    *fake
		ctx  func() context.Context
		want string
	}{
		{"truncated over TCP too", &fake{truncate: true, truncateTCP: true}, t.Context, "truncated too"},
		{"nothing listens on TCP", &fake{truncate: true, noTCP: true}, t.Context, "refused"},
		{"TCP is too slow for the attempt", &fake{truncate: true, slowTCP: 5 * time.Second}, t.Context, "deadline exceeded"},
		{"TCP is too slow for the caller", &fake{truncate: true, slowTCP: 5 * time.Second}, func() context.Context { return within(t, 300*time.Millisecond) }, "deadline exceeded"},
	}
	for _, c := range cases {
		_, err := Query(c.ctx(), c.f.start(t), "example.com", TypeTXT)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error that says %q", c.name, err, c.want)
		}
	}
}

// A reply with another id may be a forgery, so it is ignored and the real
// reply that follows is taken.
func TestReplyWithAnotherIDIsIgnored(t *testing.T) {
	t.Parallel()
	f := &fake{wrongID: true, zone: map[string]reply{key("example.com", TypeCNAME): {answer: []rr{cname("example.com", "target.example.net")}}}}
	answer, err := Query(t.Context(), f.start(t), "example.com", TypeCNAME)
	if err != nil || len(answer.Answers) != 1 || answer.Answers[0].Target != "target.example.net" {
		t.Fatalf("got %+v and %v, want the real reply", answer, err)
	}
	if udp, _ := f.counts(); udp != 1 {
		t.Errorf("the server saw %d queries, want 1: the real reply was in time", udp)
	}
}

func TestLostQueryIsSentAgain(t *testing.T) {
	t.Parallel()
	f := &fake{drop: 2, zone: map[string]reply{key("example.com", TypeCNAME): {answer: []rr{cname("example.com", "target.example.net")}}}}
	answer, err := Query(within(t, 1500*time.Millisecond), f.start(t), "example.com", TypeCNAME)
	if err != nil || len(answer.Answers) != 1 {
		t.Fatalf("got %+v and %v, want the answer to the third attempt", answer, err)
	}
	if udp, _ := f.counts(); udp != 3 {
		t.Errorf("the server saw %d queries, want 3", udp)
	}
}

func TestCompressionLoopIsAnError(t *testing.T) {
	t.Parallel()
	f := &fake{loop: true, zone: map[string]reply{key("example.com", TypeTXT): {answer: []rr{txt("example.com", "x")}}}}
	_, err := Query(t.Context(), f.start(t), "example.com", TypeTXT)
	if err == nil || !strings.Contains(err.Error(), "compression pointer does not point back") {
		t.Errorf("got %v, want the loop refused", err)
	}
	if udp, _ := f.counts(); udp != 1 {
		t.Errorf("the server saw %d queries, want 1: a malformed answer is not asked again", udp)
	}
}

func TestGarbageIsIgnoredUntilTheDeadline(t *testing.T) {
	t.Parallel()
	f := &fake{garbage: true}
	_, err := Query(within(t, 600*time.Millisecond), f.start(t), "example.com", TypeTXT)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), errMismatch.Error()) {
		t.Errorf("got %v, want the deadline and the reason the last reply was ignored", err)
	}
	if udp, _ := f.counts(); udp != attempts {
		t.Errorf("the server saw %d queries, want %d", udp, attempts)
	}
}

func TestTimeoutAndCancellationAreHonoured(t *testing.T) {
	t.Parallel()
	f := &fake{delay: 5 * time.Second}
	server := f.start(t)
	began := time.Now()
	_, err := Query(within(t, 300*time.Millisecond), server, "example.com", TypeTXT)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > 2*time.Second {
		t.Errorf("got %v after %v, want the deadline after 300 ms", err, time.Since(began))
	}
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	began = time.Now()
	_, err = Query(ctx, server, "example.com", TypeTXT)
	if !errors.Is(err, context.Canceled) || time.Since(began) > 2*time.Second {
		t.Errorf("got %v after %v, want the cancellation after 100 ms", err, time.Since(began))
	}
}

func TestQueryReportsWhatItCannotAsk(t *testing.T) {
	t.Parallel()
	cases := []struct {
		server, name string
		qtype        uint16
		want         string
	}{
		{"127.0.0.1:53", "bad name!", TypeTXT, "not a valid name"},
		{"no port", "example.com", 99, "TYPE99 example.com at no port: "},
		{closedPort(t), "example.com", TypeTXT, "no answer after 3 attempts"},
	}
	for _, c := range cases {
		_, err := Query(t.Context(), c.server, c.name, c.qtype)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s at %s: got %v, want an error that says %q", c.name, c.server, err, c.want)
		}
	}
}

// validReply returns a query's question and a reply to it with two
// records and a compressed owner name.
func validReply() (question, []byte) {
	f := &fake{zone: map[string]reply{key("example.com", TypeCAA): {
		answer: []rr{caa("example.com", 0, "issue", "ca.example.net"), cname("www.example.com", "example.com")},
	}}}
	q := question{id: 0x1234, name: "example.com", qtype: TypeCAA}
	return q, f.answer(buildQuery(q), false)
}

func TestRepliesToOtherQueriesAreIgnored(t *testing.T) {
	t.Parallel()
	q, valid := validReply()
	cases := []struct {
		name   string
		change func(m []byte) []byte
	}{
		{"shorter than a header", func(m []byte) []byte { return m[:11] }},
		{"another id", func(m []byte) []byte { m[0] ^= 1; return m }},
		{"not a reply", func(m []byte) []byte { m[2] &^= 0x80; return m }},
		{"two questions", func(m []byte) []byte { m[5] = 2; return m }},
		{"another name", func(m []byte) []byte { m[13] = 'x'; return m }},
		{"another type", func(m []byte) []byte { m[25] = 0; return m }},
		{"another class", func(m []byte) []byte { m[28] = 3; return m }},
	}
	for _, c := range cases {
		if _, _, err := parseReply(c.change(slices.Clone(valid)), q); !errors.Is(err, errMismatch) {
			t.Errorf("%s: got %v, want the reply ignored", c.name, err)
		}
	}
}

func TestMalformedRecordsAreErrors(t *testing.T) {
	t.Parallel()
	long := wire(strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 63)}, "."))
	cases := []struct {
		name   string
		record rr
		want   string
	}{
		{"a CAA tag that is empty", rr{typ: TypeCAA, data: []byte{0, 0}}, "is not 1 to 15"},
		{"a CAA tag with punctuation", caa("", 0, "is-sue", "x"), "is not 1 to 15"},
		{"a CAA tag that begins with punctuation", caa("", 0, "-issue", "x"), "is not 1 to 15"},
		{"a CAA tag that is too long", caa("", 0, strings.Repeat("t", 16), "x"), "is not 1 to 15"},
		{"a CAA tag cut short", rr{typ: TypeCAA, data: []byte{0, 5, 'a'}}, errShort.Error()},
		{"a TXT string that runs past its data", rr{typ: TypeTXT, data: []byte{5, 'a'}}, errShort.Error()},
		{"a CNAME record with bytes left over", rr{typ: TypeCNAME, data: append(wire("a.example"), 0)}, "longer than its fields"},
		{"an A record of 16 bytes", rr{typ: TypeA, data: make([]byte, 16)}, "wrong length"},
		{"an AAAA record of 4 bytes", rr{typ: TypeAAAA, data: []byte{192, 0, 2, 1}}, "wrong length"},
		{"an A record of 3 bytes", rr{typ: TypeA, data: []byte{192, 0, 2}}, "wrong length"},
		{"a label of an unknown type", rr{typ: TypeCNAME, data: []byte{0x40, 0}}, "unknown label type"},
		{"a pointer that points forward", rr{typ: TypeNS, data: []byte{0xC0, 0xFF}}, "does not point back"},
		{"a pointer cut short", rr{typ: TypeNS, data: []byte{0xC0}}, errShort.Error()},
		{"a label that runs past its data", rr{typ: TypeNS, data: []byte{5, 'a'}}, errShort.Error()},
		{"a name without its end", rr{typ: TypeNS, data: []byte{1, 'a'}}, errShort.Error()},
		{"a name longer than 255 bytes", rr{typ: TypeCNAME, data: long}, "longer than 255 bytes"},
		{"a name of 256 bytes", cname("", named(63, 63, 63, 62)), "longer than 255 bytes"},
	}
	for _, c := range cases {
		c.record.name = "example.com"
		f := &fake{zone: map[string]reply{key("example.com", c.record.typ): {answer: []rr{c.record}}}}
		q := question{id: 1, name: "example.com", qtype: c.record.typ}
		_, _, err := parseReply(f.answer(buildQuery(q), false), q)
		if err == nil || errors.Is(err, errMismatch) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error that says %q", c.name, err, c.want)
		}
	}
}

// A conforming server may send a name or a tag of the greatest length the
// RFCs allow, and letters in either case: a reply refused at a limit would
// fail the preflight of a valid zone. A byte outside a name's alphabet is
// kept as an escape, so a dot inside a label cannot pass for a separator.
func TestRecordsAtTheLimitsAreRead(t *testing.T) {
	t.Parallel()
	longest := named(63, 63, 63, 61)
	cases := []struct {
		name   string
		record rr
		want   Record
	}{
		{"a name of 255 bytes", cname("", longest), Record{Target: longest}},
		{"a name with the first and last capital letters", ns("", "AZ.Example.NET"), Record{Target: "az.example.net"}},
		{"a label that holds a dot", rr{typ: TypeNS, data: append([]byte{3, 'a', '.', 'b'}, wire("example.net")...)}, Record{Target: `a\046b.example.net`}},
		{"a CAA tag of 15 characters", caa("", 0, "issue0123456789", "x"), Record{CAA: CAARecord{Tag: "issue0123456789", Value: "x"}}},
		{"a CAA tag with the first and last letters and digits", caa("", 0, "azAZ09", "x"), Record{CAA: CAARecord{Tag: "azaz09", Value: "x"}}},
	}
	for _, c := range cases {
		c.record.name = "example.com"
		c.want.Name, c.want.Type = "example.com", c.record.typ
		f := &fake{zone: map[string]reply{key("example.com", c.record.typ): {answer: []rr{c.record}}}}
		q := question{id: 1, name: "example.com", qtype: c.record.typ}
		answer, _, err := parseReply(f.answer(buildQuery(q), false), q)
		if err != nil || !reflect.DeepEqual(answer.Answers, []Record{c.want}) {
			t.Errorf("%s: got %+v and %v, want the record %+v", c.name, answer.Answers, err, c.want)
		}
	}
}

// A query cut off by its context must say so, also when no attempt failed
// before it: otherwise the error would name attempts that were never made.
func TestLateReportsTheEndOfTheContext(t *testing.T) {
	t.Parallel()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	failure := errors.New("connection refused")
	cases := []struct {
		name string
		ctx  context.Context
		last error
		want error
	}{
		{"a live context after a failure", t.Context(), failure, nil},
		{"a cancelled context before any attempt", cancelled, nil, context.Canceled},
		{"a cancelled context after a failure", cancelled, failure, context.Canceled},
	}
	for _, c := range cases {
		err := late(c.ctx, c.last)
		if !errors.Is(err, c.want) || err != nil && c.last != nil && !strings.Contains(err.Error(), c.last.Error()) {
			t.Errorf("%s: got %v, want %v, with the failure before it if there was one", c.name, err, c.want)
		}
	}
}

// Every cut of a valid reply is an error, and no damaged byte makes the
// parser panic.
func TestDamagedRepliesAreRefusedWithoutPanic(t *testing.T) {
	t.Parallel()
	q, valid := validReply()
	answer, _, err := parseReply(valid, q)
	if err != nil || len(answer.Answers) != 2 {
		t.Fatalf("the whole reply: got %+v and %v", answer, err)
	}
	for n := range len(valid) {
		if _, _, err := parseReply(valid[:n], q); err == nil {
			t.Errorf("the first %d of %d bytes were accepted", n, len(valid))
		}
	}
	for i := range valid {
		for _, b := range []byte{0x00, 0x3F, 0x40, 0xC0, 0xFF} {
			damaged := slices.Clone(valid)
			damaged[i] = b
			parseReply(damaged, q)
		}
	}
}

func FuzzParseReply(f *testing.F) {
	q, valid := validReply()
	f.Add(valid)
	f.Add([]byte{0x12, 0x34, 0x80, 0, 0, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0xC0, 0x0C})
	f.Fuzz(func(t *testing.T, msg []byte) {
		parseReply(msg, q)
	})
}

func TestNamesAreCheckedAndMadeCanonical(t *testing.T) {
	t.Parallel()
	good := map[string]string{
		"Example.COM.":                    "example.com",
		"_acme-challenge.www.example.com": "_acme-challenge.www.example.com",
		"a-z.0-9.example":                 "a-z.0-9.example",
		strings.Repeat("a", 63) + ".com":  strings.Repeat("a", 63) + ".com",
		strings.Repeat("a.", 126) + "a":   strings.Repeat("a.", 126) + "a",
	}
	for name, want := range good {
		if got, err := canonical(name); got != want || err != nil {
			t.Errorf("%q: got %q and %v, want %q", name, got, err, want)
		}
	}
	bad := []string{"", ".", "a..b", ".a", "a.b..", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 126) + "aa", "exa mple.com", "*.example.com", "café.example", "a/b"}
	for _, name := range bad {
		if got, err := canonical(name); err == nil {
			t.Errorf("%q: got %q, want it refused", name, got)
		}
	}
}

func TestResolversAreReadFromResolvConf(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "resolv.conf")
	body := "# a comment\n; another\nnameserver 192.0.2.53\nnameserver 2001:db8::53 # inline\nnameserver fe80::1%eth0\n" +
		"nameserver not-an-address\nnameserver\nsearch example.com\noptions ndots:1\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.53:53", "[2001:db8::53]:53", "[fe80::1%eth0]:53"}
	if got := resolversIn(path); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := resolversIn(filepath.Join(t.TempDir(), "missing")); got != nil {
		t.Errorf("a missing file: got %q, want nil", got)
	}
	if got, want := Resolvers(), resolversIn("/etc/resolv.conf"); !slices.Equal(got, want) {
		t.Errorf("Resolvers: got %q, want the system's %q", got, want)
	}
}

func TestCNAMEReturnsTheTargetOrNothing(t *testing.T) {
	t.Parallel()
	f := &fake{zone: map[string]reply{
		key("www.example.com", TypeCNAME): {answer: []rr{cname("www.example.com", "web.example.net")}},
		key("api.example.com", TypeCNAME): {answer: []rr{cname("other.example.com", "elsewhere.example.net"), cname("api.example.com", "web.example.net")}},
	}}
	servers := []string{f.start(t)}
	if got, err := CNAME(t.Context(), servers, "WWW.example.com."); got != "web.example.net" || err != nil {
		t.Errorf("an alias: got %q and %v", got, err)
	}
	// The caller looks for the challenge record at this target, so an alias
	// of another name in the answer must not decide it.
	if got, err := CNAME(t.Context(), servers, "api.example.com"); got != "web.example.net" || err != nil {
		t.Errorf("an alias after another name's: got %q and %v, want web.example.net", got, err)
	}
	if got, err := CNAME(t.Context(), servers, "none.example.com"); got != "" || err != nil {
		t.Errorf("no alias: got %q and %v", got, err)
	}
}

// Addresses follows an alias and gathers both families; a name with none
// is an empty list, not an error.
func TestAddressesFollowAliasesAndBothFamilies(t *testing.T) {
	t.Parallel()
	v6 := rr{name: "web.example.net", typ: TypeAAAA, data: []byte{0x20, 0x01, 0x0d, 0xb8, 15: 2}}
	f := &fake{zone: map[string]reply{
		key("www.example.com", TypeA):    {answer: []rr{cname("www.example.com", "web.example.net"), address("web.example.net")}},
		key("www.example.com", TypeAAAA): {answer: []rr{cname("www.example.com", "web.example.net"), v6}},
	}}
	servers := []string{f.start(t)}
	got, err := Addresses(t.Context(), servers, "www.example.com")
	want := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::2")}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("an alias with both families: got %v and %v, want %v", got, err, want)
	}
	if got, err := Addresses(t.Context(), servers, "none.example.com"); len(got) != 0 || err != nil {
		t.Errorf("a name without addresses: got %v and %v", got, err)
	}
	if _, err := Addresses(t.Context(), servers, "bad name"); err == nil {
		t.Error("a name that is not one was asked about")
	}
}

// An _acme-challenge name delegated by CNAME has its TXT records at the
// target, and a resolver's answer carries the chain and the records.
func TestTXTFollowsTheChallengeDelegation(t *testing.T) {
	t.Parallel()
	f := &fake{zone: map[string]reply{key("_acme-challenge.example.com", TypeTXT): {answer: []rr{
		cname("_acme-challenge.example.com", "_acme-challenge.auth.example.net"),
		txt("_acme-challenge.auth.example.net", "abc", "def"),
		txt("_acme-challenge.auth.example.net", "ghi"),
		txt("elsewhere.example.net", "not this"),
	}}}}
	got, err := TXT(t.Context(), []string{f.start(t)}, "_acme-challenge.example.com")
	if want := [][]string{{"abc", "def"}, {"ghi"}}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %q and %v, want %q", got, err, want)
	}
}

func TestHelpersTryTheNextServer(t *testing.T) {
	t.Parallel()
	failing := &fake{zone: map[string]reply{key("www.example.com", TypeCNAME): {rcode: 2}}}
	odd := &fake{zone: map[string]reply{key("www.example.com", TypeCNAME): {rcode: 9}}}
	good := &fake{zone: map[string]reply{key("www.example.com", TypeCNAME): {answer: []rr{cname("www.example.com", "web.example.net")}}}}
	// REFUSED is the last response code with a name, 6 the first without.
	refusing := &fake{zone: map[string]reply{key("www.example.com", TypeCNAME): {rcode: 5}}}
	unnamed := &fake{zone: map[string]reply{key("www.example.com", TypeCNAME): {rcode: 6}}}
	refused, failed, strange := closedPort(t), failing.start(t), odd.start(t)
	got, err := CNAME(t.Context(), []string{refused, failed, good.start(t)}, "www.example.com")
	if got != "web.example.net" || err != nil {
		t.Errorf("got %q and %v, want the third server's answer", got, err)
	}
	_, err = CNAME(t.Context(), []string{refused, failed, strange, refusing.start(t), unnamed.start(t)}, "www.example.com")
	for _, want := range []string{"no answer after 3 attempts", "answered SERVFAIL", "answered RCODE9", "answered REFUSED", "answered RCODE6"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("no server answers: got %v, want an error that says %q", err, want)
		}
	}
}

func TestHelpersRefuseWhatTheyCannotAsk(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	_, err1 := CNAME(ctx, nil, "bad name")
	_, err2 := TXT(ctx, nil, "bad name")
	_, _, err3 := CAA(ctx, nil, "bad name")
	for i, err := range []error{err1, err2, err3} {
		if err == nil || !strings.Contains(err.Error(), "not a valid name") {
			t.Errorf("helper %d: got %v, want the name refused", i+1, err)
		}
	}
	_, err1 = CNAME(ctx, nil, "example.com")
	_, err2 = TXT(ctx, nil, "example.com")
	_, _, err3 = CAA(ctx, nil, "example.com")
	for i, err := range []error{err1, err2, err3} {
		if err == nil || err.Error() != "no DNS servers to ask" {
			t.Errorf("helper %d without servers: got %v", i+1, err)
		}
	}
}

func TestCAAClimbsPastMissingNamesToTheParent(t *testing.T) {
	t.Parallel()
	f := &fake{zone: map[string]reply{
		key("sub.example.com", 1):   {answer: []rr{address("sub.example.com")}},
		key("example.com", TypeCAA): {answer: []rr{caa("example.com", 0, "issue", "ca.example.net")}},
	}}
	records, at, err := CAA(t.Context(), []string{f.start(t)}, "www.sub.example.com")
	if want := []CAARecord{{Tag: "issue", Value: "ca.example.net"}}; err != nil || at != "example.com" || !slices.Equal(records, want) {
		t.Errorf("got %+v at %q and %v, want %+v at example.com", records, at, err, want)
	}
}

func TestCAAFollowsCNAMERecords(t *testing.T) {
	t.Parallel()
	issue := caa("cdn.example.net", 0, "issue", "ca.example.net")
	cases := []struct {
		name string
		zone map[string]reply
	}{
		{"the chain and the records in one answer", map[string]reply{
			key("www.example.com", TypeCAA): {answer: []rr{cname("www.example.com", "edge.example.net"), cname("edge.example.net", "cdn.example.net"), issue}},
		}},
		{"an answer that stops at the alias", map[string]reply{
			key("www.example.com", TypeCAA): {answer: []rr{cname("www.example.com", "cdn.example.net")}},
			key("cdn.example.net", TypeCAA): {answer: []rr{issue}},
		}},
	}
	for _, c := range cases {
		f := &fake{zone: c.zone}
		records, at, err := CAA(t.Context(), []string{f.start(t)}, "www.example.com")
		if want := []CAARecord{{Tag: "issue", Value: "ca.example.net"}}; err != nil || at != "www.example.com" || !slices.Equal(records, want) {
			t.Errorf("%s: got %+v at %q and %v, want %+v at www.example.com", c.name, records, at, err, want)
		}
	}
}

func TestCAALoopsOfAliasesAreErrors(t *testing.T) {
	t.Parallel()
	zones := []map[string]reply{
		{key("loop.example.com", TypeCAA): {answer: []rr{cname("loop.example.com", "loop.example.com")}}},
		{
			key("loop.example.com", TypeCAA): {answer: []rr{cname("loop.example.com", "back.example.com")}},
			key("back.example.com", TypeCAA): {answer: []rr{cname("back.example.com", "loop.example.com")}},
		},
	}
	for i, zone := range zones {
		f := &fake{zone: zone}
		if _, _, err := CAA(t.Context(), []string{f.start(t)}, "loop.example.com"); err == nil || !strings.Contains(err.Error(), "CNAME chain is longer") {
			t.Errorf("loop %d: got %v", i+1, err)
		}
	}
}

// The climb asks each name up to the top-level domain and never the root.
func TestCAAFindsNoneUpToTheTopLevelDomain(t *testing.T) {
	t.Parallel()
	f := &fake{}
	records, at, err := CAA(t.Context(), []string{f.start(t)}, "a.example.com")
	if records != nil || at != "" || err != nil {
		t.Errorf("got %+v at %q and %v, want nothing", records, at, err)
	}
	if udp, _ := f.counts(); udp != 3 {
		t.Errorf("the server saw %d queries, want 3", udp)
	}
	failing := &fake{zone: map[string]reply{key("example.com", TypeCAA): {rcode: 2}}}
	if _, _, err := CAA(t.Context(), []string{failing.start(t)}, "a.example.com"); err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Errorf("a failure on the climb: got %v, want it reported, since it may hide records", err)
	}
}

func TestPermitsEvaluatesCAAForTheIssuer(t *testing.T) {
	t.Parallel()
	issue := func(value string) CAARecord { return CAARecord{Tag: "issue", Value: value} }
	cases := []struct {
		name    string
		records []CAARecord
		why     string
	}{
		{"an empty set permits every CA", nil, ""},
		{"a set without issue properties permits every CA", []CAARecord{{Tag: "iodef", Value: "mailto:security@example.com"}}, ""},
		{"the issuer named permits", []CAARecord{issue("letsencrypt.org")}, ""},
		{"the issuer matches without regard to case or spaces", []CAARecord{issue(" LetsEncrypt.ORG ")}, ""},
		{"another issuer only forbids", []CAARecord{issue("sectigo.com")}, `CAA allows only "sectigo.com"`},
		{"other issuers are listed once each", []CAARecord{issue("sectigo.com"), issue("digicert.com; x=y"), issue("sectigo.com"), issue("pki.example")},
			`CAA allows only "sectigo.com", "digicert.com" and "pki.example"`},
		{"issuewild does not count for a name that is not a wildcard", []CAARecord{{Tag: "issuewild", Value: "letsencrypt.org"}, issue("sectigo.com")}, `CAA allows only "sectigo.com"`},
		{"an empty issuer forbids every CA", []CAARecord{issue(";")}, "CAA allows no CA to issue"},
		{"a critical unknown property forbids", []CAARecord{issue("letsencrypt.org"), {Flags: 128, Tag: "tbs", Value: "x"}},
			`CAA has the critical property "tbs", which the CA does not know, so no CA may issue`},
		{"a critical known property permits", []CAARecord{{Flags: 128, Tag: "issue", Value: "letsencrypt.org"}}, ""},
		{"an unknown property that is not critical is ignored", []CAARecord{{Tag: "tbs", Value: "x"}, issue("letsencrypt.org")}, ""},
		{"an account named is left to the CA", []CAARecord{issue("letsencrypt.org; accounturi=https://acme.example.net/acct/1")}, ""},
		{"validation methods with dns-01 permit", []CAARecord{issue("letsencrypt.org ; validationmethods = http-01,dns-01 ;")}, ""},
		{"validation methods without dns-01 forbid", []CAARecord{issue("letsencrypt.org;validationmethods=http-01")},
			`CAA allows "letsencrypt.org" only with the validation methods http-01, not with dns-01`},
		{"one record that permits is enough", []CAARecord{issue("letsencrypt.org; validationmethods=http-01"), issue("letsencrypt.org")}, ""},
		{"a parameter without a value cannot be read", []CAARecord{issue("letsencrypt.org; accounturi")},
			`CAA has an issue value that cannot be read: "letsencrypt.org; accounturi"`},
		{"a domain with a space cannot be read", []CAARecord{issue("lets encrypt.org")}, `CAA has an issue value that cannot be read: "lets encrypt.org"`},
		{"a value with a space cannot be read", []CAARecord{issue("letsencrypt.org; x=a b")}, `CAA has an issue value that cannot be read: "letsencrypt.org; x=a b"`},
		{"a value may hold the first and last printable characters", []CAARecord{issue("letsencrypt.org; x=!~")}, ""},
		{"a value with a delete character cannot be read", []CAARecord{issue("letsencrypt.org; x=a\x7f")}, `CAA has an issue value that cannot be read: "letsencrypt.org; x=a\x7f"`},
		{"a domain that begins with a hyphen cannot be read", []CAARecord{issue("-pki.example")}, `CAA has an issue value that cannot be read: "-pki.example"`},
		{"a domain that ends with a hyphen cannot be read", []CAARecord{issue("pki.example-")}, `CAA has an issue value that cannot be read: "pki.example-"`},
		{"a readable issuer outranks an unreadable value", []CAARecord{issue("-bad-"), issue("sectigo.com")}, `CAA allows only "sectigo.com"`},
	}
	for _, c := range cases {
		ok, why := Permits(c.records, "letsencrypt.org", "dns-01")
		if ok != (c.why == "") || why != c.why {
			t.Errorf("%s: got %v and %q, want %q", c.name, ok, why, c.why)
		}
	}
}
