package visit

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The golden vectors of canonical serialization version 1, hashed with
// openssl over hand-written bytes so that they test the format, not the code
// against itself. They never change: a record must verify as long as it is
// kept.

const goldenID = "3f2b8c1e-5d4a-4f6b-9a7c-0123456789ab"

func goldenDetail1() Detail {
	return Detail{
		VisitID:  goldenID,
		Salt:     []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
		Name:     "Jane Doe",
		Company:  "Acme",
		Host:     "Sam Host",
		Purpose:  "Meeting",
		USPerson: true,
	}
}

func goldenDetail2() Detail {
	return Detail{
		VisitID: goldenID,
		Salt:    bytes.Repeat([]byte{0xff}, 16),
		Name:    "Zoë Müller",
		Email:   "zoe@example.com",
		Host:    "Sam Host",
		Purpose: "Site tour",
	}
}

const (
	goldenDigest1 = "0807904d887469c0c68ea6c00a0fe676907e56dd33a8b7f37f57770cfbda9a6f"
	goldenDigest2 = "85cd397f1901efeb32c634ee52d26078df3f5b6f2a1de687d25a5783bb27f4ac"
	goldenHash1   = "239b62a5f70f3dcd03204c7cf54f4a9457a913d0ae2f348c2471966171198ec5"
	goldenHash2   = "0cf0296395b3f266a0990c5742dfd837b878510aefab2f606c670ba185d9667c"
)

func goldenEvent1() Event {
	return Event{
		Seq:          1,
		VisitID:      goldenID,
		Type:         CheckIn,
		Site:         "NYC",
		KioskID:      2,
		At:           time.Date(2026, 12, 10, 15, 4, 5, 0, time.UTC),
		NDAVersion:   3,
		DetailDigest: goldenDigest1,
		PrevHash:     GenesisHash,
		RowHash:      goldenHash1,
	}
}

func goldenEvent2() Event {
	return Event{
		Seq:          2,
		Type:         Reset,
		At:           time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC),
		ReplacedHead: goldenHash1,
		PrevHash:     goldenHash1,
		RowHash:      goldenHash2,
	}
}

// canonicalDetail returns a detail row's serialization.
func canonicalDetail(d Detail) []byte {
	e := begin()
	e.detail(d)
	return e.buf
}

// A verification hashes every row of the record: a hash allocates its
// result and nothing else, and checking a link allocates nothing.
//
// Not parallel: it counts allocations.
func TestHashingAllocatesOnlyItsResult(t *testing.T) {
	d, ev := goldenDetail2(), goldenEvent1()
	for name, c := range map[string]struct {
		most float64
		do   func()
	}{
		"a detail's digest": {1, func() { DetailDigest(d) }},
		"an event's hash":   {1, func() { RowHash(ev) }},
		"a link's check": {0, func() {
			if err := CheckLink(0, GenesisHash, ev); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		if got := testing.AllocsPerRun(100, c.do); got > c.most {
			t.Errorf("%s makes %v allocations, want at most %v", name, got, c.most)
		}
	}
}

func TestGoldenBytes(t *testing.T) {
	t.Parallel()
	want := "v1" +
		"36:" + goldenID +
		"32:000102030405060708090a0b0c0d0e0f" +
		"8:Jane Doe" +
		"4:Acme" +
		"-1:" +
		"8:Sam Host" +
		"7:Meeting" +
		"1:1"
	if got := string(canonicalDetail(goldenDetail1())); got != want {
		t.Errorf("canonical detail:\n got %q\nwant %q", got, want)
	}
}

func TestGoldenHashes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"detail without an email", DetailDigest(goldenDetail1()), goldenDigest1},
		{"detail with an email and no company", DetailDigest(goldenDetail2()), goldenDigest2},
		{"check-in event", RowHash(goldenEvent1()), goldenHash1},
		{"reset event", RowHash(goldenEvent2()), goldenHash2},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("hash of the golden %s: got %s, want %s", tt.name, tt.got, tt.want)
		}
	}
}

func TestRowHashUsesUTCTruncatedToSecond(t *testing.T) {
	t.Parallel()
	ev := goldenEvent1()
	ev.At = time.Date(2026, 12, 10, 10, 4, 5, 987654321, time.FixedZone("EST", -5*60*60))
	if got := RowHash(ev); got != goldenHash1 {
		t.Errorf("RowHash of the same instant in another time zone, with a fraction of a second: %s, want the hash of the golden check-in event", got)
	}
}

func TestCheckLink(t *testing.T) {
	t.Parallel()
	first, second := goldenEvent1(), goldenEvent2()
	if err := CheckLink(0, GenesisHash, first); err != nil {
		t.Fatalf("CheckLink for the first event: %v", err)
	}
	if err := CheckLink(first.Seq, first.RowHash, second); err != nil {
		t.Fatalf("CheckLink for the second event: %v", err)
	}

	broken := []struct {
		name   string
		change func(*Event)
	}{
		{"a changed site", func(e *Event) { e.Site = "PIT" }},
		{"a changed time", func(e *Event) { e.At = e.At.Add(time.Second) }},
		{"a gap in the sequence", func(e *Event) { e.Seq = 3 }},
		{"a different previous hash", func(e *Event) { e.PrevHash = GenesisHash }},
		{"a different row hash", func(e *Event) { e.RowHash = GenesisHash }},
	}
	for _, tt := range broken {
		ev := second
		tt.change(&ev)
		if err := CheckLink(first.Seq, first.RowHash, ev); !errors.Is(err, ErrChain) {
			t.Errorf("CheckLink for an event with %s: got %v, want ErrChain", tt.name, err)
		}
	}
}

// nullField is what decode returns for a null: a value that a text field
// can never have.
const nullField = "\x00null"

func decode(t testing.TB, b []byte) []string {
	t.Helper()
	s, ok := strings.CutPrefix(string(b), "v1")
	if !ok {
		t.Fatalf("the canonical bytes %q do not start with the version prefix v1", b)
	}
	var fields []string
	for s != "" {
		length, rest, ok := strings.Cut(s, ":")
		if !ok {
			t.Fatalf("no length followed by a colon in %q", s)
		}
		n, err := strconv.Atoi(length)
		if err != nil {
			t.Fatalf("the length %q is not a number: %v", length, err)
		}
		if n == -1 {
			fields = append(fields, nullField)
			s = rest
			continue
		}
		if n < 0 || n > len(rest) {
			t.Fatalf("the length %d is negative or greater than the length of the remaining bytes %q", n, rest)
		}
		fields = append(fields, rest[:n])
		s = rest[n:]
	}
	return fields
}

// FuzzCanonicalDetail checks that the encoding is lossless, digits and
// colons in the fields included.
func FuzzCanonicalDetail(f *testing.F) {
	f.Add("Jane Doe", "Acme", "", "Sam Host", "Meeting", true)
	f.Add("1:1", "-1:", "3:abc", "", "v1", false)
	f.Fuzz(func(t *testing.T, name, company, email, host, purpose string, us bool) {
		d := Detail{
			VisitID: goldenID, Salt: []byte{1, 2},
			Name: name, Company: company, Email: email, Host: host, Purpose: purpose, USPerson: us,
		}
		got := decode(t, canonicalDetail(d))
		wantEmail := email
		if email == "" {
			wantEmail = nullField
		}
		wantUS := "0"
		if us {
			wantUS = "1"
		}
		want := []string{goldenID, "0102", name, company, wantEmail, host, purpose, wantUS}
		if len(got) != len(want) {
			t.Fatalf("decoded %d fields, want %d", len(got), len(want))
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("decoded field %d: got %q, want %q", i, got[i], want[i])
			}
		}
	})
}
