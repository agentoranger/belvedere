package visit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The canonical serialization, version 1.
//
// Every hash in the record is computed over one exact byte format, so that
// any later implementation can verify old records. The format is the ASCII
// prefix "v1", then each field in a fixed order, each encoded as its length
// in bytes in decimal, a colon, and the bytes:
//
//	text      its UTF-8 bytes
//	integer   decimal text
//	time      RFC 3339 in UTC, to the second
//	boolean   "0" or "1"
//	bytes     lowercase hex
//	null      the length -1 and no bytes
//
// The length prefix makes the encoding unambiguous: no two different lists
// of fields serialize to the same bytes.
//
// The fields of a detail row, in order: visit id, salt, name, company,
// email (null when the guest gave none), host, purpose, US person.
//
// The fields of an event, in order: previous hash, sequence, visit id, type,
// site, kiosk id, time, NDA version id, detail digest, replaced head. The
// previous hash comes first; it is what links each row to the one before.
//
// This format never changes. A new format would be added beside it as "v2".
// The golden vectors in canonical_test.go pin the format.

// GenesisHash is the previous hash of the first event of a chain.
var GenesisHash = strings.Repeat("0", sha256.Size*2)

type encoder struct {
	buf []byte
}

func newEncoder() *encoder {
	return &encoder{buf: []byte("v1")}
}

func (e *encoder) text(s string) {
	e.buf = strconv.AppendInt(e.buf, int64(len(s)), 10)
	e.buf = append(e.buf, ':')
	e.buf = append(e.buf, s...)
}

func (e *encoder) null() {
	e.buf = append(e.buf, "-1:"...)
}

// optText encodes an empty string as null.
func (e *encoder) optText(s string) {
	if s == "" {
		e.null()
		return
	}
	e.text(s)
}

func (e *encoder) integer(n int64) {
	e.text(strconv.FormatInt(n, 10))
}

// optInteger encodes zero as null.
func (e *encoder) optInteger(n int64) {
	if n == 0 {
		e.null()
		return
	}
	e.integer(n)
}

func (e *encoder) time(t time.Time) {
	e.text(FormatTime(t))
}

// FormatTime returns a time as the record holds it, in the canonical
// serialization and in the database alike: RFC 3339 in UTC, to the second.
// Because the two are one text, the hash of an event covers the time exactly
// as its row stores it.
func FormatTime(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

func (e *encoder) boolean(b bool) {
	if b {
		e.text("1")
		return
	}
	e.text("0")
}

func (e *encoder) bytes(b []byte) {
	e.text(hex.EncodeToString(b))
}

func (e *encoder) sum() string {
	sum := sha256.Sum256(e.buf)
	return hex.EncodeToString(sum[:])
}

// canonicalDetail returns the canonical bytes of a detail row.
func canonicalDetail(d Detail) []byte {
	e := newEncoder()
	e.text(d.VisitID)
	e.bytes(d.Salt)
	e.text(d.Name)
	e.text(d.Company)
	e.optText(d.Email)
	e.text(d.Host)
	e.text(d.Purpose)
	e.boolean(d.USPerson)
	return e.buf
}

// canonicalEvent returns the canonical bytes of an event, starting with the
// previous hash. The row hash itself is not included.
func canonicalEvent(ev Event) []byte {
	e := newEncoder()
	e.text(ev.PrevHash)
	e.integer(ev.Seq)
	e.optText(ev.VisitID)
	e.text(string(ev.Type))
	e.optText(ev.Site)
	e.optInteger(ev.KioskID)
	e.time(ev.At)
	e.optInteger(ev.NDAVersion)
	e.optText(ev.DetailDigest)
	e.optText(ev.ReplacedHead)
	return e.buf
}

// DetailDigest is the SHA-256, in lowercase hex, of the canonical detail
// row. A check-in event stores it, so the chain commits to the details the
// guest entered and agreed to.
func DetailDigest(d Detail) string {
	e := encoder{buf: canonicalDetail(d)}
	return e.sum()
}

// RowHash is the SHA-256, in lowercase hex, of the canonical event, which
// starts with the event's previous hash.
func RowHash(ev Event) string {
	e := encoder{buf: canonicalEvent(ev)}
	return e.sum()
}

// ErrChain is wrapped by every broken-link error, for use with errors.Is.
var ErrChain = errors.New("hash chain broken")

// CheckLink verifies one event against the event before it: the sequence
// number is the next one, the previous hash equals the earlier row's hash,
// and the event's own hash is correct. For the first event of a chain, pass
// a prevSeq of zero and GenesisHash.
func CheckLink(prevSeq int64, prevHash string, ev Event) error {
	switch {
	case ev.Seq != prevSeq+1:
		return fmt.Errorf("%w: event %d is out of sequence after event %d", ErrChain, ev.Seq, prevSeq)
	case ev.PrevHash != prevHash:
		return fmt.Errorf("%w: event %d does not link to the preceding event", ErrChain, ev.Seq)
	case ev.RowHash != RowHash(ev):
		return fmt.Errorf("%w: event %d was modified after it was written", ErrChain, ev.Seq)
	}
	return nil
}
