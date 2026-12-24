package visit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The canonical serialization, version 1.
//
// Every hash in the record covers one exact byte format, so that any later
// implementation can verify old records: the ASCII prefix "v1", then each
// field in a fixed order as its length in bytes in decimal, a colon, and the
// bytes:
//
//	text      its UTF-8 bytes
//	integer   decimal text
//	time      RFC 3339 in UTC, to the second
//	boolean   "0" or "1"
//	bytes     lowercase hex
//	null      the length -1 and no bytes
//
// The length prefix makes the encoding unambiguous.
//
// A detail row: visit id, salt, name, company, email (null when none), host,
// purpose, US person.
//
// An event: previous hash (the link to the row before), sequence, visit id,
// type, site, kiosk id, time, NDA version id, detail digest, replaced head.
//
// This format never changes; a new one would be added beside it as "v2". The
// golden vectors in canonical_test.go pin it.

// GenesisHash is the previous hash of the first event of a chain.
var GenesisHash = strings.Repeat("0", sha256.Size*2)

type encoder struct {
	buf []byte
}

// encoders keeps the buffers between serializations: a verification hashes
// every event and every detail of the record, and the hash function keeps a
// buffer from living in its caller's frame.
var encoders = sync.Pool{New: func() any { return &encoder{buf: make([]byte, 0, 512)} }}

// begin starts a serialization, which hash ends.
func begin() *encoder {
	e := encoders.Get().(*encoder)
	e.buf = append(e.buf[:0], "v1"...)
	return e
}

// length writes the prefix of a field of n bytes.
func (e *encoder) length(n int) {
	e.buf = strconv.AppendInt(e.buf, int64(n), 10)
	e.buf = append(e.buf, ':')
}

func (e *encoder) text(s string) {
	e.length(len(s))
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
	var digits [20]byte
	text := strconv.AppendInt(digits[:0], n, 10)
	e.length(len(text))
	e.buf = append(e.buf, text...)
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
	var space [len(time.RFC3339)]byte
	text := AppendTime(space[:0], t)
	e.length(len(text))
	e.buf = append(e.buf, text...)
}

// FormatTime returns a time as the record holds it: RFC 3339 in UTC, to the
// second. The serialization and the database share this text, so an event's
// hash covers the time exactly as its row stores it.
func FormatTime(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

// AppendTime appends FormatTime's text to dst.
func AppendTime(dst []byte, t time.Time) []byte {
	return t.UTC().Truncate(time.Second).AppendFormat(dst, time.RFC3339)
}

func (e *encoder) boolean(b bool) {
	if b {
		e.text("1")
		return
	}
	e.text("0")
}

func (e *encoder) bytes(b []byte) {
	e.length(hex.EncodedLen(len(b)))
	e.buf = hex.AppendEncode(e.buf, b)
}

// hash ends the serialization and writes its SHA-256 in lowercase hex.
func (e *encoder) hash() (text [sha256.Size * 2]byte) {
	sum := sha256.Sum256(e.buf)
	hex.Encode(text[:], sum[:])
	encoders.Put(e)
	return text
}

func (e *encoder) detail(d Detail) {
	e.text(d.VisitID)
	e.bytes(d.Salt)
	e.text(d.Name)
	e.text(d.Company)
	e.optText(d.Email)
	e.text(d.Host)
	e.text(d.Purpose)
	e.boolean(d.USPerson)
}

// event excludes the row hash itself.
func (e *encoder) event(ev *Event) {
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
}

// DetailDigest is the SHA-256, in lowercase hex, of the canonical detail
// row. A check-in event stores it, so the chain commits to the details.
func DetailDigest(d Detail) string {
	e := begin()
	e.detail(d)
	hash := e.hash()
	return string(hash[:])
}

// rowHash is the hash of the canonical event.
func rowHash(ev *Event) [sha256.Size * 2]byte {
	e := begin()
	e.event(ev)
	return e.hash()
}

// RowHash is the SHA-256, in lowercase hex, of the canonical event.
func RowHash(ev Event) string {
	hash := rowHash(&ev)
	return string(hash[:])
}

// ErrChain is wrapped by every broken-link error, for use with errors.Is.
var ErrChain = errors.New("hash chain broken")

// CheckLink verifies an event's sequence, link and own hash against the
// event before it. For a chain's first event, pass 0 and GenesisHash.
func CheckLink(prevSeq int64, prevHash string, ev Event) error {
	switch {
	case ev.Seq != prevSeq+1:
		return fmt.Errorf("%w: event %d is out of sequence after event %d", ErrChain, ev.Seq, prevSeq)
	case ev.PrevHash != prevHash:
		return fmt.Errorf("%w: event %d does not link to the preceding event", ErrChain, ev.Seq)
	}
	if hash := rowHash(&ev); ev.RowHash != string(hash[:]) {
		return fmt.Errorf("%w: event %d was modified after it was written", ErrChain, ev.Seq)
	}
	return nil
}
