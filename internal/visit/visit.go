// Package visit holds the kiosk's domain: what a visit and an event are, how
// a guest's input is validated, and how records are serialized and hashed.
// It does no I/O and imports nothing else of this module.
package visit

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// EventType names what an event records. The log is append-only: a visit is
// nothing but its events.
type EventType string

// The event types. A visit is open when its latest event is CheckIn or
// CheckOutUndone.
const (
	CheckIn        EventType = "check_in"
	CheckOut       EventType = "check_out"
	CheckOutUndone EventType = "check_out_undone"
	StaffCheckOut  EventType = "staff_check_out"
	AutoClose      EventType = "auto_close"
	Purge          EventType = "purge"
	Restore        EventType = "restore"
	Reset          EventType = "reset"
	// Publish records a published NDA text. It names the version and holds
	// the SHA-256 of its text in DetailDigest.
	Publish EventType = "publish"
)

// Opens reports whether a visit whose latest event has this type is open.
func (t EventType) Opens() bool {
	return t == CheckIn || t == CheckOutUndone
}

// Detail is the personal data of one visit. It is written once at check-in
// and deleted once by the retention purge.
type Detail struct {
	VisitID string
	// Salt is 16 random bytes made by the server at check-in. It goes into
	// the digest and is deleted with the row, so that the digest left in the
	// chain after a purge cannot confirm a guess at who visited.
	Salt    []byte
	Name    string
	Company string // may be empty
	Email   string // empty when the guest gave none
	Host    string
	Purpose string
	// USPerson is the answer to the US person question: the guest's own, or
	// the one the guest's host gave ahead of the visit.
	USPerson bool
}

// Event is one row of the append-only log. A zero value in VisitID, Site,
// KioskID, NDAVersion, DetailDigest or ReplacedHead means the event has no
// such value: it is stored and hashed as null.
type Event struct {
	Seq        int64
	VisitID    string
	Type       EventType
	Site       string
	KioskID    int64
	At         time.Time
	NDAVersion int64
	// DetailDigest is the digest of the visit's details on a CheckIn event,
	// and of the NDA text on a Publish event.
	DetailDigest string
	// ReplacedHead is set only on Restore and Reset events: the last row
	// hash of the chain that the restore or reset replaced.
	ReplacedHead string
	PrevHash     string
	RowHash      string
}

// Label returns the two parts of the name shown in the public check-out
// list: the first name and the initial of the last name. The list is on a
// screen anyone in the lobby can walk up to, so it never shows more.
func Label(name string) (first, initial string) {
	parts := strings.Fields(name)
	if len(parts) == 0 {
		return "", ""
	}
	first = parts[0]
	if len(parts) > 1 {
		r, _ := utf8.DecodeRuneInString(parts[len(parts)-1])
		initial = string(unicode.ToUpper(r))
	}
	return first, initial
}

// Paragraphs splits an NDA text at its blank lines, for display. The stored
// text, which the hash is over, is never changed.
func Paragraphs(text string) []string {
	var list []string
	for _, part := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n\n") {
		if part = strings.TrimSpace(part); part != "" {
			list = append(list, part)
		}
	}
	return list
}
