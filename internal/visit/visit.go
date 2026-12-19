// Package visit holds the kiosk's domain: what a visit and an event are, how
// a guest's input is validated, and how records are serialized and hashed.
// It does no I/O and imports no other package of this module.
package visit

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// EventType is the kind of change an event records. A visit is defined
// entirely by its events.
type EventType string

// The event types.
const (
	CheckIn        EventType = "check_in"
	CheckOut       EventType = "check_out"
	CheckOutUndone EventType = "check_out_undone"
	StaffCheckOut  EventType = "staff_check_out"
	AutoClose      EventType = "auto_close"
	Purge          EventType = "purge"
	Restore        EventType = "restore"
	Reset          EventType = "reset"
	// Publish records an NDA text's publication: its version, and the
	// text's SHA-256 in DetailDigest.
	Publish EventType = "publish"
)

// Opens reports whether a visit whose latest event has this type is open.
func (t EventType) Opens() bool {
	return t == CheckIn || t == CheckOutUndone
}

// Detail is the personal data of one visit, written once at check-in and
// deleted by the retention purge.
type Detail struct {
	VisitID string
	// Salt is 16 random bytes from the server, part of the digest and
	// deleted with the row, so that after a purge the digest in the chain
	// cannot confirm a guess at who visited.
	Salt    []byte
	Name    string
	Company string // may be empty
	Email   string // empty when the guest gave none
	Host    string
	Purpose string
	// USPerson is the US person answer, from the guest or in advance from
	// the host.
	USPerson bool
}

// Event is one row of the append-only log. A zero value in VisitID, Site,
// KioskID, NDAVersion, DetailDigest or ReplacedHead means the event has no
// such value, and the field is stored and hashed as null.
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
	// ReplacedHead, on Restore and Reset events only, is the replaced
	// chain's last row hash.
	ReplacedHead string
	PrevHash     string
	RowHash      string
}

// Label returns the first name and last initial shown in the public
// check-out list. Anyone in the lobby can see that screen, so it never shows
// more.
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

// Paragraphs splits an NDA text at blank lines for display; the stored,
// hashed text is never changed.
func Paragraphs(text string) []string {
	var list []string
	for _, part := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n\n") {
		if part = strings.TrimSpace(part); part != "" {
			list = append(list, part)
		}
	}
	return list
}
