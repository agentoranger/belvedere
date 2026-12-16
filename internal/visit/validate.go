package visit

import (
	"fmt"
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The length limits from the interface specification in docs/DESIGN.md.
const (
	MaxName    = 100
	MaxPurpose = 200
	MaxEmail   = 254
)

// FieldError reports which field of a guest's input was rejected and why,
// in wording that can be shown on the kiosk.
type FieldError struct {
	Field   string
	Problem string
}

func (e *FieldError) Error() string {
	return fmt.Sprintf("%s: %s", e.Field, e.Problem)
}

// Form is the guest's input on the About you screen, as sent by the kiosk.
type Form struct {
	Name     string
	Company  string
	Email    string
	Host     string
	Purpose  string
	USPerson *bool // nil when the guest gave no answer
}

// Ahead validates the fields of a form that a host can fill in before the
// visit: name, company, host, purpose and email. It does not check the US
// person answer: the guest gives it at check-in, unless the host gave it
// with the expected guest entry.
func (f Form) Ahead() (Detail, error) {
	var d Detail
	var err error
	if d.Name, err = cleanText("name", f.Name, 1, MaxName); err != nil {
		return Detail{}, err
	}
	if d.Company, err = cleanText("company", f.Company, 0, MaxName); err != nil {
		return Detail{}, err
	}
	if d.Host, err = cleanText("host", f.Host, 1, MaxName); err != nil {
		return Detail{}, err
	}
	if d.Purpose, err = cleanText("purpose", f.Purpose, 1, MaxPurpose); err != nil {
		return Detail{}, err
	}
	if d.Email, err = cleanEmail(f.Email); err != nil {
		return Detail{}, err
	}
	return d, nil
}

// Normalize validates a form and returns it cleaned, as Line cleans text.
// It is the only path by which guest input becomes a Detail. The caller sets
// the visit id and the salt.
func (f Form) Normalize() (Detail, error) {
	d, err := f.Ahead()
	if err != nil {
		return Detail{}, err
	}
	if f.USPerson == nil {
		return Detail{}, &FieldError{"us_person", "an answer is needed"}
	}
	d.USPerson = *f.USPerson
	return d, nil
}

// Line cleans one line of typed text: it removes leading and trailing
// whitespace and collapses each inner run of whitespace to one space. It
// reports whether the result is valid UTF-8 of printable characters. Every
// name, label and message that a person types into a form goes through Line.
// The caller checks the length.
func Line(s string) (string, bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	s = strings.Join(strings.Fields(s), " ")
	for _, r := range s {
		if r != ' ' && !unicode.IsPrint(r) {
			return "", false
		}
	}
	return s, true
}

// cleanText cleans a field with Line and checks its length in characters.
func cleanText(field, s string, least, most int) (string, error) {
	s, ok := Line(s)
	if !ok {
		return "", &FieldError{field, "contains an invalid character"}
	}
	switch n := utf8.RuneCountInString(s); {
	case n < least:
		return "", &FieldError{field, "is required"}
	case n > most:
		return "", &FieldError{field, fmt.Sprintf("must be at most %d characters", most)}
	}
	return s, nil
}

// Email cleans an address in the same way as a form's email field, and
// reports whether the result is one bare address. An empty address is
// reported as not valid.
func Email(s string) (string, bool) {
	s, err := cleanEmail(s)
	return s, err == nil && s != ""
}

// cleanEmail accepts an empty address, or one bare address and nothing else.
// An address is cleaned like any other line of typed text, so an invisible
// character is rejected even where the address syntax allows it.
func cleanEmail(s string) (string, error) {
	s, ok := Line(s)
	if !ok {
		return "", &FieldError{"email", "is not valid"}
	}
	if s == "" {
		return "", nil
	}
	if len(s) > MaxEmail {
		return "", &FieldError{"email", fmt.Sprintf("must be at most %d characters", MaxEmail)}
	}
	address, err := mail.ParseAddress(s)
	// ParseAddress also accepts "Name <address>". Only the bare form is
	// accepted as a guest's email address, and its domain must contain a dot.
	if err != nil || address.Address != s || !strings.Contains(s[strings.LastIndexByte(s, '@')+1:], ".") {
		return "", &FieldError{"email", "is not valid"}
	}
	return s, nil
}

// ValidID reports whether s is a version 4 UUID in the lowercase form that
// the browser's crypto.randomUUID generates. The kiosk chooses the visit id,
// and the id is the visit's key, so no other form is accepted.
func ValidID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '4' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}
