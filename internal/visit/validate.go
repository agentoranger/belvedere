package visit

import (
	"fmt"
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The limits of the guide's interface specification.
const (
	MaxName    = 100
	MaxPurpose = 200
	MaxEmail   = 254
)

// FieldError says which field of a guest's input was refused and why, in
// words that can be shown on the kiosk.
type FieldError struct {
	Field   string
	Problem string
}

func (e *FieldError) Error() string {
	return fmt.Sprintf("%s: %s", e.Field, e.Problem)
}

// Form is what a guest enters on the About you screen, as the kiosk sent it.
type Form struct {
	Name     string
	Company  string
	Email    string
	Host     string
	Purpose  string
	USPerson *bool // nil when the guest gave no answer
}

// Ahead validates the part of a form that a host can fill in before the
// visit: the name, the company, the host, the purpose and the email. The
// US person question is the guest's to answer, unless the host answered it
// with the entry.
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

// Normalize validates a form and returns it cleaned: surrounding space
// removed, and runs of inner space made one. It is the only way guest input
// becomes a Detail. The visit id and the salt are the caller's to set.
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

// Line cleans one line of typed text: surrounding space removed, and runs of
// inner space made one. It reports whether what is left is valid text of
// printable characters. Every name, label and message a person types into a
// form goes through it; how long one may be is the caller's to check.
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

// cleanText cleans a field as a line and checks its length in characters.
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

// Email cleans an address as a form's is cleaned, and reports whether what
// is left is one bare address. Nothing is none.
func Email(s string) (string, bool) {
	s, err := cleanEmail(s)
	return s, err == nil && s != ""
}

// cleanEmail accepts an empty address, or one bare address and nothing else.
// An address is a line of typed text like any other: a character that cannot
// be seen, which an address may hold by its own rules, is refused.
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
	// ParseAddress also takes "Name <address>"; only the bare form is a
	// guest's email address, and its domain has a dot.
	if err != nil || address.Address != s || !strings.Contains(s[strings.LastIndexByte(s, '@')+1:], ".") {
		return "", &FieldError{"email", "is not valid"}
	}
	return s, nil
}

// ValidID reports whether s is a version 4 UUID in the lowercase form that
// the browser's crypto.randomUUID makes. The kiosk chooses the visit id, and
// the id is the visit's key, so nothing else is accepted.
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
