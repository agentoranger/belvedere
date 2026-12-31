package visit

import (
	"fmt"
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The length limits from docs/design/interface.md.
const (
	MaxName    = 100
	MaxPurpose = 200
	MaxEmail   = 254
)

// FieldError reports which field of a guest's input was rejected and why,
// in wording fit for the kiosk.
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

// Ahead validates the fields a host can fill in before the visit, all but
// the US person answer.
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

// Normalize validates and cleans a form: the only path by which guest input
// becomes a Detail. The caller sets the visit id and the salt.
func (f Form) Normalize() (Detail, error) {
	d, err := f.Ahead()
	if err != nil {
		return Detail{}, err
	}
	if f.USPerson == nil {
		return Detail{}, &FieldError{"us_person", "is required"}
	}
	d.USPerson = *f.USPerson
	return d, nil
}

// Line trims a line of typed text and collapses inner whitespace, reporting
// whether it is valid UTF-8 of printable characters. Every typed name, label
// and message goes through Line; the caller checks the length.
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

// Email cleans an address as a form's email field is cleaned, and reports
// whether it is one bare address; "" is not.
func Email(s string) (string, bool) {
	s, err := cleanEmail(s)
	return s, err == nil && s != ""
}

// Deliverable returns why no message can go to or from an address, worded to
// follow the name of its field, or nothing if one can. An address is written
// into headers and SMTP commands as it is, and a server accepts characters
// outside ASCII only with an extension (SMTPUTF8) that it need not support;
// only a domain has an ASCII form.
func Deliverable(address string) string {
	if strings.ContainsFunc(address, func(r rune) bool { return r > unicode.MaxASCII }) {
		return " must be ASCII. Enter an internationalized domain in its xn-- form."
	}
	return ""
}

// cleanEmail accepts "" or one bare address. Line rejects an invisible
// character even where the address syntax allows it.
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
	// ParseAddress also accepts "Name <address>"; only the bare form, with
	// a dot in the domain, is accepted.
	if err != nil || address.Address != s || !strings.Contains(s[strings.LastIndexByte(s, '@')+1:], ".") {
		return "", &FieldError{"email", "is not valid"}
	}
	return s, nil
}

// ValidID reports whether s is a lowercase version 4 UUID, as the browser's
// crypto.randomUUID makes. The kiosk chooses the id, which is the visit's
// key, so no other form is accepted.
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
