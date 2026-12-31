package visit

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func yes() *bool {
	b := true
	return &b
}

func validForm() Form {
	return Form{
		Name:     "Jane Doe",
		Company:  "Acme",
		Email:    "jane@example.com",
		Host:     "Sam Host",
		Purpose:  "Meeting",
		USPerson: yes(),
	}
}

func TestNormalizeTrimsAndCollapsesWhitespace(t *testing.T) {
	t.Parallel()
	f := validForm()
	f.Name = "  Jane \t  Doe \n"
	f.Company = ""
	f.Email = " jane@example.com "
	d, err := f.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "Jane Doe" || d.Company != "" || d.Email != "jane@example.com" || !d.USPerson {
		t.Errorf("Normalize returned %+v, want the name \"Jane Doe\", no company, the email \"jane@example.com\" and USPerson true", d)
	}
}

func TestNormalizeRejectsInvalidFields(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		field  string
		change func(*Form)
	}{
		{"a blank name", "name", func(f *Form) { f.Name = "   " }},
		{"a name longer than MaxName", "name", func(f *Form) { f.Name = strings.Repeat("a", MaxName+1) }},
		{"a name with a control character", "name", func(f *Form) { f.Name = "Jane\x00Doe" }},
		{"a name with invalid UTF-8", "name", func(f *Form) { f.Name = "Jane\xff" }},
		{"a company longer than MaxName", "company", func(f *Form) { f.Company = strings.Repeat("a", MaxName+1) }},
		{"an empty host", "host", func(f *Form) { f.Host = "" }},
		{"an empty purpose", "purpose", func(f *Form) { f.Purpose = "" }},
		{"a purpose longer than MaxPurpose", "purpose", func(f *Form) { f.Purpose = strings.Repeat("a", MaxPurpose+1) }},
		{"an email with a display name", "email", func(f *Form) { f.Email = "Jane <jane@example.com>" }},
		{"an email without a domain", "email", func(f *Form) { f.Email = "jane" }},
		{"an email with a dot only in the local part", "email", func(f *Form) { f.Email = "jane.doe@localhost" }},
		{"an email without a dot in the domain", "email", func(f *Form) { f.Email = "jane@localhost" }},
		{"an email with a doubled dot", "email", func(f *Form) { f.Email = "jane..doe@example.com" }},
		{"an email with an invisible control character", "email", func(f *Form) { f.Email = "jane\u202e@example.com" }},
		{"an email with invalid UTF-8", "email", func(f *Form) { f.Email = "jane\xff@example.com" }},
		{"an email longer than MaxEmail", "email", func(f *Form) { f.Email = strings.Repeat("a", MaxEmail) + "@example.com" }},
		{"no US person answer", "us_person", func(f *Form) { f.USPerson = nil }},
	}
	for _, tt := range tests {
		f := validForm()
		tt.change(&f)
		_, err := f.Normalize()
		var fieldErr *FieldError
		if !errors.As(err, &fieldErr) {
			t.Errorf("Normalize with %s: got %v, want a FieldError", tt.name, err)
			continue
		}
		if fieldErr.Field != tt.field {
			t.Errorf("Normalize with %s: the error names the field %q, want %q", tt.name, fieldErr.Field, tt.field)
		}
	}
}

func TestNormalizeCountsCharactersNotBytes(t *testing.T) {
	t.Parallel()
	f := validForm()
	// 100 characters of two bytes each are within the limit.
	f.Name = strings.Repeat("é", MaxName)
	if _, err := f.Normalize(); err != nil {
		t.Errorf("Normalize rejected a name of %d two-byte characters: %v", MaxName, err)
	}
}

// An email address is limited in bytes, not characters.
func TestEmailLengthLimit(t *testing.T) {
	t.Parallel()
	const domain = "@example.com"
	for _, n := range []int{MaxEmail, MaxEmail + 1} {
		address := strings.Repeat("a", n-len(domain)) + domain
		got, ok := Email(address)
		if want := n <= MaxEmail; ok != want || ok && got != address {
			t.Errorf("Email with an address of %d bytes: returned %q and %v; want %v, and the address unchanged if it is accepted", n, got, ok, want)
		}
	}
}

// A message goes only to and from an ASCII address, of which a domain in its
// xn-- form is one. The reason follows the name of the address's field.
func TestDeliverable(t *testing.T) {
	t.Parallel()
	const why = " must be ASCII. Enter an internationalized domain in its xn-- form."
	for address, want := range map[string]string{
		"":                               "",
		"it@example.com":                 "",
		"visitors@xn--bcher-kva.example": "",
		"it\u007f@example.com":           "",
		"it\u0080@example.com":           why,
		"zo\u00eb@example.com":           why,
		"it@b\u00fccher.example":         why,
	} {
		if got := Deliverable(address); got != want {
			t.Errorf("Deliverable(%q) returned %q, want %q", address, got, want)
		}
	}
}

func TestValidID(t *testing.T) {
	t.Parallel()
	valid := []string{
		"3f2b8c1e-5d4a-4f6b-9a7c-0123456789ab",
		"00000000-0000-4000-8000-000000000000",
	}
	for _, s := range valid {
		if !ValidID(s) {
			t.Errorf("ValidID(%q) = false, want true", s)
		}
	}
	invalid := []string{
		"",
		"3f2b8c1e-5d4a-4f6b-9a7c-0123456789a",   // short
		"3f2b8c1e-5d4a-4f6b-9a7c-0123456789abc", // long
		"3F2B8C1E-5D4A-4F6B-9A7C-0123456789AB",  // upper case
		"3f2b8c1e-5d4a-1f6b-9a7c-0123456789ab",  // version 1
		"3f2b8c1e-5d4a-4f6b-ca7c-0123456789ab",  // another variant
		"3f2b8c1e55d4a-4f6b-9a7c-0123456789ab",  // no hyphen
		"3f2b8c1e-5d4a-4f6b-9a7c-0123456789ag",  // not hex
		"../../../../etc/passwd-4aaa-8aaa-aaaa", // a path
	}
	for _, s := range invalid {
		if ValidID(s) {
			t.Errorf("ValidID(%q) = true, want false", s)
		}
	}
}

func TestLine(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"  Front   desk\t1 ", "Front desk 1", true},
		{"", "", true},
		{"Zo\u00eb", "Zo\u00eb", true},
		{"Front\adesk", "", false},
		{"Front\u200bdesk", "", false},
		{"Front\xffdesk", "", false},
	}
	for _, tt := range tests {
		if got, ok := Line(tt.in); got != tt.want || ok != tt.ok {
			t.Errorf("Line(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestLabel(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, first, initial string }{
		{"Jane Doe", "Jane", "D"},
		{"Jane van der Berg", "Jane", "B"},
		{"jane doe", "jane", "D"},
		{"Cher", "Cher", ""},
		{"Zoë éclair", "Zoë", "É"},
		{"", "", ""},
	}
	for _, tt := range tests {
		first, initial := Label(tt.name)
		if first != tt.first || initial != tt.initial {
			t.Errorf("Label(%q) = %q, %q; want %q, %q", tt.name, first, initial, tt.first, tt.initial)
		}
	}
}

// FuzzNormalize checks that, for any guest input, an accepted form is valid,
// within its limits, and unchanged by a second pass.
func FuzzNormalize(f *testing.F) {
	f.Add("Jane Doe", "Acme", "jane@example.com", "Sam Host", "Meeting")
	f.Add(" a ", "", "", "b", "c")
	f.Fuzz(func(t *testing.T, name, company, email, host, purpose string) {
		d, err := Form{name, company, email, host, purpose, yes()}.Normalize()
		if err != nil {
			return
		}
		for _, s := range []string{d.Name, d.Company, d.Email, d.Host, d.Purpose} {
			if !utf8.ValidString(s) {
				t.Fatalf("Normalize accepted text that is not valid UTF-8: %q", s)
			}
		}
		if n := utf8.RuneCountInString(d.Name); n < 1 || n > MaxName {
			t.Fatalf("Normalize accepted a name of %d characters, want 1 to MaxName", n)
		}
		again, err := Form{d.Name, d.Company, d.Email, d.Host, d.Purpose, yes()}.Normalize()
		if err != nil || again.Name != d.Name || again.Email != d.Email || again.Purpose != d.Purpose {
			t.Fatalf("a second Normalize changed %+v into %+v (error %v)", d, again, err)
		}
	})
}
