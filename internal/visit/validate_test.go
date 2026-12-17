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

func TestNormalizeCleans(t *testing.T) {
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
		t.Errorf("got %+v", d)
	}
}

func TestNormalizeRefuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		field  string
		change func(*Form)
	}{
		{"no name", "name", func(f *Form) { f.Name = "   " }},
		{"a long name", "name", func(f *Form) { f.Name = strings.Repeat("a", MaxName+1) }},
		{"a control character", "name", func(f *Form) { f.Name = "Jane\x00Doe" }},
		{"invalid UTF-8", "name", func(f *Form) { f.Name = "Jane\xff" }},
		{"a long company", "company", func(f *Form) { f.Company = strings.Repeat("a", MaxName+1) }},
		{"no host", "host", func(f *Form) { f.Host = "" }},
		{"no purpose", "purpose", func(f *Form) { f.Purpose = "" }},
		{"a long purpose", "purpose", func(f *Form) { f.Purpose = strings.Repeat("a", MaxPurpose+1) }},
		{"an email with a name", "email", func(f *Form) { f.Email = "Jane <jane@example.com>" }},
		{"an email without a domain", "email", func(f *Form) { f.Email = "jane" }},
		{"an email with a dot in its name alone", "email", func(f *Form) { f.Email = "jane.doe@localhost" }},
		{"an email without a dot", "email", func(f *Form) { f.Email = "jane@localhost" }},
		{"an email with a character nobody sees", "email", func(f *Form) { f.Email = "jane\u202e@example.com" }},
		{"an email of invalid UTF-8", "email", func(f *Form) { f.Email = "jane\xff@example.com" }},
		{"a long email", "email", func(f *Form) { f.Email = strings.Repeat("a", MaxEmail) + "@example.com" }},
		{"no US person answer", "us_person", func(f *Form) { f.USPerson = nil }},
	}
	for _, tt := range tests {
		f := validForm()
		tt.change(&f)
		_, err := f.Normalize()
		var fieldErr *FieldError
		if !errors.As(err, &fieldErr) {
			t.Errorf("%s: got %v, want a field error", tt.name, err)
			continue
		}
		if fieldErr.Field != tt.field {
			t.Errorf("%s: the error names %q, want %q", tt.name, fieldErr.Field, tt.field)
		}
	}
}

func TestLengthsCountCharacters(t *testing.T) {
	t.Parallel()
	f := validForm()
	// 100 characters of two bytes each are within the limit.
	f.Name = strings.Repeat("é", MaxName)
	if _, err := f.Normalize(); err != nil {
		t.Errorf("a name of %d characters was refused: %v", MaxName, err)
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
			t.Errorf("%q was refused", s)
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
			t.Errorf("%q was accepted", s)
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
				t.Fatalf("accepted invalid text %q", s)
			}
		}
		if n := utf8.RuneCountInString(d.Name); n < 1 || n > MaxName {
			t.Fatalf("accepted a name of %d characters", n)
		}
		again, err := Form{d.Name, d.Company, d.Email, d.Host, d.Purpose, yes()}.Normalize()
		if err != nil || again.Name != d.Name || again.Email != d.Email || again.Purpose != d.Purpose {
			t.Fatalf("a second pass changed %+v into %+v (%v)", d, again, err)
		}
	})
}
