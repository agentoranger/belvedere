package system

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A public CA issues only for a public DNS name of two labels or more.
func TestPublicName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"kiosk.example.com": "", "a.b.example.net": "", "kiosk-1.example.org": "", "kiosk.example.net": "",
		"kiosk":                                  "fully qualified",
		"*.example.com":                          "wildcard",
		"192.0.2.10":                             "not an IP address",
		"kiosk.corp":                             "only private networks use",
		"kiosk.home.arpa":                        "ends in .home.arpa",
		"kiosk.test":                             "ends in .test",
		"kiosk..example.com":                     "only letters, digits and hyphens",
		"-kiosk.example.com":                     "only letters, digits and hyphens",
		"kiosk_1.example.com":                    "only letters, digits and hyphens",
		strings.Repeat("a", 64) + ".example.com": "only letters, digits and hyphens",
		strings.Repeat("a.", 127) + "com":        "too long",
	} {
		if got := PublicName(name); !strings.Contains(got, want) || (want == "") != (got == "") {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
}

// The choices are cleaned as the page sends them, and refused when they
// cannot be acted on.
func TestACMEClean(t *testing.T) {
	t.Parallel()
	terms := "https://ca.example.net/terms.pdf"
	for _, c := range []struct {
		in   ACME
		want string
	}{
		{ACME{}, ""},
		{ACME{Name: " Kiosk.Example.com. ", Contact: " it@example.com "}, ""},
		{ACME{On: true, Name: "kiosk.example.com", Terms: terms}, ""},
		{ACME{On: true, Name: "kiosk.example.com"}, "Accept the subscriber agreement first."},
		{ACME{On: true, Terms: terms}, "Enter the hostname"},
		{ACME{Test: 1}, "Enter the hostname"},
		{ACME{Name: "kiosk.local"}, "only private networks use"},
		{ACME{Name: "kiosk.example.com", Key: "dsa"}, "Unknown key type."},
		{ACME{Name: "kiosk.example.com", Contact: "Jane <it@example.com>"}, "single email address"},
		{ACME{Name: "kiosk.example.com", Contact: "it@example"}, "single email address"},
		{ACME{Name: "kiosk.example.com", Contact: "-it@example.com"}, "single email address"},
		{ACME{Name: "kiosk.example.com", Contact: "it-@example.com"}, ""},
		{ACME{Name: "kiosk.example.com", Contact: "a@example.com, b@example.com"}, "single email address"},
		{ACME{Name: "kiosk.example.com", Terms: "http://ca.example.net/terms"}, "Unknown subscriber agreement."},
		{ACME{Name: "kiosk.example.com", Terms: "https://ca.example.net/a b"}, "Unknown subscriber agreement."},
		{ACME{On: true, Name: "kiosk.example.com", Terms: "data:text/plain,Do%20what%20thou%20wilt"}, ""},
		{ACME{Name: "kiosk.example.com", Terms: "https://" + strings.Repeat("a", 510)}, "Unknown subscriber agreement."},
	} {
		got, err := c.in.Clean()
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%+v: %v, want %q", c.in, err, c.want)
		}
		if c.want == "" && c.in.Name != "" && (got.Name != "kiosk.example.com" || strings.TrimSpace(got.Contact) != got.Contact) {
			t.Errorf("%+v was cleaned to %+v", c.in, got)
		}
	}
}

// The desk keeps the serials of a test and a renewal when the choices are
// saved, and a request with ACME choices needs format 1; one that asks for a
// test or a renewal at a serial it has not reached is refused.
func TestDeskSavesACMEChoices(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	if err := os.Mkdir(filepath.Join(folder, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(filepath.Join(folder, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	desk, err := Open(root, folder)
	if err != nil {
		t.Fatal(err)
	}
	if err := desk.SaveACME(ACME{Name: "kiosk.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := desk.TestACME(); err != nil {
		t.Fatal(err)
	}
	if err := desk.RenewACME(); err != nil {
		t.Fatal(err)
	}
	if err := desk.SaveACME(ACME{On: true, Name: "kiosk.example.com", Terms: "https://ca.example.net/terms", Test: 99, Renew: 99}); err != nil {
		t.Fatal(err)
	}
	r := desk.Request()
	if r.ACME.Test != 2 || r.ACME.Renew != 3 || !r.ACME.On || r.Version != 1 {
		t.Errorf("request %+v", r)
	}
	if err := desk.SaveACME(ACME{Name: "kiosk"}); err == nil {
		t.Error("a name a public CA does not issue for was saved")
	}
	text, _ := json.Marshal(r)
	if _, err := ReadRequest(text); err != nil {
		t.Errorf("the saved request cannot be read: %v", err)
	}
	for _, edit := range []func(*Request){
		func(r *Request) { r.ACME.Test = r.Serial + 1 },
		func(r *Request) { r.ACME.Renew = -1 },
		func(r *Request) { r.Version = 0 },
	} {
		bad := r
		edit(&bad)
		text, _ := json.Marshal(bad)
		if _, err := ReadRequest(text); err == nil {
			t.Errorf("a request %+v was read", bad.ACME)
		}
	}
}

// An Administrator is told once orders have failed for a day, or once an
// issued certificate was not installed.
func TestACMEFailed(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		s    ACMEState
		want bool
	}{
		{ACMEState{}, false},
		{ACMEState{Failing: now.Add(-23 * time.Hour)}, false},
		{ACMEState{Failing: now.Add(-24 * time.Hour)}, true},
		{ACMEState{Uninstalled: "The issued certificate is not valid."}, true},
	} {
		if got := c.s.Failed(now); got != c.want {
			t.Errorf("%+v: %v", c.s, got)
		}
	}
	run := &ACMERun{Name: "kiosk.example.com"}
	if !run.Passed(ACME{Name: "kiosk.example.com"}) || run.Passed(ACME{Name: "kiosk.example.com", Key: KeyRSA}) ||
		(*ACMERun)(nil).Passed(ACME{}) {
		t.Error("Passed")
	}
}
