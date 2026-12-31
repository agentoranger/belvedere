package system

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/web"
)

// A public CA issues only for a public DNS name of two labels or more.
func TestPublicName(t *testing.T) {
	t.Parallel()
	// 253 characters, the longest name DNS has.
	longest := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 57) + ".com"
	for name, want := range map[string]string{
		"kiosk.example.com": "", "a.b.example.net": "", "kiosk-1.example.org": "", "kiosk.example.net": "",
		longest:                                  "",
		"a" + longest:                            "too long",
		"kiosk":                                  "fully qualified",
		"*.example.com":                          "wildcard",
		"192.0.2.10":                             "not an IP address",
		"kiosk.corp":                             "only private networks use",
		"kiosk.home.arpa":                        "ends in .home.arpa",
		"kiosk.test":                             "ends in .test",
		"kiosk..example.com":                     "only letters, digits, and hyphens",
		"-kiosk.example.com":                     "only letters, digits, and hyphens",
		"kiosk_1.example.com":                    "only letters, digits, and hyphens",
		strings.Repeat("a", 64) + ".example.com": "only letters, digits, and hyphens",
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
	for key, want := range map[string]string{"": "", "ec384": "ec384", "rsa": certs.KeyRSA, "rsa4096": "rsa4096"} {
		if got, err := (ACME{Name: "kiosk.example.com", Key: key}).Clean(); err != nil || got.Key != want {
			t.Errorf("the key type %q is cleaned to %q, error %v; want %q", key, got.Key, err, want)
		}
	}
	for _, c := range []struct {
		in   ACME
		want string
	}{
		{ACME{}, ""},
		{ACME{Name: " Kiosk.Example.com. ", Contact: " it@example.com "}, ""},
		{ACME{On: true, Name: "kiosk.example.com", Terms: terms}, ""},
		// Whether there is an agreement to accept is the CA's to say, which
		// the page and every run ask: a CA may name none.
		{ACME{On: true, Name: "kiosk.example.com"}, ""},
		{ACME{On: true, Terms: terms}, "Hostname is required."},
		{ACME{Test: 1}, "Hostname is required."},
		{ACME{Name: "kiosk.local"}, "only private networks use"},
		{ACME{Name: "kiosk.example.com", Key: "dsa"}, "Unknown key type."},
		{ACME{Name: "kiosk.example.com", Contact: "Jane <it@example.com>"}, "single email address"},
		{ACME{Name: "kiosk.example.com", Contact: "it@example"}, "single email address"},
		{ACME{Name: "kiosk.example.com", Contact: "-it@example.com"}, "single email address"},
		{ACME{Name: "kiosk.example.com", Contact: "it-@example.com"}, ""},
		{ACME{Name: "kiosk.example.com", Contact: "a@example.com, b@example.com"}, "single email address"},
		{ACME{Name: "kiosk.example.com", Contact: "<it@example.com>"}, "single email address"},
		// An invisible character, which the address syntax allows.
		{ACME{Name: "kiosk.example.com", Contact: "it@exam\u200bple.com"}, "single email address"},
		// 254 characters, the longest address, and one more.
		{ACME{Name: "kiosk.example.com", Contact: strings.Repeat("a", 242) + "@example.com"}, ""},
		{ACME{Name: "kiosk.example.com", Contact: strings.Repeat("a", 243) + "@example.com"}, "single email address"},
		{ACME{Name: "kiosk.example.com", Terms: "http://ca.example.net/terms"}, "Unknown subscriber agreement."},
		{ACME{Name: "kiosk.example.com", Terms: "https://ca.example.net/a b"}, "Unknown subscriber agreement."},
		// The address is a link's target and a form's value on the page,
		// so it has no quote and no control character.
		{ACME{Name: "kiosk.example.com", Terms: `https://ca.example.net/"terms"`}, "Unknown subscriber agreement."},
		{ACME{Name: "kiosk.example.com", Terms: "https://ca.example.net/terms\x7f"}, "Unknown subscriber agreement."},
		{ACME{On: true, Name: "kiosk.example.com", Terms: "data:text/plain,Do%20what%20thou%20wilt"}, ""},
		// 512 characters, the longest agreement address, and one more.
		{ACME{Name: "kiosk.example.com", Terms: "https://" + strings.Repeat("a", 504)}, ""},
		{ACME{Name: "kiosk.example.com", Terms: "https://" + strings.Repeat("a", 505)}, "Unknown subscriber agreement."},
		// A provider's code names the file root keeps its credentials in,
		// so it has only the characters of the ACME client's codes: 64 at
		// most, and none of those next to the letters and digits in ASCII.
		{ACME{Name: "kiosk.example.com", Provider: "az.09_example-dns"}, ""},
		{ACME{Name: "kiosk.example.com", Provider: strings.Repeat("a", 64)}, ""},
		{ACME{Name: "kiosk.example.com", Provider: strings.Repeat("a", 65)}, "Unknown DNS provider."},
		{ACME{Name: "kiosk.example.com", Provider: "manual"}, "Unknown DNS provider."},
		// The provider that runs a program named by one of its variables is
		// no code (ProviderCode), but v0.34.0 offered it, and a request that
		// names it must still be read: the root job refuses to use it.
		{ACME{Name: "kiosk.example.com", Provider: "exec"}, ""},
		{ACME{Name: "kiosk.example.com", Provider: "exec2"}, ""},
		{ACME{Name: "kiosk.example.com", Provider: ".example"}, "Unknown DNS provider."},
		{ACME{Name: "kiosk.example.com", Provider: "-example"}, "Unknown DNS provider."},
		{ACME{Name: "kiosk.example.com", Provider: "Example"}, "Unknown DNS provider."},
		{ACME{Name: "kiosk.example.com", Provider: "example/dns"}, "Unknown DNS provider."},
		{ACME{Name: "kiosk.example.com", Provider: "example:dns"}, "Unknown DNS provider."},
		{ACME{Name: "kiosk.example.com", Provider: "example`dns"}, "Unknown DNS provider."},
		{ACME{Name: "kiosk.example.com", Provider: "example{dns"}, "Unknown DNS provider."},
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

// A request that v0.34.0 saved is read whole, with that release's word for
// its RSA key and with the provider it still offered: refused for either,
// the request would count as damaged, the root job would act on nothing in
// it, and the next save would replace every choice with the defaults. Read,
// its key has this release's word, which the next save writes in the format
// that an earlier release leaves alone.
func TestRequestOfTheEarlierReleaseIsRead(t *testing.T) {
	t.Parallel()
	text := `{"version":1,"serial":4,"web":{"groups":["x25519"],"restrict":true,"names":["kiosk.example.com","192.0.2.10"]},` +
		`"updates":{"automatic":true,"hour":3,"delay":30,"days":["mon"]},"update_now":0,"check":0,` +
		`"acme":{"provider":"exec","on":true,"name":"kiosk.example.com","terms":"https://ca.example.net/terms","key":"rsa","test":2}}`
	r, err := ReadRequest([]byte(text))
	if err != nil {
		t.Fatalf("a request of v0.34.0 with its RSA key and the provider exec: %v", err)
	}
	if r.ACME.Key != certs.KeyRSA || r.ACME.Provider != "exec" || r.Updates.Hour != 3 || !r.Web.Restrict || r.Version != 1 {
		t.Errorf("read as %+v; want its choices kept, the key as %q", r, certs.KeyRSA)
	}
	if ProviderCode("exec") {
		t.Error("the provider that runs a program counts as a code, which the root job would list and hand credentials to")
	}
	if r.needs() != 3 {
		t.Errorf("read, the request needs format %d; want 3, since v0.34.0 reads no key %q", r.needs(), r.ACME.Key)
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
	desk, err := Open(root, folder, "")
	if err != nil {
		t.Fatal(err)
	}
	earlier(t, folder)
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
	if !run.Passed(ACME{Name: "kiosk.example.com"}) || run.Passed(ACME{Name: "kiosk.example.com", Key: certs.KeyRSA}) ||
		(*ACMERun)(nil).Passed(ACME{}) {
		t.Error("Passed")
	}
}

// A run counts for the choices it was made with. Another hostname or key type
// asks for another certificate, which an order for the earlier one is not;
// another validation method or DNS provider orders the same certificate, and
// only a test of them has to be passed again. What else is chosen changes
// neither.
func TestRunCountsForTheCertificateOfItsChoices(t *testing.T) {
	t.Parallel()
	chosen := ACME{On: true, Name: "kiosk.example.com", Key: certs.KeyRSA, Method: "dns", Provider: "cloudflare", Contact: "a@example.com"}
	run := chosen.For(time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC), 7)
	for what, c := range map[string]struct {
		edit         func(*ACME)
		same, passed bool
	}{
		"the same choices":          {func(*ACME) {}, true, true},
		"another hostname":          {func(a *ACME) { a.Name = "visitor.example.com" }, false, false},
		"no hostname":               {func(a *ACME) { a.Name = "" }, false, false},
		"another key type":          {func(a *ACME) { a.Key = "" }, false, false},
		"another validation method": {func(a *ACME) { a.Method = MethodHTTP }, true, false},
		"another DNS provider":      {func(a *ACME) { a.Provider = "dnsupdate" }, true, false},
		"a paused renewal":          {func(a *ACME) { a.Paused, a.On, a.Contact, a.Renew = true, false, "b@example.com", 9 }, true, true},
	} {
		now := chosen
		c.edit(&now)
		if same, passed := run.SameCertificate(now), run.Passed(now); same != c.same || passed != c.passed {
			t.Errorf("%s: the run is for the same certificate %t and passed %t, want %t and %t", what, same, passed, c.same, c.passed)
		}
	}
	failed := run
	failed.Problem = "The CA refused the order."
	if !failed.SameCertificate(chosen) || failed.Passed(chosen) {
		t.Error("a run that failed is for its certificate all the same, and has not passed")
	}
	if none := (*ACMERun)(nil); none.SameCertificate(ACME{}) || none.Passed(ACME{}) {
		t.Error("no run counts for no choices")
	}
}

// declared stands for the variables that the ACME client lists for a DNS
// provider.
var declared = []Variable{{Name: "A_TOKEN", About: "API token"}, {Name: "A_ZONE"}, {Name: "A_TTL", Optional: true}, {Name: "A_MORE", Optional: true}}

// A variable can be set on the page only if the ACME client's run takes it
// from its file, and if it does not name a file.
func TestSettableVariables(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"A": true, "A_TOKEN": true, "A1_TOKEN_2": true, "PATHS": true, "HOME_ZONE": true, "A_FILES": true, "LD": true, "LEGO": true,
		"Z": true, "ZA09_AZ_90": true,
		strings.Repeat("A", 64): true, strings.Repeat("A", 65): false,
		"": false, "a_token": false, "A_token": false, "1A": false, "_A": false, "A-TOKEN": false, "A TOKEN": false, "A.TOKEN": false, "A=B": false,
		"A\nB": false, "Ä_TOKEN": false, "A@": false, "A[": false, "A`": false, "A{": false, "A/": false, "A:": false,
		"PATH": false, "HOME": false, "LD_PRELOAD": false, "LD_": false, "LEGO_SERVER": false, "LEGO_": false,
		"A_KEY_FILE": false, "A_STORAGE_PATH": false, "_FILE": false,
	} {
		if got := Settable(name); got != want {
			t.Errorf("%q: %v, want %v", name, got, want)
		}
	}
}

// Each reason for which credentials are refused, worded for the page with
// the variable's name and never its value.
func TestCredentialsAreChecked(t *testing.T) {
	t.Parallel()
	const secret = "s3cret-of-the-provider"
	line := "must be a single line without tabs or other control characters."
	for _, c := range []struct {
		what   string
		in     Credentials
		listed []Variable
		want   string
	}{
		{"no value", Credentials{Provider: "example"}, declared, ""},
		{"declared variables", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": secret, "A_TTL": "60"}}, declared, ""},
		{"a value of quotes, signs and a space inside", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": `"a b"='c' #$\é`}}, declared, ""},
		{"the longest value", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": strings.Repeat("x", MaxValue)}}, declared, ""},
		{"a value one byte longer", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": strings.Repeat("x", MaxValue+1)}}, declared,
			"A_TOKEN must be at most 4,096 bytes."},
		{"no provider", Credentials{Values: map[string]string{"A_TOKEN": secret}}, declared, "Unknown DNS provider."},
		{"the provider that runs a program", Credentials{Provider: "exec"}, declared, "Unknown DNS provider."},
		{"the provider that needs a terminal", Credentials{Provider: "manual"}, declared, "Unknown DNS provider."},
		{"a variable of another provider", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": secret, "B_TOKEN": secret}}, declared,
			"B_TOKEN is not a variable of the DNS provider example."},
		{"a variable while none is declared", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": secret}}, nil,
			"A_TOKEN is not a variable of the DNS provider example."},
		{"a declared variable that names a file", Credentials{Provider: "example", Values: map[string]string{"A_KEY_FILE": secret}}, []Variable{{Name: "A_KEY_FILE"}},
			"Unknown variable of the DNS provider example."},
		{"a name that is no variable's", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN=x\nLD_PRELOAD": secret}}, declared,
			"Unknown variable of the DNS provider example."},
		{"an empty value", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": ""}}, declared, "A_TOKEN must not be empty."},
		{"a line feed", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": secret + "\nA_ZONE=x"}}, declared, "A_TOKEN " + line},
		{"a carriage return", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": secret + "\r"}}, declared, "A_TOKEN " + line},
		{"a tab", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": "a\tb"}}, declared, "A_TOKEN " + line},
		{"a NUL", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": "a\x00b"}}, declared, "A_TOKEN " + line},
		{"a delete character", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": "a\x7fb"}}, declared, "A_TOKEN " + line},
		{"a control character past ASCII", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": "a\u0085b"}}, declared, "A_TOKEN " + line},
		{"bytes that are no text", Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": "a\xffb"}}, declared, "A_TOKEN " + line},
		{"a space before", Credentials{Provider: "example", Values: map[string]string{"A_ZONE": " " + secret}}, declared, "A_ZONE must not begin or end with a space."},
		{"a space after", Credentials{Provider: "example", Values: map[string]string{"A_ZONE": secret + " "}}, declared, "A_ZONE must not begin or end with a space."},
		{"a no-break space after", Credentials{Provider: "example", Values: map[string]string{"A_ZONE": secret + "\u00a0"}}, declared, "A_ZONE must not begin or end with a space."},
		// The first refusal in the order of the names, so that the page says
		// the same each time.
		{"two refusals", Credentials{Provider: "example", Values: map[string]string{"A_ZONE": "", "A_TOKEN": "", "A_TTL": ""}}, declared, "A_TOKEN must not be empty."},
	} {
		err := c.in.Check(c.listed)
		if c.want == "" && err != nil || c.want != "" && (err == nil || err.Error() != c.want) {
			t.Errorf("%s: %v, want %q", c.what, err, c.want)
		}
		if _, problem := errors.AsType[web.Problem](err); err != nil && (!problem || strings.Contains(err.Error(), secret)) {
			t.Errorf("%s: the error %v is not worded for a page, or holds the value", c.what, err)
		}
	}
	// The file of them is as large as the ACME client's run reads, and no
	// larger.
	full := Credentials{Provider: "example", Values: map[string]string{"A_TOKEN": strings.Repeat("x", MaxValue), "A_ZONE": strings.Repeat("y", MaxValue),
		"A_TTL": strings.Repeat("z", MaxValue), "A_MORE": ""}}
	rest := MaxCredentials - len(full.File())
	full.Values["A_MORE"] = strings.Repeat("m", rest)
	if err := full.Check(declared); err != nil || len(full.File()) != MaxCredentials || rest < 1 {
		t.Errorf("credentials whose file has %d bytes: %v, want them accepted at %d", len(full.File()), err, MaxCredentials)
	}
	full.Values["A_MORE"] += "m"
	if err := full.Check(declared); err == nil || err.Error() != "The values of a DNS provider's variables must be at most 16 KB in total." {
		t.Errorf("credentials whose file has %d bytes: %v, want them refused", len(full.File()), err)
	}
}

// The file for the ACME client has a line for each variable, in the order of
// the names, each value in quotes.
func TestCredentialsFile(t *testing.T) {
	t.Parallel()
	c := Credentials{Provider: "example", Values: map[string]string{"B_ZONE": "example.net", "A_TOKEN": `"quoted"`, "C_TTL": "60"}}
	if got, want := string(c.File()), "A_TOKEN=\"\"quoted\"\"\nB_ZONE=\"example.net\"\nC_TTL=\"60\"\n"; got != want {
		t.Errorf("the file %q, want %q", got, want)
	}
	if got := (Credentials{Provider: "example"}).File(); len(got) != 0 {
		t.Errorf("the file of no value: %q", got)
	}
}

// lists writes root's list of the ACME client's DNS providers as the root
// job does, a new file in place of the last one, or any other text. Each
// file is a second newer than the last, whatever the clock of the folder
// counts in.
func (d *Desk) lists(t *testing.T, text []byte) {
	t.Helper()
	file := filepath.Join(d.answers, ProvidersFile)
	at := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if info, err := os.Stat(file); err == nil {
		at = info.ModTime().Add(time.Second)
	}
	if err := errors.Join(os.WriteFile(file+".new", text, 0o644), os.Chtimes(file+".new", at, at), os.Rename(file+".new", file)); err != nil {
		t.Fatal(err)
	}
}

// catalog is the list of these providers as the root job writes it.
func catalog(t *testing.T, providers ...Provider) []byte {
	t.Helper()
	text, err := json.Marshal(providers)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// A variable that the client describes as an alias of another variable of
// the same provider is not offered: the form would ask for one setting
// twice. A description that names no variable of the provider is no alias,
// and a value for an alias is refused like any name that is not listed.
func TestDeskLeavesOutTheAliasesOfAVariable(t *testing.T) {
	t.Parallel()
	d := openDesk(t)
	d.lists(t, catalog(t, Provider{Code: "cloudflare", Name: "Cloudflare", Variables: []Variable{
		{Name: "CF_API_KEY", About: "API key"}, {Name: "CLOUDFLARE_API_KEY", About: "Alias to CF_API_KEY"},
		{Name: "CLOUDFLARE_EMAIL", About: "Alias to CF_API_EMAIL"}, {Name: "CLOUDFLARE_TTL", About: "The TTL", Optional: true}}},
		Provider{Code: "bare"}))
	listed := d.Providers()
	if len(listed) != 2 || len(listed[1].Variables) != 0 {
		t.Fatalf("the desk read %+v, want the two providers, the second without a variable", listed)
	}
	var names []string
	for _, variable := range listed[0].Variables {
		names = append(names, variable.Name)
	}
	if got := strings.Join(names, " "); got != "CF_API_KEY CLOUDFLARE_EMAIL CLOUDFLARE_TTL" {
		t.Errorf("the desk lists the variables %s; want CF_API_KEY, CLOUDFLARE_EMAIL, whose description names no variable of the provider, and CLOUDFLARE_TTL", got)
	}
	err := d.SaveCredentials("cloudflare", map[string]string{"CLOUDFLARE_API_KEY": "key"}, false)
	if err == nil || !strings.Contains(err.Error(), "CLOUDFLARE_API_KEY is not a variable of the DNS provider cloudflare.") {
		t.Errorf("a value for the alias of a variable: %v, want it refused as no variable of the provider", err)
	}
}

// The desk reads the list of DNS providers that the root job wrote, once for
// each file: the list is in every TLS Certificate page. A file that is no
// list, one over the size limit and a link out of root's folder give none.
func TestDeskReadsTheListOfDNSProvidersOnceForEachFile(t *testing.T) {
	t.Parallel()
	d := openDesk(t)
	if got := d.Providers(); got != nil {
		t.Errorf("before the root job listed any provider, the desk has %+v", got)
	}
	first := []Provider{{Code: "cloudflare", Name: "Cloudflare", Variables: []Variable{{Name: "CF_DNS_API_TOKEN", About: "API token"}}},
		{Code: "dnsupdate", Name: "DNS Update (RFC2136)", Variables: declared}}
	d.lists(t, catalog(t, first...))
	got := d.Providers()
	if !reflect.DeepEqual(got, first) {
		t.Fatalf("the desk read %+v, want %+v", got, first)
	}
	if again := d.Providers(); len(again) != 2 || &again[0] != &got[0] {
		t.Error("the same file was read a second time, want the list that was read from it")
	}
	// Another file is another list, also of the same size and also an older one.
	second := []Provider{{Code: "cloudflare", Name: "Cloudflare", Variables: []Variable{{Name: "CF_DNS_API_TOKEN", About: "A token"}}},
		{Code: "dnsupdate", Name: "DNS Update (RFC2136)", Variables: declared}}
	d.lists(t, catalog(t, second...))
	if got := d.Providers(); !reflect.DeepEqual(got, second) {
		t.Errorf("after the root job wrote another list of the same size, the desk has %+v, want %+v", got, second)
	}
	file := filepath.Join(d.answers, ProvidersFile)
	written, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.WriteFile(file, catalog(t, first[0]), 0o644), os.Chtimes(file, written.ModTime(), written.ModTime())); err != nil {
		t.Fatal(err)
	}
	if got := d.Providers(); len(got) != 1 || got[0].Code != "cloudflare" {
		t.Errorf("after a list of another size was written at the same time, the desk has %+v, want the one provider", got)
	}
	older := written.ModTime().Add(-time.Hour)
	if err := errors.Join(os.WriteFile(file, catalog(t, first[1]), 0o644), os.Chtimes(file, older, older)); err != nil {
		t.Fatal(err)
	}
	if got := d.Providers(); len(got) != 1 || got[0].Code != "dnsupdate" {
		t.Errorf("after an older list was put in place, the desk has %+v, want that list", got)
	}

	for what, text := range map[string][]byte{
		"a file cut short":         catalog(t, first...)[:40],
		"a file that is no list":   []byte(`{"code": "cloudflare"}`),
		"a file over the limit":    append(catalog(t, first...), bytes.Repeat([]byte(" "), MaxFile)...),
		"an empty file":            nil,
		"a list of something else": []byte(`[1, 2]`),
	} {
		d.lists(t, text)
		if got := d.Providers(); got != nil {
			t.Errorf("%s: the desk has %+v, want no provider", what, got)
		}
		d.lists(t, catalog(t, first...))
		if got := d.Providers(); len(got) != 2 {
			t.Errorf("after %s was replaced with a list, the desk has %+v", what, got)
		}
	}
	// The largest file that is read.
	full := catalog(t, first...)
	d.lists(t, append(full, bytes.Repeat([]byte(" "), MaxFile-len(full))...))
	if got := d.Providers(); len(got) != 2 {
		t.Errorf("a list of exactly the size limit: the desk has %+v, want its two providers", got)
	}
	outside := filepath.Join(t.TempDir(), "list")
	if err := errors.Join(os.WriteFile(outside, catalog(t, first...), 0o644), os.Remove(file), os.Symlink(outside, file)); err != nil {
		t.Fatal(err)
	}
	if got := d.Providers(); got != nil {
		t.Errorf("a link that leads out of root's folder: the desk has %+v, want no provider", got)
	}
	if err := errors.Join(os.Remove(file), os.Mkdir(file, 0o755)); err != nil {
		t.Fatal(err)
	}
	if got := d.Providers(); got != nil {
		t.Errorf("a folder in the file's place: the desk has %+v, want no provider", got)
	}
}

// The desk keeps the credentials of one DNS provider, for the variables that
// the root job listed for it: a field left empty keeps its value, another
// provider's values and a replacement start from nothing, what is refused
// changes nothing, and turning Let's Encrypt off removes them. No value is in
// the request.
func TestDeskKeepsTheCredentialsOfOneProvider(t *testing.T) {
	t.Parallel()
	d := openDesk(t)
	file := filepath.Join(Folder, CredentialsFile)
	kept := func() string {
		c := d.Credentials()
		return c.Provider + "\n" + string(c.File())
	}
	save := func(provider string, values map[string]string, replace bool) {
		t.Helper()
		if err := d.SaveCredentials(provider, values, replace); err != nil {
			t.Fatal(err)
		}
	}
	none := func(what string) {
		t.Helper()
		if _, err := d.root.Lstat(file); !errors.Is(err, fs.ErrNotExist) || kept() != "\n" || d.Credentials().Values != nil {
			t.Errorf("%s: the file's error is %v and the desk has %q, want no file and nothing", what, err, kept())
		}
	}
	none("before anything is entered")
	// Until the root job has listed the providers, nothing says which
	// variables one reads.
	for provider, want := range map[string]string{"example": "The DNS providers are not listed yet. Enter the credentials after they are listed.", "Not A Code": "Unknown DNS provider."} {
		if err := d.SaveCredentials(provider, map[string]string{"A_TOKEN": "t0ken"}, false); err == nil || err.Error() != want {
			t.Errorf("values for %q before the providers are listed: %v, want %q", provider, err, want)
		}
	}
	none("after values were sent before the providers were listed")
	both := []Provider{{Code: "example", Name: "Example", Variables: declared}, {Code: "other", Variables: declared}}
	d.lists(t, catalog(t, both...))
	if _, problem := errors.AsType[web.Problem](d.SaveCredentials("another", map[string]string{"A_TOKEN": "t0ken"}, false)); !problem {
		t.Error("values for a provider that the client does not list were not refused as a problem for the page")
	}
	if err := d.SaveCredentials("another", nil, true); err == nil || err.Error() != "The ACME client lists no DNS provider another." {
		t.Errorf("a replacement for a provider that the client does not list: %v", err)
	}
	none("after values were sent for a provider that is not listed")
	save("example", map[string]string{"A_TOKEN": ""}, false)
	none("after only empty fields were sent")

	save("example", map[string]string{"A_TOKEN": "t0ken", "A_ZONE": "example.net"}, false)
	if info, err := d.root.Lstat(file); err != nil || info.Mode() != 0o600 || kept() != "example\nA_TOKEN=\"t0ken\"\nA_ZONE=\"example.net\"\n" {
		t.Fatalf("the first values: %q in %v, %v; want them in a file of mode 0600", kept(), info, err)
	}
	if _, err := d.root.Lstat(file + ".new"); err == nil {
		t.Error("the copy that the file was written through is left")
	}
	save("example", map[string]string{"A_TOKEN": "", "A_ZONE": "example.org", "A_TTL": "60"}, false)
	merged := "example\nA_TOKEN=\"t0ken\"\nA_TTL=\"60\"\nA_ZONE=\"example.org\"\n"
	if kept() != merged {
		t.Errorf("after an empty field, a new value and another variable: %q, want %q", kept(), merged)
	}
	for what, values := range map[string]map[string]string{
		"a value of two lines":            {"A_TOKEN": "new", "A_ZONE": "two\nlines"},
		"a variable that is not declared": {"A_TOKEN": "new", "B_TOKEN": "x"},
	} {
		for _, replace := range []bool{false, true} {
			if _, problem := errors.AsType[web.Problem](d.SaveCredentials("example", values, replace)); !problem || kept() != merged {
				t.Errorf("%s, replacing %v: refused as a problem for the page: %v, and the desk has %q; want it refused and nothing changed", what, replace, problem, kept())
			}
		}
	}
	// Not even a list that names it makes the provider that runs a program
	// one whose values are stored.
	d.lists(t, catalog(t, append(both, Provider{Code: "exec", Variables: declared})...))
	if err := d.SaveCredentials("exec", map[string]string{"A_TOKEN": "new"}, false); err == nil || err.Error() != "Unknown DNS provider." || kept() != merged {
		t.Errorf("values for the provider that runs a program: %v, and the desk has %q", err, kept())
	}
	// The client lists a variable no longer: its value goes with the next
	// save, or the root job would refuse the whole file.
	d.lists(t, catalog(t, Provider{Code: "example", Variables: declared[1:]}, both[1]))
	if err := d.SaveCredentials("example", map[string]string{"A_ZONE": ""}, false); err != nil || kept() != "example\nA_TTL=\"60\"\nA_ZONE=\"example.org\"\n" {
		t.Errorf("after the client listed A_TOKEN no longer: %v, %q", err, kept())
	}
	d.lists(t, catalog(t, both...))
	save("example", map[string]string{"A_TOKEN": "other", "A_TTL": ""}, true)
	if kept() != "example\nA_TOKEN=\"other\"\n" {
		t.Errorf("after a replacement: %q, want the one value sent", kept())
	}
	save("other", map[string]string{"A_TTL": "30"}, false)
	if kept() != "other\nA_TTL=\"30\"\n" {
		t.Errorf("after values for another provider: %q, want those alone", kept())
	}
	save("other", map[string]string{"A_TTL": ""}, true)
	none("after a replacement by nothing")

	// The choices are saved beside them, without them.
	save("example", map[string]string{"A_TOKEN": "t0ken"}, false)
	if err := errors.Join(d.SaveACME(ACME{Name: "kiosk.example.com"}), d.TestACME(), d.SaveACME(ACME{Name: "kiosk.example.com", Paused: true})); err != nil {
		t.Fatal(err)
	}
	if request, err := d.read(RequestFile); err != nil || strings.Contains(string(request), "t0ken") || kept() != "example\nA_TOKEN=\"t0ken\"\n" {
		t.Errorf("the request %q, read with %v, beside %q; want no value in it and the credentials kept", request, err, kept())
	}
	if err := d.SaveACME(ACME{Name: "kiosk"}); err == nil || kept() != "example\nA_TOKEN=\"t0ken\"\n" {
		t.Errorf("choices that were refused: %v, and the desk has %q; want the credentials kept", err, kept())
	}
	if err := d.SaveACME(ACME{}); err != nil {
		t.Fatal(err)
	}
	none("after Let's Encrypt was turned off")
	if err := d.SaveACME(ACME{}); err != nil {
		t.Errorf("turning off again, with nothing to remove: %v", err)
	}
	// A hostname that is cleaned to none turns it off as well.
	save("example", map[string]string{"A_TOKEN": "t0ken"}, false)
	if err := d.SaveACME(ACME{Name: " . "}); err != nil || d.Request().ACME.Name != "" {
		t.Fatalf("a hostname of a dot: %v, saved as %q", err, d.Request().ACME.Name)
	}
	none("after a hostname that is none was saved")
	// A file that cannot be read as credentials counts as none.
	if err := d.write(CredentialsFile, []byte(`{"provider": "example", "values": {"A_TOKEN": "t0`)); err != nil {
		t.Fatal(err)
	}
	if kept() != "\n" {
		t.Errorf("a file cut short reads as %q", kept())
	}
	save("example", map[string]string{"A_ZONE": "example.net"}, false)
	if kept() != "example\nA_ZONE=\"example.net\"\n" {
		t.Errorf("after a save over a file cut short: %q", kept())
	}
	// What cannot be removed is reported: turning off must not say that a
	// secret is gone while it is still there.
	if err := errors.Join(d.root.Remove(file), d.root.MkdirAll(filepath.Join(file, "kept"), 0o700)); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveACME(ACME{}); err == nil {
		t.Error("turning off while the credentials cannot be removed reports no error")
	}
}
