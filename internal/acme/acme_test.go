package acme

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/dnsq"
	"github.com/agentoranger/belvedere/internal/system"
)

// fakeDNS answers the checks' questions from fixed records, and notes the
// resolvers the CAA check was given, and the name server and the name asked
// about authority.
type fakeDNS struct {
	cname, cnameErr string
	txt             [][]string
	caa             []dnsq.CAARecord
	addresses       []netip.Addr
	authority       error
	asked           string
	servers         []string
}

func (f *fakeDNS) CNAME(context.Context, []string, string) (string, error) {
	if f.cnameErr != "" {
		return "", errors.New(f.cnameErr)
	}
	return f.cname, nil
}

func (f *fakeDNS) TXT(context.Context, []string, string) ([][]string, error) { return f.txt, nil }

func (f *fakeDNS) CAA(_ context.Context, servers []string, _ string) ([]dnsq.CAARecord, string, error) {
	f.servers = servers
	return f.caa, "example.net", nil
}

func (f *fakeDNS) Addresses(context.Context, []string, string) ([]netip.Addr, error) {
	return f.addresses, nil
}

func (f *fakeDNS) Authority(_ context.Context, server, name string) error {
	f.asked = server + " " + name
	return f.authority
}

var now = time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)

const terms = "https://ca.example.net/terms.pdf"

// job returns a job for DNS-01 through the default provider, whose
// credentials file is in a folder of the test's.
func job(t *testing.T, mode string) Job {
	credentials := filepath.Join(t.TempDir(), "dnsupdate.env")
	write(t, credentials, "# The validation zone's server.\nDNSUPDATE_NAMESERVER=192.0.2.53\nexport DNSUPDATE_TSIG_FILE=\"/etc/visitor/acme/tsig.key\"\n")
	return Job{Mode: mode, Serial: 7, Name: "kiosk.example.net", Terms: terms, Directory: "https://ca.example.net/dir",
		Credentials: credentials, Resolvers: []string{"192.0.2.53:53"}, Issuer: system.Issuer}
}

// write writes a file for a test, or for a case's change of a job, which
// has no test of its own to fail and panics instead.
func write(t *testing.T, path, text string) {
	err := os.WriteFile(path, []byte(text), 0o600)
	switch {
	case err == nil:
	case t == nil:
		panic(err)
	default:
		t.Helper()
		t.Fatal(err)
	}
}

// ran is what the stand-in for lego was given.
type ran struct {
	args, env []string
}

// setup returns tools for a configuration in which every check passes and
// lego issues a certificate, which each test then breaks in one place.
func setup(t *testing.T) (tools, *fakeDNS, *string, *ran) {
	home := t.TempDir()
	dns := &fakeDNS{cname: "kiosk.example.net.acme.example.net", caa: []dnsq.CAARecord{{Tag: "issue", Value: "letsencrypt.org"}},
		addresses: []netip.Addr{netip.MustParseAddr("192.0.2.80")}}
	said, got := "", &ran{}
	return tools{lookup: dns,
		fetch: func(context.Context, string, string) (string, time.Time, error) {
			return terms, now.Add(30 * time.Second), nil
		},
		lego: func(_ context.Context, j Job, env []string) (string, error) {
			got.args, got.env = j.args(), env
			if said != "" {
				return said, errors.New("exit status 1")
			}
			folder := filepath.Join(Folder(home, j.Mode), "certificates")
			if err := os.MkdirAll(folder, 0o700); err != nil {
				return "", err
			}
			return "", os.WriteFile(filepath.Join(folder, CertName(j.Name, j.Key)+".crt"), []byte(j.Mode+" "+now.String()), 0o600)
		},
		now: func() time.Time { return now }}, dns, &said, got
}

func steps(r Result) []string {
	var names []string
	for _, step := range r.Steps {
		names = append(names, step.Name)
	}
	return names
}

// The result of an RFC 2136 order holds nothing but names.
func TestRunPassesEveryCheckAndOrders(t *testing.T) {
	t.Parallel()
	tl, dns, _, got := setup(t)
	r := job(t, ModeTest).run(context.Background(), tl)
	for _, step := range r.Steps {
		if step.Problem != "" {
			t.Errorf("the step %s failed: %s", step.Name, step.Problem)
		}
	}
	if want := []string{"Hostname", "Credentials", "Challenge name", "Name server", "CAA", "Certificate authority", "Test order"}; !slices.Equal(steps(r), want) {
		t.Errorf("steps %v, want %v", steps(r), want)
	}
	if r.Problem != "" || r.Terms != terms || r.Mode != ModeTest || r.Name != "kiosk.example.net" || r.Serial != 7 || !r.At.Equal(now) {
		t.Errorf("result %+v", r)
	}
	// The name server is the provider's, with the DNS port, and it is asked
	// about the name the challenge name points to.
	if dns.asked != "192.0.2.53:53 kiosk.example.net.acme.example.net" {
		t.Errorf("authority asked of %q", dns.asked)
	}
	if want := []string{"DNSUPDATE_NAMESERVER=192.0.2.53", "DNSUPDATE_TSIG_FILE=/etc/visitor/acme/tsig.key"}; !slices.Equal(got.env, want) {
		t.Errorf("lego's variables %q, want %q", got.env, want)
	}
	if args := strings.Join(got.args, " "); !strings.Contains(args, "--dns dnsupdate --dns.resolvers 192.0.2.53:53 --renew-force") {
		t.Errorf("lego's arguments %q", args)
	}
	// The checks ask the resolvers the job names, as lego will, and the
	// system's only when it names none.
	if want := []string{"192.0.2.53:53"}; !slices.Equal(dns.servers, want) {
		t.Errorf("the checks asked the resolvers %q, want the job's %q", dns.servers, want)
	}
	j := job(t, ModeTest)
	j.Resolvers = nil
	j.run(context.Background(), tl)
	if want := dnsq.Resolvers(); !slices.Equal(dns.servers, want) {
		t.Errorf("without resolvers of the job's, the checks asked %q, want the system's %q", dns.servers, want)
	}
}

// The key type decides which of a name's two certificates is ordered. A job
// without resolvers leaves lego to the system's: the option with an empty
// list would name none.
func TestArgumentsNameTheKeyAndTheResolvers(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, key string
		resolvers []string
		want      string
	}{
		{"the default key", "", []string{"192.0.2.53:53"},
			"--cert.name kiosk.example.net --key-type EC256 --no-random-sleep --dns dnsupdate --dns.resolvers 192.0.2.53:53"},
		{"an RSA key", system.KeyRSA, []string{"192.0.2.53:53"},
			"--cert.name kiosk.example.net-rsa --key-type RSA3072 --no-random-sleep --dns dnsupdate --dns.resolvers 192.0.2.53:53"},
		{"no resolvers of the job's", "", nil,
			"--cert.name kiosk.example.net --key-type EC256 --no-random-sleep --dns dnsupdate"},
	} {
		j := Job{Mode: ModeOrder, Name: "kiosk.example.net", Directory: "https://ca.example.net/dir", Key: c.key, Resolvers: c.resolvers}
		if got := strings.Join(j.args(), " "); !strings.HasSuffix(got, c.want) {
			t.Errorf("%s: lego's arguments are %q, want them to end in %q", c.name, got, c.want)
		}
	}
}

// The operator is told that a clock more than five minutes off fails the
// check, so a difference of exactly five minutes passes, in either
// direction.
func TestClockMayDifferByFiveMinutes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		ahead time.Duration // the CA's clock, measured from the container's
		want  string
	}{
		{5 * time.Minute, ""},
		{-5 * time.Minute, ""},
		{5*time.Minute + time.Second, "clock differs from the certificate authority's by -5m1s"},
		{-5*time.Minute - time.Second, "clock differs from the certificate authority's by 5m1s"},
	} {
		tl, _, _, _ := setup(t)
		tl.fetch = func(context.Context, string, string) (string, time.Time, error) {
			return terms, now.Add(c.ahead), nil
		}
		r := job(t, ModeOrder).run(context.Background(), tl)
		if (r.Problem == "") != (c.want == "") || !strings.Contains(r.Problem, c.want) {
			t.Errorf("a CA whose clock is %v ahead: the run ended with %q, want %q", c.ahead, r.Problem, c.want)
		}
	}
}

// lego gets each value as a shell would give it after reading the file, so
// a pair of quotes around a value is no part of it, also around an empty
// one. A file of exactly 16 KB is not larger than 16 KB.
func TestVariablesAreReadAsAShellWould(t *testing.T) {
	t.Parallel()
	line := "TOKEN=x\n"
	dir := t.TempDir()
	for _, c := range []struct {
		name, text string
		want       []string
		problem    string
	}{
		{"an empty value in double quotes", `TOKEN=""`, []string{"TOKEN="}, ""},
		{"an empty value in single quotes", "TOKEN=''", []string{"TOKEN="}, ""},
		{"a value that is one quote", `TOKEN="`, []string{`TOKEN="`}, ""},
		{"a file of 16 KB", line + strings.Repeat("#", 16<<10-len(line)), []string{"TOKEN=x"}, ""},
		{"a file of 16 KB and one byte", line + strings.Repeat("#", 16<<10+1-len(line)), nil, "it is larger than 16 KB"},
	} {
		path := filepath.Join(dir, c.name+".env")
		write(t, path, c.text)
		got, err := readVariables(path, func(string) bool { return true })
		if !slices.Equal(got, c.want) || (err == nil) != (c.problem == "") || err != nil && err.Error() != c.problem {
			t.Errorf("%s: got %q and %v, want %q and the error %q", c.name, got, err, c.want, c.problem)
		}
	}
}

// HTTP-01 checks an address; another DNS provider and DNS-PERSIST-01 check
// only CAA and the CA; an account binding becomes lego's own variables.
func TestEachMethodChecksAndRunsItsOwnWay(t *testing.T) {
	t.Parallel()
	binding := filepath.Join(t.TempDir(), "eab.key")
	write(t, binding, "KID=kid-1\nHMAC='c2VjcmV0'\n")
	for _, c := range []struct {
		name, method, provider string
		steps                  []string
		args                   string
		env                    []string
	}{
		{"HTTP-01", system.MethodHTTP, "", []string{"Hostname", "Credentials", "Address", "CAA", "Certificate authority", "Order"},
			"--http --http.webroot /var/lib/visitor-acme-http --email it@example.net",
			[]string{"LEGO_EAB=true", "LEGO_EAB_HMAC=c2VjcmV0", "LEGO_EAB_KID=kid-1"}},
		{"a provider's API", "", "cloudflare", []string{"Hostname", "Credentials", "CAA", "Certificate authority", "Order"},
			"--dns cloudflare --dns.resolvers 192.0.2.53:53 --email it@example.net",
			[]string{"CF_DNS_API_TOKEN=token", "LEGO_EAB=true", "LEGO_EAB_HMAC=c2VjcmV0", "LEGO_EAB_KID=kid-1"}},
		{"DNS-PERSIST-01", system.MethodPersist, "", []string{"Hostname", "Credentials", "CAA", "Certificate authority", "Order"},
			"--dns-persist --dns-persist.resolvers 192.0.2.53:53 --email it@example.net",
			[]string{"LEGO_EAB=true", "LEGO_EAB_HMAC=c2VjcmV0", "LEGO_EAB_KID=kid-1"}},
	} {
		tl, dns, _, got := setup(t)
		j := job(t, ModeOrder)
		j.Method, j.Provider, j.Binding, j.Contact, j.Credentials = c.method, c.provider, binding, "it@example.net", ""
		if c.provider != "" {
			j.Credentials = filepath.Join(t.TempDir(), "cloudflare.env")
			write(t, j.Credentials, "CF_DNS_API_TOKEN=token\n")
		}
		if c.method == system.MethodHTTP {
			j.Webroot = "/var/lib/visitor-acme-http"
		}
		// CAA allows the CA for this method only.
		dns.caa = []dnsq.CAARecord{{Tag: "issue", Value: "letsencrypt.org; validationmethods=" + j.choices().Challenge()}}
		r := j.run(context.Background(), tl)
		if r.Problem != "" || !slices.Equal(steps(r), c.steps) || r.Method != c.method || r.Provider != c.provider {
			t.Errorf("%s: steps %v with %q, as %q %q; want %v", c.name, steps(r), r.Problem, r.Method, r.Provider, c.steps)
		}
		if args := strings.Join(got.args, " "); !strings.HasSuffix(args, "--no-random-sleep "+c.args) {
			t.Errorf("%s: lego's arguments %q, want them to end in %q", c.name, args, c.args)
		}
		if !slices.Equal(got.env, c.env) {
			t.Errorf("%s: lego's variables %q, want %q", c.name, got.env, c.env)
		}
		// The CAA record of another method does not allow this one.
		dns.caa = []dnsq.CAARecord{{Tag: "issue", Value: "letsencrypt.org; validationmethods=tls-alpn-01"}}
		if r := j.run(context.Background(), tl); !strings.Contains(r.Problem, "do not allow letsencrypt.org") {
			t.Errorf("%s: a CAA record for another method gave %q", c.name, r.Problem)
		}
	}
}

func TestRunStopsAtTheFirstCheckThatFails(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, step, want string
		break_           func(*Job, *tools, *fakeDNS)
	}{
		{"internal name", "Hostname", "only private networks use", func(j *Job, _ *tools, _ *fakeDNS) { j.Name = "kiosk.corp" }},
		{"no credentials", "Credentials", "The file dnsupdate.env cannot be used: it cannot be read", func(j *Job, _ *tools, _ *fakeDNS) {
			_ = os.Remove(j.Credentials)
		}},
		{"a variable that is lego's own", "Credentials", "line 1 does not set a variable it may set", func(j *Job, _ *tools, _ *fakeDNS) {
			write(nil, j.Credentials, "LEGO_SERVER=https://elsewhere.example.net\n")
		}},
		{"a line that is no variable", "Credentials", "line 2 does not set", func(j *Job, _ *tools, _ *fakeDNS) {
			write(nil, j.Credentials, "DNSUPDATE_NAMESERVER=192.0.2.53\nnot a variable\n")
		}},
		{"a name in lower case", "Credentials", "line 1 does not set a variable it may set", func(j *Job, _ *tools, _ *fakeDNS) {
			write(nil, j.Credentials, "dnsupdate_nameserver=192.0.2.53\n")
		}},
		{"a binding without its key", "Credentials", "must set KID and HMAC", func(j *Job, _ *tools, _ *fakeDNS) {
			j.Binding = filepath.Join(filepath.Dir(j.Credentials), "eab.key")
			write(nil, j.Binding, "KID=a\nKID=b\n")
		}},
		{"a binding that sets its identifier twice", "Credentials", "must set KID and HMAC", func(j *Job, _ *tools, _ *fakeDNS) {
			j.Binding = filepath.Join(filepath.Dir(j.Credentials), "eab.key")
			write(nil, j.Binding, "KID=a\nHMAC=b\nKID=c\n")
		}},
		{"unresolved", "Challenge name", "could not be resolved: timeout", func(_ *Job, _ *tools, d *fakeDNS) { d.cnameErr = "timeout" }},
		{"foreign TXT", "Challenge name", "kiosk.example.net.acme.example.net holds a TXT record already, which an order would replace. If an order of this kiosk that was interrupted left it, delete it.",
			func(_ *Job, _ *tools, d *fakeDNS) { d.txt = [][]string{{"other"}} }},
		{"no name server", "Name server", "does not set DNSUPDATE_NAMESERVER", func(j *Job, _ *tools, _ *fakeDNS) {
			write(nil, j.Credentials, "DNSUPDATE_TSIG_FILE=/etc/visitor/acme/tsig.key\n")
		}},
		{"server", "Name server", "The name server 192.0.2.53:53 does not answer for kiosk.example.net.acme.example.net: refused",
			func(_ *Job, _ *tools, d *fakeDNS) { d.authority = errors.New("refused") }},
		{"no address", "Address", "has no address record", func(j *Job, _ *tools, d *fakeDNS) {
			j.Method, d.addresses = system.MethodHTTP, nil
		}},
		{"CAA", "CAA", "do not allow letsencrypt.org", func(_ *Job, _ *tools, d *fakeDNS) {
			d.caa = []dnsq.CAARecord{{Tag: "issue", Value: "ca.example.org"}}
		}},
		{"CA down", "Certificate authority", "could not be reached", func(_ *Job, t *tools, _ *fakeDNS) {
			t.fetch = func(context.Context, string, string) (string, time.Time, error) {
				return "", time.Time{}, errors.New("no route")
			}
		}},
		{"clock", "Certificate authority", "clock differs from the certificate authority's by 10m0s", func(_ *Job, t *tools, _ *fakeDNS) {
			t.fetch = func(context.Context, string, string) (string, time.Time, error) {
				return terms, now.Add(-10 * time.Minute), nil
			}
		}},
		{"new terms", "Certificate authority", "subscriber agreement is https://ca.example.net/v2.pdf",
			func(_ *Job, t *tools, _ *fakeDNS) {
				t.fetch = func(context.Context, string, string) (string, time.Time, error) {
					return "https://ca.example.net/v2.pdf", now, nil
				}
			}},
		{"not accepted", "Certificate authority", "Read it, and accept it", func(j *Job, _ *tools, _ *fakeDNS) { j.Terms = "" }},
	} {
		tl, dns, _, _ := setup(t)
		called := false
		tl.lego = func(context.Context, Job, []string) (string, error) { called = true; return "", nil }
		j := job(t, ModeOrder)
		c.break_(&j, &tl, dns)
		r := j.run(context.Background(), tl)
		last := r.Steps[len(r.Steps)-1]
		if last.Name != c.step || !strings.Contains(r.Problem, c.want) || last.Problem != r.Problem || called {
			t.Errorf("%s: stopped at %s with %q (lego ran: %v), want %s with %q", c.name, last.Name, r.Problem, called, c.step, c.want)
		}
		// A problem with a credentials file never shows its values.
		if strings.Contains(r.Problem, "elsewhere") || strings.Contains(r.Problem, "192.0.2.53\n") {
			t.Errorf("%s: the problem shows a value: %q", c.name, r.Problem)
		}
	}
	// Without an issuer, as for a CA that CAA records do not name, the CAA
	// step passes without asking.
	tl, dns, _, _ := setup(t)
	dns.caa = []dnsq.CAARecord{{Tag: "issue", Value: "ca.example.org"}}
	j := job(t, ModeOrder)
	j.Issuer = ""
	if r := j.run(context.Background(), tl); r.Problem != "" {
		t.Errorf("a CA without an issuer name: %s", r.Problem)
	}
}

// lego's last line is the problem, with tokens masked; a rate limit's end
// is kept.
func TestRunReportsWhatLegoSaid(t *testing.T) {
	t.Parallel()
	tl, _, output, _ := setup(t)
	*output = "time=... level=INFO msg=\"obtaining\"\n" +
		`error: one or more domains had a problem: acme: error: 429 :: urn:ietf:params:acme:error:rateLimited :: too many certificates, retry after 2026-12-20 10:11:12 UTC: token "abcdefghijklmnopqrstuvwxyz0123456789"`
	r := job(t, ModeOrder).run(context.Background(), tl)
	if !strings.HasPrefix(r.Problem, "The ACME client failed: error: one or more domains") || strings.Contains(r.Problem, "abcdefghijklmnop") ||
		!strings.Contains(r.Problem, `token "…"`) {
		t.Errorf("problem %q", r.Problem)
	}
	if want := time.Date(2026, 12, 20, 10, 11, 12, 0, time.UTC); !r.RetryAfter.Equal(want) {
		t.Errorf("retry after %v, want %v", r.RetryAfter, want)
	}
	if r.Record != "" {
		t.Error("a failed run asks for a record")
	}
	// An error lego logged is its message, unquoted, with what could be a
	// challenge value or a key masked and the names and words kept.
	for line, want := range map[string]string{
		`time=2026-12-19T17:08:13.769-05:00 level=ERROR msg=Error error="one or more domains had a problem:\n[kiosk.example.net] ` +
			`acme: error: 403 :: urn:ietf:params:acme:error:unauthorized :: Incorrect TXT record \"Q2hhbGxlbmdlVmFsdWVPZkZvcnR5VGhyZWVDaGFyYWN0ZXJz\" ` +
			`found at _acme-challenge.kiosk.example.net"`: `one or more domains had a problem: [kiosk.example.net] acme: error: 403 :: ` +
			`urn:ietf:params:acme:error:unauthorized :: Incorrect TXT record "…" found at _acme-challenge.kiosk.example.net`,
		`time=x level=ERROR msg=Error error="dnsupdate: failed to insert: DNS update failed: server replied: NOTAUTH"`: "dnsupdate: failed to insert: DNS update failed: server replied: NOTAUTH",
		`time=x level=ERROR msg=Error error="cut \"`:            `time=x level=ERROR msg=Error error="cut \"`,
		"key c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0+/== left": "key … left",
		"": "signal: killed",
	} {
		if got := said(line, errors.New("signal: killed")); got != want {
			t.Errorf("said %q\nfrom %q\nwant %q", got, line, want)
		}
	}
	// A long line is cut at 300 characters, not inside one.
	if got := said(strings.Repeat("é. ", 200), errors.New("exit status 1")); len([]rune(got)) != 300 || !utf8.ValidString(got) {
		t.Errorf("a long line is %d characters", len([]rune(got)))
	}
	for _, length := range []int{300, 301} {
		if got := said(strings.Repeat("é", length), errors.New("exit status 1")); len([]rune(got)) != 300 {
			t.Errorf("a line of %d characters is shown as %d, want 300", length, len([]rune(got)))
		}
	}
	if !retryAfter("no limit here").IsZero() {
		t.Error("a retry time without one in the output")
	}
}

// Without the DNS-PERSIST-01 record, lego prints it and fails at its
// prompt, which has no input.
func TestRunReportsTheRecordToPublish(t *testing.T) {
	t.Parallel()
	tl, _, output, _ := setup(t)
	*output = "time=... level=INFO msg=\"dnspersist01: trying to solve the challenge.\"\n" +
		"lego: Please create a TXT record with the following value:\n" +
		"_validation-persist.kiosk.example.net. IN TXT \"letsencrypt.org; accounturi=https://ca.example.net/acct/42\"\r\n" +
		"lego: Press 'Enter' once the record is available.\n" +
		"error: dnspersist01-manual: read stdin: EOF\n"
	j := job(t, ModeTest)
	j.Method, j.Credentials = system.MethodPersist, ""
	r := j.run(context.Background(), tl)
	if want := `_validation-persist.kiosk.example.net TXT "letsencrypt.org; accounturi=https://ca.example.net/acct/42"`; r.Record != want {
		t.Errorf("record %q, want %q", r.Record, want)
	}
	if !strings.HasPrefix(r.Problem, "Publish the DNS record shown below, then test again.") || r.Steps[len(r.Steps)-1].Name != "Test order" {
		t.Errorf("problem %q", r.Problem)
	}
	for _, out := range []string{"", "_validation-persist.kiosk.example.net. IN TXT \x01bad\n", "other.example.net IN TXT \"x\"\n"} {
		if got := persistRecord(out); got != "" {
			t.Errorf("a record from %q: %q", out, got)
		}
	}
}

func TestNamesAndFolders(t *testing.T) {
	t.Parallel()
	if CertName("kiosk.example.net", "") != "kiosk.example.net" || CertName("kiosk.example.net", system.KeyRSA) != "kiosk.example.net-rsa" {
		t.Error("certificate names")
	}
	if Folder("/h", ModeTest) == Folder("/h", ModeOrder) || Folder("/h", ModeOrder) != "/h/production" {
		t.Error("folders")
	}
}

// A lock held by a run is seen, and a lock left by a run that ended is not.
func TestRunningSeesTheLock(t *testing.T) {
	t.Parallel()
	home, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	if Running(home) {
		t.Error("running without a lock file")
	}
	lock, err := home.OpenFile(LockFile, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if Running(home) {
		t.Error("running with a lock nobody holds")
	}
	if err := lockFile(lock); err != nil {
		t.Fatal(err)
	}
	if !Running(home) {
		t.Error("not running while the lock is held")
	}
	lock.Close()
	if Running(home) {
		t.Error("running after the lock was released")
	}
}

// The directory is read with the configured authorities only, without
// following a redirect.
func TestFetchReadsTheDirectory(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dir":
			w.Header().Set("Date", "Sat, 19 Dec 2026 09:00:00 GMT")
			_, _ = w.Write([]byte(`{"newNonce":"x","meta":{"termsOfService":"` + terms + `"}}`))
		case "/moved":
			http.Redirect(w, r, "/dir", http.StatusFound)
		default:
			_, _ = w.Write([]byte("not json"))
		}
	}))
	defer server.Close()
	trust := filepath.Join(t.TempDir(), "trust.pem")
	if err := os.WriteFile(trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	got, date, err := fetch(context.Background(), server.URL+"/dir", trust)
	if err != nil || got != terms || !date.Equal(now) {
		t.Errorf("fetch: %q %v %v", got, date, err)
	}
	for path, want := range map[string]string{"/moved": "answered 302", "/other": "not valid"} {
		if _, _, err := fetch(context.Background(), server.URL+path, trust); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
	// Without the authority, the system's do not trust the test server.
	if _, _, err := fetch(context.Background(), server.URL+"/dir", ""); err == nil {
		t.Error("an untrusted directory was read")
	}
	if _, _, err := fetch(context.Background(), server.URL+"/dir", filepath.Join(t.TempDir(), "none.pem")); err == nil {
		t.Error("a missing trust file was accepted")
	}
}
