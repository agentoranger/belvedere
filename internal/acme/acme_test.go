package acme

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/dnsq"
	"github.com/agentoranger/belvedere/internal/system"
)

// fakeDNS answers the checks' questions from fixed records.
type fakeDNS struct {
	cname, cnameErr string
	txt             [][]string
	caa             []dnsq.CAARecord
	authority       error
}

func (f fakeDNS) CNAME(context.Context, []string, string) (string, error) {
	if f.cnameErr != "" {
		return "", errors.New(f.cnameErr)
	}
	return f.cname, nil
}

func (f fakeDNS) TXT(context.Context, []string, string) ([][]string, error) { return f.txt, nil }

func (f fakeDNS) CAA(context.Context, []string, string) ([]dnsq.CAARecord, string, error) {
	return f.caa, "example.net", nil
}

func (f fakeDNS) Authority(context.Context, string, string) error { return f.authority }

var now = time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)

const terms = "https://ca.example.net/terms.pdf"

func job(mode string) Job {
	return Job{Mode: mode, Serial: 7, Name: "kiosk.example.net", Terms: terms, Directory: "https://ca.example.net/dir",
		Nameserver: "192.0.2.53:53", Zone: "acme.example.net", TSIG: "/etc/visitor/acme/tsig.key", Resolvers: []string{"192.0.2.53:53"},
		Issuer: system.Issuer}
}

// setup returns tools for a configuration in which every check passes and
// lego issues a certificate, which each test then breaks in one place.
func setup(t *testing.T) (tools, *fakeDNS, *string) {
	home := t.TempDir()
	dns := &fakeDNS{cname: "kiosk.example.net.acme.example.net", caa: []dnsq.CAARecord{{Tag: "issue", Value: "letsencrypt.org"}}}
	said := ""
	return tools{home: home, lookup: dns,
		fetch: func(context.Context, string, string) (string, time.Time, error) {
			return terms, now.Add(30 * time.Second), nil
		},
		lego: func(_ context.Context, j Job) (string, error) {
			if said != "" {
				return said, errors.New("exit status 1")
			}
			folder := filepath.Join(Folder(home, j.Mode), "certificates")
			if err := os.MkdirAll(folder, 0o700); err != nil {
				return "", err
			}
			return "", os.WriteFile(filepath.Join(folder, CertName(j.Name, j.Key)+".crt"), []byte(j.Mode+" "+now.String()), 0o600)
		},
		now: func() time.Time { return now }}, dns, &said
}

// Every check passes in order, lego runs once, and the result says it
// issued, without anything but names in it.
func TestRunPassesEveryCheckAndOrders(t *testing.T) {
	t.Parallel()
	tl, _, _ := setup(t)
	r := job(ModeTest).run(context.Background(), tl)
	var names []string
	for _, step := range r.Steps {
		names = append(names, step.Name)
		if step.Problem != "" {
			t.Errorf("the step %s failed: %s", step.Name, step.Problem)
		}
	}
	if want := []string{"Hostname", "Delegation", "Challenge name", "CAA", "Name server", "Certificate authority", "Test order"}; !slices.Equal(names, want) {
		t.Errorf("steps %v, want %v", names, want)
	}
	if r.Problem != "" || !r.Issued || r.Terms != terms || r.Mode != ModeTest || r.Name != "kiosk.example.net" || r.Serial != 7 || !r.At.Equal(now) {
		t.Errorf("result %+v", r)
	}
	// An order with a certificate that did not change issued nothing.
	tl.lego = func(context.Context, Job) (string, error) { return "", nil }
	if r := job(ModeTest).run(context.Background(), tl); r.Problem != "" || r.Issued {
		t.Errorf("a run that renewed nothing reports %+v", r)
	}
}

// Each check stops the run at its own step with a problem that says what to
// do, and lego does not run.
func TestRunStopsAtTheFirstCheckThatFails(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, step, want string
		break_           func(*Job, *tools, *fakeDNS)
	}{
		{"internal name", "Hostname", "only private networks use", func(j *Job, _ *tools, _ *fakeDNS) { j.Name = "kiosk.corp" }},
		{"no CNAME", "Delegation", "Create the DNS record _acme-challenge.kiosk.example.net CNAME kiosk.example.net.acme.example.net",
			func(_ *Job, _ *tools, d *fakeDNS) { d.cname = "" }},
		{"CNAME elsewhere", "Delegation", "CNAME", func(_ *Job, _ *tools, d *fakeDNS) { d.cname = "kiosk.example.net.otheracme.example.net" }},
		{"unresolved", "Delegation", "could not be resolved: timeout", func(_ *Job, _ *tools, d *fakeDNS) { d.cnameErr = "timeout" }},
		{"foreign TXT", "Challenge name", "not written by this kiosk", func(_ *Job, _ *tools, d *fakeDNS) { d.txt = [][]string{{"other"}} }},
		{"CAA", "CAA", "do not allow letsencrypt.org", func(_ *Job, _ *tools, d *fakeDNS) {
			d.caa = []dnsq.CAARecord{{Tag: "issue", Value: "ca.example.org"}}
		}},
		{"server", "Name server", "does not answer for the zone acme.example.net", func(_ *Job, _ *tools, d *fakeDNS) {
			d.authority = errors.New("refused")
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
		tl, dns, _ := setup(t)
		ran := false
		tl.lego = func(context.Context, Job) (string, error) { ran = true; return "", nil }
		j := job(ModeOrder)
		c.break_(&j, &tl, dns)
		r := j.run(context.Background(), tl)
		last := r.Steps[len(r.Steps)-1]
		if last.Name != c.step || !strings.Contains(r.Problem, c.want) || last.Problem != r.Problem || ran {
			t.Errorf("%s: stopped at %s with %q (lego ran: %v), want %s with %q", c.name, last.Name, r.Problem, ran, c.step, c.want)
		}
	}
	// Without an issuer, as for a CA that CAA records do not name, the CAA
	// step passes without asking.
	tl, dns, _ := setup(t)
	dns.caa = []dnsq.CAARecord{{Tag: "issue", Value: "ca.example.org"}}
	j := job(ModeOrder)
	j.Issuer = ""
	if r := j.run(context.Background(), tl); r.Problem != "" {
		t.Errorf("a CA without an issuer name: %s", r.Problem)
	}
}

// When lego fails, its last line is the problem, without the long quoted
// values that can be tokens or challenge values, and a rate limit's end is
// kept.
func TestRunReportsWhatLegoSaid(t *testing.T) {
	t.Parallel()
	tl, _, output := setup(t)
	*output = "time=... level=INFO msg=\"obtaining\"\n" +
		`error: one or more domains had a problem: acme: error: 429 :: urn:ietf:params:acme:error:rateLimited :: too many certificates, retry after 2026-12-20 10:11:12 UTC: token "abcdefghijklmnopqrstuvwxyz0123456789"`
	r := job(ModeOrder).run(context.Background(), tl)
	if !strings.HasPrefix(r.Problem, "The ACME client failed: error: one or more domains") || strings.Contains(r.Problem, "abcdefghijklmnop") ||
		!strings.Contains(r.Problem, `token "…"`) {
		t.Errorf("problem %q", r.Problem)
	}
	if want := time.Date(2026, 12, 20, 10, 11, 12, 0, time.UTC); !r.RetryAfter.Equal(want) {
		t.Errorf("retry after %v, want %v", r.RetryAfter, want)
	}
	if r.Issued {
		t.Error("a failed run issued")
	}
	// Silence gives the program's own error, and a long line is cut.
	if got := said("", errors.New("signal: killed")); got != "signal: killed" {
		t.Errorf("said %q", got)
	}
	if got := said(strings.Repeat("x", 400), errors.New("exit status 1")); len(got) != 300 {
		t.Errorf("a long line is %d bytes", len(got))
	}
	if !retryAfter("no limit here").IsZero() {
		t.Error("a retry time without one in the output")
	}
}

// The certificate's name changes with the hostname and the key type, and the
// two environments never share a folder.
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

// The directory is read over TLS with the configured authorities only: its
// terms and the CA's clock, no redirect, and nothing that is not a
// directory.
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
