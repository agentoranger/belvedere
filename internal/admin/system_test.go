package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"html/template"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// rootAnswers writes what the root job would: its status for the current
// request, and the certificate the web server serves.
func (f *fixture) rootAnswers(problem string, served *certs.Bundle) {
	f.t.Helper()
	status := system.Status{Serial: f.system.Request().Serial, At: f.now, Problem: problem, Zone: "America/New_York", Repository: "https://github.com/example/visitor-kiosk",
		Scheduled: f.now.Format(time.DateOnly), Web: system.WebState{Capabilities: system.Capabilities{Caddy: "v2.11.9"}}}
	text, err := json.Marshal(status)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.answers, system.StatusFile), text, 0o644); err != nil {
		f.t.Fatal(err)
	}
	if served != nil {
		f.rootServes(served)
	}
}

// rootServes writes the certificate as the one the web server serves.
func (f *fixture) rootServes(served *certs.Bundle) {
	f.t.Helper()
	certificate, _, _ := served.PEM()
	if err := os.WriteFile(filepath.Join(f.answers, system.ServedFile), certificate, 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// rootStatus writes the given status as the answer to the current request.
// A test reports a time zone with it, since rootAnswers always reports the
// first site's zone and a schedule shown in the wrong zone would pass.
func (f *fixture) rootStatus(status system.Status) {
	f.t.Helper()
	status.Serial, status.At = f.system.Request().Serial, f.now
	// As after this morning's scheduled start, unless the test names another.
	if status.Scheduled == "" {
		status.Scheduled = f.now.Format(time.DateOnly)
	}
	text, err := json.Marshal(status)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.answers, system.StatusFile), text, 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// rootLists writes the list of the ACME client's DNS providers as the root
// job does, once it has installed the client.
func (f *fixture) rootLists(providers ...system.Provider) {
	f.t.Helper()
	text, err := json.Marshal(providers)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.answers, system.ProvidersFile), text, 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// The DNS providers of the tests, as the ACME client lists them: one with
// two credentials, whose additional variables stay folded; RFC 2136, whose
// one credential is not all it needs; and one that names itself and its
// variables nowhere.
var (
	cloudflareLists = system.Provider{Code: "cloudflare", Name: "Cloudflare", Variables: []system.Variable{
		{Name: "CLOUDFLARE_EMAIL", About: "Account email"}, {Name: "CLOUDFLARE_DNS_API_TOKEN", About: "API token"},
		{Name: "CLOUDFLARE_TTL", About: "The TTL of the TXT record", Optional: true}}}
	updateLists = system.Provider{Code: "dnsupdate", Name: "DNS Update (RFC2136)", Variables: []system.Variable{
		{Name: "DNSUPDATE_NAMESERVER", About: `Network address in the form "host" or "host:port"`},
		{Name: "DNSUPDATE_TSIG_SECRET", About: "Secret key payload.", Optional: true}, {Name: "DNSUPDATE_TTL", Optional: true}}}
	bareLists = system.Provider{Code: "bare"}
)

// offered returns the certificate waiting for the root job, and whether its
// private key is in the same file.
func (f *fixture) offered() (*x509.Certificate, bool) {
	f.t.Helper()
	text, err := os.ReadFile(filepath.Join(f.dir, system.Folder, system.Offered))
	if err != nil {
		return nil, false
	}
	list, err := certs.ReadChain(text)
	if err != nil || len(list) == 0 {
		f.t.Fatalf("the file offered to the root job is not a certificate chain: %v", err)
	}
	return list[0], bytes.Contains(text, []byte("PRIVATE KEY-----"))
}

// importTo posts files and a password to a route that imports a certificate,
// and sendFiles to the web server's.
func (f *fixture) importTo(path string, session map[string]string, password string, files ...[]byte) *httptest.ResponseRecorder {
	f.t.Helper()
	var parts []part
	for _, file := range files {
		parts = append(parts, fileNamed("upload", file))
	}
	return f.sendForm(path, session, append(parts, field("password", password))...)
}

func (f *fixture) sendFiles(session map[string]string, password string, files ...[]byte) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.importTo(certificatePath, session, password, files...)
}

// newAuthority makes a certificate authority, and returns its certificate
// and a function that issues a certificate for a name and a key: a server's,
// if no other usage is given.
func newAuthority(t testing.TB, now time.Time) (*x509.Certificate, func(public any, name string, from, until time.Time, usage ...x509.ExtKeyUsage) *x509.Certificate) {
	t.Helper()
	rootKey, _, _ := certs.Request([]string{"ca.example.com"}, "", "")
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	authority, _ := x509.ParseCertificate(der)
	return authority, func(public any, name string, from, until time.Time, usage ...x509.ExtKeyUsage) *x509.Certificate {
		t.Helper()
		if usage == nil {
			usage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
			NotBefore: from, NotAfter: until, ExtKeyUsage: usage,
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, authority, public, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		return cert
	}
}

// chainPEM is the certificates as one PEM file, in the order given.
func chainPEM(certs ...*x509.Certificate) []byte {
	var out bytes.Buffer
	for _, cert := range certs {
		pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return out.Bytes()
}

// A page that shows what an alert is about shows the alert as that stands,
// not as the last check of the minute left it: the banner goes with the
// answer that says that all is in order, and is there with a failure.
func TestPagesSettleTheirAlerts(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	settles := func(when, method, path string, raised bool, codes ...string) {
		t.Helper()
		for _, code := range codes {
			f.alerts.Set(code, !raised)
		}
		body := f.request(method, path, session, nil).Body.String()
		for _, code := range codes {
			if shown := strings.Contains(body, template.HTMLEscapeString(f.admin.AlertSays(code))); f.alerts.Raised(code) != raised || shown != raised {
				t.Errorf("%s, %s %s leaves the alert %s raised: %v, and shows it: %v; want %v for both", when, method, path, code, f.alerts.Raised(code), shown, raised)
			}
		}
	}
	server := []string{web.ACMEFailed, web.CertificateExpiring, web.TLSFailed}
	for _, path := range []string{"/admin/web", certificatePath, "/admin/updates"} {
		f.rootStatus(system.Status{})
		settles("with a web server in order", "GET", path, false, server...)
		f.rootStatus(system.Status{ACME: system.ACMEState{Uninstalled: "The certificate does not match the key."},
			Web: system.WebState{Expiring: true, Verified: &system.Verification{Problem: "Port 80 accepts connections, but it is disabled."}}})
		settles("with a web server that is not in order", "GET", path, true, server...)
	}
	outcome := filepath.Join(f.answers, system.UpdateFile)
	for _, test := range []struct {
		when, text string
		failed     bool
	}{
		{"after an update that worked", "v1.2.3 is running.\n", false},
		{"after one that failed", web.UpdateFailed + "\n", true},
	} {
		if err := os.WriteFile(outcome, []byte(test.text), 0o644); err != nil {
			t.Fatal(err)
		}
		settles(test.when, "GET", "/admin/updates", test.failed, web.UpdateFailed)
	}
	// An outcome that cannot be read counts as a failure.
	if err := errors.Join(os.Remove(outcome), os.Mkdir(outcome, 0o755)); err != nil {
		t.Fatal(err)
	}
	settles("with an outcome that cannot be read", "GET", "/admin/updates", true, web.UpdateFailed)
	settles("with a certificate that is valid for years", "POST", "/admin/m365/check", false, web.M365CertificateExpiring)

	settles("before the first backup", "GET", "/admin/backup", false, web.BackupFailed)
	f.save(session, sshForm)
	for _, test := range []struct {
		when  string
		fails error
	}{
		{"after a scheduled backup that failed", errors.New("exit status 255")},
		{"after one that worked", nil},
	} {
		f.copyFails = test.fails
		if err := f.backups.Run(t.Context(), f.now); (err != nil) != (test.fails != nil) {
			t.Fatalf("a backup whose copy ends with the error %v: error %v", test.fails, err)
		}
		settles(test.when, "GET", "/admin/backup", test.fails != nil, web.BackupFailed)
	}

	// Nothing listens on port 1. Stopped before it starts, the sender makes
	// one attempt, for the last lines.
	if err := f.audit.Save(t.Context(), audit.Settings{Syslog: audit.Syslog{Way: audit.TCP, Host: "127.0.0.1", Port: 1}}); err != nil {
		t.Fatal(err)
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	f.audit.Forward(stopped)
	settles("with a syslog server that was unreachable a moment ago", "GET", "/admin/auditing", false, web.SyslogFailed)
	f.now = f.now.Add(audit.Patience)
	settles("with a syslog server that has been unreachable for five minutes", "GET", "/admin/auditing", true, web.SyslogFailed)
	settles("with forwarding turned off by this save", "POST", "/admin/auditing", false, web.SyslogFailed)
}

// A browser sends a checkbox only when ticked, so a box is on whatever its
// value, on the root job's pages as elsewhere.
func TestATickedBoxIsOnWhateverItsValue(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	w := f.request("POST", "/admin/updates", session, url.Values{"automatic": {"1"}, "hour": {"23"}, "delay": {"0"}, "day": {"sat"}})
	if got := f.system.Request().Updates; w.Code != http.StatusOK || !got.Automatic {
		t.Errorf("saving a schedule whose box has the value 1: status %d, schedule %+v, want 200 and automatic updates on", w.Code, got)
	}
	w = f.request("POST", "/admin/web", session, url.Values{"tls": {"1.3"}, "group": {"x25519"}, "http3": {"1"}, "restrict": {"1"}, "names": {"visitor.example.com"}})
	if got := f.system.Request().Web; w.Code != http.StatusOK || !got.HTTP3 || !got.Restrict {
		t.Errorf("saving web server settings whose boxes have the value 1: status %d, settings %+v, want 200, HTTP/3 on and the hostnames restricted", w.Code, got)
	}
}
