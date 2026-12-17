package admin

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
)

// rootAnswers writes the files that the root job would write: its status
// for the current request, and the certificate that the web server serves.
func (f *fixture) rootAnswers(problem string, served *certs.Bundle) {
	f.t.Helper()
	status := system.Status{Serial: f.system.Request().Serial, At: f.now, Problem: problem, Caddy: "v2.11.9", Zone: "America/New_York", Repository: "https://github.com/example/visitor-kiosk"}
	text, err := json.Marshal(status)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.answers, system.StatusFile), text, 0o644); err != nil {
		f.t.Fatal(err)
	}
	if served != nil {
		certificate, _, _ := served.PEM()
		if err := os.WriteFile(filepath.Join(f.answers, system.ServedFile), certificate, 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
}

// offered returns the certificate in the data directory that waits for the
// root job, and whether its private key is in the same file.
func (f *fixture) offered() (*x509.Certificate, bool) {
	f.t.Helper()
	text, err := os.ReadFile(filepath.Join(f.dir, system.Folder, system.Offered))
	if err != nil {
		return nil, false
	}
	list, err := certs.ReadChain(text)
	if err != nil || len(list) == 0 {
		f.t.Fatalf("what waits is no certificate: %v", err)
	}
	return list[0], bytes.Contains(text, []byte("PRIVATE KEY-----"))
}

// sendFiles posts files and a password to a certificate route.
func (f *fixture) sendFiles(session map[string]string, password string, files ...[]byte) *httptest.ResponseRecorder {
	f.t.Helper()
	var parts []part
	for _, file := range files {
		parts = append(parts, fileNamed("upload", file))
	}
	return f.sendForm(CertificatePath, session, append(parts, field("password", password))...)
}

func TestTheWebServerPage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()

	w := f.request("GET", "/admin/web", session, nil)
	body := w.Body.String()
	for _, want := range []string{
		`name="tls" value="1.3" checked`, `name="group" value="x25519mlkem768" checked`, `name="group" value="secp521r1">`,
		`name="compress" value="zstd" checked`, `<dt>Current</dt><dd><code>visitor.example.com</code></dd>`, "Status is not available yet",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	// A change is saved as a request for the root job. The notice says so.
	// The page then polls until the job responds, with or without
	// JavaScript, and shows no text of its own while it waits.
	const waits = `<p id="answer" data-live="2" hidden></p>`
	form := url.Values{"tls": {"1.2"}, "group": {"x25519", "x25519mlkem768"}, "suite": {"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"}, "http3": {"on"}, "compress": {"gzip"}}
	w = f.request("POST", "/admin/web", session, form)
	request := f.system.Request()
	if w.Code != http.StatusOK || !request.Web.TLS12 || !request.Web.HTTP3 || strings.Join(request.Web.Groups, " ") != "x25519mlkem768 x25519" ||
		len(request.Web.Suites) != 1 || strings.Join(request.Web.Compress, " ") != "gzip" || request.Serial != 1 {
		t.Errorf("saved: %d %+v", w.Code, request)
	}
	if !strings.Contains(w.Body.String(), "The web server restarts within one minute") || !strings.Contains(w.Body.String(), waits) ||
		!strings.Contains(w.Body.String(), `<noscript><meta http-equiv="refresh" content="2; url=/admin/web"></noscript>`) ||
		!strings.Contains(f.logs.String(), `"changed":"web server"`) {
		t.Errorf("the answer: %s", w.Body)
	}
	// The root job responded: the page stops waiting, and shows a refusal
	// in the job's own words.
	f.rootAnswers("", nil)
	if body := f.request("GET", "/admin/web", session, nil).Body.String(); strings.Contains(body, waits) || !strings.Contains(body, "Caddy v2.11.9") {
		t.Error("the page after root answered")
	}
	f.rootAnswers("The web server does not take that, and was left as it was.", nil)
	if body := f.request("GET", "/admin/web", session, nil).Body.String(); !strings.Contains(body, "does not take that") {
		t.Error("root's refusal is not on the page")
	}

	// An invalid value is rejected and changes nothing.
	for want, edit := range map[string]url.Values{
		"Unknown key exchange group":                   {"tls": {"1.3"}, "group": {"x25519", "ffdhe2048"}},
		"At least one key exchange":                    {"tls": {"1.3"}},
		"At least one TLS 1.2 cipher suite":            {"tls": {"1.2"}, "group": {"x25519"}},
		"Invalid hostname or IPv4 address":             {"tls": {"1.3"}, "group": {"x25519"}, "names": {"visitor.example.com {\nabort"}},
		"At least one hostname or address is required": {"tls": {"1.3"}, "group": {"x25519"}, "restrict": {"on"}},
	} {
		if w := f.request("POST", "/admin/web", session, edit); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) || f.system.Request().Serial != 1 {
			t.Errorf("%s: %d", want, w.Code)
		}
	}

	// Host name restriction: an Administrator cannot lock out the browser
	// that saves the setting.
	names := url.Values{"tls": {"1.3"}, "group": {"x25519"}, "names": {"other.example.com, 192.0.2.5"}, "restrict": {"on"}}
	w = f.request("POST", "/admin/web", session, names)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "This page was opened as visitor.example.com, which is not a listed hostname") || f.system.Request().Web.Restrict {
		t.Errorf("names without this one: %d", w.Code)
	}
	// Without the restriction, the names are saved but not enforced.
	names.Del("restrict")
	if w := f.request("POST", "/admin/web", session, names); w.Code != http.StatusOK || f.system.Request().Web.Restrict || len(f.system.Request().Web.Names) != 2 {
		t.Errorf("names kept for later: %d", w.Code)
	}
	names.Set("restrict", "on")
	names.Set("names", "Visitor.Example.com\nother.example.com")
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.rootAnswers("", bundle)
	w = f.request("POST", "/admin/web", session, names)
	if got := f.system.Request().Web; w.Code != http.StatusOK || !got.Restrict || strings.Join(got.Names, " ") != "visitor.example.com other.example.com" {
		t.Errorf("the names: %d %+v", w.Code, got)
	}
	if !strings.Contains(w.Body.String(), "The certificate does not cover other.example.com") {
		t.Error("a name the certificate lacks was not pointed out")
	}

	// One button restores the recommended defaults.
	if w := f.request("POST", "/admin/web", session, url.Values{"defaults": {"1"}}); w.Code != http.StatusOK || f.system.Request().Web.Restrict || f.system.Request().Web.TLS12 {
		t.Errorf("back to the defaults: %d %+v", w.Code, f.system.Request().Web)
	}
}

func TestTheCertificatePage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()

	if body := f.request("GET", CertificatePath, session, nil).Body.String(); !strings.Contains(body, "is displayed here within one minute") || strings.Contains(body, "<dt>Subject</dt>") {
		t.Error("the page before root showed a certificate")
	}
	// The certificate being served, as copied by the root job.
	served, err := certs.SelfSigned([]string{"old.example.com"}, f.now.AddDate(0, 0, -700))
	if err != nil {
		t.Fatal(err)
	}
	f.rootAnswers("", served)
	body := f.request("GET", CertificatePath, session, nil).Body.String()
	for _, want := range []string{"<dd>old.example.com</dd>", "<dd>Self-signed</dd>", "<dd>ECDSA (P-256)</dd>", "<dd>ECDSA-SHA256</dd>", "does not cover <code>visitor.example.com</code>", "(30 days remaining)"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	// A certificate authority, and a certificate it issues for this host
	// name.
	rootKey, _, _ := certs.Request([]string{"ca.example.com"}, "", certs.KeyECDSA)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Root"}, NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	authority, _ := x509.ParseCertificate(der)
	issue := func(public any, name string) *x509.Certificate {
		t.Helper()
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
			NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.AddDate(1, 0, 0), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, authority, public, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		return cert
	}
	asPEM := func(certs ...*x509.Certificate) []byte {
		var out bytes.Buffer
		for _, cert := range certs {
			pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
		}
		return out.Bytes()
	}
	key, _, _ := certs.Request([]string{"visitor.example.com"}, "", certs.KeyECDSA)
	leaf := issue(key.Public(), "visitor.example.com")
	keyPEM, _ := certs.KeyPEM(key)

	// Upload as a password-protected PFX file.
	pfx, err := pkcs12.Modern.Encode(key, leaf, []*x509.Certificate{authority}, "s3cret pass")
	if err != nil {
		t.Fatal(err)
	}
	if w := f.sendFiles(session, "", pfx); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "password-protected") {
		t.Errorf("a PFX without its password: %d", w.Code)
	}
	if w := f.sendFiles(session, "wrong", pfx); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "Incorrect password for the PFX file.") {
		t.Errorf("a PFX with a wrong password: %d", w.Code)
	}
	if got, _ := f.offered(); got != nil {
		t.Fatal("a refused upload was handed over")
	}
	w := f.sendFiles(session, "s3cret pass", pfx)
	if got, withKey := f.offered(); w.Code != http.StatusOK || got == nil || !got.Equal(leaf) || !withKey || !strings.Contains(w.Body.String(), "Certificate imported.") {
		t.Fatalf("the PFX: %d %s", w.Code, w.Body)
	}
	// Neither the password nor the private key appears in the log or on the
	// page.
	if strings.Contains(f.logs.String(), "s3cret") || strings.Contains(w.Body.String(), "PRIVATE KEY") || !strings.Contains(f.logs.String(), `"changed":"certificate `) {
		t.Error("what the upload left in the log and on the page")
	}

	// PEM files from Windows (CRLF line endings), in any order, without the
	// chain: the upload is accepted, and the page names the missing
	// certificate.
	crlf := func(text []byte) []byte { return bytes.ReplaceAll(text, []byte("\n"), []byte("\r\n")) }
	w = f.sendFiles(session, "", crlf(keyPEM), append([]byte("Bag Attributes\r\n    friendlyName: visitor\r\n"), crlf(asPEM(leaf))...))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Example Root, was not included") {
		t.Errorf("PEM without its chain: %d %s", w.Code, w.Body)
	}

	// An upload that is not a matching certificate and key is rejected and
	// changes nothing.
	otherKey, _, _ := certs.Request([]string{"x.example.com"}, "", certs.KeyECDSA)
	otherPEM, _ := certs.KeyPEM(otherKey)
	os.Remove(filepath.Join(f.dir, system.Folder, system.Offered))
	for want, files := range map[string][][]byte{
		"The private key does not match":     {asPEM(leaf), otherPEM},
		"but no private key":                 {asPEM(leaf, authority)},
		"is not PEM":                         {[]byte("see attached")},
		"Select the certificate files":       nil,
		"too large to be a certificate file": {bytes.Repeat([]byte("A"), certs.MaxFile+1)},
	} {
		w := f.sendFiles(session, "", files...)
		if got, _ := f.offered(); w.Code < 400 || !strings.Contains(w.Body.String(), want) || got != nil {
			t.Errorf("%s: %d", want, w.Code)
		}
	}

	// A self-signed certificate, generated by the service.
	w = f.request("POST", "/admin/certificate/self", session, url.Values{"names": {"visitor.example.com\n192.0.2.5"}})
	if got, withKey := f.offered(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Self-signed certificate generated.`) || got == nil || !withKey || !certs.Covers(got, "192.0.2.5") {
		t.Errorf("self-signed: %d", w.Code)
	}
	if w := f.request("POST", "/admin/certificate/self", session, url.Values{"names": {"not a name!"}}); w.Code != http.StatusBadRequest {
		t.Errorf("self-signed for no name: %d", w.Code)
	}

	// A certificate signing request (CSR): the private key stays on the
	// server, the page shows the CSR and offers it as a download, and the
	// certificate the authority issues is paired with the key.
	os.Remove(filepath.Join(f.dir, system.Folder, system.Offered))
	if w := f.request("GET", "/admin/certificate/request.csr", session, nil); w.Code != http.StatusNotFound {
		t.Errorf("a download with no request: %d", w.Code)
	}
	w = f.request("POST", "/admin/certificate/request", session, url.Values{"names": {"visitor.example.com"}, "organization": {"Example Aerospace"}, "key": {"ecdsa"}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "-----BEGIN CERTIFICATE REQUEST-----") || strings.Contains(w.Body.String(), "PRIVATE KEY") {
		t.Fatalf("the request: %d", w.Code)
	}
	w = f.request("GET", "/admin/certificate/request.csr", session, nil)
	block, _ := pem.Decode(w.Body.Bytes())
	if block == nil || w.Header().Get("Content-Disposition") == "" {
		t.Fatalf("the download: %d %s", w.Code, w.Body)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil || csr.Subject.Organization[0] != "Example Aerospace" {
		t.Fatalf("the request itself: %v", err)
	}
	// A certificate for another key is rejected, and the CSR stays pending.
	if w := f.sendFiles(session, "", asPEM(leaf, authority)); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "matches the CSR") {
		t.Errorf("another certificate as the answer: %d", w.Code)
	}
	answer := issue(csr.PublicKey, "visitor.example.com")
	w = f.sendFiles(session, "", asPEM(authority, answer))
	got, withKey := f.offered()
	if w.Code != http.StatusOK || got == nil || !got.Equal(answer) || !withKey || !strings.Contains(w.Body.String(), "paired with the CSR&#39;s private key") {
		t.Fatalf("the answer: %d %s", w.Code, w.Body)
	}
	if _, _, waiting := f.system.Pending(); waiting {
		t.Error("the request still waits after its answer")
	}
	// A pending CSR can be removed.
	f.request("POST", "/admin/certificate/request", session, url.Values{"names": {"visitor.example.com"}, "key": {"rsa"}})
	if _, _, waiting := f.system.Pending(); !waiting {
		t.Fatal("no request")
	}
	if w := f.request("POST", "/admin/certificate/request/remove", session, url.Values{}); w.Code != http.StatusOK {
		t.Errorf("dropping the request: %d", w.Code)
	}
	if _, _, waiting := f.system.Pending(); waiting {
		t.Error("the request stayed")
	}
}

func TestTheUpdatesPage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	if err := os.WriteFile(filepath.Join(f.answers, system.UpdateFile), []byte("2026-12-10 02:11:40 -0500\nBuilt v1.2.3 in 35 seconds.\nv1.2.3 is running.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.rootAnswers("", nil)
	body := f.request("GET", "/admin/updates", session, nil).Body.String()
	for _, want := range []string{
		"<code>" + version + "</code>", `name="automatic" checked`, `<option value="2" selected>2:00 AM</option>`, `name="day" value="sun" checked`,
		// The test clock is noon on Thursday in New York, so the next run
		// is that night.
		"<dd>Fri, Dec 11, 2:00 AM EST</dd>", "<dt>Random delay</dt><dd>Up to 30 minutes</dd>", "<li>v1.2.3 is running.</li>", "Start time (America/New_York)",
		`<p class="note">Ended Dec 10, 2026, 2:11:40 AM EST.</p>`, "<ul>\n<li>Built v1.2.3 in 35 seconds.</li>",
		`<li><a href="https://github.com/example/visitor-kiosk/releases/tag/v1.2.3" rel="noreferrer">v1.2.3 changelog on GitHub</a></li>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	w := f.request("POST", "/admin/updates", session, url.Values{"automatic": {"on"}, "hour": {"23"}, "delay": {"120"}, "day": {"sat", "sun"}})
	if got := f.system.Request().Updates; w.Code != http.StatusOK || got.Hour != 23 || got.Delay != 120 || !strings.Contains(w.Body.String(), "<dt>Random delay</dt><dd>Up to 2 hours</dd>") || strings.Join(got.Days, " ") != "sat sun" ||
		!strings.Contains(w.Body.String(), "<dd>Sat, Dec 12, 11:00 PM EST</dd>") {
		t.Errorf("the schedule: %d %+v", w.Code, got)
	}
	for want, form := range map[string]url.Values{
		"At least one day is required": {"automatic": {"on"}, "hour": {"2"}, "delay": {"30"}},
		"Invalid start time":           {"automatic": {"on"}, "hour": {"noon"}, "delay": {"30"}, "day": {"mon"}},
		"Unknown day":                  {"automatic": {"on"}, "hour": {"2"}, "delay": {"30"}, "day": {"someday"}},
		"Unknown random delay":         {"automatic": {"on"}, "hour": {"2"}, "delay": {"45"}, "day": {"mon"}},
	} {
		if w := f.request("POST", "/admin/updates", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d", want, w.Code)
		}
	}
	// Automatic updates turned off, with a plain warning.
	w = f.request("POST", "/admin/updates", session, url.Values{"hour": {"2"}, "delay": {"0"}, "day": {"mon"}})
	if w.Code != http.StatusOK || f.system.Request().Updates.Automatic || !strings.Contains(w.Body.String(), "No updates are installed, including security updates") || !strings.Contains(w.Body.String(), "Not scheduled") {
		t.Errorf("turned off: %d", w.Code)
	}

	// A manual update: the page sends a request to the root job and then
	// follows the update run.
	before := f.system.Request()
	w = f.request("POST", "/admin/updates/run", session, url.Values{})
	after := f.system.Request()
	// Until the run ends, the page follows it with JavaScript. A browser
	// without JavaScript reloads the page from its own URL, which is not the
	// URL of the button's response. The page offers no second run. A second
	// request sent anyway changes nothing, and the response says so.
	const reload = `<noscript><meta http-equiv="refresh" content="2; url=/admin/updates"></noscript>`
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Update started.`) || !strings.Contains(w.Body.String(), reload) ||
		after.UpdateNow != before.Serial+1 || !strings.Contains(f.logs.String(), `"changed":"update now"`) {
		t.Errorf("update now: %d %+v", w.Code, after)
	}
	follows := func(what string, want ...string) {
		t.Helper()
		w := f.request("GET", "/admin/updates", session, nil)
		for _, mark := range []string{reload, `id="run" data-live="1"`, `id="output" data-tail data-live="1"`, `<button class="primary" disabled>`} {
			if !strings.Contains(w.Body.String(), mark) {
				t.Errorf("%s: the page does not follow the run: it lacks %s", what, mark)
			}
		}
		for _, text := range want {
			if !strings.Contains(w.Body.String(), text) {
				t.Errorf("%s: the page lacks %q", what, text)
			}
		}
	}
	follows("asked for", `<strong class="running" role="status">In progress</strong>`, `data-live="1">Update requested. Starting.</pre>`)
	if w = f.request("POST", "/admin/updates/check", session, url.Values{}); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `role="alert">An update or update check is already in progress.`) || f.system.Request().Serial != after.Serial {
		t.Errorf("a look while a run is asked for: %d", w.Code)
	}
	f.rootAnswers("", nil)
	output := func(text string, age time.Duration) {
		t.Helper()
		path := filepath.Join(f.answers, system.OutputFile)
		if err := errors.Join(os.WriteFile(path, []byte(text), 0o644), os.Chtimes(path, f.now.Add(-age), f.now.Add(-age))); err != nil {
			t.Fatal(err)
		}
	}
	output("12:00:01 Update started (manual)\n12:00:02 Fetching the <repository>\n", time.Second)
	follows("under way", "12:00:02 Fetching the &lt;repository&gt;</pre>")
	// The page stops following a run that ended, and a run that went silent
	// without an end. The run's output stays on the page.
	for what, write := range map[string]func(){
		"ended":   func() { output("12:00:02 Fetching the repository\n12:03:10 Update completed\n", time.Second) },
		"stopped": func() { output("12:00:02 Fetching the repository\n", system.Silence+time.Second) },
	} {
		write()
		w = f.request("GET", "/admin/updates", session, nil)
		if strings.Contains(w.Body.String(), reload) || strings.Contains(w.Body.String(), "data-live") || strings.Contains(w.Body.String(), "In progress") ||
			!strings.Contains(w.Body.String(), "Fetching the repository") || strings.Contains(w.Body.String(), " disabled>") {
			t.Errorf("a run that %s is still followed, or its output is gone", what)
		}
	}
	// An update check is requested the same way.
	before = f.system.Request()
	w = f.request("POST", "/admin/updates/check", session, url.Values{})
	if after := f.system.Request(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Update check started.`) || after.Check != before.Serial+1 || after.UpdateNow != before.UpdateNow ||
		!strings.Contains(f.logs.String(), `"changed":"check for updates"`) {
		t.Errorf("check for updates: %d %+v", w.Code, after)
	}

	// The page reports a failed run.
	if err := os.WriteFile(filepath.Join(f.answers, system.UpdateFile), []byte("Failed step: Fetching the repository.\nupdate_failed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if body := f.request("GET", "/admin/updates", session, nil).Body.String(); !strings.Contains(body, `<p class="problem">The last update failed.</p>`) || strings.Contains(body, "<li>update_failed</li>") {
		t.Error("a failed run on the page")
	}
}

func TestTheDatabasePage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", f.now)

	body := f.request("GET", "/admin/database", session, nil).Body.String()
	for _, want := range []string{"<dt>Journal</dt><dd>WAL</dd>", "<dt>Synchronous</dt><dd>FULL</dd>", "<dt>Secure delete</dt><dd>Enabled.", "<dt>Busy timeout</dt><dd>5000 ms</dd>", `value="FULL" checked`, "THREADSAFE"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(body, "Restart service") {
		t.Error("a restart is offered with nothing to take effect")
	}

	for _, action := range []string{store.Check, store.Checkpoint, store.Optimize, store.Compact} {
		if w := f.request("POST", "/admin/database/run", session, url.Values{"action": {action}}); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `role="status"></p>`) {
			t.Errorf("%s: %d %s", action, w.Code, w.Body)
		}
	}
	if w := f.request("POST", "/admin/database/run", session, url.Values{"action": {"drop"}}); w.Code != http.StatusBadRequest {
		t.Errorf("an upkeep that is none: %d", w.Code)
	}
	// The record is unchanged.
	if report, err := f.store.Verify(t.Context(), nil); err != nil || !report.OK() {
		t.Errorf("the record after the upkeep: %+v %v", report, err)
	}

	// Tuning is saved for the next start, and only valid values are
	// accepted.
	tuning := url.Values{"synchronous": {"NORMAL"}, "cache": {"32"}, "busy": {"10"}, "checkpoint": {"4000"}}
	w := f.request("POST", "/admin/database", session, tuning)
	open, next := f.store.Tuning()
	if w.Code != http.StatusOK || open != store.DefaultTuning() || next != (store.Tuning{Synchronous: "NORMAL", CacheMB: 32, BusySeconds: 10, CheckpointPages: 4000}) ||
		!strings.Contains(w.Body.String(), "Restart service") {
		t.Errorf("the tuning: %d %+v", w.Code, next)
	}
	for want, edit := range map[string][2]string{
		"must be FULL, EXTRA, or NORMAL": {"synchronous", "OFF"},
		"cache size":                     {"cache", "4096"},
		"between 1 and 60":               {"busy", "0"},
		"checkpoint size":                {"checkpoint", "1"},
	} {
		form := url.Values{"synchronous": {"FULL"}, "cache": {"2"}, "busy": {"5"}, "checkpoint": {"1000"}}
		form.Set(edit[0], edit[1])
		if w := f.request("POST", "/admin/database", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d", want, w.Code)
		}
	}
	if _, next := f.store.Tuning(); next.CacheMB != 32 {
		t.Errorf("a refused tuning was stored: %+v", next)
	}

	// The tuning takes effect at the restart.
	if w := f.request("POST", "/admin/database/restart", session, url.Values{}); w.Code != http.StatusAccepted || f.restarts != 1 {
		t.Errorf("the restart: %d, %d restarts", w.Code, f.restarts)
	}
	f.store.Close()
	again, err := store.Open(t.Context(), f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	facts, err := again.Database(t.Context())
	if err != nil || facts.Synchronous != "NORMAL" || facts.CacheKB != 32000 || facts.BusyTimeout != 10000 || facts.CheckpointPages != 4000 ||
		!facts.SecureDelete || !facts.ForeignKeys || facts.Journal != "WAL" {
		t.Errorf("opened again: %+v %v", facts, err)
	}
}

func TestAnUploadOfMoreFilesThanACertificateComesIn(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	files := make([][]byte, maxCertificateFiles+1)
	for i := range files {
		files[i] = []byte("not a certificate")
	}
	w := f.sendFiles(session, "", files...)
	if w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "at most 8 files") {
		t.Errorf("nine files: %d", w.Code)
	}
}

// A request file written by a newer release blocks a certificate as it
// blocks a save: the page shows the reason, and no certificate is offered.
func TestANewerRequestRefusesACertificate(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	if err := os.WriteFile(filepath.Join(f.dir, system.Folder, system.RequestFile), []byte(`{"version":99,"serial":9}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := f.request("POST", "/admin/certificate/self", session, url.Values{"names": {"visitor.example.com"}})
	if got, _ := f.offered(); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">These settings were saved by a newer release`) || got != nil {
		t.Errorf("a certificate beside a newer request: %d %s", w.Code, w.Body)
	}
}
