package admin

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io/fs"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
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

func TestWebServerPage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()

	w := f.request("GET", "/admin/web", session, nil)
	body := w.Body.String()
	for _, want := range []string{
		`name="tls" value="1.3" checked`, `name="group" value="x25519mlkem768" checked`, `name="group" value="secp521r1" data-off=`,
		`name="compress" value="zstd" checked`, `<dt>Current</dt><dd><code>visitor.example.com</code></dd>`, "Status is not available yet",
		// A timeout reads in seconds below a minute and in minutes from there.
		`<option value="0" selected>Caddy default (1 minute)</option><option value="10">10 seconds</option><option value="30">30 seconds</option><option value="60">1 minute</option>`,
		`<option value="30">30 seconds</option><option value="120">2 minutes</option><option value="300">5 minutes</option>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	// A change is saved as a request for the root job, and the notice says
	// so. The page polls, with or without JavaScript, until the job answers,
	// showing no text of its own meanwhile.
	const waits = `id="answer" data-live="2">`
	form := url.Values{"tls": {"1.2"}, "group": {"x25519", "x25519mlkem768"}, "suite": {"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"}, "http3": {"on"}, "compress": {"gzip"}}
	w = f.request("POST", "/admin/web", session, form)
	request := f.system.Request()
	if w.Code != http.StatusOK || !request.Web.TLS12 || !request.Web.HTTP3 || strings.Join(request.Web.Groups, " ") != "x25519mlkem768 x25519" ||
		len(request.Web.Suites) != 1 || strings.Join(request.Web.Compress, " ") != "gzip" || request.Serial != 1 {
		t.Errorf("saving the web server settings: status %d, request for the root job %+v, want 200, TLS 1.2 and HTTP/3 on, the groups x25519mlkem768 x25519, 1 cipher suite, gzip and serial 1", w.Code, request)
	}
	if !strings.Contains(w.Body.String(), "If they changed, the web server restarts within one minute") || !strings.Contains(w.Body.String(), waits) ||
		!strings.Contains(w.Body.String(), `<noscript><meta http-equiv="refresh" content="2; url=/admin/web"></noscript>`) ||
		!strings.Contains(f.logs.String(), `"changed":"web server"`) {
		t.Errorf("after saving, the response lacks \"If they changed, the web server restarts within one minute\", the polling element or the noscript refresh, or the log lacks the change: %s", w.Body)
	}
	// The job answered: the page stops waiting and shows its refusal.
	f.rootAnswers("", nil)
	if body := f.request("GET", "/admin/web", session, nil).Body.String(); strings.Contains(body, waits) || !strings.Contains(body, "Caddy v2.11.9") {
		t.Error("after the root job responded, the page still polls, or lacks \"Caddy v2.11.9\"")
	}
	f.rootAnswers("The web server does not take that, and was left as it was.", nil)
	if body := f.request("GET", "/admin/web", session, nil).Body.String(); !strings.Contains(body, "does not take that") {
		t.Error("the page does not show the problem that the root job reported")
	}

	// An invalid value is rejected and changes nothing.
	for want, edit := range map[string]url.Values{
		"Unknown key exchange group":                   {"tls": {"1.3"}, "group": {"x25519", "ffdhe2048"}},
		"At least one key exchange":                    {"tls": {"1.3"}},
		"At least one TLS 1.2 cipher suite":            {"tls": {"1.2"}, "group": {"x25519"}},
		"invalid hostname or IP address":               {"tls": {"1.3"}, "group": {"x25519"}, "names": {"visitor.example.com {\nabort"}},
		"At least one hostname or address is required": {"tls": {"1.3"}, "group": {"x25519"}, "restrict": {"on"}},
	} {
		if w := f.request("POST", "/admin/web", session, edit); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) || f.system.Request().Serial != 1 {
			t.Errorf("expected the error %s: status %d, want 400 and no new request for the root job", want, w.Code)
		}
	}

	// The host name restriction cannot lock out the browser saving it.
	names := url.Values{"tls": {"1.3"}, "group": {"x25519"}, "names": {"other.example.com, 192.0.2.5"}, "restrict": {"on"}}
	w = f.request("POST", "/admin/web", session, names)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "this page was opened as visitor.example.com, which is not a listed hostname") || f.system.Request().Web.Restrict {
		t.Errorf("restricting to hostnames that exclude the one in use: status %d, want 400 and the restriction not saved", w.Code)
	}
	// Without the restriction, the names are saved but not enforced.
	names.Del("restrict")
	if w := f.request("POST", "/admin/web", session, names); w.Code != http.StatusOK || f.system.Request().Web.Restrict || len(f.system.Request().Web.Names) != 2 {
		t.Errorf("saving hostnames without the restriction: status %d, want 200 with 2 names saved and the restriction off", w.Code)
	}
	names.Set("restrict", "on")
	names.Set("names", "Visitor.Example.com\nother.example.com")
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.rootAnswers("", bundle)
	w = f.request("POST", "/admin/web", session, names)
	if got := f.system.Request().Web; w.Code != http.StatusOK || !got.Restrict || strings.Join(got.Names, " ") != "visitor.example.com other.example.com" {
		t.Errorf("saving the hostname restriction: status %d, web settings %+v, want 200, the restriction on and the names visitor.example.com other.example.com", w.Code, got)
	}
	if !strings.Contains(w.Body.String(), "The certificate does not cover other.example.com") {
		t.Error("the page lacks \"The certificate does not cover other.example.com\"")
	}
	// The note names only hostnames the certificate does not cover, and only
	// while the list is enforced.
	names.Set("names", "visitor.example.com")
	if w := f.request("POST", "/admin/web", session, names); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "does not cover") {
		t.Errorf("restricting to a hostname that the certificate covers: status %d, want 200 and no note about a hostname that the certificate does not cover; body %s", w.Code, w.Body)
	}
	// Comma, semicolon, space, line break or tab separates names.
	names.Del("restrict")
	names.Set("names", "visitor.example.com,a.example.com;b.example.com c.example.com\nd.example.com\re.example.com\tf.example.com")
	w = f.request("POST", "/admin/web", session, names)
	if got, want := strings.Join(f.system.Request().Web.Names, " "), "visitor.example.com a.example.com b.example.com c.example.com d.example.com e.example.com f.example.com"; w.Code != http.StatusOK || got != want {
		t.Errorf("saving seven hostnames, each separated differently: status %d, saved names %q, want 200 and %q", w.Code, got, want)
	}
	if strings.Contains(w.Body.String(), "does not cover") {
		t.Error("the page notes a hostname that the certificate does not cover although the list is not enforced")
	}
	// Certificate forms start with the saved names, the one in use once.
	if body := f.request("GET", certificatePath, session, nil).Body.String(); !strings.Contains(body, ">visitor.example.com\na.example.com\n") || !strings.Contains(body, "\nf.example.com</textarea>") {
		t.Errorf("the certificate page does not offer the saved hostnames, from visitor.example.com to f.example.com, as the names of a new certificate: %s", body)
	}

	// One button restores the recommended defaults.
	if w := f.request("POST", "/admin/web", session, url.Values{"defaults": {"1"}}); w.Code != http.StatusOK || f.system.Request().Web.Restrict || f.system.Request().Web.TLS12 {
		t.Errorf("restoring the defaults: status %d, web settings %+v, want 200 with the restriction and TLS 1.2 off", w.Code, f.system.Request().Web)
	}
}

// newAuthority makes a certificate authority, and returns its certificate
// and a function that issues a certificate for a name and a key: a server's,
// if no other usage is given.
func newAuthority(t *testing.T, now time.Time) (*x509.Certificate, func(public any, name string, from, until time.Time, usage ...x509.ExtKeyUsage) *x509.Certificate) {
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

func TestCertificatePage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()

	if body := f.request("GET", certificatePath, session, nil).Body.String(); !strings.Contains(body, "is displayed here within one minute") || strings.Contains(body, "<dt>Subject</dt>") {
		t.Error("before the root job reported a certificate, the page shows one, or lacks \"is displayed here within one minute\"")
	}
	// With none saved, both start with the page's own hostname.
	if body := f.request("GET", certificatePath, session, nil).Body.String(); strings.Count(body, `autocomplete="off">visitor.example.com</textarea>`) != 2 {
		t.Errorf("the forms for a CSR and for a self-signed certificate do not both start with the hostname visitor.example.com: %s", body)
	} else if limit := counted(int(system.ConfirmWithin/time.Minute), "minute"); strings.Count(body, "Reopen this page and select Confirm within "+limit+" if prompted.</p>") != 2 {
		t.Errorf("an import and a self-signed certificate do not both say that they may have to be confirmed within %s: %s", limit, body)
	}
	// The certificate being served, as copied by the root job.
	served, err := certs.SelfSigned([]string{"old.example.com"}, "", f.now.AddDate(0, 0, -700))
	if err != nil {
		t.Fatal(err)
	}
	f.rootAnswers("", served)
	body := f.request("GET", certificatePath, session, nil).Body.String()
	for _, want := range []string{"<dd>old.example.com</dd>", "<dd>Self-signed</dd>", "<dd>ECDSA (NIST P-256)</dd>", "<dd>ECDSA-SHA256</dd>", "Does not cover <code>visitor.example.com</code>", "days remaining</span>", `<code class="print" id="fingerprint">`,
		`<dt>Renew by</dt>`, `name="source" value="import" checked`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	// A CA and a certificate it issues for this host name.
	authority, sign := newAuthority(t, f.now)
	issue := func(public any, name string) *x509.Certificate {
		t.Helper()
		return sign(public, name, f.now.Add(-time.Hour), f.now.AddDate(1, 0, 0))
	}
	key, _, _ := certs.Request([]string{"visitor.example.com"}, "", "")
	leaf := issue(key.Public(), "visitor.example.com")
	keyPEM, _ := certs.KeyPEM(key)

	// Upload as a password-protected PFX file.
	pfx, err := pkcs12.Modern.Encode(key, leaf, []*x509.Certificate{authority}, "s3cret pass")
	if err != nil {
		t.Fatal(err)
	}
	if w := f.sendFiles(session, "", pfx); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "password-protected") {
		t.Errorf("uploading a PFX file without its password: status %d, want 422 with \"password-protected\"", w.Code)
	}
	if w := f.sendFiles(session, "wrong", pfx); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "Incorrect password for the PFX file.") {
		t.Errorf("uploading a PFX file with a wrong password: status %d, want 422 with \"Incorrect password for the PFX file.\"", w.Code)
	}
	if got, _ := f.offered(); got != nil {
		t.Fatal("a rejected upload was offered to the root job")
	}
	w := f.sendFiles(session, "s3cret pass", pfx)
	if got, withKey := f.offered(); w.Code != http.StatusOK || got == nil || !got.Equal(leaf) || !withKey || !strings.Contains(w.Body.String(), "Successfully imported the certificate.") {
		t.Fatalf("uploading a PFX file with its password: status %d, want 200 with \"Successfully imported the certificate.\" and the certificate with its key offered to the root job; body %s", w.Code, w.Body)
	}
	// Neither password nor private key reaches the log or the page.
	if strings.Contains(f.logs.String(), "s3cret") {
		t.Errorf("the log contains the PFX password: %s", f.logs)
	}
	if strings.Contains(w.Body.String(), "PRIVATE KEY") {
		t.Errorf("the page after the upload contains the private key: %s", w.Body)
	}
	if !strings.Contains(f.logs.String(), `"changed":"certificate `) {
		t.Errorf("the log lacks the certificate change (\"changed\":\"certificate ...\"): %s", f.logs)
	}

	// CRLF PEM files in any order, without the chain, are accepted, and the
	// page names the missing certificate.
	crlf := func(text []byte) []byte { return bytes.ReplaceAll(text, []byte("\n"), []byte("\r\n")) }
	w = f.sendFiles(session, "", crlf(keyPEM), append([]byte("Bag Attributes\r\n    friendlyName: visitor\r\n"), crlf(chainPEM(leaf))...))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Example Root, was not included") {
		t.Errorf("uploading PEM files without the chain: status %d, want 200 with \"Example Root, was not included\"; body %s", w.Code, w.Body)
	}

	// A mismatched certificate and key are rejected and change nothing.
	otherKey, _, _ := certs.Request([]string{"x.example.com"}, "", "")
	otherPEM, _ := certs.KeyPEM(otherKey)
	os.Remove(filepath.Join(f.dir, system.Folder, system.Offered))
	for want, files := range map[string][][]byte{
		"The private key does not match":     {chainPEM(leaf), otherPEM},
		"but no private key":                 {chainPEM(leaf, authority)},
		"is not PEM":                         {[]byte("see attached")},
		"Select the certificate files":       nil,
		"too large to be a certificate file": {bytes.Repeat([]byte("A"), certs.MaxFile+1)},
	} {
		w := f.sendFiles(session, "", files...)
		if got, _ := f.offered(); w.Code < 400 || !strings.Contains(w.Body.String(), want) || got != nil {
			t.Errorf("expected the error %s: status %d, want 400 or higher and no certificate offered to the root job", want, w.Code)
		}
	}
	// A form that is not an upload is answered with the reason.
	if w := f.request("POST", certificatePath, session, url.Values{"password": {"s3cret pass"}}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">Failed to read the upload: the request is not a file upload. Try again.`) {
		t.Errorf("POST %s with a form that is not an upload: status %d, body %s, want 400 with \"Failed to read the upload: the request is not a file upload. Try again.\"", certificatePath, w.Code, w.Body)
	}

	// A self-signed certificate, generated by the service.
	w = f.request("POST", "/admin/certificate/self", session, url.Values{"names": {"visitor.example.com\n192.0.2.5"}})
	if got, withKey := f.offered(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully generated a self-signed certificate.`) || got == nil || !withKey || !certs.Covers(got, "192.0.2.5") {
		t.Errorf("generating a self-signed certificate: status %d, want 200 with \"Successfully generated a self-signed certificate.\" and a certificate with its key that covers 192.0.2.5", w.Code)
	}
	// A browser without the script loads the answer as a new page, which
	// opens on the form that was refused and not on another one.
	if w := f.request("POST", "/admin/certificate/self", session, url.Values{"names": {"not a name!"}}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `autocomplete="off">not a name!</textarea>`) ||
		!strings.Contains(w.Body.String(), `name="source" value="self" checked`) || strings.Contains(w.Body.String(), `name="source" value="import" checked`) {
		t.Errorf("generating a self-signed certificate for an invalid name: status %d, want 400 and the form as it was sent, in view: %s", w.Code, w.Body)
	}
	// Its key is of the algorithm chosen, the default without a choice.
	if got, _ := f.offered(); got == nil || certs.Describe(got, nil).Key != "ECDSA (NIST P-256)" {
		t.Error("a self-signed certificate generated without a choice of key has no ECDSA key on NIST P-256")
	}
	w = f.request("POST", "/admin/certificate/self", session, url.Values{"names": {"visitor.example.com"}, "key": {"ec384"}})
	if got, _ := f.offered(); w.Code != http.StatusOK || got == nil || certs.Describe(got, nil).Key != "ECDSA (NIST P-384)" {
		t.Errorf("generating a self-signed certificate with a key on NIST P-384: status %d, want 200 and a certificate with such a key", w.Code)
	}
	w = f.request("POST", "/admin/certificate/self", session, url.Values{"names": {"visitor.example.com"}, "key": {"ed25519"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">Unknown key type.`) {
		t.Errorf("generating a self-signed certificate with a key that is not offered: status %d, want 400 with \"Unknown key type.\"", w.Code)
	}
	// Each of the three forms that create a certificate offers every key
	// algorithm, the default first and selected.
	forms := f.request("GET", "/admin/certificate", session, nil).Body.String()
	for _, want := range []string{`name="key" value="" checked> ECDSA (NIST P-256) (recommended)</label>`, `name="key" value="ec384"> ECDSA (NIST P-384)</label>`,
		`name="key" value="rsa2048"> RSA (2048-bit)</label>`, `name="key" value="rsa3072"> RSA (3072-bit)</label>`, `name="key" value="rsa4096"> RSA (4096-bit)</label>`} {
		if strings.Count(forms, want) != 3 {
			t.Errorf("the page has %q %d times, want it in each of the 3 forms that create a certificate", want, strings.Count(forms, want))
		}
	}

	// A CSR: the key stays on the server, the page shows and offers the CSR,
	// and the issued certificate is paired with the key.
	os.Remove(filepath.Join(f.dir, system.Folder, system.Offered))
	if w := f.request("GET", "/admin/certificate/request.csr", session, nil); w.Code != http.StatusNotFound {
		t.Errorf("GET /admin/certificate/request.csr with no pending CSR: status %d, want 404", w.Code)
	}
	w = f.request("POST", "/admin/certificate/request", session, url.Values{"names": {"not a name!"}, "organization": {"Example Aerospace"}, "key": {"rsa3072"}})
	for _, want := range []string{`autocomplete="off">not a name!</textarea>`, `name="organization" value="Example Aerospace"`, `name="key" value="rsa3072" checked> RSA (3072-bit)</label>`,
		`name="source" value="request" checked`} {
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("creating a CSR for an invalid name: status %d, want 400 and the form as it was sent, with %s", w.Code, want)
		}
	}
	const without = "omit the private key. It is stored on the server."
	if strings.Contains(w.Body.String(), without) {
		t.Error("with no pending CSR, the import form says to leave out the private key")
	}
	w = f.request("POST", "/admin/certificate/request", session, url.Values{"names": {"visitor.example.com"}, "organization": {"Example Aerospace"}, "key": {""}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "-----BEGIN CERTIFICATE REQUEST-----") || strings.Contains(w.Body.String(), "PRIVATE KEY") || !strings.Contains(w.Body.String(), without) {
		t.Fatalf("creating a CSR: status %d, want 200 with the CSR, no private key on the page, and the note to import without it", w.Code)
	}
	w = f.request("GET", "/admin/certificate/request.csr", session, nil)
	block, _ := pem.Decode(w.Body.Bytes())
	if block == nil || w.Header().Get("Content-Disposition") == "" {
		t.Fatalf("GET /admin/certificate/request.csr: status %d, body %s, want a PEM block and a Content-Disposition header", w.Code, w.Body)
	}
	if got := w.Header().Get("Content-Type"); got != "application/pkcs10" {
		t.Errorf("GET /admin/certificate/request.csr: Content-Type %q, want application/pkcs10", got)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil || csr.Subject.Organization[0] != "Example Aerospace" {
		t.Fatalf("the downloaded CSR: parse error %v, want a valid signature and the organization Example Aerospace", err)
	}
	if csr.PublicKeyAlgorithm != x509.ECDSA {
		t.Errorf("the CSR requested with an ECDSA key: public key algorithm %v, want ECDSA", csr.PublicKeyAlgorithm)
	}
	if !strings.Contains(f.logs.String(), `"changed":"certificate request"`) {
		t.Errorf("the log lacks the new CSR (\"changed\":\"certificate request\"): %s", f.logs)
	}
	// A certificate for another key is rejected, and the CSR stays pending.
	if w := f.sendFiles(session, "", chainPEM(leaf, authority)); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "matches the CSR") {
		t.Errorf("uploading a certificate for another key while a CSR is pending: status %d, want 422 with \"matches the CSR\"", w.Code)
	}
	// A certificate with its own key installs without touching the pending
	// CSR, whose key the CA's certificate still needs.
	if w := f.sendFiles(session, "s3cret pass", pfx); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully imported the certificate.") {
		t.Errorf("uploading a certificate with its own key while a CSR is pending: status %d, want 200 with \"Successfully imported the certificate.\"; body %s", w.Code, w.Body)
	}
	if _, _, waiting := f.system.Pending(); !waiting {
		t.Fatal("the CSR is no longer pending after a certificate with its own key was uploaded")
	}
	answer := issue(csr.PublicKey, "visitor.example.com")
	w = f.sendFiles(session, "", chainPEM(authority, answer))
	got, withKey := f.offered()
	if w.Code != http.StatusOK || got == nil || !got.Equal(answer) || !withKey || !strings.Contains(w.Body.String(), "paired it with the private key of the CSR") {
		t.Fatalf("uploading the certificate issued for the CSR: status %d, want 200 with \"paired it with the private key of the CSR\" and the certificate with its key offered to the root job; body %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "select Confirm within 3 minutes, or the previous certificate is restored.") ||
		!strings.Contains(w.Body.String(), "The CSR is retained until that certificate is active.") {
		t.Errorf("the answer to an import does not say that it may have to be confirmed, or why the CSR is still shown: %s", w.Body)
	}
	// Until the certificate is in force for good the CSR and its key stay, so
	// that it can be imported again after a change that was undone.
	f.rootAnswers("Failed to keep the web server change: no browser confirmed it within 3 minutes.", served)
	if body := f.request("GET", certificatePath, session, nil).Body.String(); !strings.Contains(body, "-----BEGIN CERTIFICATE REQUEST-----") {
		t.Error("after a change that was undone, the page no longer shows the CSR")
	}
	if w := f.sendFiles(session, "", chainPEM(authority, answer)); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "paired it with the private key of the CSR") {
		t.Errorf("uploading the issued certificate again after a change that was undone: status %d, want 200 with \"paired it with the private key of the CSR\"", w.Code)
	}
	above, _ := newAuthority(t, f.now)
	f.rootAnswers("", &certs.Bundle{Leaf: answer, Chain: []*x509.Certificate{authority, above}, Key: key})
	body = f.request("GET", certificatePath, session, nil).Body.String()
	if strings.Contains(body, "-----BEGIN CERTIFICATE REQUEST-----") {
		t.Error("the page still shows the CSR whose certificate is in force")
	}
	// The chain reads from the issuer upward.
	if !strings.Contains(body, "<dt>Certificate Chain</dt><dd>Example Root &rarr; Example Root</dd>") {
		t.Errorf("the page does not list the two certificates of the chain with an arrow between them: %s", body)
	}
	if !strings.Contains(body, `<dt>Subject Alternative Names</dt><dd class="lines under"><code>visitor.example.com</code></dd>`) || !strings.Contains(body, "<dt>Issuer</dt><dd>Example Root</dd>") {
		t.Errorf("the page does not show the name and the issuer of the certificate in force: %s", body)
	}
	// A CA that publishes revocations only in CRLs names no responder, which
	// is no fault of the certificate or of its chain.
	if !strings.Contains(body, "<dt>OCSP Stapling</dt><dd>The certificate names no OCSP responder.</dd>") {
		t.Errorf("the page of a certificate that names no OCSP responder does not say so: %s", body)
	}
	if _, _, waiting := f.system.Pending(); waiting {
		t.Error("the CSR is still pending after its certificate is in force")
	}
	// A pending CSR can be removed.
	f.request("POST", "/admin/certificate/request", session, url.Values{"names": {"visitor.example.com"}, "key": {"rsa3072"}})
	if _, _, waiting := f.system.Pending(); !waiting {
		t.Fatal("no CSR is pending after one was created")
	}
	request, _, _ := f.system.Pending()
	if block, _ := pem.Decode(request); block == nil {
		t.Errorf("the pending CSR is not a PEM block: %s", request)
	} else if csr, err := x509.ParseCertificateRequest(block.Bytes); err != nil || csr.PublicKeyAlgorithm != x509.RSA {
		t.Errorf("the CSR requested with an RSA key: parse error %v, want a CSR with an RSA public key", err)
	}
	if w := f.request("POST", "/admin/certificate/request/remove", session, url.Values{}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully discarded the CSR and its private key.`) {
		t.Errorf("removing the pending CSR: status %d, body %s, want 200 with \"Successfully discarded the CSR and its private key.\"", w.Code, w.Body)
	}
	if _, _, waiting := f.system.Pending(); waiting {
		t.Error("the CSR is still pending after it was removed")
	}
	if !strings.Contains(f.logs.String(), `"changed":"certificate request dropped"`) {
		t.Errorf("the log lacks the removal of the CSR (\"changed\":\"certificate request dropped\"): %s", f.logs)
	}
}

func TestUpdatesPage(t *testing.T) {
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
		// The clock is Thursday noon in New York: the next run is tonight.
		"<dd>Dec 11, 2026, 2:00:00 AM</dd>", "<dt>Random delay</dt><dd>Up to 30 minutes</dd>", "<li>v1.2.3 is running.</li>", "Start time (America/New_York)",
		`<p class="note">Ended Dec 10, 2026, 2:11:40 AM.</p>`, "<ul>\n<li>Built v1.2.3 in 35 seconds.</li>",
		`<li><a href="https://github.com/example/visitor-kiosk/releases/tag/v1.2.3" rel="noreferrer">v1.2.3 changelog on GitHub</a></li>`,
		`<a href="https://github.com/example/visitor-kiosk/blob/main/SECURITY.md" rel="noreferrer">Security assessment on GitHub</a>`,
		// The list of delays, with the saved one selected.
		`<option value="0">None</option>`, `<option value="30" selected>Up to 30 minutes</option>`, `<option value="60">Up to 1 hour</option>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	w := f.request("POST", "/admin/updates", session, url.Values{"automatic": {"on"}, "hour": {"23"}, "delay": {"120"}, "day": {"sat", "sun"}})
	if got := f.system.Request().Updates; w.Code != http.StatusOK || got.Hour != 23 || got.Delay != 120 || !strings.Contains(w.Body.String(), "<dt>Random delay</dt><dd>Up to 2 hours</dd>") || strings.Join(got.Days, " ") != "sat sun" ||
		!strings.Contains(w.Body.String(), "<dd>Dec 12, 2026, 11:00:00 PM</dd>") {
		t.Errorf("saving the update schedule: status %d, update settings %+v, want 200, hour 23, delay 120, the days sat sun, and the delay and the next run on the page", w.Code, got)
	}
	if !strings.Contains(f.logs.String(), `"changed":"update schedule"`) {
		t.Errorf("the log lacks the saved schedule (\"changed\":\"update schedule\"): %s", f.logs)
	}
	// A schedule without a random delay shows none beside the next run.
	w = f.request("POST", "/admin/updates", session, url.Values{"automatic": {"on"}, "hour": {"23"}, "delay": {"0"}, "day": {"sat", "sun"}})
	if got := f.system.Request().Updates; w.Code != http.StatusOK || got.Delay != 0 || strings.Contains(w.Body.String(), "<dt>Random delay</dt>") ||
		!strings.Contains(w.Body.String(), `<option value="0" selected>None</option>`) || !strings.Contains(w.Body.String(), "<dd>Dec 12, 2026, 11:00:00 PM</dd>") {
		t.Errorf("saving a schedule without a random delay: status %d, saved delay %d, want 200, delay 0, the next run on the page, no \"Random delay\" beside it, and None selected in the list; body %s", w.Code, got.Delay, w.Body)
	}
	for want, form := range map[string]url.Values{
		"At least one day is required": {"automatic": {"on"}, "hour": {"2"}, "delay": {"30"}},
		"Invalid start time":           {"automatic": {"on"}, "hour": {"noon"}, "delay": {"30"}, "day": {"mon"}},
		"Unknown day":                  {"automatic": {"on"}, "hour": {"2"}, "delay": {"30"}, "day": {"someday"}},
		"Unknown random delay":         {"automatic": {"on"}, "hour": {"2"}, "delay": {"45"}, "day": {"mon"}},
	} {
		if w := f.request("POST", "/admin/updates", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("expected the error %s: status %d, want 400", want, w.Code)
		}
	}
	// Automatic updates turned off, with a plain warning.
	w = f.request("POST", "/admin/updates", session, url.Values{"hour": {"2"}, "delay": {"0"}, "day": {"mon"}})
	if w.Code != http.StatusOK || f.system.Request().Updates.Automatic || !strings.Contains(w.Body.String(), "No updates are installed, including security updates") || !strings.Contains(w.Body.String(), "Not scheduled") {
		t.Errorf("turning automatic updates off: status %d, want 200 with \"No updates are installed, including security updates\" and \"Not scheduled\"", w.Code)
	}

	// A manual update requests the root job and follows the run.
	before := f.system.Request()
	w = f.request("POST", "/admin/updates/run", session, url.Values{})
	after := f.system.Request()
	// Without JavaScript the page reloads its own URL, not the button's
	// response's. No second run is offered; one sent anyway changes nothing
	// and says so.
	const reload = `<noscript><meta http-equiv="refresh" content="2; url=/admin/updates"></noscript>`
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully started the update.`) || !strings.Contains(w.Body.String(), reload) ||
		after.UpdateNow != before.Serial+1 || !strings.Contains(f.logs.String(), `"changed":"update now"`) {
		t.Errorf("POST /admin/updates/run: status %d, request for the root job %+v, want 200 with \"Successfully started the update.\", the noscript refresh and UpdateNow set to the next serial", w.Code, after)
	}
	follows := func(what string, want ...string) {
		t.Helper()
		w := f.request("GET", "/admin/updates", session, nil)
		for _, mark := range []string{reload, `id="run" data-live="1"`, `id="output" data-tail data-live="1"`, `<button class="primary" disabled>`} {
			if !strings.Contains(w.Body.String(), mark) {
				t.Errorf("%s, the page does not follow the update run: it lacks %s", what, mark)
			}
		}
		if strings.Contains(w.Body.String(), `id="answer" data-live`) {
			t.Errorf("%s, the page also waits for an answer about the web server, which the run delays", what)
		}
		for _, text := range want {
			if !strings.Contains(w.Body.String(), text) {
				t.Errorf("%s, the page lacks %q", what, text)
			}
		}
	}
	follows("after the update was requested", `<strong class="running" role="status">In progress</strong>`, `data-live="1">Update requested. Starting.</pre>`)
	if w = f.request("POST", "/admin/updates/check", session, url.Values{}); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `role="alert">Failed to start the update check: an update or update check is already in progress.`) || f.system.Request().Serial != after.Serial {
		t.Errorf("update check while an update is requested: status %d, want 409 with \"Failed to start the update check: an update or update check is already in progress.\" and no new request for the root job", w.Code)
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
	follows("while the update runs", "12:00:02 Fetching the &lt;repository&gt;</pre>")
	// The page stops following a run that ended or went silent, keeping its
	// output.
	for what, write := range map[string]func(){
		"ended":                         func() { output("12:00:02 Fetching the repository\n12:03:10 Update completed\n", time.Second) },
		"went silent without an ending": func() { output("12:00:02 Fetching the repository\n", system.Silence+time.Second) },
	} {
		write()
		w = f.request("GET", "/admin/updates", session, nil)
		if strings.Contains(w.Body.String(), reload) || strings.Contains(w.Body.String(), "data-live") || strings.Contains(w.Body.String(), "In progress") ||
			!strings.Contains(w.Body.String(), "Fetching the repository") || strings.Contains(w.Body.String(), " disabled>") {
			t.Errorf("the page still follows an update run that %s, or lacks the run's output", what)
		}
	}
	// An update check is requested the same way.
	before = f.system.Request()
	w = f.request("POST", "/admin/updates/check", session, url.Values{})
	if after := f.system.Request(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully started the update check.`) || after.Check != before.Serial+1 || after.UpdateNow != before.UpdateNow ||
		!strings.Contains(f.logs.String(), `"changed":"check for updates"`) {
		t.Errorf("POST /admin/updates/check: status %d, request for the root job %+v, want 200 with \"Successfully started the update check.\", Check set to the next serial and UpdateNow unchanged", w.Code, after)
	}

	// Neither starts while a web server change waits for a browser: the run
	// would wait, too, and the page would lose sight of it.
	f.rootStatus(system.Status{Web: system.WebState{Pending: &system.Pending{Serial: 1, Deadline: f.now.Add(3 * time.Minute)}}})
	before = f.system.Request()
	for path, want := range map[string]string{
		"/admin/updates/run":   "Failed to start the update: a web server change is waiting for confirmation.",
		"/admin/updates/check": "Failed to start the update check: a web server change is waiting for confirmation.",
	} {
		w = f.request("POST", path, session, url.Values{})
		if body := w.Body.String(); w.Code != http.StatusConflict || !strings.Contains(body, `role="alert">`+want) || !strings.Contains(body, `action="/admin/web/confirm"`) || f.system.Request().Serial != before.Serial {
			t.Errorf("POST %s while a web server change waits for confirmation: status %d, want 409 with %q, the form that confirms the change, and no new request for the root job", path, w.Code, want)
		}
	}

	// The page reports a failed run.
	if err := os.WriteFile(filepath.Join(f.answers, system.UpdateFile), []byte("Failed step: Fetching the repository.\nupdate_failed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if body := f.request("GET", "/admin/updates", session, nil).Body.String(); !strings.Contains(body, `<p class="problem">The last update failed.</p>`) || strings.Contains(body, "<li>update_failed</li>") {
		t.Error("after a failed update run, the page lacks \"The last update failed.\" or lists update_failed as a step")
	}
}

// A web server change that failed days ago is shown with its own time, also
// beside the answer to a schedule saved now; a failure of this answer's own
// has the answer's time.
func TestUpdatesPageDatesAnOldProblem(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	const problem = "Failed to keep the web server change: no browser confirmed it within 3 minutes."
	for when, since := range map[string]time.Time{"Dec 7, 2026, 11:00:00 AM": f.now.Add(-73 * time.Hour), "Dec 10, 2026, 12:00:00 PM": {}} {
		f.rootStatus(system.Status{Problem: problem, Since: since})
		if body := f.request("GET", "/admin/updates", session, nil).Body.String(); !strings.Contains(body, problem+" <small>("+when+")</small>") {
			t.Errorf("a problem since %v is not shown with the time %q", since, when)
		}
	}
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

// A scheduled run waits for its random delay after its hour. Meanwhile the
// page shows when it starts, which has the delay in it. A run that could not
// start then is tried every minute, and the page names the next one.
func TestUpdatesPageShowsARunThatWaits(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	shows := func(when, next string, delayed bool, body string) {
		t.Helper()
		if !strings.Contains(body, "<dt>Next scheduled update</dt><dd>"+next+"</dd>") {
			t.Errorf("%s, the page does not show the next update as %q", when, next)
		}
		if strings.Contains(body, "<dt>Random delay</dt>") != delayed {
			t.Errorf("%s, the page shows a random delay beside the next update: %t, want %t", when, !delayed, delayed)
		}
	}
	// A rejected form comes back as it was sent. The schedule stays as it is, and
	// so does its next update.
	refuses := func(when, next string, delayed bool) {
		t.Helper()
		for what, form := range map[string]url.Values{
			"a form without a day":                              {"automatic": {"on"}, "hour": {"17"}, "delay": {"0"}},
			"a form that turns updates off, with a wrong delay": {"hour": {"17"}, "delay": {"45"}, "day": {"mon"}},
		} {
			w := f.request("POST", "/admin/updates", session, form)
			body := w.Body.String()
			shows(when+", after "+what, next, delayed, body)
			if w.Code != http.StatusBadRequest || !strings.Contains(body, `<option value="17" selected>5:00 PM</option>`) || strings.Contains(body, `name="automatic" checked`) != form.Has("automatic") {
				t.Errorf("%s, %s: status %d, want 400 and the form as it was sent", when, what, w.Code)
			}
		}
	}
	refuses("before the root job's first report", "Dec 11, 2026, 2:00:00 AM", true)
	for when, c := range map[string]struct {
		due     time.Time
		next    string
		delayed bool
	}{
		"while the run waits":     {f.now.Add(17 * time.Minute), "Dec 10, 2026, 12:17:00 PM", false},
		"once it should have run": {f.now, "Dec 10, 2026, 12:01:00 PM", false},
		"nine hours after that":   {f.now.Add(-9 * time.Hour), "Dec 10, 2026, 12:01:00 PM", false},
		"without a run waiting":   {time.Time{}, "Dec 11, 2026, 2:00:00 AM", true},
	} {
		f.rootStatus(system.Status{Due: c.due})
		shows(when, c.next, c.delayed, f.request("GET", "/admin/updates", session, nil).Body.String())
		refuses(when, c.next, c.delayed)
	}
	f.rootStatus(system.Status{Due: f.now.Add(17 * time.Minute)})
	w := f.request("POST", "/admin/updates", session, url.Values{"hour": {"2"}, "delay": {"30"}, "day": {"mon"}})
	shows("turned off while the run waits", "Not scheduled", false, w.Body.String())
	if w.Code != http.StatusOK || f.system.Request().Updates.Automatic || strings.Contains(w.Body.String(), `name="automatic" checked`) {
		t.Errorf("turning automatic updates off: status %d, update settings %+v, want 200, the updates off in the request, and the box not ticked on the page", w.Code, f.system.Request().Updates)
	}

	// After midnight, on a day that the schedule does not name, the root job
	// tries it for less than an hour after its wait. The page does not name a
	// minute in which it has given up.
	f.now = time.Date(2026, 12, 11, 5, 50, 0, 0, time.UTC) // 12:50 AM in New York
	session = f.signIn()
	if err := f.system.SaveUpdates(system.Updates{Automatic: true, Hour: 23, Delay: 120, Days: []string{"thu"}}); err != nil {
		t.Fatal(err)
	}
	for ago, c := range map[time.Duration]struct {
		next    string
		delayed bool
	}{
		58 * time.Minute: {"Dec 11, 2026, 12:51:00 AM", false},
		59 * time.Minute: {"Dec 17, 2026, 11:00:00 PM", true},
	} {
		f.rootStatus(system.Status{Scheduled: "2026-12-10", Due: f.now.Add(-ago)})
		shows(fmt.Sprintf("after midnight, %v after the wait", ago), c.next, c.delayed, f.request("GET", "/admin/updates", session, nil).Body.String())
	}
}

// While the request cannot be read, the root job starts no run by a schedule,
// and the page says so and names no start, also for a run that was waiting. The
// form shows the default schedule, which a save stores only in place of a
// damaged request.
func TestUpdatesPageNamesNoStartWhileTheRequestIsUnread(t *testing.T) {
	t.Parallel()
	for what, text := range map[string]string{"of a newer release": `{"version":99}`, "that is damaged": `{"version":1,`} {
		f := setup(t)
		session := f.signIn()
		if err := os.WriteFile(filepath.Join(f.dir, system.Folder, system.RequestFile), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		for wait, due := range map[string]time.Time{"no run waiting": {}, "a run waiting": f.now.Add(17 * time.Minute), "a run that should have started": f.now.Add(-time.Minute)} {
			f.rootStatus(system.Status{Problem: "The settings cannot be read.", Due: due})
			body := f.request("GET", "/admin/updates", session, nil).Body.String()
			if !strings.Contains(body, "<dt>Next scheduled update</dt><dd>Not scheduled</dd>") || strings.Contains(body, "<dt>Random delay</dt>") ||
				!strings.Contains(body, "The settings cannot be read.") || !strings.Contains(body, `name="automatic" checked`) {
				t.Errorf("with a request %s and %s, the page names a start or a random delay, or lacks the problem or the default schedule in its form", what, wait)
			}
		}
	}
}

// A page that shows a run as ended is not renewed again, so it has all that the
// run left, also if the run ends while the page is made.
func TestUpdatesPageOfAnEndedRunHasItsResults(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.installCaddy("v2.11.9-go1.27.5+v4_7b9623a3")
	f.rootStatus(system.Status{Started: f.now.Add(-time.Minute), Updated: f.now.Add(-time.Minute)})
	leave := func(name, text string) error {
		return os.WriteFile(filepath.Join(f.answers, name), []byte(text), 0o644)
	}
	const begun = "2026-12-10 11:59:01 Update started (manual)\n"
	if err := errors.Join(leave(system.UpdateFile, "2026-12-09 02:11:40 -0500\nOld note.\n"), leave(system.OutputFile, begun)); err != nil {
		t.Fatal(err)
	}
	// shown reports what the page shows: a run in progress, a version that is
	// marked as newer, and the note of the run that ends.
	shown := func() (renewed, marked, noted bool) {
		body := f.request("GET", "/admin/updates", session, nil).Body.String()
		return strings.Contains(body, `data-live="1"`), strings.Contains(body, " available</small>"), strings.Contains(body, "New note.")
	}
	if renewed, marked, noted := shown(); !renewed || !marked || noted {
		t.Errorf("during a run: the page is renewed %v, marks a newer version %v, has the run's note %v; want true, true, false", renewed, marked, noted)
	}
	// From now on the output is a pipe, which the run opens once the page does.
	// It leaves its results and then its last line, for which the page waits.
	output := filepath.Join(f.answers, system.OutputFile)
	if err := errors.Join(os.Remove(output), syscall.Mkfifo(output, 0o600)); err != nil {
		t.Fatal(err)
	}
	left := make(chan error, 1)
	go func() {
		run, err := os.OpenFile(output, os.O_WRONLY, 0)
		if err != nil {
			left <- err
			return
		}
		_, err = run.WriteString(begun)
		err = errors.Join(err, leave(system.CaddyFile, ""), leave(system.UpdateFile, "2026-12-10 11:59:58 -0500\nNew note.\n"))
		_, last := run.WriteString("2026-12-10 11:59:59 Update completed\n")
		left <- errors.Join(err, last, run.Close())
	}()
	renewed, marked, noted := shown()
	select {
	case err := <-left:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the page did not read the output of the run")
	}
	if renewed || marked || !noted {
		t.Errorf("a run that ends while the page is made: the page is renewed %v, marks a newer version %v, has the run's note %v; want false, false, true", renewed, marked, noted)
	}
}

// The components are what an Administrator holds against SECURITY.md: the two
// programs, what they run on, and the modules that each was built from. What
// there is to notice about one comes first, and is said in words.
func TestUpdatesPageListsTheComponents(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	caps := system.Capabilities{Caddy: "v2.11.9", Go: "go1.27.4", Build: "v2.11.9-go1.27.4_b", SHA256: strings.Repeat("5e", 32), Module: "v1.26.0-cd900eea"}
	f.rootStatus(system.Status{At: f.now, Repository: "https://github.com/example/belvedere", Web: system.WebState{Capabilities: caps}})
	put := func(name, text string, at time.Time) {
		t.Helper()
		if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o755), os.WriteFile(name, []byte(text), 0o644), os.Chtimes(name, at, at)); err != nil {
			t.Fatal(err)
		}
	}
	built := f.now.Add(-6 * time.Hour)
	programs := filepath.Join(f.installed, "usr/local/lib")
	for name, inputs := range map[string]string{
		"visitor/v1.2.2-aaaa-go1.27.4": "go-1.27.4-r0 x86_64\ngithub.com/example/plain v1.0.0 h1:a=\n",
		"visitor/v1.2.3-bbbb-go1.27.5": "go-1.27.5-r0 x86_64\ngithub.com/example/plain v1.0.0 h1:a=\ngithub.com/Example/Alpha/v3 v3.1.0+incompatible h1:b=\n",
		"caddy/v2.11.9-go1.27.4_a":     "go-1.27.4-r0 x86_64\nGOFIPS140=v1.26.0-cd900eea\n" + system.Caddy + " v2.11.9 h1:c=\ngithub.com/example/zebra v1.6.12 h1:d=\n",
		"caddy/v2.11.9-go1.27.4_b": "go-1.27.4-r0 x86_64\nGOFIPS140=v1.26.0-cd900eea\n" + system.Caddy + ` v2.11.9 h1:c=
github.com/example/zebra v1.7.0 h1:e=
github.com/example/held v0.64.1 h1:f=
github.com/example/plain v1.21.0 h1:g=
github.com/example/gone v1.0.1 h1:h=
example.org/telemetry/sdk/log v1.48.0 h1:i=
example.org/beta v0.0.0-20230129092748-24d4a6f8daec h1:j=
`,
	} {
		at := built
		if strings.HasSuffix(name, "_a") || strings.Contains(name, "aaaa") {
			at = built.Add(-24 * time.Hour)
		}
		put(filepath.Join(programs, name, "inputs"), inputs, at)
	}
	if err := errors.Join(os.Symlink("v1.2.3-bbbb-go1.27.5", programs+"/visitor/current"), os.Symlink("v2.11.9-go1.27.4_b", programs+"/caddy/current")); err != nil {
		t.Fatal(err)
	}
	put(filepath.Join(f.installed, "etc/alpine-release"), "3.25.1\n", built)
	put(filepath.Join(f.answers, system.PackagesFile), "updated alpine-release 3.25.0 3.25.1\navailable go 1.27.5 1.27.6\n", built)
	put(filepath.Join(f.answers, system.ServiceFile), system.Belvedere+" v1.2.3 v1.3.0 program - -\n", built.Add(time.Hour))
	put(filepath.Join(f.answers, system.CaddyFile), system.Caddy+` v2.11.9 - program https://github.com/caddyserver/caddy -
github.com/example/zebra v1.7.0 - - https://github.com/example/zebra -
github.com/example/held v0.64.1 v0.67.0 held https://github.com/example/held -
github.com/example/plain v1.21.0 v1.21.1 - https://github.com/example/plain -
github.com/example/gone v1.0.1 retracted - https://github.com/example/gone -
example.org/telemetry/sdk/log v1.48.0 - - https://gitlab.com/example/telemetry-go.git sdk/log
example.org/beta v0.0.0-20230129092748-24d4a6f8daec - - https://git.example.com/tools/beta -
`, built.Add(2*time.Hour))
	page := func() (body, table string) {
		t.Helper()
		body = html.UnescapeString(f.request("GET", "/admin/updates", session, nil).Body.String())
		_, table, _ = strings.Cut(body, "<h2>Components</h2>")
		table, _, _ = strings.Cut(table, "</section>")
		// A cell ends with a bar, and what is under a version stands after it.
		table = regexp.MustCompile(`</t[dh]>(</tr>)?`).ReplaceAllString(table, "|")
		table = regexp.MustCompile(` *<dt>|<dl>\n`).ReplaceAllString(strings.ReplaceAll(table, "</dt><dd>", ": "), "")
		table = regexp.MustCompile(`<small(?: class="([a-z]*)")?>`).ReplaceAllString(table, " $1:")
		table = regexp.MustCompile(`<a href="([^"]*)"[^>]*>`).ReplaceAllString(table, "$1 ")
		table = regexp.MustCompile(`<[^>]*>`).ReplaceAllString(table, "")
		return body, regexp.MustCompile(`\n\n+`).ReplaceAllString(table, "\n")
	}
	// The two files that run are named by their SHA-256, the service's own by
	// itself: the test program's here.
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	eastern, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	body, table := page()
	if want := `
https://github.com/example/belvedere/blob/main/SECURITY.md Security assessment on GitHub
Name|Project|Version|
Belvedere|https://github.com/agentoranger/belvedere github/agentoranger/belvedere|1.2.3 due:1.3.0 available pass:updated from 1.2.2|
Caddy|https://github.com/caddyserver/caddy github/caddyserver/caddy|2.11.9|
Alpine Linux|https://alpinelinux.org alpinelinux.org|3.25.1 pass:updated from 3.25.0|
Go|https://github.com/golang/go github/golang/go|1.27.5 due:1.27.6 available pass:updated from 1.27.4|
Modules of Belvedere
Build: v1.2.3-bbbb-go1.27.5
SHA-256: ` + fmt.Sprintf("%x", sha256.Sum256(file)) + `
Built: ` + timeIn(eastern, built) + `
Last checked: ` + timeIn(eastern, built.Add(time.Hour)) + `
Name|Project|Version|
Alpha|https://github.com/Example/Alpha github/Example/Alpha|3.1.0|
plain|https://github.com/example/plain github/example/plain|1.0.0|
Modules of Caddy
Build: v2.11.9-go1.27.4_b
SHA-256: ` + caps.SHA256 + `
Built: ` + timeIn(eastern, built) + `
Last checked: ` + timeIn(eastern, built.Add(2*time.Hour)) + `
Held back: Caddy cannot be built with this version yet.
Name|Project|Version|
gone|https://github.com/example/gone github/example/gone|1.0.1 due:withdrawn by its author|
held|https://github.com/example/held github/example/held|0.64.1 :0.67.0 held back|
plain|https://github.com/example/plain github/example/plain|1.21.0 due:1.21.1 available|
zebra|https://github.com/example/zebra github/example/zebra|1.7.0 pass:updated from 1.6.12|
beta|https://git.example.com/tools/beta git.example.com/tools/beta|0.0.0-20230129092748-24d4a6f8daec|
Go|https://github.com/golang/go github/golang/go|1.27.4|
Go Cryptographic Module|https://github.com/golang/go github/golang/go|1.26.0-cd900eea|
telemetry-go/sdk/log|https://gitlab.com/example/telemetry-go gitlab/example/telemetry-go|1.48.0|
`; table != want {
		t.Errorf("the list is\n%s\nwant\n%s", table, want)
	}
	for want, what := range map[string]string{
		`<td title="github.com/Example/Alpha/v3">Alpha<wbr></td>`: "the path of a module",
		`<td>Go<wbr></td>`:            "a component that is no module, without a path",
		`<p class="note" hidden></p>`: "the place for a note that Belvedere does not need, taking no room",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %s: %s", want, what)
		}
	}
	const webServer = "<dt>Web server</dt><dd>Caddy <code>v2.11.9</code></dd>"
	if !strings.Contains(body, webServer) {
		t.Errorf("the page lacks %s", webServer)
	}
	// Right after an update, the root job has not reported the new web server
	// yet, and the update to the first release that lists what is newer left
	// no list.
	caps.Caddy, caps.Build = "v2.11.8", "v2.11.8-go1.27.4_z"
	f.rootStatus(system.Status{At: f.now, Web: system.WebState{Capabilities: caps}})
	if err := os.Remove(filepath.Join(f.answers, system.ServiceFile)); err != nil {
		t.Fatal(err)
	}
	if body, table := page(); !strings.Contains(table, "\nBelvedere|https://github.com/agentoranger/belvedere github/agentoranger/belvedere|1.2.3 pass:updated from 1.2.2|\n") ||
		!strings.Contains(table, "\nBuilt: "+timeIn(eastern, built)+"\nLast checked: Not yet\n") ||
		!strings.Contains(table, "\nBuild: v2.11.9-go1.27.4_b\nBuilt: ") || !strings.Contains(body, webServer) {
		t.Errorf("without a list of newer versions and before the root job's next report, the list is\n%s", table)
	}

	// The update run of an older release leaves nothing about its build but
	// what the program knows of itself.
	if err := os.RemoveAll(filepath.Join(programs, "visitor")); err != nil {
		t.Fatal(err)
	}
	if _, table := page(); !strings.Contains(table, "\nBelvedere|https://github.com/agentoranger/belvedere github/agentoranger/belvedere|1.2.3|\n") ||
		!strings.Contains(table, "\nGo|https://github.com/golang/go github/golang/go|"+strings.TrimPrefix(runtime.Version(), "go")+"|\n") || strings.Contains(table, "Modules of Belvedere") {
		t.Errorf("without a word on what the service was built from, the list is\n%s", table)
	}

	// Alpine's Caddy, of which only the root job knows the version.
	if err := os.RemoveAll(filepath.Join(programs, "caddy")); err != nil {
		t.Fatal(err)
	}
	alpine := system.Capabilities{Caddy: "v2.11.8", Go: "go1.26.3"}
	f.rootStatus(system.Status{At: f.now, Web: system.WebState{Capabilities: alpine}})
	body, table = page()
	const its = "\nGo of Caddy|https://github.com/golang/go github/golang/go|1.26.3|\n"
	if !strings.Contains(table, "\nCaddy|https://github.com/caddyserver/caddy github/caddyserver/caddy|2.11.8|\n") || !strings.Contains(table, its) ||
		strings.Contains(table, "Modules of Caddy") || strings.Contains(table, "Cryptographic") {
		t.Errorf("with Alpine's web server, the list is\n%s", table)
	}
	if !strings.Contains(body, `<dd>Caddy <code>v2.11.8</code></dd>`) || !strings.Contains(body, `<p class="note">Caddy is the Alpine package. An update builds the newest version.</p>`) {
		t.Error("with Alpine's web server, the page does not say that an update builds one")
	}
	// Built with the same Go as the service, it needs no line for it.
	alpine.Go = runtime.Version()
	f.rootStatus(system.Status{At: f.now, Web: system.WebState{Capabilities: alpine}})
	if _, table := page(); strings.Contains(table, "Go of Caddy") {
		t.Errorf("with Alpine's web server, built with the Go of the service, the list is\n%s", table)
	}
	// Until the root job has asked it, nothing is known of it.
	f.rootStatus(system.Status{At: f.now})
	if body, table := page(); strings.Contains(table, "Caddy") || strings.Contains(body, "<dt>Web server</dt>") {
		t.Errorf("the page lists Caddy without knowing its version:\n%s", table)
	}
}

// A module's project is where the module proxy says that it comes from, and
// its name the project's, with the module's folder if it has one. Without an
// answer, the path says it, or leads to Go's list of packages. A few projects
// are where neither says.
func TestComponentsLeadToTheirProjects(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		part          system.Part
		name, address string
	}{
		{system.Part{Path: "example.org/mail/v7", Project: "https://github.com/example/mail"}, "mail", "https://github.com/example/mail"},
		{system.Part{Path: "example.org/mail/imap/v2", Project: "https://github.com/example/mail.git", Folder: "imap/v2"}, "mail/imap", "https://github.com/example/mail"},
		{system.Part{Path: "github.com/example/mail/v3", Project: "https://github.com/example/mail", Folder: "v3"}, "mail", "https://github.com/example/mail"},
		{system.Part{Path: "github.com/example/mail/v3"}, "mail", "https://github.com/example/mail"},
		{system.Part{Path: "github.com/example/mail/cmd/send"}, "mail/cmd/send", "https://github.com/example/mail"},
		{system.Part{Path: "golang.org/x/crypto", Project: "https://go.googlesource.com/crypto"}, "crypto", "https://github.com/golang/crypto"},
		{system.Part{Path: "golang.org/x/crypto/x509roots/fallback"}, "crypto/x509roots/fallback", "https://github.com/golang/crypto"},
		{system.Part{Path: "gopkg.in/example.v3"}, "example", "https://pkg.go.dev/gopkg.in/example.v3"},
		{system.Part{Path: "gopkg.in/yaml.v3"}, "yaml", "https://github.com/go-yaml/yaml"},
		{system.Part{Path: "google.golang.org/protobuf", Project: "https://go.googlesource.com/protobuf"}, "protobuf-go", "https://github.com/protocolbuffers/protobuf-go"},
		{system.Part{Path: "example.org/telemetry/sdk/v2"}, "telemetry/sdk", "https://pkg.go.dev/example.org/telemetry/sdk/v2"},
	} {
		if name, address := project(c.part); name != c.name || address != c.address {
			t.Errorf("%+v is %q at %s, want %q at %s", c.part, name, address, c.name, c.address)
		}
	}
}

// The schedule, next run and last start show in the container's zone that
// the root job reports, or the installation's own while none is reported.
func TestUpdatesPageShowsContainerTimeZoneAndLastStart(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	if err := os.WriteFile(filepath.Join(f.answers, system.UpdateFile), []byte("v1.2.3 is running.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	page := func() string {
		t.Helper()
		w := f.request("GET", "/admin/updates", session, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /admin/updates: status %d, body %s, want 200", w.Code, w.Body)
		}
		return w.Body.String()
	}

	// Nothing reported yet: no zone, no run, no repository to link.
	body := page()
	for _, want := range []string{"Start time (America/New_York)", "<dd>Dec 11, 2026, 2:00:00 AM</dd>", "<dt>Last update started</dt><dd>Never</dd>", "<li>v1.2.3 is running.</li>"} {
		if !strings.Contains(body, want) {
			t.Errorf("before the root job reported, the page lacks %q", want)
		}
	}
	if strings.Contains(body, "changelog on GitHub") {
		t.Error("before the root job reported a repository, the page links to a changelog on GitHub")
	}

	// The container is in another zone, where the clock reads 11:00 AM.
	// A check a minute ago is not an update.
	f.rootStatus(system.Status{Zone: "America/Chicago", Updated: f.now.Add(-time.Hour), Started: f.now.Add(-time.Minute), Repository: "https://github.com/example/visitor-kiosk"})
	body = page()
	for _, want := range []string{"Start time (America/Chicago)", "<dd>Dec 11, 2026, 3:00:00 AM</dd>", "<dt>Last update started</dt><dd>Dec 10, 2026, 11:00:00 AM</dd>",
		`<a href="https://github.com/example/visitor-kiosk/releases/tag/v1.2.3" rel="noreferrer">v1.2.3 changelog on GitHub</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("with the container in America/Chicago, a run started an hour ago and a check a minute ago, the page lacks %q", want)
		}
	}
	// The next run is the root job's: today's, past its hour and not yet
	// started, begins in the next minute; once started, tomorrow's.
	for scheduled, want := range map[string]string{"2026-12-09": "<dd>Dec 10, 2026, 12:01:00 PM</dd>", "2026-12-10": "<dd>Dec 11, 2026, 3:00:00 AM</dd>"} {
		f.rootStatus(system.Status{At: f.now, Zone: "America/Chicago", Scheduled: scheduled})
		if body := page(); !strings.Contains(body, want) {
			t.Errorf("with the last scheduled start on %s, the page lacks %q", scheduled, want)
		}
	}

	// Not a zone, so the installation's stays: "Local" is the reader's own
	// zone, the other is none.
	for _, zone := range []string{"Local", "Mars/Olympus_Mons"} {
		f.rootStatus(system.Status{Zone: zone})
		if body := page(); !strings.Contains(body, "Start time (America/New_York)") || !strings.Contains(body, "<dd>Dec 11, 2026, 2:00:00 AM</dd>") {
			t.Errorf("with the container's zone reported as %q, the page does not show the schedule in America/New_York with the next run at 2:00 AM", zone)
		}
	}
}

// A checkpoint a reader holds up is a problem; it succeeds once the reader
// is done.
func TestCheckpointHeldUpIsReportedAsProblem(t *testing.T) {
	t.Parallel()
	// The shortest lock wait, so the test waits one second.
	f := installOn(t, true, func(path string) *store.Store {
		tuning := `{"synchronous":"FULL","cache_mb":2,"busy_seconds":1,"checkpoint_pages":1000}`
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), "database.json"), []byte(tuning), 0o600); err != nil {
			t.Fatal(err)
		}
		return storetest.Open(t, path, store.Open)
	})
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", f.now)
	other, err := sql.Open("sqlite", "file:"+f.path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	reader, err := other.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var events int
	if err := reader.QueryRow("SELECT COUNT(*) FROM event").Scan(&events); err != nil {
		t.Fatal(err)
	}
	// A write after the reader started: the checkpoint cannot empty the WAL
	// while the reader needs its earlier state.
	f.checkIn(2, "Joe Bloggs", "Acme", f.now)
	run := func() *httptest.ResponseRecorder {
		return f.request("POST", "/admin/database/run", session, url.Values{"action": {store.Checkpoint}})
	}
	const heldUp = `role="alert">Failed to complete the checkpoint: the write-ahead log was in use. Try again.`
	if w := run(); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), heldUp) {
		t.Errorf("a checkpoint while another connection reads: status %d, body %s; want 409 and the alert %q", w.Code, w.Body, heldUp)
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"refused":"Failed to complete the checkpoint`) {
		t.Errorf("the log of a checkpoint that was held up lacks the refusal: %s", logs)
	}
	if err := reader.Rollback(); err != nil {
		t.Fatal(err)
	}
	const done = `role="status">Successfully completed the checkpoint.`
	if w := run(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), done) {
		t.Errorf("a checkpoint after the reader finished: status %d, body %s; want 200 and the status %q", w.Code, w.Body, done)
	}
}

func TestDatabasePage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", f.now)

	body := f.request("GET", "/admin/database", session, nil).Body.String()
	for _, want := range []string{"<dt>Journal</dt><dd>WAL</dd>", "<dt>Synchronous</dt><dd>FULL</dd>", "<dt>Secure delete</dt><dd>Enabled.", "<dt>Busy timeout</dt><dd>5,000 ms</dd>", `value="FULL" checked`, "THREADSAFE"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(body, "Restart service") {
		t.Error("the page offers \"Restart service\" although no saved setting waits for a restart")
	}

	for _, action := range []string{store.Check, store.Checkpoint, store.Optimize, store.Compact} {
		if w := f.request("POST", "/admin/database/run", session, url.Values{"action": {action}}); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `role="status"></p>`) {
			t.Errorf("database maintenance action %s: status %d, want 200 with a status message; body %s", action, w.Code, w.Body)
		}
	}
	if w := f.request("POST", "/admin/database/run", session, url.Values{"action": {"drop"}}); w.Code != http.StatusBadRequest {
		t.Errorf("unknown database maintenance action: status %d, want 400", w.Code)
	}
	// The record is unchanged.
	if report, err := f.store.Verify(t.Context(), nil); err != nil || !report.OK() {
		t.Errorf("Verify after the maintenance actions: report %+v, error %v, want an OK report", report, err)
	}

	// Valid tuning is saved for the next start.
	tuning := url.Values{"synchronous": {"NORMAL"}, "cache": {"32"}, "busy": {"10"}, "checkpoint": {"4000"}}
	w := f.request("POST", "/admin/database", session, tuning)
	open, next := f.store.Tuning()
	if w.Code != http.StatusOK || open != store.DefaultTuning() || next != (store.Tuning{Synchronous: "NORMAL", CacheMB: 32, BusySeconds: 10, CheckpointPages: 4000}) ||
		!strings.Contains(w.Body.String(), "Restart service") {
		t.Errorf("saving the tuning: status %d, tuning for the next start %+v, want 200, NORMAL, a 32 MB cache, a busy timeout of 10 seconds and 4000 checkpoint pages, the open database unchanged, and \"Restart service\" on the page", w.Code, next)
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
			t.Errorf("expected the error %s: status %d, want 400", want, w.Code)
		}
	}
	// A rejected form comes back as sent. The longest busy timeout is 60 s.
	w = f.request("POST", "/admin/database", session, url.Values{"synchronous": {"EXTRA"}, "cache": {"2"}, "busy": {"61"}, "checkpoint": {"1000"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "between 1 and 60") || !strings.Contains(w.Body.String(), `name="busy" value="61"`) || !strings.Contains(w.Body.String(), `value="EXTRA" checked`) {
		t.Errorf("saving a busy timeout of 61 seconds: status %d, want 400 with \"between 1 and 60\" and the form returned with 61 seconds and EXTRA; body %s", w.Code, w.Body)
	}
	if _, next := f.store.Tuning(); next.CacheMB != 32 {
		t.Errorf("a rejected tuning was saved: %+v", next)
	}
	if !strings.Contains(f.logs.String(), `"changed":"database tuning"`) {
		t.Errorf("the log lacks the saved tuning (\"changed\":\"database tuning\"): %s", f.logs)
	}

	// The tuning takes effect at the restart.
	if w := f.request("POST", "/admin/database/restart", session, url.Values{}); w.Code != http.StatusAccepted || f.restarts != 1 {
		t.Errorf("POST /admin/database/restart: status %d, %d restarts, want 202 and 1 restart", w.Code, f.restarts)
	}
	if !strings.Contains(f.logs.String(), `"changed":"restart"`) {
		t.Errorf("the log lacks the restart (\"changed\":\"restart\"): %s", f.logs)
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
		t.Errorf("the database after it was reopened: %+v, error %v, want the saved tuning in effect, with secure delete, foreign keys and WAL", facts, err)
	}
}

func TestCertificateUploadRejectsTooManyFiles(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	files := make([][]byte, maxCertificateFiles+1)
	for i := range files {
		files[i] = []byte("not a certificate")
	}
	w := f.sendFiles(session, "", files...)
	want := fmt.Sprintf("A maximum of %d files", maxCertificateFiles)
	if w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), want) {
		t.Errorf("uploading one file more than the limit: status %d, body %s; want 413 with %q", w.Code, w.Body, want)
	}
}

// A newer release's request file blocks a certificate as it blocks a save:
// the page gives the reason and no certificate is offered.
func TestNewerRequestFileBlocksCertificate(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	if err := os.WriteFile(filepath.Join(f.dir, system.Folder, system.RequestFile), []byte(`{"version":99,"serial":9}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := f.request("POST", "/admin/certificate/self", session, url.Values{"names": {"visitor.example.com"}})
	if got, _ := f.offered(); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">These settings were saved by a newer release`) || got != nil {
		t.Errorf("generating a certificate while the request file is from a newer release: status %d, want 400 with \"These settings were saved by a newer release\" and no certificate offered to the root job; body %s", w.Code, w.Body)
	}
}

// A certificate notice and its page name the same day in the first site's
// zone. The certificate expires at 03:00 UTC, the evening before there.
func TestCertificateNoticeAndPageNameTheSameDay(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	// A reader in another zone gets the dates of the page, which are the
	// first site's, as every date that belongs to no site.
	session[zoneCookie] = "Asia/Tokyo"
	zone := f.settings.Get().Zone()
	authority, sign := newAuthority(t, f.now)
	key, _, _ := certs.Request([]string{"visitor.example.com"}, "", "")
	keyPEM, _ := certs.KeyPEM(key)
	issued := func(from, until time.Time) *x509.Certificate {
		t.Helper()
		return sign(key.Public(), "visitor.example.com", from, until)
	}
	files := func(leaf *x509.Certificate) []byte { return chainPEM(leaf, authority) }

	soon := issued(f.now.AddDate(-1, 0, 0), time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC))
	day := soon.NotAfter.In(zone).Format(dateLayout)
	if day != "Dec 19, 2026" {
		t.Fatalf("the day on which the certificate expires in the first site's time zone, %s: %s, want Dec 19, 2026", zone, day)
	}
	w := f.sendFiles(session, "", keyPEM, files(soon))
	if want := "The certificate expires on " + day + ", within 30 days."; w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
		t.Errorf("importing a certificate that expires soon: status %d, body %s; want 200 and %q", w.Code, w.Body, want)
	}
	f.rootAnswers("", &certs.Bundle{Leaf: soon, Chain: []*x509.Certificate{authority}, Key: key})
	if page := f.request("GET", certificatePath, session, nil).Body.String(); !strings.Contains(page, "<dt>Validity Period</dt><dd>Until "+day+` &middot; <span class="due">`) {
		t.Errorf("the page of the certificate that the notice said expires on %s does not show that day as the end of its validity period, marked as due: %s", day, page)
	}

	later := issued(time.Date(2026, 12, 11, 3, 0, 0, 0, time.UTC), f.now.AddDate(1, 0, 0))
	w = f.sendFiles(session, "", keyPEM, files(later))
	if want := "The certificate is not valid before " + later.NotBefore.In(zone).Format(dateLayout) + "."; w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) ||
		!strings.Contains(want, "before Dec 10, 2026.") {
		t.Errorf("importing a certificate that is not valid yet: status %d, body %s; want 200 and %q, the date in the format of the staff pages", w.Code, w.Body, want)
	}

	past := issued(f.now.AddDate(-1, 0, 0), time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC))
	w = f.sendFiles(session, "", keyPEM, files(past))
	if want := "The certificate expired on " + past.NotAfter.In(zone).Format(dateLayout) + "."; w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), want) ||
		!strings.Contains(want, "Dec 9, 2026") {
		t.Errorf("importing a certificate that has expired: status %d, body %s; want 422 and %q", w.Code, w.Body, want)
	}

	// Expired a few hours ago is expired, not 0 days remaining.
	f.rootAnswers("", &certs.Bundle{Leaf: issued(f.now.AddDate(-1, 0, 0), f.now.Add(-3*time.Hour)), Chain: []*x509.Certificate{authority}, Key: key})
	if page := f.request("GET", certificatePath, session, nil).Body.String(); !strings.Contains(page, `<span class="fail">Expired</span>`) {
		t.Errorf("the page of a certificate that expired three hours ago does not say Expired: %s", page)
	}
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

// maintained is a store whose maintenance tasks report what a test chose.
type maintained struct {
	Store
	did store.Maintained
}

func (m maintained) Maintain(context.Context, string) (store.Maintained, error) {
	return m.did, nil
}

// Damage the integrity check found is a failure with SQLite's findings on
// the page and in the log. A held-up checkpoint refuses the Checkpoint task
// but is only a remark on a compaction, which did its work.
func TestDatabasePageWordsWhatATaskDid(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	real := f.admin.store
	for _, test := range []struct {
		action string
		did    store.Maintained
		code   int
		want   string
	}{
		{store.Check, store.Maintained{}, 200, `role="status">Successfully completed the integrity check. No problems were found.</p>`},
		{store.Check, store.Maintained{Damage: []string{"Freelist: size is 3 but should be 2", "Page 9: never used"}}, 500,
			`<p class="problem">Integrity check failed: Freelist: size is 3 but should be 2; Page 9: never used. Restore the most recent backup that passes verification.</p>`},
		{store.Check, store.Maintained{Damage: []string{"Page 9: never used"}}, 500, `role="alert">The integrity check failed. Details are displayed on this page.</p>`},
		{store.Optimize, store.Maintained{}, 200, `role="status">Successfully optimized the database.</p>`},
		{store.Checkpoint, store.Maintained{}, 200, `role="status">Successfully completed the checkpoint.</p>`},
		{store.Checkpoint, store.Maintained{HeldUp: true}, 409, `role="alert">Failed to complete the checkpoint: the write-ahead log was in use. Try again.</p>`},
		{store.Compact, store.Maintained{HeldUp: true}, 200, `role="status">Successfully compacted the database. The write-ahead log was in use. Select Checkpoint to finish.</p>`},
		{store.Compact, store.Maintained{Before: 5 << 20, After: 3<<20 + 1023}, 200, `role="status">Successfully compacted the database from 5.0 MB to 3.0 MB.</p>`},
	} {
		f.admin.store = maintained{Store: real, did: test.did}
		f.logs.Reset()
		w := f.request("POST", "/admin/database/run", session, url.Values{"action": {test.action}})
		if w.Code != test.code || !strings.Contains(w.Body.String(), test.want) {
			t.Errorf("the task %s that did %+v: status %d, body %s; want %d and %q", test.action, test.did, w.Code, w.Body, test.code, test.want)
		}
		// A task that worked is logged by name, damage with its findings.
		logs := f.logs.String()
		if done := strings.Contains(logs, `"database":"`+test.action+`"`); done != (test.code != 409) {
			t.Errorf("the task %s that did %+v: named in the log as run: %t; log %s", test.action, test.did, done, logs)
		}
		if found := strings.Contains(logs, `"found":"Integrity check failed: `); found != (test.code == 500) {
			t.Errorf("the task %s that did %+v: damage in the log: %t; log %s", test.action, test.did, found, logs)
		}
		// Only what the service declined is logged as refused. Damage is a
		// failure, and counted as a refusal it would be missed by a search
		// of the log for failures.
		if refused := strings.Contains(logs, `"refused":`); refused != (test.code == 409) {
			t.Errorf("the task %s that did %+v, answered with %d: a \"refused\" field in the log: %t, want one only for 409; log %s", test.action, test.did, test.code, refused, logs)
		}
	}
}

// The root job's last proof reads in short rows, with the group under its
// registry name, as a browser shows it.
func TestWebServerVerificationIsShortAndCanonical(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	passed := &system.Verification{At: f.now, Version: "TLS 1.3", Group: "x25519mlkem768", Suite: "TLS_AES_128_GCM_SHA256", Fingerprint: "C599", Checks: 14}
	failed := &system.Verification{At: f.now, Fingerprint: "C599", Checks: 3, Problem: "A client with only P-384 was served."}
	for verified, wants := range map[*system.Verification][]string{
		passed: {"<dt>Last verified</dt><dd>Dec 10, 2026, 12:00:00 PM</dd>", `<dt>Result</dt><dd><span class="pass">`, "Passed</span> &middot; 14 handshakes</dd>",
			`<dt>Negotiated</dt><dd class="lines"><code>TLS 1.3</code><code>X25519MLKEM768</code><code>TLS_AES_128_GCM_SHA256</code></dd>`,
			`<dt>Fingerprint</dt><dd><code class="print" id="fingerprint">C5:99</code> <button type="button" data-copy="fingerprint">`},
		failed: {`<dt>Result</dt><dd><span class="fail">`, "Failed</span>: A client with only P-384 was served.</dd>", `<code class="print" id="fingerprint">C5:99</code>`},
	} {
		f.rootStatus(system.Status{Web: system.WebState{Verified: verified}})
		body := f.request("GET", "/admin/web", session, nil).Body.String()
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("the Verification card for %+v lacks %q", verified, want)
			}
		}
		if verified.Problem != "" && strings.Contains(body, "<dt>Negotiated</dt>") {
			t.Error("a failed verification shows what was negotiated")
		}
	}
}

// The Web Server page tells apart what the web server can do in FIPS mode,
// whether the mode is in force, and whether that was verified.
func TestWebServerPageShowsFIPSMode(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	caps := system.Capabilities{Caddy: "v2.11.9", Go: "go1.27.5", Build: "v2.11.9-go1.27.5+v4_7b9623a3", Module: "v1.26.0-cd900eea",
		Groups: system.Values(system.Groups), Suites: system.Values(system.Suites)}
	off := system.Defaults().Web
	required := off
	required.FIPS, required.Groups = system.FIPSRequired, []string{"secp256r1", "secp384r1"}
	lacking := caps
	lacking.Groups = []string{"secp256r1"}
	const support = `<dt>FIPS 140-3 module</dt><dd>v1.26.0-cd900eea (<a href="https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581" rel="noreferrer">CMVP #5581</a>)</dd>`
	const verified, unverified = "<dt>Approved mode</dt><dd>Verified</dd>", "<dt>Approved mode</dt><dd>Not verified</dd>"
	for _, c := range []struct {
		when        string
		web         system.WebState
		wants, bans []string
	}{
		{"the web server lacks a group of the active settings", system.WebState{Capabilities: lacking, Active: &required},
			[]string{`<p class="problem">Caddy does not support the key exchange group `}, []string{"<dt>FIPS 140-3 mode</dt>"}},
		{"the root job of an earlier release reported", system.WebState{Capabilities: caps, Verified: &system.Verification{At: f.now}},
			[]string{support, "The active settings are reported within one minute."}, []string{"<dt>FIPS 140-3 mode</dt>", "<dt>Approved mode</dt>"}},
		{"the mode is off", system.WebState{Capabilities: caps, Active: &off, Verified: &system.Verification{At: f.now}},
			[]string{support, "<dt>FIPS 140-3 mode</dt><dd>Disabled</dd>", "Available. Approved mode is verified at each restart.", "> Required <small>Approved algorithms only.</small>"}, []string{"<dt>Approved mode</dt>", "Unavailable"}},
		{"the mode is on and verified", system.WebState{Capabilities: caps, Active: &required, Verified: &system.Verification{At: f.now}},
			[]string{support, "<dt>FIPS 140-3 mode</dt><dd>Required</dd>", verified}, []string{unverified}},
		{"the mode is on and its verification failed", system.WebState{Capabilities: caps, Active: &required, Verified: &system.Verification{At: f.now, Problem: "Approved mode was not verified."}},
			[]string{support, "<dt>FIPS 140-3 mode</dt><dd>Required</dd>", unverified}, []string{verified}},
		{"the mode is on and not verified yet", system.WebState{Capabilities: caps, Active: &required}, []string{unverified}, []string{verified}},
	} {
		f.rootStatus(system.Status{Web: c.web})
		body := f.request("GET", "/admin/web", session, nil).Body.String()
		for _, want := range c.wants {
			if !strings.Contains(body, want) {
				t.Errorf("while %s, the page lacks %q", c.when, want)
			}
		}
		for _, ban := range c.bans {
			if strings.Contains(body, ban) {
				t.Errorf("while %s, the page shows %q", c.when, ban)
			}
		}
	}
	// With the module, the mode is refused only for what it does not allow.
	w := f.request("POST", "/admin/web", session, url.Values{"tls": {"1.3"}, "group": {"x25519mlkem768", "x25519"}, "compress": {"zstd"}, "fips": {"required"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "FIPS mode does not allow the key exchange group X25519 (Curve25519).") || f.system.Request().Serial != 0 {
		t.Errorf("requiring FIPS mode with X25519: status %d, want 400 with \"FIPS mode does not allow the key exchange group X25519 (Curve25519).\" and nothing saved: %s", w.Code, w.Body)
	}
}

// The Web Server page applies the root job's checks, previews the policy
// without saving, and confirms a change that may shut the browser out.
func TestWebServerPolicyChoices(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	stock := system.Capabilities{Caddy: "v2.11.9", Go: "go1.27.4",
		Groups: []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1", "secp521r1"},
		Suites: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"}}
	defaults := system.Defaults().Web
	f.rootStatus(system.Status{Web: system.WebState{Capabilities: stock, Active: &defaults}})

	body := f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		`name="pqc" value="prefer" checked`, `name="group" value="secp256r1mlkem768" disabled> NIST P-256 &#43; ML-KEM-768 <small>Unsupported by the installed web server.</small>`,
		`name="group" value="x25519mlkem768" checked data-off="[name=pqc][value=off]"> X25519 &#43; ML-KEM-768 (recommended) <small><span class="pqc-off">Unsupported by the post-quantum configuration.</span></small>`,
		`name="group" value="x25519" checked data-off=":is([name=pqc][value=require], [name=fips][value=required])"> X25519 (Curve25519) <small><span class="pqc-require no-fips">Unsupported by the post-quantum configuration.</span>` +
			`<span class="fips no-pqc-require">Unsupported by the FIPS configuration.</span><span class="pqc-require fips">Unsupported by the post-quantum and FIPS configuration.</span></small>`,
		`name="tls" value="1.2" data-off="[name=pqc][value=require]"> TLS 1.3 and TLS 1.2 <small><span class="pqc-require">Unsupported by the post-quantum configuration.</span></small>`,
		`name="fips" value="required" disabled>`, "Unavailable: Caddy has no validated FIPS module.</p>", "An update builds Caddy with a validated module.</p>", "<dt>FIPS 140-3 module</dt><dd>Unavailable</dd>",
		"<h2>Active Configuration</h2>", `<dt>Key exchange</dt><dd class="lines"><code>X25519MLKEM768</code><code>x25519</code>`,
		"<dt>Web server</dt><dd>Caddy v2.11.9</dd>", "<dt>Go version</dt><dd>go1.27.4</dd>",
		"<dt>Listening ports</dt><dd>80/tcp, 443/tcp</dd>", `<option value="0" selected>Caddy default (1 minute)</option>`,
		`value="TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" checked> ECDHE-ECDSA with AES-128-GCM</label>`,
		`value="TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" checked disabled> ECDHE-RSA with AES-128-GCM <small>Unsupported by the installed web server.</small>`,
		`data-off="[name=fips][value=required]"> ECDHE-ECDSA with ChaCha20-Poly1305 <small><span class="fips">Unsupported by the FIPS configuration.</span></small>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	base := url.Values{"tls": {"1.3"}, "group": {"x25519mlkem768", "x25519"}, "pqc": {"prefer"}}
	with := func(changes url.Values) url.Values {
		form := url.Values{}
		maps.Copy(form, base)
		maps.Copy(form, changes)
		return form
	}
	for want, form := range map[string]url.Values{
		"is Required, but a classical group is selected":                          with(url.Values{"pqc": {"require"}}),
		"Post-quantum key exchange is Disabled, but a hybrid group is selected":   with(url.Values{"pqc": {"off"}}),
		"does not support the key exchange group NIST P-256 &#43; ML-KEM-768":     with(url.Values{"group": {"secp256r1mlkem768", "x25519"}}),
		"FIPS mode is unavailable: Caddy has no validated FIPS module":            with(url.Values{"fips": {"required"}}),
		"does not support the cipher suite TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": with(url.Values{"tls": {"1.2"}, "suite": {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}),
		"Unknown post-quantum mode":                                               with(url.Values{"pqc": {"maybe"}}),
		"Unknown HTTP listener setting":                                           with(url.Values{"http": {"redirect"}}),
		"Unknown timeout":                                                         with(url.Values{"idle_timeout": {"7"}}),
	} {
		if w := f.request("POST", "/admin/web", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) || f.system.Request().Serial != 0 {
			t.Errorf("choices that must be refused with %q: status %d, want 400 and nothing saved", want, w.Code)
		}
	}

	w := f.request("POST", "/admin/web", session, with(url.Values{"preview": {"1"}, "http": {"off"}, "http3": {"on"}}))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<dt>Listening ports</dt><dd>443/tcp, 443/udp</dd>") || f.system.Request().Serial != 0 ||
		!strings.Contains(w.Body.String(), `role="status">Successfully generated a preview without saving the settings.`) {
		t.Errorf("a preview: status %d, want 200, its notice, the ports of the previewed choices and nothing saved: %s", w.Code, w.Body)
	}

	w = f.request("POST", "/admin/web", session, with(url.Values{"group": {"x25519mlkem768"}, "pqc": {"require"}, "header_timeout": {"10"}}))
	request := f.system.Request().Web
	if w.Code != http.StatusOK || request.PQC != system.PQCRequire || request.HeaderTimeout != 10 || !strings.Contains(w.Body.String(), "select Confirm on this page within 3 minutes") {
		t.Errorf("requiring post-quantum key exchange: status %d, request %+v; want it saved with the notice to confirm: %s", w.Code, request, w.Body)
	}

	// The root job applied it and waits for a browser.
	active := request
	f.rootStatus(system.Status{Web: system.WebState{Capabilities: stock, Active: &active,
		Pending: &system.Pending{Serial: 1, Deadline: f.now.Add(3 * time.Minute)}}})
	if body := f.request("GET", "/admin/certificate", session, nil).Body.String(); !strings.Contains(body, `action="/admin/web/confirm"`) || !strings.Contains(body, `name="serial" value="1"`) ||
		!strings.Contains(body, `Select Confirm <span role="timer" data-left="180">by `) {
		t.Error("a page with the root job's status lacks the form that confirms the change, or the 180 seconds left for it")
	}
	if w := f.request("POST", "/admin/web/confirm", session, url.Values{"serial": {"2"}}); w.Code != http.StatusBadRequest || f.system.Request().Confirm != 0 {
		t.Errorf("confirming a change that does not wait: status %d, want 400 and nothing recorded", w.Code)
	}
	if w := f.request("POST", "/admin/web/confirm", session, url.Values{"serial": {"1"}}); w.Code != http.StatusOK || f.system.Request().Confirm != 1 ||
		!strings.Contains(w.Body.String(), "Successfully confirmed the change.") || !strings.Contains(w.Body.String(), `data-path="/admin/web"`) {
		t.Errorf("confirming the change: status %d, confirmation %d; want 200, 1 and the path the page is polled at, as the action answers no GET", w.Code, f.system.Request().Confirm)
	}
	if !strings.Contains(f.logs.String(), `"changed":"web server confirmed"`) {
		t.Error("the log does not record the confirmation")
	}
	// A change made while an earlier one waits is confirmed with it, also one
	// that refuses nothing, and the answer to its save says so.
	const both = "An earlier change is not confirmed yet. After the restart, select Confirm on this page within 3 minutes, or the settings from before both changes are restored."
	if strings.Contains(w.Body.String(), both) {
		t.Error("the answer to the first change speaks of an earlier one")
	}
	w = f.request("POST", "/admin/web", session, with(url.Values{"group": {"x25519mlkem768"}, "pqc": {"require"}, "header_timeout": {"10"}, "http3": {"on"}}))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), both) {
		t.Errorf("a change that refuses nothing, while an earlier one waits: status %d, want 200 and the notice to confirm both: %s", w.Code, w.Body)
	}
	// The choices in force are shown before the capabilities are known.
	f.rootStatus(system.Status{Web: system.WebState{Active: &active}})
	if body := f.request("GET", "/admin/web", session, nil).Body.String(); !strings.Contains(body, "<dt>Listening ports</dt><dd>80/tcp, 443/tcp</dd>") {
		t.Error("the page does not show the choices in force that the root job reported without its capabilities")
	}
}

// The Let's Encrypt card shows the root job's report; the agreement is
// accepted only as the page showed it.
func TestLetsEncryptCard(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	page := func() string { return f.request("GET", "/admin/certificate", session, nil).Body.String() }
	f.rootStatus(system.Status{ACME: system.ACMEState{Ready: "Not configured. Enter the credentials of the DNS provider dnsupdate on the TLS Certificate page."}})
	if body := page(); !strings.Contains(body, "Not configured. Enter the credentials of the DNS provider dnsupdate") || !strings.Contains(body, "<dt>Method</dt><dd>Manual</dd>") ||
		strings.Contains(body, `value="renew"`) || strings.Count(body, `class="problem"`) != 1 ||
		!strings.Contains(body, `<option value="dnsupdate" selected>dnsupdate</option>`) {
		// The one problem is the layout's empty notice: an unused feature
		// is no problem.
		t.Error("an unconfigured kiosk's card")
	}
	// The main button asks for a certificate until certificates are turned
	// on with the agreement that the CA names, and a test alone is beside
	// it until they are on. Enter in a field asks for a test: the form's
	// first button.
	const first, only, on, second = `<button name="do" value="test" hidden></button>`, `<button class="primary" name="do" value="test">`,
		`<button class="primary" name="do" value="on">`, `<button name="do" value="test"><svg`
	buttons := func(what, body string, primary string, beside bool) {
		t.Helper()
		form := body[strings.Index(body, `action="/admin/certificate/acme" class="columns"`):]
		if !strings.Contains(form[:strings.Index(form, `<fieldset>`)], first) {
			t.Errorf("%s: the form does not begin with the hidden button that makes Enter save and test", what)
		}
		if strings.Contains(form, only) != (primary == only) || strings.Contains(form, on) != (primary == on) || strings.Contains(form, second) != beside {
			t.Errorf("%s: want the primary button %s, and Test only beside it: %t: %s", what, primary, beside, form)
		}
	}
	const unnamed = "Displayed within seconds of Get certificate or Test only."
	if body := page(); !strings.Contains(body, unnamed) || strings.Contains(body, `name="terms"`) || strings.Contains(body, `<ol class="steps">`) {
		t.Error("before the CA named its agreement, the card does not say which buttons bring it, has a box for it, or shows a progress of nothing")
	} else {
		buttons("before the CA named its agreement", body, on, true)
	}
	for value, want := range map[[2]string]string{{"smtp", ""}: "Unknown validation method.", {"", "Not A Code"}: "Unknown DNS provider."} {
		form := url.Values{"do": {"test"}, "name": {"kiosk.example.com"}, "method": {value[0]}, "provider": {value[1]}}
		if w := f.request("POST", "/admin/certificate/acme", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("the method %q and provider %q: %d, want 400 with %q", value[0], value[1], w.Code, want)
		}
	}
	// A rejected form comes back as it was sent, and the page does not show
	// its hostname as one in use.
	w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"test"}, "name": {"kiosk.local"}, "contact": {"it@example.com"}, "key": {"rsa3072"}, "method": {"http"}, "provider": {"route53"}})
	for _, want := range []string{`name="name" value="kiosk.local"`, `name="contact" value="it@example.com"`, `name="key" value="rsa3072" checked`, `name="method" value="http" checked`, `<option value="route53" selected>route53</option>`, "<dt>Method</dt><dd>Manual</dd>"} {
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("a rejected form: status %d, want 400 and %s", w.Code, want)
		}
	}
	// Before the CA has named its agreement, Get certificate asks for the
	// test that brings it and turns nothing on. The report that the root job
	// made before the request is not held against the test.
	const starting, blocked = "<span>Test: starting</span></li>", "<span>Test: Not configured. Enter the credentials of the DNS provider dnsupdate on the TLS Certificate page.</span></li>"
	get := url.Values{"do": {"on"}, "name": {"kiosk.example.com"}}
	w = f.request("POST", "/admin/certificate/acme", session, get)
	asked := f.system.Request()
	if a := asked.ACME; w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "The subscriber agreement is requested from the certificate authority and displayed within seconds") ||
		a.On || a.Test != asked.Serial || !strings.Contains(w.Body.String(), starting) || !strings.Contains(w.Body.String(), `<div class="slot" id="progress" data-live="2">`) {
		t.Errorf("Get certificate before the CA named its agreement: status %d and the request %+v; want 200, the notice that the agreement comes, a test asked for, nothing turned on and the test shown as starting: %s", w.Code, a, w.Body)
	}
	// Pressed again while that test has not reported, the button asks for no
	// second one, which would run for minutes ahead of the order.
	for _, do := range []string{"on", "test"} {
		get.Set("do", do)
		w = f.request("POST", "/admin/certificate/acme", session, get)
		if a := f.system.Request().ACME; w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "A test of these settings is in progress. Its progress is displayed below.") || a.Test != asked.Serial {
			t.Errorf("the button %q pressed again before the test reported: status %d and the test %d; want 200, the notice that the test has not ended and the test %d as before: %s", do, w.Code, a.Test, asked.Serial, w.Body)
		}
	}
	// Other choices are another test, also while the first has not reported.
	get.Set("contact", "it@example.com")
	if f.request("POST", "/admin/certificate/acme", session, get); f.system.Request().ACME.Test != f.system.Request().Serial {
		t.Error("the button pressed again with another contact address asked for no test of the new choices")
	}
	// Once the root job has answered, what keeps the client from running is
	// the test's result, and nothing more comes by itself.
	f.rootStatus(system.Status{ACME: system.ACMEState{Ready: "Not configured. Enter the credentials of the DNS provider dnsupdate on the TLS Certificate page."}})
	if body := page(); !strings.Contains(body, blocked) || strings.Contains(body, starting) || !strings.Contains(body, `<div class="slot" id="progress">`) {
		t.Errorf("the card when the client cannot run the test that was asked for: want the reason as the test's line, no start and no refresh: %s", body)
	}
	if w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"off"}}); w.Code != http.StatusOK {
		t.Fatalf("turning off: %d", w.Code)
	}
	terms := "https://ca.example.net/terms.pdf"
	form := url.Values{"do": {"test"}, "name": {"Kiosk.Example.com"}, "contact": {"it@example.com"}, "key": {"rsa3072"},
		"method": {system.MethodPersist}, "provider": {"cloudflare"}}
	w = f.request("POST", "/admin/certificate/acme", session, form)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully saved the settings. A test order is placed") {
		t.Fatalf("save and test: %d %s", w.Code, w.Body)
	}
	// The agreement and the progress of the test follow the test beside a
	// form that is being filled in.
	for _, want := range []string{`<fieldset id="agreement" data-live="2">`, `<div class="slot" id="progress" data-live="2">`, starting,
		"A run takes from seconds to a few minutes."} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the answer to save and test lacks %s", want)
		}
	}
	a := f.system.Request().ACME
	if a.Name != "kiosk.example.com" || a.Contact != "it@example.com" || a.Key != certs.KeyRSA || a.Test != f.system.Request().Serial || a.On || a.Terms != "" ||
		a.Method != system.MethodPersist || a.Provider != "" {
		t.Errorf("saved %+v", a)
	}
	if body := page(); !strings.Contains(body, `value="persist" checked> Persistent DNS record (DNS-PERSIST-01) <small>A draft standard that`) ||
		!strings.Contains(body, `name="source" value="acme" checked`) {
		t.Error("the page does not open on Let's Encrypt with DNS-PERSIST-01 chosen, as a draft")
	}
	if !strings.Contains(f.logs.String(), `"changed":"lets encrypt test"`) || strings.Contains(f.logs.String(), "it@example.com") {
		t.Error("the log does not record the test, or names the contact")
	}

	// The test reached the CA, which named its agreement. Until Let's
	// Encrypt is turned on, the card gives the date to renew by by hand.
	served, err := certs.SelfSigned([]string{"kiosk.example.com"}, "", f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.rootAnswers("", served)
	f.rootLists(cloudflareLists, updateLists, bareLists)
	at := f.now.Add(-time.Hour)
	f.rootStatus(system.Status{ACME: system.ACMEState{Client: "lego 5.5.2", Terms: terms,
		Binding: true, Tested: &system.ACMERun{At: at, Serial: f.system.Request().Serial, Name: a.Name, Key: a.Key, Method: a.Method,
			Record:  `_validation-persist.kiosk.example.com TXT "letsencrypt.org; accounturi=https://ca.example.net/acct/1"`,
			Steps:   []system.Step{{Name: "Hostname"}, {Name: "Certificate authority", Problem: system.Unaccepted(terms)}},
			Problem: system.Unaccepted(terms)}}})
	body := page()
	for _, want := range []string{`<code id="record">_validation-persist.kiosk.example.com TXT &#34;letsencrypt.org; accounturi=`,
		`name="terms" value="` + terms + `" >`, "<span>Hostname: passed</span></li>", "<span>Subscriber agreement: accept it and select Get certificate.</span></li>", `<li class="wait">`,
		"<dd>lego 5.5.2</dd>", `value="rsa3072" checked`,
		`<option value="cloudflare">Cloudflare (cloudflare)</option><option value="dnsupdate" selected>DNS Update (RFC2136) (dnsupdate)</option><option value="bare">bare</option>`,
		"<dt>Account binding</dt><dd>Configured</dd>", "<dt>Renew by</dt>", `<fieldset id="agreement">`, `<div class="slot" id="progress">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the card lacks %q", want)
		}
	}
	if strings.Contains(body, "listed here once the ACME client is installed") || strings.Contains(body, unnamed) {
		t.Error("the card says the providers or the agreement are not known yet")
	}
	// Every first test stops at the agreement, which is no failure, and
	// nothing more comes until it is accepted.
	if strings.Contains(body, `<li class="fail">`) || strings.Contains(body, "A run takes from seconds") || strings.Contains(body, "<span>Order: ") {
		t.Errorf("the card of a test that stopped at the agreement shows a failure, a run to wait for, or an order before certificates are turned on: %s", body)
	}
	// The agreement is known: a certificate is the next thing to ask for.
	buttons("once the CA named its agreement", body, on, true)
	// A test that has reported is run again when the same form asks for it.
	if f.request("POST", "/admin/certificate/acme", session, form); f.system.Request().ACME.Test != f.system.Request().Serial {
		t.Error("the form sent again after its test reported asked for no test")
	}
	// The served certificate is the self-signed one: Let's Encrypt installed
	// none, and the card must not claim it.
	if strings.Contains(body, "<dt>Installed</dt>") {
		t.Errorf("the card after a test, while a self-signed certificate is served, says when Let's Encrypt installed the certificate: %s", body)
	}
	for terms, want := range map[string]string{"https://ca.example.net/old.pdf": "the subscriber agreement changed", "": "The subscriber agreement must be accepted."} {
		form := url.Values{"do": {"on"}, "name": {"kiosk.example.com"}, "terms": {terms}}
		if w := f.request("POST", "/admin/certificate/acme", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) || f.system.Request().ACME.On {
			t.Errorf("turning on with the agreement %q: %d, want 400 with %q", terms, w.Code, want)
		}
	}
	form = url.Values{"do": {"on"}, "name": {"kiosk.example.com"}, "terms": {terms}, "key": {"rsa3072"}}
	if w := f.request("POST", "/admin/certificate/acme", session, form); w.Code != http.StatusOK || !f.system.Request().ACME.On || f.system.Request().ACME.Terms != terms {
		t.Errorf("turning on: %d %+v", w.Code, f.system.Request().ACME)
	} else {
		buttons("once certificates are turned on", w.Body.String(), only, false)
	}
	if body := page(); !strings.Contains(body, `data-confirm="Disable Let's Encrypt? Its settings and the saved DNS provider credentials are deleted. The active certificate remains until it expires or is replaced."`) ||
		strings.Contains(body, "is removed") {
		t.Errorf("the question before turning off does not say what stays, or says that the ACME client is removed: %s", body)
	}

	// Installed and served: the card says where the active certificate is from.
	f.rootAnswers("", served)
	request := f.system.Request()
	passed := request.ACME.For(at, request.Serial)
	passed.Steps = []system.Step{{Name: "Hostname"}, {Name: "Test order"}}
	installed := system.ACMEState{Terms: terms, Installed: at, Succeeded: at, Next: f.now.Add(23 * time.Hour), Tested: &passed, Ordered: &passed,
		Certificate: certs.Describe(served.Leaf, nil).Fingerprint, Uninstalled: "The issued certificate is not for kiosk.example.com alone."}
	f.rootStatus(system.Status{ACME: installed})
	body = page()
	for _, want := range []string{"<dt>Installed</dt>", "<dt>Next attempt</dt>", `<li class="pass">`, "<span>Hostname: passed</span>", "<span>Test: passed, ", "<span>Order: passed, ", "<span>Install: active since ",
		"is not for kiosk.example.com alone", `value="renew"`, `name="terms" value="` + terms + `" checked>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the card of an installed certificate lacks %q", want)
		}
	}
	// A certificate that could not be installed is the install's line, and
	// an order that failed the order's.
	installed.Certificate, installed.Ordered = "", &system.ACMERun{At: at, Name: passed.Name, Key: passed.Key, Problem: "The ACME client failed: rate limited."}
	f.rootStatus(system.Status{ACME: installed})
	for _, want := range []string{"<span>Order: The ACME client failed: rate limited.</span>", "<span>Install: The issued certificate is not for kiosk.example.com alone.</span>"} {
		if body := page(); !strings.Contains(body, want) || strings.Count(body, `<li class="fail">`) != 2 {
			t.Errorf("the card of an order and an install that failed lacks %q as one of two failed lines: %s", want, body)
		}
	}
	installed.Certificate, installed.Ordered = certs.Describe(served.Leaf, nil).Fingerprint, &passed
	f.rootStatus(system.Status{ACME: installed})
	body = page()
	if strings.Contains(body, "<dt>Renew by</dt>") {
		t.Error("the card of a certificate that Let's Encrypt renews gives a date to renew it by hand")
	}
	// The page follows a run to its result, also after the root job answered
	// the request that started it.
	const follows = `id="renewal" data-live="2">`
	if strings.Contains(body, follows) {
		t.Error("the page is refreshed although the ACME client does not run")
	}
	began := f.now.Add(-83 * time.Second)
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Running: true, Started: began, Tested: &passed}})
	if body := page(); !strings.Contains(body, follows) || !strings.Contains(body, "<dt>Status</dt><dd>In progress</dd>") {
		t.Errorf("while the ACME client runs, the page is not refreshed, or does not say so: %s", body)
	} else if !strings.Contains(body, `id="progress" data-live="2">`) || !strings.Contains(body, "<span>Test: passed, ") || !strings.Contains(body, "<span>Order: running for 1:23</span>") ||
		strings.Contains(body, "<span>Test: running") || strings.Contains(body, `id="agreement" data-live`) {
		// An order follows the test that passed, whose steps stay. The
		// agreement that is shown stays too: a tick on it would otherwise
		// accept another one.
		t.Errorf("while an order runs, the progress is not followed, lacks the test that the order follows or the order's time, or the agreement shown is followed: %s", body)
	}
	// The certificate will not cover the name this page is open at, which the
	// card says before the web server restarts with it.
	const elsewhere = "After installation, open this page at <code>kiosk.example.com</code>. The certificate does not cover <code>visitor.example.com</code>."
	if !strings.Contains(page(), elsewhere) || strings.Contains(body, elsewhere) {
		t.Error("the card says where to open the page after the install while nothing runs, or does not say so while an order runs")
	}
	// A test that passed is followed by its order without another request,
	// so the page follows until the order has started.
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &passed}})
	if body := page(); !strings.Contains(body, "<span>Order: starting</span>") || !strings.Contains(body, `id="progress" data-live="2">`) {
		t.Errorf("after a test that passed and before its order, the card does not show the order as starting, or is not followed: %s", body)
	}
	// A test that was asked for has not reported: the steps of the test
	// before it are not shown as its own, running or not yet started.
	earlier := passed
	earlier.Serial = request.ACME.Test - 1
	for running, want := range map[bool]string{true: "<span>Test: running for 1:23</span>", false: starting} {
		f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Running: running, Started: began, Tested: &earlier}})
		if body := page(); !strings.Contains(body, want) || strings.Contains(body, "<span>Test: passed") || !strings.Contains(body, `id="progress" data-live="2">`) ||
			!strings.Contains(body, "<span>Order: pending a passed test</span>") || !strings.Contains(body, "<span>Install: pending an issued certificate</span>") {
			t.Errorf("while the test that was asked for has not reported (running: %t), the progress lacks %s or the order that waits for it, shows the test before it, or is not followed: %s", running, want, body)
		}
	}
	// The order matters: resume ends the pause before it, and the cards below
	// are those of a renewal that is not paused.
	for _, button := range []struct {
		do    string
		check func(system.ACME) bool
	}{
		{"renew", func(a system.ACME) bool { return a.Renew == f.system.Request().Serial && a.On }},
		{"pause", func(a system.ACME) bool { return a.Paused && a.On }},
		{"resume", func(a system.ACME) bool { return !a.Paused && a.On }},
	} {
		if w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {button.do}}); w.Code != http.StatusOK || !button.check(f.system.Request().ACME) {
			t.Errorf("%s: %d %+v", button.do, w.Code, f.system.Request().ACME)
		}
	}
	if f.system.Request().Serial <= request.Serial {
		t.Error("the buttons saved nothing")
	}
	// A paused renewal orders nothing, which the progress says in place of
	// an order about to start.
	f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"pause"}})
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &passed}})
	if body := page(); !strings.Contains(body, "<span>Order: renewal is paused</span>") || strings.Contains(body, `id="progress" data-live`) {
		t.Errorf("the card of a paused renewal whose test passed does not say that the order is paused, or is followed: %s", body)
	}
	f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"resume"}})
	// The root job orders nothing until a test of the choices has passed, or
	// while something it needs is missing, so the card neither names a next
	// attempt nor takes a request for one.
	const untested = "no test of these settings has passed. Select Save and test."
	failed, other := passed, passed
	failed.Problem, other.Name = "The name server refused the update.", "other.example.com"
	failed.Steps = []system.Step{{Name: "Hostname"}, {Name: "Test order", Problem: failed.Problem}}
	// A test that was asked for, and that the root job answered without ever
	// starting a run, came with a request copied from another server: none
	// starts, and the card follows none.
	for name, tt := range map[string]struct {
		tested                    *system.ACMERun
		ready, want, status, line string
	}{
		"the last test failed":                  {&failed, "", untested, "Enabled", `<li class="fail">` + "\x00<span>Test order: The name server refused the update.</span>"},
		"the last test was of another hostname": {&other, "", untested, "Enabled", "<span>Order: pending a passed test</span>"},
		"there was no test":                     {nil, "", untested, "Enabled", "<span>Order: pending a passed test</span>"},
		"port 80 is closed since the last test": {&passed, "Port 80 is closed.", "the ACME client is not ready. Port 80 is closed.", "Enabled", "<span>Order: pending the ACME client</span>"},
	} {
		serial := f.system.Request().Serial
		f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Next: f.now.Add(23 * time.Hour), Tested: tt.tested, Ready: tt.ready}})
		body := page()
		if strings.Contains(body, "<dt>Next attempt</dt>") || !strings.Contains(body, "<dt>Status</dt><dd>"+tt.status+"</dd>") {
			t.Errorf("the card when %s: want the status %s and no next attempt: %s", name, tt.status, body)
		}
		for part := range strings.SplitSeq(tt.line, "\x00") {
			if !strings.Contains(body, part) {
				t.Errorf("the card when %s lacks %s in its progress: %s", name, part, body)
			}
		}
		w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"renew"}})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Failed to check the renewal: "+tt.want) || f.system.Request().Serial != serial {
			t.Errorf("renewing when %s: %d, want 400, the reason %q and nothing requested: %s", name, w.Code, tt.want, w.Body)
		}
	}
	// The CA names a newer agreement than the accepted one: the box is not
	// ticked, or saving the card would accept a text nobody read.
	newer := "https://ca.example.net/terms-2.pdf"
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: newer}})
	if body := page(); !strings.Contains(body, `name="terms" value="`+newer+`" >`) {
		t.Errorf("the card after the CA named the agreement %s, while %s is the accepted one, lacks the agreement's box without a tick: %s", newer, terms, body)
	} else {
		// Accepting it is what the main button is for again.
		buttons("once the CA named a newer agreement", body, on, false)
	}
	if w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"order"}}); w.Code != http.StatusBadRequest {
		t.Errorf("an unknown action: %d", w.Code)
	}
	if w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"off"}}); w.Code != http.StatusOK || f.system.Request().ACME != (system.ACME{}) {
		t.Errorf("turning off: %d %+v", w.Code, f.system.Request().ACME)
	}
	if w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"renew"}}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Let&#39;s Encrypt is disabled.") {
		t.Errorf("renewing while off: %d, want 400 and that reason: %s", w.Code, w.Body)
	}
}

// An Administrator enters the DNS provider's credentials on the card, in the
// fields that the ACME client lists for the provider that the list shows as
// chosen. Every provider is there to choose from once the client is
// installed, before anything is saved, and choosing one shows its fields
// without saving. A value goes to the service's own file and nowhere else: no
// page, log line or request to the root job holds one.
func TestLetsEncryptCardTakesTheCredentialsOfTheDNSProvider(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	const post, server, secret, other = "/admin/certificate/acme", "ns.example.net:5353", "c2VjcmV0LXZhbHVlLW9mLXRoZS1rZXk=", "198.51.100.7:53"
	// Every answer and every page is searched for the values, so no step of
	// the story can show one.
	shown := func(what, body string) string {
		t.Helper()
		for _, value := range []string{server, secret, other, "token-of-the-other-provider", "/etc/shadow"} {
			if strings.Contains(body, value) || strings.Contains(body, html.EscapeString(value)) {
				t.Errorf("%s contains the value %q of a variable", what, value)
			}
		}
		if strings.Contains(body, `name="var.`) && !strings.Contains(body, `type="password" name="var.`) {
			t.Errorf("%s has a field of a variable that is not a password field", what)
		}
		if found := regexp.MustCompile(`name="var\.[^>]*value=`).FindString(body); found != "" {
			t.Errorf("%s has a field of a variable with a value: %s", what, found)
		}
		return body
	}
	page := func() string {
		t.Helper()
		return shown("the page", f.request("GET", "/admin/certificate", session, nil).Body.String())
	}
	send := func(what string, status int, want string, form url.Values) string {
		t.Helper()
		form.Set("name", cmp.Or(form.Get("name"), "kiosk.example.com"))
		form.Set("do", cmp.Or(form.Get("do"), "test"))
		before := f.system.Request().Serial
		w := f.request("POST", post, session, form)
		if w.Code != status || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: status %d, want %d and %q: %s", what, w.Code, status, want, w.Body)
		}
		if saved := f.system.Request().Serial != before; saved != (status == http.StatusOK) {
			t.Errorf("%s: the choices were saved: %t, want that only for an accepted form", what, saved)
		}
		return shown("the answer when "+what, w.Body.String())
	}
	stored := func(what, provider string, values map[string]string) {
		t.Helper()
		got := f.system.Credentials()
		if len(values) == 0 {
			provider = ""
		}
		if got.Provider != provider || !maps.Equal(got.Values, values) {
			t.Errorf("after %s the stored credentials are those of %q with the variables %v, want %q with %v", what, got.Provider, slices.Sorted(maps.Keys(got.Values)),
				provider, slices.Sorted(maps.Keys(values)))
		}
	}
	// A preview answers with the form as it was sent and the fields of its
	// provider. It saves nothing, asks the root job for nothing, and is no
	// change for the log.
	preview := func(what string, status int, want string, form url.Values) string {
		t.Helper()
		form.Set("preview", "provider")
		request, kept, logged := f.system.Request(), f.system.Credentials(), strings.Count(f.logs.String(), `"changed"`)
		w := f.request("POST", post, session, form)
		if w.Code != status || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: status %d, want %d and %q: %s", what, w.Code, status, want, w.Body)
		}
		if after, has := f.system.Request(), f.system.Credentials(); after.Serial != request.Serial || after.ACME != request.ACME ||
			has.Provider != kept.Provider || !maps.Equal(has.Values, kept.Values) || strings.Count(f.logs.String(), `"changed"`) != logged {
			t.Errorf("%s: the preview changed the request to the root job (%+v), the stored credentials (of %q) or the log; want nothing saved", what, after.ACME, has.Provider)
		}
		if !strings.Contains(w.Body.String(), `name="source" value="acme" checked`) {
			t.Errorf("%s: the answer does not open on the form it answers", what)
		}
		return shown("the answer when "+what, w.Body.String())
	}
	const part, live, soon = `<fieldset class="provider" id="provider">`, `<fieldset class="provider" id="provider" data-live="2">`,
		"Listed once the ACME client is installed, within one minute."
	const options = `<option value="cloudflare">Cloudflare (cloudflare)</option><option value="dnsupdate" selected>DNS Update (RFC2136) (dnsupdate)</option><option value="bare">bare</option>`
	const unlisted, fields = "Provider must be one of the listed DNS providers.", "Successfully listed the fields of "

	// A kiosk before the root job's first minute: the client lists nothing
	// yet. The part says so and is followed until it does.
	if body := page(); !strings.Contains(body, live) || !strings.Contains(body, soon) || strings.Contains(body, `name="var.`) ||
		strings.Contains(body, `name="preview"`) || strings.Contains(body, "data-now") ||
		!strings.Contains(body, `<select name="provider" aria-describedby="provider-hint"><option value="dnsupdate" selected>dnsupdate</option></select>`) {
		t.Errorf("the card before the client is installed: want the part followed, with the note %q, the default provider alone and no field or preview: %s", soon, body)
	}
	send("values are sent before the providers are listed", http.StatusBadRequest, "The DNS providers are not listed yet. Enter the credentials after they are listed.",
		url.Values{"var.DNSUPDATE_NAMESERVER": {server}})
	stored("a refused form", "", nil)
	preview("a provider is chosen before the providers are listed", http.StatusBadRequest, unlisted, url.Values{"provider": {"cloudflare"}})

	// A new installation a minute later: every provider is there to choose
	// from, with the fields of the default one, and nothing was saved for it.
	f.rootLists(cloudflareLists, updateLists, bareLists)
	body := page()
	for _, want := range []string{part, `<select name="provider" data-now>` + options + `</select>`,
		`<button name="preview" value="provider" formnovalidate>`, "<span>Show fields</span></button>",
		`<label>DNSUPDATE_NAMESERVER <input type="password" name="var.DNSUPDATE_NAMESERVER" maxlength="4096" autocomplete="new-password" aria-describedby="var-DNSUPDATE_NAMESERVER-hint"></label>`,
		`<p class="note" id="var-DNSUPDATE_NAMESERVER-hint">Network address in the form &#34;host&#34; or &#34;host:port&#34;</p>`,
		"<summary>Additional configuration</summary>", `<p class="note" id="var-DNSUPDATE_TSIG_SECRET-hint">Secret key payload.</p>`,
		`<label>DNSUPDATE_TTL <input type="password" name="var.DNSUPDATE_TTL" maxlength="4096" autocomplete="new-password"></label>`,
		`name="source" value="import" checked`} {
		if !strings.Contains(body, want) {
			t.Errorf("the card of a new installation lacks %s", want)
		}
	}
	if strings.Contains(body, "A value is saved") || strings.Contains(body, `name="replace"`) || strings.Contains(body, "DNSUPDATE_TTL-hint") ||
		strings.Contains(body, soon) || strings.Contains(body, "CLOUDFLARE_") || f.system.Request().Serial != 0 {
		t.Errorf("the card of a new installation marks a value as saved, offers to replace them, has a hint for a variable without a description, "+
			"still waits for the list, shows another provider's fields, or something was saved for it: %s", body)
	}
	// The client's two groups: what it calls additional follows the summary.
	// For RFC 2136 that is the key, without which nothing can be entered, so
	// a provider with fewer than two credentials shows them all.
	if at := strings.Index(body, "<summary>Additional"); strings.Index(body, `name="var.DNSUPDATE_NAMESERVER"`) > at || strings.Index(body, `name="var.DNSUPDATE_TSIG_SECRET"`) < at ||
		!strings.Contains(body, "<details open>") {
		t.Error("the credentials are not above the additional configuration, an optional variable is not in it, or it is folded for a provider with one credential")
	}

	// Choosing another provider shows its fields. The rest of the form
	// comes back as it was typed, without what was typed for the provider
	// shown before; a provider with two credentials folds the rest.
	body = preview("another provider is chosen", http.StatusOK, fields+"Cloudflare without saving the settings.",
		url.Values{"provider": {"cloudflare"}, "name": {"typed.example.com"}, "contact": {"it@example.com"}, "key": {"rsa3072"}, "method": {""}, "do": {"on"},
			"var.DNSUPDATE_NAMESERVER": {other}, "var.CLOUDFLARE_DNS_API_TOKEN": {"token-of-the-other-provider"}, "replace": {"on"}})
	for _, want := range []string{part, `name="name" value="typed.example.com"`, `name="contact" value="it@example.com"`, `name="key" value="rsa3072" checked`, `name="method" value="" checked`,
		`<option value="cloudflare" selected>Cloudflare (cloudflare)</option><option value="dnsupdate">DNS Update (RFC2136) (dnsupdate)</option>`,
		`name="var.CLOUDFLARE_EMAIL"`, `name="var.CLOUDFLARE_DNS_API_TOKEN"`, "<details>", `name="var.CLOUDFLARE_TTL"`, "<dt>Method</dt><dd>Manual</dd>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the answer to a chosen provider lacks %s", want)
		}
	}
	if strings.Contains(body, "DNSUPDATE_") || strings.Contains(body, "A value is saved") || strings.Contains(body, `name="replace"`) || strings.Contains(body, "<details open>") {
		t.Errorf("the answer to a chosen provider has a field of the provider shown before, marks a value as saved, or unfolds the additional configuration: %s", body)
	}
	if body := preview("a provider without variables is chosen", http.StatusOK, fields+"bare without saving the settings.", url.Values{"provider": {"bare"}, "method": {system.MethodHTTP}}); strings.Contains(body, `name="var.`) ||
		!strings.Contains(body, "No variable of this provider can be entered here.") || !strings.Contains(body, `<option value="bare" selected>bare</option>`) ||
		!strings.Contains(body, `name="method" value="http" checked`) || strings.Contains(body, "<details") {
		t.Errorf("the answer to a chosen provider without variables: want it chosen, with a note and no field: %s", body)
	}
	for what, code := range map[string]string{"a provider that the client does not list": "zonomi", "something that is no code": "Not A Code", "the provider that runs a program": "exec"} {
		if body := preview(what+" is chosen", http.StatusBadRequest, unlisted, url.Values{"provider": {code}}); strings.Contains(body, `name="var.`) ||
			!strings.Contains(body, `<option value="`+code+`" selected>`+code+`</option><option value="cloudflare">`) || !strings.Contains(body, "The ACME client does not list this provider.") {
			t.Errorf("the answer when %s is chosen: want it shown as chosen, before the listed ones, with a note and no field: %s", what, body)
		}
	}

	send("values are sent", http.StatusOK, "Successfully saved the settings.", url.Values{"var.DNSUPDATE_NAMESERVER": {server}, "var.DNSUPDATE_TSIG_SECRET": {secret}, "var.DNSUPDATE_TTL": {""}})
	stored("the first values", "dnsupdate", map[string]string{"DNSUPDATE_NAMESERVER": server, "DNSUPDATE_TSIG_SECRET": secret})
	body = page()
	for _, want := range []string{`autocomplete="new-password" placeholder="************" aria-describedby="var-DNSUPDATE_NAMESERVER-hint">`,
		`<p class="note" id="var-DNSUPDATE_NAMESERVER-hint">A value is saved. Leave blank to keep it. Network address`,
		`<p class="note" id="var-DNSUPDATE_TSIG_SECRET-hint">A value is saved. Leave blank to keep it. Secret key payload.</p>`, `<input type="checkbox" name="replace">`,
		"<details open>", `name="source" value="acme" checked`} {
		if !strings.Contains(body, want) {
			t.Errorf("the card with two saved values lacks %s", want)
		}
	}
	if strings.Count(body, "A value is saved") != 2 {
		t.Errorf("the card marks %d variables as saved, want the 2 that have a value", strings.Count(body, "A value is saved"))
	}
	// The values are those of the saved provider: another one's fields show
	// none as saved.
	if body := preview("another provider is chosen beside saved values", http.StatusOK, fields+"Cloudflare", url.Values{"provider": {"cloudflare"}, "name": {"kiosk.example.com"}}); strings.Contains(body, "A value is saved") ||
		strings.Contains(body, `name="replace"`) {
		t.Errorf("the answer to another chosen provider marks a value as saved or offers to replace the saved ones: %s", body)
	}

	// A blank field keeps its value, and a variable alone is added to them.
	send("one more value is sent", http.StatusOK, "Successfully saved", url.Values{"var.DNSUPDATE_TTL": {"300"}, "var.DNSUPDATE_NAMESERVER": {""}})
	both := map[string]string{"DNSUPDATE_NAMESERVER": server, "DNSUPDATE_TSIG_SECRET": secret, "DNSUPDATE_TTL": "300"}
	stored("a value for a third variable", "dnsupdate", both)

	// A refused form stores nothing and comes back without its values. The CA
	// has named its agreement: until then, a form that accepts none only
	// asks for the test that brings it.
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: "https://ca.example.net/terms.pdf"}})
	for what, tt := range map[string]struct {
		form url.Values
		want string
	}{
		"a value has a tab":                                     {url.Values{"var.DNSUPDATE_TSIG_SECRET": {"/etc/shadow\t"}}, "DNSUPDATE_TSIG_SECRET must be a single line without tabs or other control characters."},
		"a variable names a file":                               {url.Values{"var.DNSUPDATE_TSIG_FILE": {"/etc/shadow"}}, "Unknown variable of the DNS provider dnsupdate."},
		"a variable is another provider's":                      {url.Values{"var.CLOUDFLARE_DNS_API_TOKEN": {"token-of-the-other-provider"}}, "CLOUDFLARE_DNS_API_TOKEN is not a variable of the DNS provider dnsupdate."},
		"a variable is the program's own":                       {url.Values{"var.LEGO_PATH": {"/etc/shadow"}}, "Unknown variable of the DNS provider dnsupdate."},
		"the hostname is refused":                               {url.Values{"name": {"kiosk.local"}, "var.DNSUPDATE_NAMESERVER": {other}, "replace": {"on"}}, "The hostname ends in .local"},
		"the agreement is not accepted":                         {url.Values{"do": {"on"}, "var.DNSUPDATE_NAMESERVER": {other}, "replace": {"on"}}, "The subscriber agreement must be accepted."},
		"the agreement is another one":                          {url.Values{"do": {"on"}, "terms": {"https://ca.example.net/old.pdf"}, "var.DNSUPDATE_NAMESERVER": {other}, "replace": {"on"}}, "the subscriber agreement changed"},
		"another provider is chosen with the first one's value": {url.Values{"provider": {"cloudflare"}, "var.DNSUPDATE_NAMESERVER": {other}}, "DNSUPDATE_NAMESERVER is not a variable of the DNS provider cloudflare."},
		"an unlisted provider is chosen with a value":           {url.Values{"provider": {"zonomi"}, "var.DNSUPDATE_NAMESERVER": {other}}, "The ACME client lists no DNS provider zonomi."},
		"an unknown provider is chosen":                         {url.Values{"provider": {"exec"}, "var.DNSUPDATE_NAMESERVER": {other}}, "Unknown DNS provider."},
	} {
		tt.form.Set("contact", "it@example.com")
		if body := send(what, http.StatusBadRequest, tt.want, tt.form); !strings.Contains(body, `name="source" value="acme" checked`) {
			t.Errorf("the answer when %s does not open on the form it answers", what)
		}
		stored("the refused form in which "+what, "dnsupdate", both)
	}
	if f.system.Request().ACME.Contact != "" {
		t.Error("a refused form saved its contact address")
	}

	// Another method does not use the fields, which a browser hides: what
	// they hold is not stored, and the saved values stay for the way back.
	// The fields stay in the page, where a change back to DNS-01 shows them
	// without a request.
	if body := send("the method is HTTP-01", http.StatusOK, "Successfully saved", url.Values{"method": {system.MethodHTTP}, "var.DNSUPDATE_NAMESERVER": {other}, "replace": {"on"}}); !strings.Contains(body, `name="var.DNSUPDATE_NAMESERVER"`) ||
		strings.Count(body, "A value is saved") != 3 {
		t.Errorf("the card with HTTP-01 chosen lacks the fields of the DNS provider, or does not mark its 3 saved values: %s", body)
	}
	stored("a form with HTTP-01", "dnsupdate", both)

	send("the saved values are replaced", http.StatusOK, "Successfully saved", url.Values{"var.DNSUPDATE_NAMESERVER": {other}, "replace": {"on"}})
	stored("a replacement", "dnsupdate", map[string]string{"DNSUPDATE_NAMESERVER": other})
	send("the saved values are replaced by none", http.StatusOK, "Successfully saved", url.Values{"replace": {"on"}})
	stored("a replacement by nothing", "", nil)
	send("a value is sent again", http.StatusOK, "Successfully saved", url.Values{"var.DNSUPDATE_NAMESERVER": {server}})

	// Another provider is saved without a value: the first one's stay, and
	// no page marks them as saved for the second.
	if body := send("another provider is saved", http.StatusOK, "Successfully saved", url.Values{"provider": {"cloudflare"}}); !strings.Contains(body, `name="var.CLOUDFLARE_DNS_API_TOKEN"`) ||
		strings.Contains(body, "A value is saved") || strings.Contains(body, `name="replace"`) || strings.Contains(body, "DNSUPDATE") ||
		!strings.Contains(body, `<option value="cloudflare" selected>Cloudflare (cloudflare)</option>`) {
		t.Errorf("the card of the second provider: want its fields alone and no value marked as saved: %s", body)
	}
	stored("another provider was saved", "dnsupdate", map[string]string{"DNSUPDATE_NAMESERVER": server})
	// Its values take the place of the first provider's. A saved credential
	// leaves the additional configuration folded, and a saved value in it
	// unfolds it.
	if body := send("the second provider's value is sent", http.StatusOK, "Successfully saved", url.Values{"provider": {"cloudflare"}, "var.CLOUDFLARE_DNS_API_TOKEN": {"token-of-the-other-provider"}}); !strings.Contains(body, "<details>") || strings.Count(body, "A value is saved") != 1 || !strings.Contains(body, `name="replace"`) {
		t.Errorf("the card with one saved credential of the second provider: want it marked, the offer to replace it, and the additional configuration folded: %s", body)
	}
	stored("the second provider's value", "cloudflare", map[string]string{"CLOUDFLARE_DNS_API_TOKEN": "token-of-the-other-provider"})
	if body := send("an additional value is sent", http.StatusOK, "Successfully saved", url.Values{"provider": {"cloudflare"}, "var.CLOUDFLARE_TTL": {"120"}}); !strings.Contains(body, "<details open>") || strings.Count(body, "A value is saved") != 2 {
		t.Errorf("the card with a saved additional value: want the additional configuration unfolded and 2 values marked: %s", body)
	}

	// A provider that was saved and that the client lists no longer, as
	// after an upgrade of the client: it shows as the chosen one, without
	// fields.
	if body := send("a provider that the client does not list is saved", http.StatusOK, "Successfully saved", url.Values{"provider": {"zonomi"}}); strings.Contains(body, `name="var.`) ||
		!strings.Contains(body, `<option value="zonomi" selected>zonomi</option><option value="cloudflare">`) || !strings.Contains(body, "The ACME client does not list this provider.") ||
		!strings.Contains(body, `<select name="provider" data-now aria-describedby="provider-hint">`) {
		t.Errorf("the card of a saved provider that the client does not list: want it chosen, with a note and no field: %s", body)
	}

	// Neither the request to the root job nor the log holds a value, and a
	// refusal names the variable only.
	request, err := os.ReadFile(filepath.Join(f.dir, system.Folder, system.RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	shown("the request to the root job", string(request))
	if logged := shown("the log", f.logs.String()); !strings.Contains(logged, "DNSUPDATE_TSIG_SECRET must be a single line") {
		t.Errorf("the log does not record the refused value's variable: %s", logged)
	}

	send("the settings of Let's Encrypt are deleted", http.StatusOK, "Successfully deleted the Let", url.Values{"do": {"off"}})
	stored("turning off", "", nil)
	if _, err := os.Lstat(filepath.Join(f.dir, system.Folder, system.CredentialsFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("after turning off, the file of the credentials: %v, want that it does not exist", err)
	}
}

// Turning on does everything that remains. It saves the form with its
// credentials, and asks for a test unless one has passed with exactly these
// choices and nothing was entered since: the root job orders once that test
// has passed, so no second step is needed. The notice says which it is.
func TestLetsEncryptTurnOnTestsWhatIsUntested(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms.pdf"
	const tests, orders = "A test starts now. A certificate is ordered and installed after the test passes.",
		"A certificate is ordered, and installed after it passes its checks."
	passed := system.ACME{Name: "kiosk.example.com"}.For(time.Time{}, 1)
	failed, other, rsa := passed, passed, passed
	failed.Problem, other.Name, rsa.Key = "The name server refused the update.", "other.example.com", certs.KeyRSA
	for what, tt := range map[string]struct {
		tested *system.ACMERun
		form   url.Values
		test   bool
	}{
		"no test ran":                               {nil, nil, true},
		"the last test failed":                      {&failed, nil, true},
		"the last test was of another hostname":     {&other, nil, true},
		"the last test was of another key":          {&rsa, nil, true},
		"a credential is entered with it":           {&passed, url.Values{"var.DNSUPDATE_NAMESERVER": {"192.0.2.53"}}, true},
		"the saved values are replaced with it":     {&passed, url.Values{"replace": {"on"}}, true},
		"a test of these choices passed":            {&passed, nil, false},
		"a test passed and a field is sent blank":   {&passed, url.Values{"var.DNSUPDATE_NAMESERVER": {""}}, false},
		"a test passed and another method is saved": {&passed, url.Values{"method": {system.MethodHTTP}}, true},
	} {
		f := setup(t)
		session := f.signIn()
		f.rootLists(updateLists)
		f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: tt.tested}})
		form := url.Values{"do": {"on"}, "name": {"Kiosk.Example.com"}, "terms": {terms}}
		maps.Copy(form, tt.form)
		w := f.request("POST", "/admin/certificate/acme", session, form)
		request, want := f.system.Request(), orders
		if tt.test {
			want = tests
		}
		if a := request.ACME; w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully enabled Let&#39;s Encrypt. "+want) ||
			!a.On || a.Terms != terms || a.Name != "kiosk.example.com" {
			t.Errorf("turning on when %s: status %d and the request %+v; want 200, the notice %q and the choices saved as turned on: %s", what, w.Code, a, want, w.Body)
		}
		if asked := request.ACME.Test != 0 && request.ACME.Test == request.Serial; asked != tt.test {
			t.Errorf("turning on when %s asked for a test: %t (test %d of request %d), want %t", what, asked, request.ACME.Test, request.Serial, tt.test)
		}
		if sent, kept := form.Get("var.DNSUPDATE_NAMESERVER"), f.system.Credentials().Values["DNSUPDATE_NAMESERVER"]; kept != sent {
			t.Errorf("turning on when %s: the credential is stored: %t, want it stored as sent with the form", what, kept != "")
		}
		if !strings.Contains(f.logs.String(), `"changed":"lets encrypt on"`) {
			t.Errorf("turning on when %s is not recorded as that change", what)
		}
		// The button pressed again while that test has not reported asks
		// for no second one, and says that the first has not ended.
		if tt.test && tt.form == nil {
			w := f.request("POST", "/admin/certificate/acme", session, form)
			if again := f.system.Request().ACME; w.Code != http.StatusOK || again.Test != request.ACME.Test || !again.On ||
				!strings.Contains(w.Body.String(), "A test of these settings is in progress. A certificate is ordered and installed after the test passes.") {
				t.Errorf("turning on again when %s: status %d and the test %d; want 200, the test %d as before and the notice that it has not ended: %s", what, w.Code, again.Test, request.ACME.Test, w.Body)
			}
		}
	}
}

func TestWebServerNetworkChoices(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.admin.local = func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("2001:db8::5")}
	}
	defaults := system.Defaults().Web
	f.rootStatus(system.Status{Web: system.WebState{Active: &defaults}})

	// The page names the address this browser counts as coming from and the
	// server's own, so both lists can be filled in from it.
	body := f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		`<dt>This browser</dt><dd><code>192.0.2.1</code></dd>`, `<dt>This server</dt><dd class="lines"><code>192.0.2.5</code><code>2001:db8::5</code></dd>`,
		`name="admin_access" value="" checked`, `name="kiosk_access" value="" checked`, `name="listen" value="" checked`, `name="trust_proxies">`,
		`<dt>Admin networks</dt><dd class="lines">Any</dd>`, `<dt>Kiosk networks</dt><dd class="lines">Any</dd>`,
		`<dt>Trusted proxies</dt><dd class="lines">None</dd>`, `<dt>Listening addresses</dt><dd class="lines">All</dd>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	with := func(changes ...string) url.Values {
		form := url.Values{"tls": {"1.3"}, "group": defaults.Groups, "pqc": {"prefer"}, "hsts": {"on"}, "hsts_age": {"63072000"},
			"hsts_subdomains": {"on"}, "admin_networks": {""}}
		for i := 0; i < len(changes); i += 2 {
			form.Set(changes[i], changes[i+1])
		}
		return form
	}
	twice := func(r *http.Request) { r.Header[web.ClientHeader] = []string{"192.0.2.1", "198.51.100.9"} }
	for _, refused := range []struct {
		want string
		form url.Values
		edit []func(*http.Request)
	}{
		{"Admin networks: at least one address or network is required.", with("admin_access", "restrict"), nil},
		{"Kiosk networks: invalid address or network &#34;kiosks.example.com&#34;.", with("kiosk_access", "restrict", "kiosk_networks", "kiosks.example.com"), nil},
		{"Trusted proxies: 0.0.0.0/0 is every address.", with("trust_proxies", "on", "proxies", "0.0.0.0/0"), nil},
		{"Trusted proxies: at least one address or network is required.", with("trust_proxies", "on"), nil},
		{"Unknown choice of listening addresses.", with("listen", "sometimes"), nil},
		{"At least one address is required to listen on selected addresses.", with("listen", "selected"), nil},
		{"Failed to save the settings: 192.0.2.99 is not an address of this server.", with("listen", "selected", "addresses", "192.0.2.5\r\n192.0.2.99"), nil},
		{"Failed to save the settings: this browser&#39;s address, 192.0.2.1, is not in the Admin networks.",
			with("admin_access", "restrict", "admin_networks", "198.51.100.0/24\r\n2001:db8::/32"), nil},
		{"Failed to save the settings: this browser&#39;s address could not be determined",
			with("admin_access", "restrict", "admin_networks", "192.0.2.0/24"), []func(*http.Request){twice}},
	} {
		if w := f.request("POST", "/admin/web", session, refused.form, refused.edit...); w.Code != http.StatusBadRequest ||
			!strings.Contains(w.Body.String(), refused.want) || f.system.Request().Serial != 0 {
			t.Errorf("choices that must be refused with %q: status %d, want 400 and nothing saved", refused.want, w.Code)
		}
	}

	// A preview shows the lists as they would be stored, what they refuse,
	// and a list that restricts nothing.
	w := f.request("POST", "/admin/web", session, with("preview", "1", "admin_access", "restrict", "admin_networks", "0.0.0.0/0",
		"kiosk_access", "restrict", "kiosk_networks", "198.51.100.77/24"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Kiosk networks: invalid address or network &#34;198.51.100.77/24&#34;. It has address bits after its prefix. Enter 198.51.100.0/24 for the network") {
		t.Errorf("a network with host bits: status %d, want 400 and the reason: %s", w.Code, w.Body)
	}
	w = f.request("POST", "/admin/web", session, with("preview", "1", "admin_access", "restrict", "admin_networks", "0.0.0.0/0",
		"kiosk_access", "restrict", "kiosk_networks", "198.51.100.0/24\r\n::ffff:203.0.113.7", "listen", "selected", "addresses", "2001:DB8::5"))
	for _, want := range []string{
		`<dt>Admin networks</dt><dd class="lines"><code>0.0.0.0/0</code></dd>`,
		`<dt>Kiosk networks</dt><dd class="lines"><code>198.51.100.0/24</code><code>203.0.113.7</code></dd>`,
		`<dt>Listening addresses</dt><dd class="lines"><code>2001:db8::5</code></dd>`,
		`<p class="notice">Admin networks include 0.0.0.0/0, which is every IPv4 address.</p>`,
		"<span>requests to the staff pages from networks that are not listed</span>", "<span>requests to the kiosk from networks that are not listed</span>",
		"<span>connections to addresses of this server that are not selected</span>", "Saving these settings requires confirmation within 3 minutes.",
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the preview lacks %q", want)
		}
	}
	if w.Code != http.StatusOK || f.system.Request().Serial != 0 {
		t.Errorf("a preview: status %d and serial %d, want 200 and nothing saved", w.Code, f.system.Request().Serial)
	}
	// Only a list that is in use and holds every address is remarked on.
	w = f.request("POST", "/admin/web", session, with("preview", "1", "admin_access", "restrict", "admin_networks", "192.0.2.0/24", "kiosk_networks", "::/0"))
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "which is every") {
		t.Errorf("a preview of a restricted list without every address, beside an unused list with it: status %d, want 200 and no remark", w.Code)
	}
	w = f.request("POST", "/admin/web", session, with("preview", "1", "kiosk_access", "restrict", "kiosk_networks", "198.51.100.0/24\n::/0"))
	if !strings.Contains(w.Body.String(), `<p class="notice">Kiosk networks include ::/0, which is every IPv6 address.</p>`) || strings.Count(w.Body.String(), "which is every") != 1 {
		t.Errorf("a preview of a kiosk list with ::/0: want the one remark about it")
	}

	// Saved, a list holds each entry once, as net/netip writes it, and the
	// notice asks for the confirmation that a restriction needs.
	w = f.request("POST", "/admin/web", session, with("admin_access", "restrict", "admin_networks", "192.0.2.0/24\r\n 2001:DB8::/32 \r\n\r\n192.0.2.0/24",
		"listen", "ipv4"))
	saved := f.system.Request().Web
	if w.Code != http.StatusOK || !saved.AdminRestrict || !slices.Equal(saved.AdminNetworks, []string{"192.0.2.0/24", "2001:db8::/32"}) ||
		saved.KioskRestrict || saved.Listen != system.ListenIPv4 {
		t.Fatalf("saving a restriction: status %d and %+v, want 200 and the list in its stored form: %s", w.Code, saved, w.Body)
	}
	for _, want := range []string{"No longer accepted: requests to the staff pages from networks that are not listed.", "No longer accepted: connections to addresses of this server that are not selected.",
		"select Confirm on this page within 3 minutes", `<textarea name="admin_networks" aria-describedby="admin-networks-hint" rows="3" maxlength="2048" spellcheck="false" autocomplete="off" placeholder="192.0.2.0/24">192.0.2.0/24
2001:db8::/32</textarea>`, `name="admin_access" value="restrict" checked`, `name="listen" value="ipv4" checked`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the answer to a saved restriction lacks %q", want)
		}
	}

	// A page from before these settings sends none of their fields: they
	// stay as saved, and are not read as every network and every address.
	stale := with("http3", "on")
	stale.Del("admin_networks")
	if w = f.request("POST", "/admin/web", session, stale); w.Code != http.StatusOK {
		t.Fatalf("a form without the network fields: status %d: %s", w.Code, w.Body)
	}
	if kept := f.system.Request().Web; !kept.HTTP3 || !kept.AdminRestrict || !slices.Equal(kept.AdminNetworks, saved.AdminNetworks) || kept.Listen != system.ListenIPv4 {
		t.Errorf("after a form without the network fields the request holds %+v, want the saved networks and addresses kept", kept)
	}

	// Other proxies can name this browser differently, which nothing shows
	// before the restart: the list is then not held against the address the
	// browser has now, and the confirmation decides.
	w = f.request("POST", "/admin/web", session, with("admin_access", "restrict", "admin_networks", "198.51.100.0/24",
		"trust_proxies", "on", "proxies", "192.0.2.1\r\n192.0.2.1/32"))
	if got := f.system.Request().Web; w.Code != http.StatusOK || !got.TrustProxies || !slices.Equal(got.Proxies, []string{"192.0.2.1"}) ||
		!slices.Equal(got.AdminNetworks, []string{"198.51.100.0/24"}) {
		t.Errorf("a restriction saved with a change of the trusted proxies: status %d and %+v, want it saved: %s", w.Code, got, w.Body)
	}

	// Restoring the defaults opens both audiences and every address again.
	w = f.request("POST", "/admin/web", session, with("defaults", "1"))
	if got := f.system.Request().Web; w.Code != http.StatusOK || got.AdminRestrict || got.AdminNetworks != nil || got.TrustProxies || got.Proxies != nil || got.Listen != "" {
		t.Errorf("restoring the defaults: status %d and %+v, want no restriction, no proxy and every address", w.Code, got)
	}
}

// A data directory copied from the old disk brings a request that names a
// test, which ran on the old server: the new one's root job takes it as
// handled and starts none. The operator reference says to select Save and
// test, so the button asks for a test here, and the page does not follow one
// that never comes.
func TestLetsEncryptTestOfACopiedRequestIsAskedForAgain(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms.pdf"
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms}})
	form := url.Values{"do": {"test"}, "name": {"kiosk.example.com"}, "terms": {terms}}
	f.request("POST", "/admin/certificate/acme", session, form)
	copied := f.system.Request()
	if copied.ACME.Test != copied.Serial {
		t.Fatalf("the request asks for no test: %+v", copied.ACME)
	}
	// The new server's root job has answered the request and started nothing.
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms}})
	body := f.request("GET", "/admin/certificate", session, nil).Body.String()
	if strings.Contains(body, "<span>Test: starting</span>") || strings.Contains(body, `id="progress" data-live`) {
		t.Errorf("the page follows a test that the root job never starts: %s", body)
	}
	w := f.request("POST", "/admin/certificate/acme", session, form)
	if again := f.system.Request(); w.Code != http.StatusOK || again.ACME.Test != again.Serial || again.Serial == copied.Serial ||
		!strings.Contains(w.Body.String(), "A test order is placed with the staging environment.") {
		t.Errorf("Save and test over a copied request: status %d and the test %d of request %d; want 200, a new test asked for and its notice: %s",
			w.Code, again.ACME.Test, again.Serial, w.Body)
	}
}

// Another validation method or DNS provider is no other certificate: the
// root job orders again when the one it has is due, up to a day later. Until
// then the page shows the order that passed, and follows nothing.
func TestLetsEncryptOrderStandsWhenOnlyTheMethodChanges(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms.pdf"
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	now := system.ACME{On: true, Name: "kiosk.example.com", Method: system.MethodHTTP, Terms: terms}
	if err := f.system.SaveACME(now); err != nil {
		t.Fatal(err)
	}
	tested := now.For(f.now.Add(-time.Minute), 1)
	ordered := system.ACME{Name: now.Name}.For(f.now.Add(-time.Hour), 1)
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &tested, Ordered: &ordered, Started: f.now.Add(-time.Hour)}})
	body := f.request("GET", "/admin/certificate", session, nil).Body.String()
	if !strings.Contains(body, "<span>Order: passed, ") || strings.Contains(body, "<span>Order: starting</span>") ||
		strings.Contains(body, `id="progress" data-live`) || !strings.Contains(body, "<dt>Status</dt><dd>Enabled</dd>") {
		t.Errorf("after only the validation method changed, the page lacks the order that passed, shows one as starting, or is followed: %s", body)
	}
	// Another key is another certificate, which the root job orders at once.
	now.Key = "ec384"
	if err := f.system.SaveACME(now); err != nil {
		t.Fatal(err)
	}
	tested = now.For(f.now, 2)
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &tested, Ordered: &ordered, Started: f.now.Add(-time.Hour)}})
	if body := f.request("GET", "/admin/certificate", session, nil).Body.String(); !strings.Contains(body, "<span>Order: starting</span>") {
		t.Errorf("after the key changed, the page does not show the order of the new certificate as starting: %s", body)
	}
}

// Before the root job's first answer nothing is known to be in force, and no
// proxy counts as trusted: the Admin networks are checked against
// the browser that saves them all the same, or the first minute after an
// installation or an upgrade would accept a list that shuts it out.
func TestAdminNetworksAreCheckedBeforeTheFirstAnswer(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	form := url.Values{"tls": {"1.3"}, "group": system.Defaults().Web.Groups, "pqc": {"prefer"}, "hsts": {"on"}, "hsts_age": {"31536000"},
		"admin_access": {"restrict"}, "admin_networks": {"198.51.100.0/24"}}
	w := f.request("POST", "/admin/web", session, form)
	if w.Code != http.StatusBadRequest || f.system.Request().Serial != 0 ||
		!strings.Contains(w.Body.String(), "Failed to save the settings: this browser&#39;s address, 192.0.2.1, is not in the Admin networks.") {
		t.Errorf("a list without this browser's address, saved before the root job's first answer: status %d and serial %d; want 400, the reason and nothing saved: %s",
			w.Code, f.system.Request().Serial, w.Body)
	}
	form.Set("admin_networks", "192.0.2.0/24")
	if w := f.request("POST", "/admin/web", session, form); w.Code != http.StatusOK || !f.system.Request().Web.AdminRestrict {
		t.Errorf("a list with this browser's address, saved before the root job's first answer: status %d, want it saved: %s", w.Code, w.Body)
	}
}

// A CA may name no subscriber agreement (RFC 8555), as an internal one that
// acme.conf names: there is none to accept. The first Get certificate asks
// for the test that asks the CA, as with any CA, and the second enables
// certificates, while the page says that the CA names none.
func TestLetsEncryptWithACAThatNamesNoAgreement(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	form := url.Values{"do": {"on"}, "name": {"kiosk.example.com"}}
	w := f.request("POST", "/admin/certificate/acme", session, form)
	asked := f.system.Request()
	if w.Code != http.StatusOK || asked.ACME.On || asked.ACME.Test != asked.Serial {
		t.Fatalf("Get certificate before the CA was asked: status %d and %+v, want 200 and a test asked for", w.Code, asked.ACME)
	}
	tested := asked.ACME.For(f.now, asked.Serial)
	tested.Steps = []system.Step{{Name: "Hostname"}, {Name: "Certificate authority"}, {Name: "Test order"}}
	f.rootStatus(system.Status{ACME: system.ACMEState{NoTerms: true, Tested: &tested}})
	body := f.request("GET", "/admin/certificate", session, nil).Body.String()
	if !strings.Contains(body, "The certificate authority names no subscriber agreement.") || strings.Contains(body, `name="terms"`) ||
		strings.Contains(body, "Displayed within seconds") || !strings.Contains(body, `<button class="primary" name="do" value="on">`) {
		t.Errorf("after the CA named no agreement, the page does not say so, offers one to accept, or offers no certificate: %s", body)
	}
	w = f.request("POST", "/admin/certificate/acme", session, form)
	if got := f.system.Request().ACME; w.Code != http.StatusOK || !got.On || got.Terms != "" ||
		!strings.Contains(w.Body.String(), "s Encrypt. A certificate is ordered, and installed after it passes its checks.") {
		t.Errorf("Get certificate with a CA that names no agreement: status %d and %+v, want 200 and certificates enabled: %s", w.Code, got, w.Body)
	}
	// Nothing is left to accept, so the main button saves and tests.
	if body := f.request("GET", "/admin/certificate", session, nil).Body.String(); !strings.Contains(body, `<button class="primary" name="do" value="test">`) ||
		!strings.Contains(body, "<dt>Status</dt><dd>In progress</dd>") {
		t.Errorf("once certificates are enabled without an agreement, the page still asks for one, or follows no order: %s", body)
	}
}

// After a failed order the root job tries again by itself, later after every
// failure, and at once when it is asked to check the renewal. The page says
// both under the failure, and is not followed: nothing comes within seconds.
// Paused, nothing comes by itself.
func TestLetsEncryptFailedOrderSaysWhatComesNext(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms.pdf"
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	choices := system.ACME{On: true, Name: "kiosk.example.com", Terms: terms}
	failed := func() string {
		t.Helper()
		if err := f.system.SaveACME(choices); err != nil {
			t.Fatal(err)
		}
		tested, ordered := choices.For(f.now.Add(-2*time.Hour), 1), choices.For(f.now.Add(-time.Hour), 1)
		ordered.Problem = "The ACME client failed: no answer."
		f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &tested, Ordered: &ordered, Next: f.now.Add(time.Hour), Started: f.now.Add(-time.Hour)}})
		return f.request("GET", "/admin/certificate", session, nil).Body.String()
	}
	body := failed()
	const how = `<p class="note">To try now, select Check renewal.</p>`
	next := regexp.MustCompile(`<li class="fail">.*?<span>Order: The ACME client failed: no answer\.</span></li><li class="todo">.*?<span>Next attempt: [^<]*\d[^<]*</span></li>`)
	if !next.MatchString(body) || !strings.Contains(body, how) || strings.Contains(body, `id="progress" data-live`) {
		t.Errorf("after a failed order the page does not say when the next attempt is made and how to try now, or is followed: %s", body)
	}
	// A press of Get certificate, as after the CA changed its agreement,
	// orders nothing by itself: the order keeps its schedule.
	w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"on"}, "name": {"kiosk.example.com"}, "terms": {terms}})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "A certificate is ordered, and installed") ||
		!strings.Contains(w.Body.String(), "A certificate is ordered at the next attempt, displayed under Renewal. To order now, select Check renewal.") {
		t.Errorf("Get certificate while certificates are enabled and an order waits: status %d, want 200 and the notice of the next attempt: %s", w.Code, w.Body)
	}
	choices.Paused = true
	if body := failed(); !strings.Contains(body, "<span>Next attempt: none while renewal is paused</span>") || !strings.Contains(body, how) {
		t.Errorf("after a failed order, with renewal paused, the page does not say that no attempt comes by itself: %s", body)
	}
}

// Settings that Test only saved are no enabled certificates: the status
// reads Disabled, so the button that deletes them says that it deletes them,
// and so does its answer.
func TestLetsEncryptSettingsWithoutCertificatesAreDeleted(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms.pdf"
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms}})
	for _, c := range []struct {
		do, button, notice string
	}{
		{"test", "<span>Delete Let's Encrypt settings</span>", "Successfully deleted the Let's Encrypt settings and the saved DNS provider credentials."},
		{"on", "<span>Disable Let's Encrypt</span>", "Successfully disabled Let's Encrypt. The active certificate remains until it expires or is replaced."},
	} {
		f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {c.do}, "name": {"kiosk.example.com"}, "terms": {terms}})
		f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms}})
		body := f.request("GET", "/admin/certificate", session, nil).Body.String()
		if strings.Count(body, "<span>Delete Let's Encrypt settings</span>")+strings.Count(body, "<span>Disable Let's Encrypt</span>") != 1 || !strings.Contains(body, c.button) {
			t.Errorf("after %q the page lacks the one button %q", c.do, c.button)
		}
		w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"off"}})
		if w.Code != http.StatusOK || f.system.Request().ACME.Name != "" || !strings.Contains(w.Body.String(), html.EscapeString(c.notice)) {
			t.Errorf("the button after %q: status %d, want 200, no settings left and the notice %q: %s", c.do, w.Code, c.notice, w.Body)
		}
	}
}
