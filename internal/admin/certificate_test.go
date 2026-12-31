package admin

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/system"
)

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
