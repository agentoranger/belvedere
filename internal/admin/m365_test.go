package admin

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/m365test"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// registers sets the fake registration's certificates to exactly these.
func (f *fixture) registers(certificates ...[]byte) {
	held := bytes.Join(certificates, nil)
	f.provider.Certificate = func() []byte { return held }
}

// asked counts token requests the fake provider received, granted or not.
func (f *fixture) asked() int {
	return f.provider.Asked("token") + f.provider.Asked("refused")
}

// A new installation sets up, in order: the registration, a generated
// certificate, its upload, and only then Entra ID.
func TestM365SetupOnNewInstallation(t *testing.T) {
	t.Parallel()
	f := install(t, false)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")

	// No settings: the page explains what to register and offers a
	// certificate, and nothing is sent to Microsoft.
	page := f.request("GET", "/admin/m365", session, nil).Body.String()
	for _, want := range []string{"<h1>Microsoft 365</h1>", `<option value="commercial" selected>`, `name="tenant" value=""`, "No certificate has been generated.",
		"<span>Generate certificate</span>", "<td>Entra ID</td>", "<td>Not in use</td>", "Not verified since the service started.", "<h2>Microsoft Entra Setup</h2>",
		`<a href="https://entra.microsoft.com" rel="noreferrer" target="_blank">Microsoft Entra admin center</a>`, "<b>Entra ID</b> &gt; <b>App registrations</b> &gt; <b>New registration</b>",
		// The admin center has two Authentication layouts; both paths.
		"<b>Authentication</b> &gt; <b>Add Redirect URI</b> &gt; <b>Web</b>", "Or, under <b>Platform configurations</b>: <b>Add a platform</b> &gt; <b>Web</b>",
		`<b>Redirect URI</b>: <code id="redirect">` + origin + `/admin/callback</code>`, "<code>AADSTS500113</code>", "No client secret is used."} {
		if !strings.Contains(page, want) {
			t.Errorf("the Microsoft 365 page of a new installation lacks %q", want)
		}
	}
	if strings.Contains(page, "certificate.cer") || strings.Contains(page, "Discard") || strings.Contains(page, `class="tag off"`) {
		t.Errorf("the Microsoft 365 page of a new installation shows a certificate download, a discard action or a tag, although no certificate exists: %s", page)
	}
	if w := f.request("GET", "/admin/m365/certificate.cer", session, nil); w.Code != http.StatusNotFound {
		t.Errorf("GET /admin/m365/certificate.cer before a certificate was generated: status %d, want 404", w.Code)
	}
	if w := f.request("POST", "/admin/m365/check", session, url.Values{}); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "Failed to connect to Microsoft 365: the app registration is incomplete. A directory (tenant) ID") {
		t.Errorf("connection test without a registration: status %d, want 502 with \"Failed to connect to Microsoft 365: the app registration is incomplete. A directory (tenant) ID\"; body %s", w.Code, w.Body)
	}
	// Without a registration Entra ID cannot be turned on or offered.
	entra := url.Values{"oidc_on": {"on"}, "oidc_admins": {adminGroup}, "oidc_hosts": {hostGroup}}
	w := f.request("POST", "/admin/sources", session, entra)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "The Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page") || !strings.Contains(w.Body.String(), `Configure the app registration on the <a href="/admin/m365">Microsoft 365</a> page first.`) {
		t.Errorf("enabling Entra ID without a registration: status %d, want 400 with \"The Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page\"; body %s", w.Code, w.Body)
	}
	if page := f.request("GET", "/admin/login", nil, nil).Body.String(); strings.Contains(page, "Microsoft") {
		t.Error("the sign-in page offers Microsoft sign-in although no registration is configured")
	}
	if w := f.request("GET", "/admin/login/oidc", nil, nil); w.Code != http.StatusNotFound {
		t.Errorf("GET /admin/login/oidc without a registration: status %d, want 404", w.Code)
	}

	// Every field must be valid; a rejected form saves nothing.
	good := func() url.Values {
		return url.Values{"cloud": {"other"}, "tenant": {" " + strings.ToUpper(tenantID) + " "}, "client": {clientID}, "login": {f.provider.Login() + "/"}, "graph": {f.provider.Graph()}}
	}
	for want, edit := range map[string]func(url.Values){
		"Cloud is required.":                                    func(v url.Values) { v.Set("cloud", "moon") },
		"Directory (tenant) ID is required":                     func(v url.Values) { v.Set("tenant", "example.onmicrosoft.com") },
		"Application (client) ID is required":                   func(v url.Values) { v.Set("client", "") },
		"Sign-in endpoint and Microsoft Graph endpoint are":     func(v url.Values) { v.Set("login", "http://login.example.com") },
		"Microsoft Graph endpoint are required for the Other":   func(v url.Values) { v.Del("graph") },
		"Sign-in endpoint and Microsoft Graph endpoint are req": func(v url.Values) { v.Set("graph", f.provider.Graph()+"?tenant=x") },
	} {
		form := good()
		edit(form)
		w := f.request("POST", "/admin/m365", session, form)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) || !strings.Contains(w.Body.String(), `name="client" value="`+form.Get("client")+`"`) {
			t.Errorf("expected the error %q: status %d, want 400 with the submitted application (client) ID still in its field; body %s", want, w.Code, w.Body)
		}
	}
	if stored := f.m365.Settings(); stored.Tenant != "" || stored.Cloud != m365.Commercial {
		t.Fatalf("a rejected form was saved: %+v", stored)
	}

	// Saved without a certificate, the registration is stored but nothing
	// is sent: there is no credential yet.
	w = f.request("POST", "/admin/m365", session, good())
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully saved the settings.</p>`) || f.asked() != 0 {
		t.Fatalf("saving the registration: status %d, %d token requests to Microsoft, want 200 with \"Successfully saved the settings.\" and 0 requests; body %s", w.Code, f.asked(), w.Body)
	}
	want := m365.Settings{Cloud: m365.Other, Tenant: tenantID, ClientID: clientID, Login: f.provider.Login(), Graph: f.provider.Graph()}
	if stored := f.m365.Settings(); stored != want {
		t.Errorf("the saved registration: %+v, want the form's values, normalized", stored)
	}
	if !strings.Contains(f.logs.String(), `"m365":"save","cloud":"other"`) || !strings.Contains(f.logs.String(), `"changed":"microsoft 365"`) {
		t.Errorf("the log does not record the save with \"m365\":\"save\",\"cloud\":\"other\" and \"changed\":\"microsoft 365\": %s", f.logs)
	}
	// The registration is not configured until it has a certificate.
	if !strings.Contains(w.Body.String(), "No certificate has been generated.") {
		t.Errorf("the answer to saving the registration does not say that no certificate has been generated: %s", w.Body)
	}
	if w := f.request("POST", "/admin/sources", session, entra); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "The Microsoft 365 app registration is not configured.") {
		t.Errorf("enabling Entra ID with a registration that has no certificate: status %d, want 400 with \"The Microsoft 365 app registration is not configured.\"; body %s", w.Code, w.Body)
	}

	// Until the generated certificate is uploaded, Microsoft rejects it and
	// the connection test says so.
	w = f.request("POST", "/admin/m365/certificate", session, url.Values{})
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, "Successfully generated the certificate. Download it, upload it to the app registration, then test the connection.") ||
		!strings.Contains(body, "SHA-256 Fingerprint") || !strings.Contains(body, `href="/admin/m365/certificate.cer"`) || !strings.Contains(body, "<span>Generate new certificate</span>") {
		t.Fatalf("generating the certificate: status %d, want 200 with \"Successfully generated the certificate. Download it, upload it to the app registration, then test the connection.\", the fingerprint and the download link; body %s", w.Code, body)
	}
	key, err := os.ReadFile(filepath.Join(f.dir, m365test.CredentialFile))
	if info, statErr := os.Stat(filepath.Join(f.dir, m365test.CredentialFile)); err != nil || statErr != nil || !bytes.Contains(key, []byte("PRIVATE KEY")) ||
		info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("the key file %s: file info %v, read error %v, stat error %v, want a private key that only its owner can read", m365test.CredentialFile, info, err, statErr)
	}
	w = f.request("POST", "/admin/m365/check", session, url.Values{})
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `role="alert">Failed to connect to Microsoft 365: the certificate is not registered for this application.`) {
		t.Errorf("connection test before the certificate was uploaded to the app registration: status %d, want 502 with \"Failed to connect to Microsoft 365: the certificate is not registered for this application.\"; body %s", w.Code, w.Body)
	}
	// The download contains the certificate and never the private key.
	w = f.request("GET", "/admin/m365/certificate.cer", session, nil)
	certificate := w.Body.Bytes()
	if w.Code != http.StatusOK || !bytes.HasPrefix(certificate, []byte("-----BEGIN CERTIFICATE-----\n")) || bytes.Contains(certificate, []byte("PRIVATE KEY")) ||
		w.Header().Get("Content-Disposition") != `attachment; filename="belvedere-microsoft365.cer"` || !bytes.Contains(key, certificate) {
		t.Fatalf("GET /admin/m365/certificate.cer: status %d, Content-Disposition %q, want 200 and the certificate of the key file without a private key; body\n%s", w.Code, w.Header().Get("Content-Disposition"), certificate)
	}
	if got := w.Header().Get("Content-Type"); got != "application/x-pem-file" {
		t.Errorf("GET /admin/m365/certificate.cer: Content-Type %q, want application/x-pem-file", got)
	}
	f.registers(certificate)
	w = f.request("POST", "/admin/m365/check", session, url.Values{})
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, `role="status">Successfully connected to Microsoft 365. The certificate was accepted.`) ||
		strings.Count(body, "<td>Granted, not in use</td>") != 2 || !strings.Contains(body, "Last verified:") {
		t.Fatalf("connection test after the certificate was uploaded to the app registration: status %d, want 200 with \"Successfully connected to Microsoft 365. The certificate was accepted.\" and 2 permissions as \"Granted, not in use\"; body %s", w.Code, body)
	} else if strings.Contains(body, "<td>Granted</td>") || strings.Contains(body, `class="tag off"`) {
		t.Errorf("connection test while nothing uses the registration: the page shows a permission as \"Granted\" or with a tag: %s", body)
	}

	// Entra ID can now be turned on, and its users can sign in.
	w = f.request("POST", "/admin/sources", session, entra)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully saved the settings.\nSuccessfully synchronized 1 Administrator and 0 Hosts from Entra ID.") {
		t.Fatalf("enabling Entra ID: status %d, want 200 with \"Successfully saved the settings.\nSuccessfully synchronized 1 Administrator and 0 Hosts from Entra ID.\"; body %s", w.Code, w.Body)
	}
	if page := f.request("GET", "/admin/login", nil, nil).Body.String(); !strings.Contains(page, "Microsoft") {
		t.Error("the sign-in page does not offer Microsoft sign-in after Entra ID was enabled")
	}
	f.signIn()
	if page := f.request("GET", "/admin/m365", session, nil).Body.String(); strings.Count(page, "<td>Granted</td>") != 2 {
		t.Errorf("the Microsoft 365 page with Entra ID enabled does not show 2 permissions as Granted: %s", page)
	}
	if strings.Contains(f.logs.String(), "PRIVATE KEY") || strings.Contains(f.logs.String(), "client_assertion") {
		t.Error("the log contains the private key or a client assertion")
	}

	// The next start reads the registration and key and authenticates.
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	again, err := m365.Open(m365.Options{Root: root, Client: f.idp.Client()})
	if err != nil || again.Fault() != nil || again.Settings() != want {
		t.Fatalf("reading the registration as the next start does: settings %+v, error %v, fault %v, want the saved registration and no error", again.Settings(), err, again.Fault())
	}
	if err := again.Check(t.Context()); err != nil {
		t.Errorf("connection test with the key that the next start reads: %v", err)
	}
}

// Each connection test compares granted permissions with needed ones,
// listing the missing and the unused.
func TestM365PageComparesGrantedPermissions(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	check := func() (int, string) {
		t.Helper()
		w := f.request("POST", "/admin/m365/check", session, url.Values{})
		return w.Code, w.Body.String()
	}

	page := f.request("GET", "/admin/m365", session, nil).Body.String()
	for _, want := range []string{`<option value="other" selected>`, `name="tenant" value="` + tenantID + `"`, `name="client" value="` + clientID + `"`,
		`name="login" value="` + f.provider.Login() + `"`, "<td><code>GroupMember.Read.All</code></td>", "<td><code>User.ReadBasic.All</code></td>", "<span>Test connection</span>"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// Before the first test, the required permissions are listed.
	if strings.Count(page, "<td>Required</td>") != 2 || strings.Contains(page, "PRIVATE KEY") {
		t.Errorf("before the first connection test, the page does not list 2 permissions as Required, or it contains a private key: %s", page)
	}
	if code, body := check(); code != http.StatusOK || strings.Count(body, "<td>Granted</td>") != 2 || strings.Contains(body, `class="tag off"`) {
		t.Errorf("connection test with both required permissions granted: status %d, want 200 with 2 permissions Granted and no tag; body %s", code, body)
	}
	if !strings.Contains(f.logs.String(), `"m365":"check"`) {
		t.Errorf("the log does not record the check: %s", f.logs)
	}

	// One permission was not granted.
	f.provider.Permissions = []string{oidctest.UserReadBasicAll}
	if code, body := check(); code != http.StatusOK || strings.Count(body, `<td><span class="tag off">Missing</span></td>`) != 1 || strings.Count(body, "<td>Granted</td>") != 1 {
		t.Errorf("connection test with one required permission not granted: status %d, want 200 with 1 permission Missing and 1 Granted; body %s", code, body)
	}
	// Least privilege is the two required; every other is marked for removal.
	f.provider.Permissions = []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll, "Directory.Read.All", "Mail.Send"}
	code, body := check()
	if code != http.StatusOK || strings.Count(body, "<td>Granted</td>") != 2 || strings.Count(body, `<td><span class="tag off">Remove</span></td>`) != 2 ||
		!strings.Contains(body, "<td><code>Directory.Read.All</code></td>") || strings.Count(body, "<td>Not used</td>") != 2 || !strings.Contains(body, "<td>Every mailbox in the tenant</td>") {
		t.Errorf("connection test with two unused permissions granted: status %d, want 200 with 2 permissions Granted and 2 marked Remove and Not used; body %s", code, body)
	}
	// With Entra ID off none is required, and granted ones are not in use.
	f.provider.Permissions = []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll}
	on := f.sources.Settings()
	if err := f.sources.Save(auth.Settings{}, ""); err != nil {
		t.Fatal(err)
	}
	if code, body := check(); code != http.StatusOK || strings.Count(body, "<td>Granted, not in use</td>") != 2 {
		t.Errorf("connection test while Entra ID is disabled: status %d, want 200 with 2 permissions as \"Granted, not in use\"; body %s", code, body)
	}
	f.provider.Permissions = nil
	if code, body := check(); code != http.StatusOK || strings.Count(body, "<td>Not in use</td>") != 3 || strings.Contains(body, "<td>Granted") {
		t.Errorf("connection test with no permission granted while Entra ID is disabled: status %d, want 200 with 3 rows as \"Not in use\" and none Granted; body %s", code, body)
	}
	f.provider.Permissions = []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll}
	if err := f.sources.Save(on, ""); err != nil {
		t.Fatal(err)
	}

	// A rejected registration is saved with Microsoft's error shown; no one
	// signs in through it until fixed.
	form := func(tenant, client string) url.Values {
		return url.Values{"cloud": {"other"}, "tenant": {tenant}, "client": {client}, "login": {f.provider.Login()}, "graph": {f.provider.Graph()}}
	}
	const another = "7e57ab1e-0000-4000-8000-0000000000ff"
	w := f.request("POST", "/admin/m365", session, form(another, clientID))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `role="alert">Successfully saved the settings.`+"\n"+`Failed to connect to Microsoft 365: Microsoft returned invalid_request. Verify the cloud, the directory (tenant) ID, and the application (client) ID.`) ||
		f.m365.Settings().Tenant != another {
		t.Errorf("saving another tenant's ID: status %d, want 502 with \"Failed to connect to Microsoft 365: Microsoft returned invalid_request.\" and the tenant ID saved; body %s", w.Code, w.Body)
	}
	if w := f.request("GET", "/admin/login/oidc", nil, nil); w.Code != http.StatusServiceUnavailable {
		t.Errorf("GET /admin/login/oidc with a tenant ID that Microsoft rejects: status %d, want 503", w.Code)
	}
	w = f.request("POST", "/admin/m365", session, form(tenantID, another))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "Successfully saved the settings.\nFailed to connect to Microsoft 365: the certificate is not registered for this application.") {
		t.Errorf("saving another application's ID: status %d, want 502 with \"Failed to connect to Microsoft 365: the certificate is not registered for this application.\"; body %s", w.Code, w.Body)
	}
	// The last token's permissions were the old registration's: not shown.
	if strings.Contains(w.Body.String(), "<td>Granted</td>") || !strings.Contains(w.Body.String(), "Not verified since the service started.") {
		t.Errorf("the page still shows the permissions granted to the previous registration, or lacks \"Not verified since the service started.\": %s", w.Body)
	}
	w = f.request("POST", "/admin/m365", session, form(tenantID, clientID))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully saved the settings.`+"\n"+`Successfully connected to Microsoft 365. The certificate was accepted.`) || strings.Count(w.Body.String(), "<td>Granted</td>") != 2 {
		t.Errorf("saving the correct registration again: status %d, want 200 with \"Successfully connected to Microsoft 365. The certificate was accepted.\" and 2 permissions Granted; body %s", w.Code, w.Body)
	}
	f.signIn()

	// A silent tenant is reported and no setting is lost.
	f.idp.Close()
	if code, body := check(); code != http.StatusBadGateway || !strings.Contains(body, "Failed to connect to Microsoft 365: Microsoft did not respond, or returned an unexpected response.") {
		t.Errorf("connection test while Microsoft does not respond: status %d, want 502 with \"Failed to connect to Microsoft 365: Microsoft did not respond, or returned an unexpected response.\"; body %s", code, body)
	}
	if stored := f.m365.Settings(); stored.Tenant != tenantID || !f.sources.Registered() {
		t.Errorf("the registration after a connection test without a response: %+v, want the tenant ID kept and the registration still configured", stored)
	}
}

// Rollover: the next certificate is generated beside the current one, which
// stays in use until Microsoft accepts the new one.
func TestCertificateRenewalSwitchesAfterFirstToken(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	post := func(path string) (int, string) {
		t.Helper()
		w := f.request("POST", path, session, url.Values{})
		return w.Code, w.Body.String()
	}
	download := func() []byte {
		t.Helper()
		w := f.request("GET", "/admin/m365/certificate.cer", session, nil)
		if w.Code != http.StatusOK || bytes.Contains(w.Body.Bytes(), []byte("PRIVATE KEY")) {
			t.Fatalf("GET /admin/m365/certificate.cer: status %d, want 200 and no private key; body %s", w.Code, w.Body)
		}
		return w.Body.Bytes()
	}
	const waits = "A certificate is pending, valid until"
	first := download()
	inUse, _ := f.m365.Certificates()

	code, body := post("/admin/m365/certificate")
	if code != http.StatusOK || !strings.Contains(body, "Successfully generated the certificate.") || !strings.Contains(body, waits) || !strings.Contains(body, "<span>Discard pending certificate</span>") ||
		strings.Contains(body, `action="/admin/m365/certificate"`) {
		t.Fatalf("generating the pending certificate: status %d, want 200 with \"Successfully generated the certificate.\", the pending certificate and the discard action in place of the one that generates; body %s", code, body)
	}
	// The download is now the pending certificate; until it is uploaded the
	// current one stays in use.
	next := download()
	if bytes.Equal(next, first) {
		t.Fatal("the download is still the certificate in use, want the pending certificate")
	}
	if code, body := post("/admin/m365/check"); code != http.StatusBadGateway || !strings.Contains(body, "Successfully connected to Microsoft 365 with the active certificate.\nFailed to activate the pending certificate: ") || !strings.Contains(body, waits) {
		t.Errorf("connection test before the pending certificate is uploaded to the app registration: status %d, want 502, a line for each certificate and the second still pending; body %s", code, body)
	}
	f.signIn()
	if now, waiting := f.m365.Certificates(); !now.Equal(inUse) || waiting == nil {
		t.Error("the certificate in use changed, or the pending certificate is gone, before Microsoft accepted the pending certificate")
	}

	// Discarding deletes the pending certificate and key.
	if code, body := post("/admin/m365/certificate/remove"); code != http.StatusOK || !strings.Contains(body, "Successfully discarded the pending certificate.") || strings.Contains(body, waits) {
		t.Errorf("discarding the pending certificate: status %d, want 200 with \"Successfully discarded the pending certificate.\" and no pending certificate on the page; body %s", code, body)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "m365", "next.pem")); !os.IsNotExist(err) || !bytes.Equal(download(), first) {
		t.Errorf("after the discard, m365/next.pem still exists (Stat error %v), or the download is not the certificate in use", err)
	}

	// A pending certificate uploaded beside the first replaces it at the
	// next test. Generating a key is slow, so the route gets five minutes.
	began := time.Now()
	if w := f.patiently("POST", "/admin/m365/certificate", session, url.Values{}); w.Code != http.StatusOK || !w.extended(began) {
		t.Fatalf("generating a second pending certificate: status %d, read deadline %s after the request, write deadline %s after the request, body %s; want 200 and both deadlines %s after the request",
			w.Code, w.read.Sub(began).Round(time.Second), w.write.Sub(began).Round(time.Second), w.Body, patient)
	}
	next = download()
	f.registers(first, next)
	if code, body := post("/admin/m365/check"); code != http.StatusOK || !strings.Contains(body, "Successfully connected to Microsoft 365. The certificate was accepted.") || strings.Contains(body, waits) {
		t.Errorf("connection test after the pending certificate was uploaded to the app registration: status %d, want 200 with \"Successfully connected to Microsoft 365. The certificate was accepted.\" and no pending certificate; body %s", code, body)
	}
	now, waiting := f.m365.Certificates()
	if now.Equal(inUse) || waiting != nil || !bytes.Equal(download(), next) {
		t.Error("the pending certificate did not become the certificate in use")
	}
	if _, err := os.Stat(filepath.Join(f.dir, "m365", "next.pem")); !os.IsNotExist(err) {
		t.Errorf("m365/next.pem still exists after the pending certificate became the certificate in use: Stat error %v", err)
	}
	f.registers(next)
	if code, body := post("/admin/m365/check"); code != http.StatusOK {
		t.Errorf("connection test after the first certificate was removed from the app registration: status %d, want 200; body %s", code, body)
	}
	f.signIn()
	for _, action := range []string{`"m365":"certificate"`, `"m365":"discard the next certificate"`, `"changed":"microsoft 365 certificate"`, `"changed":"microsoft 365 certificate discarded"`} {
		if !strings.Contains(f.logs.String(), action) {
			t.Errorf("the log does not record %s", action)
		}
	}
}

// Only an Administrator, who can generate the next certificate, sees the
// expiry banner.
func TestM365CertificateExpiryBannerOnlyForAdministrators(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	f.local("jo", store.RoleHost, "NYC")
	f.alerts.Set(web.M365CertificateExpiring, true)
	if !slices.Contains(f.alerts.List(), web.M365CertificateExpiring) {
		t.Fatalf("alerts after web.M365CertificateExpiring was set: %v, want a list that contains it", f.alerts.List())
	}
	page := f.request("GET", "/admin/visits", f.as("boss"), nil).Body.String()
	if !strings.Contains(page, `role="alert">The Microsoft 365 certificate expires within 30 days. Replace it on the Microsoft 365 page.</p>`) {
		t.Errorf("an Administrator's page lacks the banner \"The Microsoft 365 certificate expires within 30 days. Replace it on the Microsoft 365 page.\": %s", page)
	}
	if page := f.request("GET", "/admin/visits", f.as("jo"), nil).Body.String(); strings.Contains(page, "Microsoft 365") {
		t.Errorf("a Host's page mentions Microsoft 365: %s", page)
	}
}

// The Teams app package downloads once a registration exists for its
// manifest to reference.
func TestTeamsAppPackageDownload(t *testing.T) {
	t.Parallel()
	f := install(t, false)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	page := f.request("GET", "/admin/m365", session, nil).Body.String()
	if !strings.Contains(page, "<h2>Teams App</h2>") || !strings.Contains(page, "after the application (client) ID is saved") || strings.Contains(page, "teams.zip") {
		t.Errorf("the Microsoft 365 page of a new installation offers the Teams app package before an application (client) ID is saved, or lacks the Teams App section: %s", page)
	}
	if w := f.request("GET", "/admin/m365/teams.zip", session, nil); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "The application (client) ID is not configured.") {
		t.Errorf("GET /admin/m365/teams.zip without a registration: status %d, want 404 with \"The application (client) ID is not configured.\"; body %s", w.Code, w.Body)
	}

	g := setup(t)
	session = g.signIn()
	page = g.request("GET", "/admin/m365", session, nil).Body.String()
	if !strings.Contains(page, `href="/admin/m365/teams.zip"`) || strings.Contains(page, "The Teams endpoint is not configured.") || !strings.Contains(page, `name="teams" value="`+g.provider.Teams()+`"`) {
		t.Errorf("the Microsoft 365 page of a configured registration lacks the link to teams.zip or the Teams endpoint, or shows \"The Teams endpoint is not configured.\": %s", page)
	}
	w := g.request("GET", "/admin/m365/teams.zip", session, nil)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/zip" || w.Header().Get("Content-Disposition") != `attachment; filename="belvedere-teams.zip"` {
		t.Fatalf("GET /admin/m365/teams.zip: status %d, headers %v, want 200, Content-Type application/zip and the file name belvedere-teams.zip", w.Code, w.Header())
	}
	pack, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil || len(pack.File) != 3 {
		t.Fatalf("the Teams app package is not a zip archive of 3 files: %v", err)
	}
	manifest, err := pack.Open("manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	text, err := io.ReadAll(manifest)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"id": "` + clientID + `"`, `"websiteUrl": "` + origin + `"`, `"short": "Belvedere"`, `"name": "TeamsActivity.Send.User"`} {
		if !strings.Contains(string(text), want) {
			t.Errorf("the manifest lacks %s: %s", want, text)
		}
	}

	// Warnings: a cloud without a Teams endpoint, and the Graph permission
	// that covers every user.
	g.provider.Permissions = append(g.provider.Permissions, oidctest.TeamsActivitySend)
	without := url.Values{"cloud": {"other"}, "tenant": {tenantID}, "client": {clientID}, "login": {g.provider.Login()}, "graph": {g.provider.Graph()}}
	w = g.request("POST", "/admin/m365", session, without)
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, "The Teams endpoint is not configured. No Teams notifications are sent.") || !strings.Contains(body, "<td>The Teams activity feed of every user</td>") {
		t.Errorf("saving a cloud without a Teams endpoint: status %d, want 200 with \"The Teams endpoint is not configured. No Teams notifications are sent.\" and the row \"The Teams activity feed of every user\"; body %s", w.Code, body)
	}
	without.Set("teams", "teams.example.com")
	if w = g.request("POST", "/admin/m365", session, without); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Teams endpoint must be an https:// URL.") {
		t.Errorf("saving a Teams endpoint that is not an https:// URL: status %d, want 400 with \"Teams endpoint must be an https:// URL.\"; body %s", w.Code, w.Body)
	}
}

// A token without a permission list proves only acceptance; the page says
// so and lists what is required rather than reporting it missing.
func TestM365PageWhenTokenDoesNotListPermissions(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	const unlisted = "The access token did not list the granted permissions."
	w := f.request("POST", "/admin/m365/check", session, url.Values{})
	if body := w.Body.String(); w.Code != http.StatusOK || strings.Count(body, "<td>Granted</td>") != 2 || strings.Contains(body, unlisted) {
		t.Fatalf("connection test with a token that lists the permissions: status %d, body %s; want 200, 2 permissions Granted and no notice %q", w.Code, body, unlisted)
	}

	// An endpoint issuing an opaque token; the client trusts test servers.
	opaque := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"an-opaque-token","token_type":"Bearer","expires_in":3599}`)
	}))
	t.Cleanup(opaque.Close)
	now := f.m365.Settings()
	now.Login = opaque.URL
	if err := f.m365.Save(now); err != nil {
		t.Fatal(err)
	}
	w = f.request("POST", "/admin/m365/check", session, url.Values{})
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "Successfully connected to Microsoft 365.") || !strings.Contains(body, "Last verified:") || !strings.Contains(body, unlisted) {
		t.Errorf("connection test with a token that does not list the permissions: status %d, body %s; want 200, \"Successfully connected to Microsoft 365.\", \"Last verified:\" and the notice %q", w.Code, body, unlisted)
	}
	if strings.Count(body, "<td>Required</td>") != 2 || strings.Contains(body, `class="tag off">Missing</span>`) || strings.Contains(body, "<td>Granted") {
		t.Errorf("the permissions after a token that does not list them: want 2 as Required, none as Missing and none as Granted; body %s", body)
	}
}
