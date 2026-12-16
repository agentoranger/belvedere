package admin

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// registers makes the stand-in's registration hold these certificates and no
// others, as an administrator of the tenant would.
func (f *fixture) registers(certificates ...[]byte) {
	held := bytes.Join(certificates, nil)
	f.provider.Certificate = func() []byte { return held }
}

// asked is how often the stand-in was asked for a token, given or not.
func (f *fixture) asked() int {
	return f.provider.Asked("token") + f.provider.Asked("refused")
}

// An installation that knows nothing of Microsoft 365 is set up through the
// page: the registration, a certificate made here, its upload, and Entra ID
// only after that.
func TestANewInstallationSetsUpItsRegistration(t *testing.T) {
	f := install(t, false)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")

	// Nothing is entered. The page says what to register and offers a
	// certificate to be made, and Microsoft is asked nothing.
	page := f.request("GET", "/admin/m365", session, nil).Body.String()
	for _, want := range []string{"<h1>Microsoft 365</h1>", `<option value="commercial" selected>`, `name="tenant" value=""`, "No certificate has been generated.",
		"<span>Generate certificate</span>", "<td>Entra ID</td>", "<td>Not in use</td>", "Not verified since the service started.", "<h2>Microsoft Entra Setup</h2>",
		`<a href="https://entra.microsoft.com" rel="noreferrer" target="_blank">Microsoft Entra admin center</a>`, "<b>Entra ID</b> &gt; <b>App registrations</b> &gt; <b>New registration</b>",
		`<code id="redirect">` + origin + `/admin/callback</code>`, "No client secret is used."} {
		if !strings.Contains(page, want) {
			t.Errorf("the page of a new installation lacks %q", want)
		}
	}
	if strings.Contains(page, "certificate.cer") || strings.Contains(page, "Discard") || strings.Contains(page, `class="tag off"`) {
		t.Errorf("the page of a new installation offers a certificate it does not have: %s", page)
	}
	if w := f.request("GET", "/admin/m365/certificate.cer", session, nil); w.Code != http.StatusNotFound {
		t.Errorf("the download of a certificate that was not made: %d", w.Code)
	}
	if w := f.request("POST", "/admin/m365/check", session, url.Values{}); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "The app registration is not configured. A directory (tenant) ID") {
		t.Errorf("a check of nothing: %d %s", w.Code, w.Body)
	}
	// Entra ID has nothing to be reached through: it cannot be turned on, and
	// nobody is offered it.
	entra := url.Values{"oidc_on": {"on"}, "oidc_admins": {adminGroup}, "oidc_hosts": {hostGroup}}
	w := f.request("POST", "/admin/sources", session, entra)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "The app registration is not configured. Configure it on the Microsoft 365 page") || !strings.Contains(w.Body.String(), `Configure the app registration on the <a href="/admin/m365">Microsoft 365</a> page first.`) {
		t.Errorf("Entra ID without a registration: %d %s", w.Code, w.Body)
	}
	if page := f.request("GET", "/admin/login", nil, nil).Body.String(); strings.Contains(page, "Microsoft") {
		t.Error("the sign-in page offers Microsoft")
	}
	if w := f.request("GET", "/admin/login/oidc", nil, nil); w.Code != http.StatusNotFound {
		t.Errorf("a sign-in through Entra ID without a registration: %d", w.Code)
	}

	// What is entered has to be whole, and a refusal stores nothing.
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
			t.Errorf("%q: %d %s", want, w.Code, w.Body)
		}
	}
	if stored := f.m365.Settings(); stored.Tenant != "" || stored.Cloud != m365.Commercial {
		t.Fatalf("a refused form was stored: %+v", stored)
	}

	// Saved without a certificate, the registration is stored and Microsoft
	// is asked nothing: there is nothing to prove itself with.
	w = f.request("POST", "/admin/m365", session, good())
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Settings saved.</p>`) || f.asked() != 0 {
		t.Fatalf("saving the registration: %d, Microsoft asked %d times: %s", w.Code, f.asked(), w.Body)
	}
	want := m365.Settings{Cloud: m365.Other, Tenant: tenantID, ClientID: clientID, Login: f.provider.Login(), Graph: f.provider.Graph()}
	if stored := f.m365.Settings(); stored != want {
		t.Errorf("the stored registration: %+v", stored)
	}
	if !strings.Contains(f.logs.String(), `"m365":"save","cloud":"other"`) {
		t.Errorf("the log does not record the save: %s", f.logs)
	}

	// The certificate is made here. Until it is uploaded, Microsoft does not
	// know it, which the check says.
	w = f.request("POST", "/admin/m365/certificate", session, url.Values{})
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, "Certificate generated. Download it, upload it to the app registration, then test the connection.") ||
		!strings.Contains(body, "SHA-256 Fingerprint") || !strings.Contains(body, `href="/admin/m365/certificate.cer"`) || !strings.Contains(body, "<span>Generate new certificate</span>") {
		t.Fatalf("making the certificate: %d %s", w.Code, body)
	}
	key, err := os.ReadFile(filepath.Join(f.dir, "m365", "credential.pem"))
	if info, statErr := os.Stat(filepath.Join(f.dir, "m365", "credential.pem")); err != nil || statErr != nil || !bytes.Contains(key, []byte("PRIVATE KEY")) ||
		info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("the key's file: %v, %v, %v", info, err, statErr)
	}
	w = f.request("POST", "/admin/m365/check", session, url.Values{})
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `role="alert">Connection failed: the certificate is not registered for this application.`) {
		t.Errorf("a check before the upload: %d %s", w.Code, w.Body)
	}
	// What the page hands out is the certificate, and never the key.
	w = f.request("GET", "/admin/m365/certificate.cer", session, nil)
	certificate := w.Body.Bytes()
	if w.Code != http.StatusOK || !bytes.HasPrefix(certificate, []byte("-----BEGIN CERTIFICATE-----\n")) || bytes.Contains(certificate, []byte("KEY")) ||
		w.Header().Get("Content-Disposition") != `attachment; filename="belvedere-microsoft365.cer"` || !bytes.Contains(key, certificate) {
		t.Fatalf("the download: %d %q\n%s", w.Code, w.Header().Get("Content-Disposition"), certificate)
	}
	f.registers(certificate)
	w = f.request("POST", "/admin/m365/check", session, url.Values{})
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, `role="status">Connection succeeded. The certificate was accepted.`) ||
		strings.Count(body, "<td>Granted, not in use</td>") != 2 || !strings.Contains(body, "Last verified:") {
		t.Fatalf("a check after the upload: %d %s", w.Code, body)
	}

	// Now Entra ID can be turned on, and signs its people in.
	w = f.request("POST", "/admin/sources", session, entra)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Settings saved. Connected to Entra ID. Found in the groups: Administrators 1, Hosts 0.") {
		t.Fatalf("turning Entra ID on: %d %s", w.Code, w.Body)
	}
	if page := f.request("GET", "/admin/login", nil, nil).Body.String(); !strings.Contains(page, "Microsoft") {
		t.Error("the sign-in page does not offer Microsoft")
	}
	f.signIn()
	if page := f.request("GET", "/admin/m365", session, nil).Body.String(); strings.Count(page, "<td>Granted</td>") != 2 {
		t.Errorf("the permissions with Entra ID on: %s", page)
	}
	if strings.Contains(f.logs.String(), "PRIVATE KEY") || strings.Contains(f.logs.String(), "client_assertion") {
		t.Error("the log holds the key or a proof")
	}

	// The next start reads the registration and its key, and proves itself.
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	again, err := m365.Open(m365.Options{Root: root, Client: f.idp.Client()})
	if err != nil || again.Fault() != nil || again.Settings() != want {
		t.Fatalf("the registration a start reads: %+v, %v, %v", again.Settings(), err, again.Fault())
	}
	if err := again.Check(t.Context()); err != nil {
		t.Errorf("the key a start reads: %v", err)
	}
}

// The page says how the registration stands with what it was granted, at
// every check: what is missing, and what is more than this installation
// uses.
func TestTheRegistrationSaysWhatItWasGranted(t *testing.T) {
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
	// Before Microsoft was asked, the page lists what is needed.
	if strings.Count(page, "<td>Required</td>") != 2 || strings.Contains(page, "PRIVATE KEY") {
		t.Errorf("the permissions before a check: %s", page)
	}
	if code, body := check(); code != http.StatusOK || strings.Count(body, "<td>Granted</td>") != 2 || strings.Contains(body, `class="tag off"`) {
		t.Errorf("a registration with what it needs: %d %s", code, body)
	}
	if !strings.Contains(f.logs.String(), `"m365":"check"`) {
		t.Errorf("the log does not record the check: %s", f.logs)
	}

	// One permission was not granted.
	f.provider.Permissions = []string{oidctest.UserReadBasicAll}
	if code, body := check(); code != http.StatusOK || strings.Count(body, `<td><span class="tag off">Missing</span></td>`) != 1 || strings.Count(body, "<td>Granted</td>") != 1 {
		t.Errorf("a registration that lacks a permission: %d %s", code, body)
	}
	// More was granted than anything here uses: the least privilege is the
	// two, and the page says of every other that it should go.
	f.provider.Permissions = []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll, "Directory.Read.All", "Mail.Send"}
	code, body := check()
	if code != http.StatusOK || strings.Count(body, "<td>Granted</td>") != 2 || strings.Count(body, `<td><span class="tag off">Remove</span></td>`) != 2 ||
		!strings.Contains(body, "<td><code>Directory.Read.All</code></td>") || strings.Count(body, "<td>Not used</td>") != 2 || !strings.Contains(body, "<td>Every mailbox in the tenant</td>") {
		t.Errorf("a registration with more than it needs: %d %s", code, body)
	}
	// With Entra ID off, nothing is needed, and what is granted is said so.
	f.provider.Permissions = []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll}
	on := f.sources.Settings()
	if err := f.sources.Save(auth.Settings{}, ""); err != nil {
		t.Fatal(err)
	}
	if code, body := check(); code != http.StatusOK || strings.Count(body, "<td>Granted, not in use</td>") != 2 {
		t.Errorf("a registration while Entra ID is off: %d %s", code, body)
	}
	f.provider.Permissions = nil
	if code, body := check(); code != http.StatusOK || strings.Count(body, "<td>Not in use</td>") != 3 || strings.Contains(body, "<td>Granted") {
		t.Errorf("a registration with nothing granted while Entra ID is off: %d %s", code, body)
	}
	f.provider.Permissions = []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll}
	if err := f.sources.Save(on, ""); err != nil {
		t.Fatal(err)
	}

	// A registration Microsoft does not take is stored all the same, and the
	// save says what Microsoft said. Nobody signs in through it meanwhile.
	form := func(tenant, client string) url.Values {
		return url.Values{"cloud": {"other"}, "tenant": {tenant}, "client": {client}, "login": {f.provider.Login()}, "graph": {f.provider.Graph()}}
	}
	const another = "7e57ab1e-0000-4000-8000-0000000000ff"
	w := f.request("POST", "/admin/m365", session, form(another, clientID))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `role="alert">Settings saved. Connection failed (invalid_request). Verify the cloud, the directory (tenant) ID, and the application (client) ID.`) ||
		f.m365.Settings().Tenant != another {
		t.Errorf("another tenant's ID: %d %s", w.Code, w.Body)
	}
	if w := f.request("GET", "/admin/login/oidc", nil, nil); w.Code != http.StatusServiceUnavailable {
		t.Errorf("a sign-in at a tenant that is not there: %d", w.Code)
	}
	w = f.request("POST", "/admin/m365", session, form(tenantID, another))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "Settings saved. Connection failed: the certificate is not registered for this application.") {
		t.Errorf("another application's ID: %d %s", w.Code, w.Body)
	}
	// What the last token named is not the new registration's.
	if strings.Contains(w.Body.String(), "<td>Granted</td>") || !strings.Contains(w.Body.String(), "Not verified since the service started.") {
		t.Errorf("the page keeps what another registration was granted: %s", w.Body)
	}
	w = f.request("POST", "/admin/m365", session, form(tenantID, clientID))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Settings saved. Connection succeeded. The certificate was accepted.`) || strings.Count(w.Body.String(), "<td>Granted</td>") != 2 {
		t.Errorf("the registration set right again: %d %s", w.Code, w.Body)
	}
	f.signIn()

	// A tenant that does not answer is said as that, and nothing is lost.
	f.idp.Close()
	if code, body := check(); code != http.StatusBadGateway || !strings.Contains(body, "Connection failed: Microsoft did not respond.") {
		t.Errorf("a check while Microsoft is away: %d %s", code, body)
	}
	if stored := f.m365.Settings(); stored.Tenant != tenantID || !f.sources.Registered() {
		t.Errorf("the registration after a check that was not answered: %+v", stored)
	}
}

// A certificate ends, and the next one is made beside it: the one in use
// goes on working until Microsoft takes the new one.
func TestTheNextCertificateTakesOverOnceMicrosoftTakesIt(t *testing.T) {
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
		if w.Code != http.StatusOK || bytes.Contains(w.Body.Bytes(), []byte("KEY")) {
			t.Fatalf("the download: %d %s", w.Code, w.Body)
		}
		return w.Body.Bytes()
	}
	const waits = "Pending certificate, valid until"
	first := download()
	inUse, _ := f.m365.Certificates()

	code, body := post("/admin/m365/certificate")
	if code != http.StatusOK || !strings.Contains(body, "Certificate generated.") || !strings.Contains(body, waits) || !strings.Contains(body, "<span>Discard pending certificate</span>") {
		t.Fatalf("making the next certificate: %d %s", code, body)
	}
	// The download is the one to upload now. Until it is, the one in use
	// answers, at a check and at a sign-in.
	next := download()
	if bytes.Equal(next, first) {
		t.Fatal("the download is still the certificate in use")
	}
	if code, body := post("/admin/m365/check"); code != http.StatusOK || !strings.Contains(body, "Connection succeeded. The certificate was accepted.") || !strings.Contains(body, waits) {
		t.Errorf("a check before the next certificate is uploaded: %d %s", code, body)
	}
	f.signIn()
	if now, waiting := f.m365.Certificates(); !now.Equal(inUse) || waiting == nil {
		t.Error("the certificate in use changed before Microsoft took the next")
	}

	// Discarded, the next one and its key are gone, and the download is the
	// one in use again.
	if code, body := post("/admin/m365/certificate/remove"); code != http.StatusOK || !strings.Contains(body, "Pending certificate discarded.") || strings.Contains(body, waits) {
		t.Errorf("discarding the next certificate: %d %s", code, body)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "m365", "next.pem")); !os.IsNotExist(err) || !bytes.Equal(download(), first) {
		t.Errorf("after the discard: %v", err)
	}

	// Made again and uploaded beside the first, it takes over at the check,
	// and the first can leave the registration.
	if code, _ := post("/admin/m365/certificate"); code != http.StatusOK {
		t.Fatal(code)
	}
	next = download()
	f.registers(first, next)
	if code, body := post("/admin/m365/check"); code != http.StatusOK || !strings.Contains(body, "Connection succeeded. The certificate was accepted.") || strings.Contains(body, waits) {
		t.Errorf("the check that takes the next certificate: %d %s", code, body)
	}
	now, waiting := f.m365.Certificates()
	if now.Equal(inUse) || waiting != nil || !bytes.Equal(download(), next) {
		t.Error("the next certificate did not take over")
	}
	if _, err := os.Stat(filepath.Join(f.dir, "m365", "next.pem")); !os.IsNotExist(err) {
		t.Errorf("the file of the certificate that waited: %v", err)
	}
	f.registers(next)
	if code, body := post("/admin/m365/check"); code != http.StatusOK {
		t.Errorf("a check with the first certificate removed: %d %s", code, body)
	}
	f.signIn()
	for _, action := range []string{`"m365":"certificate"`, `"m365":"discard the next certificate"`} {
		if !strings.Contains(f.logs.String(), action) {
			t.Errorf("the log does not record %s", action)
		}
	}
}

// The banner says that the registration's certificate is about to end, to
// an Administrator, who is the one to make the next.
func TestTheBannerNamesTheCertificateForMicrosoft365(t *testing.T) {
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	f.local("jo", store.RoleHost, "NYC")
	f.alerts.Set(web.M365CertificateExpiring, true)
	if !slices.Contains(f.alerts.List(), web.M365CertificateExpiring) {
		t.Fatal(f.alerts.List())
	}
	page := f.request("GET", "/admin/visits", f.as("boss"), nil).Body.String()
	if !strings.Contains(page, `role="alert">The Microsoft 365 certificate expires within 30 days. Generate a new certificate on the Microsoft 365 page.</p>`) {
		t.Errorf("the banner: %s", page)
	}
	if page := f.request("GET", "/admin/visits", f.as("jo"), nil).Body.String(); strings.Contains(page, "Microsoft 365") {
		t.Errorf("a Host is told of the registration: %s", page)
	}
}

// The Teams app is handed out once there is a registration for it to name,
// and the page says where a cloud has no Teams address for it.
func TestTheTeamsAppIsHandedOutForTheRegistration(t *testing.T) {
	f := install(t, false)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	page := f.request("GET", "/admin/m365", session, nil).Body.String()
	if !strings.Contains(page, "<h2>Teams App</h2>") || !strings.Contains(page, "once the application (client) ID is saved") || strings.Contains(page, "teams.zip") {
		t.Errorf("the page of a new installation offers an app that names nothing: %s", page)
	}
	if w := f.request("GET", "/admin/m365/teams.zip", session, nil); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "The application (client) ID is not configured.") {
		t.Errorf("the app without a registration: %d %s", w.Code, w.Body)
	}

	g := setup(t)
	session = g.signIn()
	page = g.request("GET", "/admin/m365", session, nil).Body.String()
	if !strings.Contains(page, `href="/admin/m365/teams.zip"`) || strings.Contains(page, "The Teams endpoint is not configured.") || !strings.Contains(page, `name="teams" value="`+g.provider.Teams()+`"`) {
		t.Errorf("the page of a registration: %s", page)
	}
	w := g.request("GET", "/admin/m365/teams.zip", session, nil)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/zip" || w.Header().Get("Content-Disposition") != `attachment; filename="belvedere-teams.zip"` {
		t.Fatalf("the app: %d %v", w.Code, w.Header())
	}
	pack, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil || len(pack.File) != 3 {
		t.Fatalf("the app is no package of three files: %v", err)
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

	// A cloud entered without its Teams address is said to have none, and a
	// registration that holds Graph's permission for everyone is told so.
	g.provider.Permissions = append(g.provider.Permissions, oidctest.TeamsActivitySend)
	without := url.Values{"cloud": {"other"}, "tenant": {tenantID}, "client": {clientID}, "login": {g.provider.Login()}, "graph": {g.provider.Graph()}}
	w = g.request("POST", "/admin/m365", session, without)
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, "The Teams endpoint is not configured. No Teams notifications are sent.") || !strings.Contains(body, "<td>The Teams activity feed of every user</td>") {
		t.Errorf("a cloud without its Teams address: %d %s", w.Code, body)
	}
	without.Set("teams", "teams.example.com")
	if w = g.request("POST", "/admin/m365", session, without); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Teams endpoint must be an https:// URL.") {
		t.Errorf("a Teams address that is none: %d %s", w.Code, w.Body)
	}
}
