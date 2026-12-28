package admin

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/syslogtest"
	"github.com/agentoranger/belvedere/internal/web"
)

// The Auditing page sets the syslog destination and shows whether the
// collector accepts the log.
func TestAuditingPageSyslogForwarding(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		f.audit.Forward(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	post := func(form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", "/admin/auditing", session, form)
		return w.Code, w.Body.String()
	}
	// shows polls the page until it contains want, since the forwarder
	// runs in the background.
	shows := func(want string) string {
		t.Helper()
		page := ""
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if page = f.request("GET", "/admin/auditing", session, nil).Body.String(); strings.Contains(page, want) {
				return page
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out after 10s waiting for the Auditing page to contain %q: %s", want, page)
			}
		}
	}

	page := f.request("GET", "/admin/auditing", session, nil).Body.String()
	for _, want := range []string{"<h1>Auditing</h1>", `href="/admin/auditing"`, `<option value="">Disabled</option>`, `<option value="tls">TLS (port 6514, recommended)</option>`, "<h2>Syslog Forwarding</h2>"} {
		if !strings.Contains(page, want) {
			t.Errorf("the Auditing page does not contain %q", want)
		}
	}
	if strings.Contains(page, "Syslog Status") || strings.Contains(page, "Not connected since") || strings.Contains(page, "Not encrypted.") {
		t.Errorf("the Auditing page shows a collector status or an encryption warning while forwarding is disabled: %s", page)
	}
	test := func(code int, notice string) {
		t.Helper()
		if w := f.request("POST", "/admin/auditing/test", session, nil); w.Code != code || !strings.Contains(w.Body.String(), notice) {
			t.Errorf("sending a test message: status %d, want %d with %q: %s", w.Code, code, notice, w.Body)
		}
	}
	test(http.StatusBadRequest, `role="alert">Failed to send the test message: forwarding is disabled. Select a protocol and save.</p>`)

	// A rejected form shows the submitted values again.
	code, body := post(url.Values{"syslog_way": {"tls"}, "syslog_host": {"logs example"}, "syslog_port": {"six"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Syslog: A valid hostname is required.`) ||
		!strings.Contains(body, `name="syslog_host" value="logs example"`) || f.audit.Settings().Syslog.Way != audit.Off {
		t.Errorf("saving an invalid syslog host name: status %d, body %s; want 400, the alert \"Syslog: A valid hostname is required.\", the form with the entered host name, and forwarding still off", code, body)
	}
	if code, body := post(url.Values{"syslog_way": {"tls"}, "syslog_host": {"logs.example.com"}, "syslog_port": {"six"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, `role="alert">Syslog: Port must be between 1 and 65535.`) {
		t.Errorf("saving an invalid syslog port: status %d, body %s; want 400 and the alert \"Syslog: Port must be between 1 and 65535.\"", code, body)
	}

	// TLS to a collector of a private CA, entered on the page.
	server, err := syslogtest.Start("127.0.0.1:0", syslogtest.TLS)
	if err != nil {
		t.Fatal(err)
	}
	address := url.Values{"syslog_host": {server.Host()}, "syslog_port": {strconv.Itoa(server.Port())}}
	form := url.Values{"syslog_way": {"tls"}, "syslog_host": address["syslog_host"], "syslog_port": address["syslog_port"], "syslog_ca": {string(server.CA())}}
	code, body = post(form)
	if code != http.StatusOK || !strings.Contains(body, `role="status">Successfully saved the settings. Forwarding starts with the next log line.`) ||
		!strings.Contains(body, `<option value="tls" selected>`) || !strings.Contains(body, "Trusted CA certificates: a syslog collector (expires") ||
		!strings.Contains(body, `name="syslog_port" value="`+strconv.Itoa(server.Port())+`"`) {
		t.Fatalf("enabling forwarding over TLS with a private CA: status %d, body %s; want 200, the status that forwarding starts with the next log line, TLS selected, the trusted CA certificate, and the port in the form", code, body)
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"auditing":"save"`) || !strings.Contains(logs, `"syslog":"tls"`) || !strings.Contains(logs, `"plain_syslog":false`) {
		t.Errorf("the log of the save lacks \"auditing\":\"save\", \"syslog\":\"tls\" or \"plain_syslog\":false: %s", logs)
	}
	if !strings.Contains(f.logs.String(), `"changed":"auditing"`) {
		t.Errorf("the log of the save lacks \"changed\":\"auditing\": %s", f.logs)
	}
	// Saved again as it is, the destination keeps its connection, and the
	// notice says nothing of it.
	if code, body := post(form); code != http.StatusOK || !strings.Contains(body, `role="status">Successfully saved the settings.</p>`) {
		t.Errorf("saving the same destination again: status %d, want 200 and only that the settings were saved: %s", code, body)
	}
	page = shows(`<dt>Connection</dt><dd><span class="pass">Connected</span></dd>`)
	for _, want := range []string{"<dt>Last line sent</dt><dd>None</dd>", "<dt>Lines waiting</dt><dd>None</dd>"} {
		if !strings.Contains(page, want) {
			t.Errorf("the Auditing page of a connection that has carried nothing lacks %q: %s", want, page)
		}
	}
	f.wrote("", `{"time":"2026-12-11T15:00:00Z","level":"INFO","msg":"a line"}`)
	server.Await(t, `"msg":"a line"`)
	shows("<dt>Last line sent</dt><dd>Dec 11, 2026, 10:00:00 AM</dd>")
	test(http.StatusOK, `role="status">Successfully sent the test message. Confirm that it arrived on the syslog server.</p>`)
	server.Await(t, `"msg":"test message","admin":"admin@example.com"`)

	// The collector goes down: the page shows since when, and what waits, and
	// the alert is a banner on every page. The line sent a moment before waits
	// again, in front of the later ones.
	server.Close()
	shows("Not connected since Dec 10, 2026, 12:00:00 PM. Last error: ")
	f.wrote("", `{"time":"2026-12-11T15:00:01Z","level":"INFO","msg":"a later line"}`, `{"time":"2026-12-11T15:00:02Z","level":"INFO","msg":"the last line"}`)
	shows("<dt>Lines waiting</dt><dd>3, since Dec 11, 2026, 10:00:00 AM</dd>")
	test(http.StatusBadGateway, `role="alert">Failed to send the test message: the syslog server did not respond.</p>`)
	if logs := f.logs.String(); !strings.Contains(logs, `"auditing":"test message","syslog_error":"dial tcp `) {
		t.Errorf("the log of a test message to a collector that is down lacks the network's error: %s", logs)
	}
	if !strings.Contains(page, "<h2>Syslog Status</h2>") {
		t.Errorf("the status has no heading of its own: %s", page)
	}
	// A log that cannot be read is no log without a line.
	if err := errors.Join(os.Rename(string(f.log), string(f.log)+".aside"), os.Mkdir(string(f.log), 0o700)); err != nil {
		t.Fatal(err)
	}
	shows("<dt>Lines waiting</dt><dd>Unknown. The service log cannot be read.</dd>")
	if logs := f.logs.String(); !strings.Contains(logs, `"log_error":"visitor.log: `) {
		t.Errorf("the log lacks the reason why the lines cannot be counted: %s", logs)
	}
	if err := errors.Join(os.Remove(string(f.log)), os.Rename(string(f.log)+".aside", string(f.log))); err != nil {
		t.Fatal(err)
	}
	f.alerts.Set(web.SyslogFailed, true)
	page = f.request("GET", "/admin/visits", session, nil).Body.String()
	if words := f.admin.AlertSays(web.SyslogFailed); words != "The syslog server has not accepted messages for five minutes. See the Auditing page." || !strings.Contains(page, words) {
		t.Errorf("the text of the syslog alert is %q; it differs from the expected text or is not shown on /admin/visits: %s", words, page)
	}

	// Unencrypted: a warning on the page and in the save's log entry. An
	// empty port is the protocol's default. The name leads nowhere, and when
	// the sender has learned that is not this test's to say: no status here.
	code, body = post(url.Values{"syslog_way": {"udp"}, "syslog_host": {"logs.example.com"}})
	if code != http.StatusOK || !strings.Contains(body, `role="status">Successfully saved the settings. Forwarding continues with the first line not sent yet.`) ||
		!strings.Contains(body, `<p class="problem">Not encrypted.`) || !strings.Contains(body, `name="syslog_port" value=""`) ||
		f.audit.Settings().Syslog.Port != 514 || !strings.Contains(f.logs.String(), `"plain_syslog":true`) {
		t.Errorf("changing to UDP without a port: status %d, settings %+v, body %s; want 200, the status that forwarding continues, the warning \"Not encrypted.\", an empty port field, the default port 514, and \"plain_syslog\":true in the log", code, f.audit.Settings(), body)
	}
	// A collector that is there: UDP has no connection to report.
	datagrams, err := syslogtest.Start("127.0.0.1:0", syslogtest.UDP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { datagrams.Close() })
	if code, body := post(url.Values{"syslog_way": {"udp"}, "syslog_host": {datagrams.Host()}, "syslog_port": {strconv.Itoa(datagrams.Port())}}); code != http.StatusOK {
		t.Fatalf("enabling forwarding over UDP to a collector: status %d, body %s", code, body)
	}
	shows("<dt>Connection</dt><dd>UDP. Delivery is not acknowledged.</dd>")

	// Off again: no collector status, the host name kept. The protocol is the
	// page's one list, and Disabled is its option without the attribute.
	code, body = post(url.Values{"syslog_host": {"logs.example.com"}})
	if code != http.StatusOK || !strings.Contains(body, `role="status">Successfully saved the settings.</p>`) || strings.Contains(body, "Not connected since") || strings.Contains(body, "Syslog Status") || strings.Contains(body, "Not encrypted.") ||
		!strings.Contains(body, `name="syslog_host" value="logs.example.com"`) || strings.Contains(body, " selected>") || f.audit.Forwarding().On {
		t.Errorf("disabling forwarding: status %d, body %s; want 200, \"Successfully saved the settings.\", no collector status, the host name in the form, no protocol selected, and forwarding off", code, body)
	}
}

// The certificate that a collector may require is imported on the Auditing
// page by the same form and the same checks as the web server's.
func TestAuditingPageClientCertificate(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	const path = "/admin/auditing/certificate"
	page := func() string {
		t.Helper()
		return f.request("GET", "/admin/auditing", session, nil).Body.String()
	}
	if body := page(); !strings.Contains(body, `<details class="card">`+"\n"+`<summary><h2>Syslog Client Certificate</h2></summary>`) || !strings.Contains(body, `action="`+path+`"`) ||
		strings.Contains(body, "Remove certificate") || strings.Contains(body, "<dt>Subject</dt>") {
		t.Errorf("without a client certificate, the page lacks the closed card with the form that imports one, or shows one: %s", body)
	}

	authority, sign := newAuthority(t, f.now)
	key, _, err := certs.Request([]string{"visitor.example.com"}, "", certs.KeyECDSA)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(usage x509.ExtKeyUsage) *x509.Certificate {
		t.Helper()
		return sign(key.Public(), "visitor.example.com", f.now.AddDate(-1, 0, 0), f.now.AddDate(0, 0, 20), usage)
	}
	leaf := issue(x509.ExtKeyUsageClientAuth)
	keyPEM, err := certs.KeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	for want, files := range map[string][][]byte{
		"Select the certificate files to import.":                 nil,
		"A certificate was found, but no private key.":            {chainPEM(leaf)},
		"The certificate is not valid for client authentication.": {chainPEM(issue(x509.ExtKeyUsageServerAuth)), keyPEM},
		"The upload exceeds the maximum size.":                    {make([]byte, maxCertificate)},
	} {
		if w := f.importTo(path, session, "", files...); w.Code < 400 || w.Code >= 500 || !strings.Contains(w.Body.String(), `role="alert">`+want) {
			t.Errorf("an import that lacks what is needed: status %d, want a refusal with %q: %s", w.Code, want, w.Body)
		}
	}
	if client, err := f.audit.Client(); client != nil || err != nil {
		t.Errorf("after rejected imports, the client certificate is %v, error %v; want none", client, err)
	}

	// An empty file among them is passed over.
	w := f.importTo(path, session, "", chainPEM(leaf, authority), nil, keyPEM)
	body, print := w.Body.String(), certs.Describe(leaf, nil).Fingerprint
	for _, want := range []string{`role="status">Successfully imported the client certificate.` + "\nThe certificate expires on ", `<details class="card" open>`, "<dt>Subject</dt><dd>visitor.example.com</dd>",
		"<dt>Issuer</dt><dd>Example Root</dd>", `<dt>Validity Period</dt><dd>Until Dec 30, 2026 &middot; <span class="due">20 days remaining</span></dd>`, print, "Remove certificate"} {
		if w.Code != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("importing a client certificate: status %d, want 200 and a page with %q: %s", w.Code, want, body)
		}
	}
	if client, err := f.audit.Client(); err != nil || !client.Equal(leaf) {
		t.Errorf("the stored client certificate is %v, error %v; want the imported one", client, err)
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"changed":"syslog client certificate `+print+`"`) || strings.Contains(logs+body, "PRIVATE KEY") {
		t.Errorf("the log lacks the import, or the log or the page contains the private key: %s", logs)
	}

	// A file that cannot be read is said so, and can be removed.
	if err := os.WriteFile(filepath.Join(f.dir, "audit", "client.pem"), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if body := page(); !strings.Contains(body, `<p class="problem">Failed to load the client certificate: tls: failed to find any PEM data`) || !strings.Contains(body, "Remove certificate") {
		t.Errorf("with a damaged file of the client certificate, the page lacks the reason or the button that removes it: %s", body)
	}
	if w := f.request("POST", path+"/remove", session, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully removed the client certificate and its private key.</p>`) ||
		strings.Contains(w.Body.String(), "Failed to load") || !strings.Contains(f.logs.String(), `"changed":"syslog client certificate removed"`) {
		t.Errorf("removing the client certificate: status %d, want 200, the notice, no certificate and a log line: %s", w.Code, w.Body)
	}

	// One that signed itself says so. One that cannot be stored fails.
	bundle, err := certs.Credential(f.now)
	if err != nil {
		t.Fatal(err)
	}
	own, ownKey, err := bundle.PEM()
	if err != nil {
		t.Fatal(err)
	}
	if w := f.importTo(path, session, "", own, ownKey); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<dt>Issuer</dt><dd>Self-signed</dd>") {
		t.Errorf("importing a self-signed client certificate: status %d, want 200 and the issuer \"Self-signed\": %s", w.Code, w.Body)
	}
	if err := errors.Join(os.Remove(filepath.Join(f.dir, "audit", "client.pem")), os.MkdirAll(filepath.Join(f.dir, "audit", "client.pem", "a folder in its place"), 0o700)); err != nil {
		t.Fatal(err)
	}
	if w := f.importTo(path, session, "", own, ownKey); w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "The request could not be completed.") {
		t.Errorf("importing a client certificate that cannot be stored: status %d, want 500 and the error page: %s", w.Code, w.Body)
	}
}

// The answer to an import, a removal or a save shows the alert about the client
// certificate as it is from then on, not as the last check found it.
func TestClientCertificateSettlesItsAlert(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	if err := f.audit.Save(t.Context(), audit.Settings{Syslog: audit.Syslog{Way: audit.TLS, Host: "logs.example.com"}}); err != nil {
		t.Fatal(err)
	}
	authority, sign := newAuthority(t, f.now)
	key, _, err := certs.Request([]string{"visitor.example.com"}, "", certs.KeyECDSA)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := certs.KeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	const path = "/admin/auditing/certificate"
	check := func(what string, code int, page string, due bool) {
		t.Helper()
		if code != http.StatusOK || strings.Contains(page, "The syslog client certificate expires soon. Replace it on the Auditing page.") != due || f.alerts.Raised(web.SyslogCertificateExpiring) != due {
			t.Errorf("%s: status %d, the alerts %v; want 200, and the alert %s raised and on the page: %v: %s", what, code, f.alerts.List(), web.SyslogCertificateExpiring, due, page)
		}
	}
	for _, step := range []struct {
		days int
		due  bool
	}{{20, true}, {200, false}, {20, true}} {
		leaf := sign(key.Public(), "visitor.example.com", f.now.AddDate(-1, 0, 0), f.now.AddDate(0, 0, step.days), x509.ExtKeyUsageClientAuth)
		w := f.importTo(path, session, "", chainPEM(leaf, authority), keyPEM)
		check("importing a certificate with "+strconv.Itoa(step.days)+" days left", w.Code, w.Body.String(), step.due)
	}
	for _, step := range []struct {
		way string
		due bool
	}{{audit.TCP, false}, {audit.TLS, true}} {
		w := f.request("POST", "/admin/auditing", session, url.Values{"syslog_way": {step.way}, "syslog_host": {"logs.example.com"}})
		check("saving the protocol "+step.way, w.Code, w.Body.String(), step.due)
	}
	w := f.request("POST", path+"/remove", session, nil)
	check("removing the certificate", w.Code, w.Body.String(), false)
}

// The Auditing page verifies the SharePoint list before saving, shows its
// status, and verifies it again on request.
func TestAuditingPageSharePointVisitorLog(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t)
	list := &oidctest.SiteList{Name: "Visitor Log", Columns: map[string]string{}}
	for _, column := range audit.Columns()[1:] {
		list.Columns[column.Name] = column.Kind
	}
	site := &oidctest.Site{Host: "example.sharepoint.com", Path: "/sites/desk", Grant: "write", Lists: []*oidctest.SiteList{list}}
	f.provider.Sites = []*oidctest.Site{site}
	f.provider.Permissions = append(f.provider.Permissions, oidctest.SitesSelected)
	session := f.signIn()
	post := func(target string, form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", target, session, form)
		return w.Code, w.Body.String()
	}
	const address = "https://example.sharepoint.com/sites/desk"

	page := f.request("GET", "/admin/auditing", session, nil).Body.String()
	for _, want := range []string{"<h2>SharePoint Visitor Log</h2>", `<input type="checkbox" name="sharepoint">`, "<li><code>Title</code><span>Single line of text</span><span>Visit ID</span></li>", "<li><code>CheckedIn</code><span>Date and time</span><span>Check-in time</span></li>",
		"<li><code>USPerson</code><span>Yes/No</span><span>U.S. person</span></li>", "<li><code>NDAVersion</code><span>Number</span><span>NDA version</span></li>", "<code>Sites.Selected</code>"} {
		if !strings.Contains(page, want) {
			t.Errorf("the Auditing page does not contain %q", want)
		}
	}
	if strings.Contains(page, "Verify List") || strings.Contains(page, "Status: ") || strings.Contains(page, "No visits written since") {
		t.Errorf("the Auditing page shows Verify List or a list status while the SharePoint visitor log is disabled: %s", page)
	}
	if registration := f.request("GET", "/admin/m365", session, nil).Body.String(); !strings.Contains(registration, "<td><code>Sites.Selected</code></td>") ||
		!strings.Contains(registration, "<td>SharePoint visitor log</td>") || !strings.Contains(registration, "<td>Granted, not in use</td>") {
		t.Errorf("/admin/m365 before the visitor log is enabled does not list Sites.Selected for the SharePoint visitor log as \"Granted, not in use\": %s", registration)
	} else if strings.Count(registration, "<td>Granted</td>") != 2 || strings.Contains(registration, `class="tag off"`) {
		t.Errorf("/admin/m365 before the visitor log is enabled does not show exactly the 2 permissions of the sign-in as \"Granted\", or shows a tag: %s", registration)
	}
	if code, body := post("/admin/auditing/list", nil); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">SharePoint: The visitor log is disabled.`) {
		t.Errorf("verifying the list while the visitor log is disabled: status %d, body %s; want 400 and the alert \"SharePoint: The visitor log is disabled.\"", code, body)
	}

	// A missing list saves nothing and keeps the submitted values.
	code, body := post("/admin/auditing", url.Values{"sharepoint": {"on"}, "sharepoint_site": {address}, "sharepoint_list": {"Guests"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert">SharePoint: Site or list not found.`) ||
		!strings.Contains(body, `name="sharepoint" checked`) || !strings.Contains(body, `name="sharepoint_list" value="Guests"`) || f.audit.Settings().SharePoint.On {
		t.Errorf("enabling the visitor log with a list that does not exist: status %d, body %s; want 400, the alert \"SharePoint: Site or list not found.\", the form with the submitted values, and the visitor log still off", code, body)
	}
	on := url.Values{"sharepoint": {"on"}, "sharepoint_site": {" " + address + " "}, "sharepoint_list": {"Visitor Log"}}
	code, body = post("/admin/auditing", on)
	if code != http.StatusOK || !strings.Contains(body, `role="status">Successfully saved the settings.`+"\n"+`Successfully verified the list. New visits are written to the list.</p>`) ||
		!strings.Contains(body, `name="sharepoint_site" value="`+address+`"`) || !strings.Contains(body, "Status: No errors.") || !strings.Contains(body, "<h2>Verify List</h2>") {
		t.Fatalf("enabling the visitor log: status %d, body %s; want 200, the status that the list was verified, the trimmed site address in the form, \"Status: No errors.\" and the Verify List section", code, body)
	}
	// Visits are now also stored outside, so the no-backup notice goes.
	if !strings.Contains(page, "Visit data is stored only on this server.") || strings.Contains(body, "Visit data is stored only on this server.") {
		t.Error("the notice \"Visit data is stored only on this server.\" must be shown before the visitor log is enabled and not after")
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"sharepoint":true`) {
		t.Errorf("the log of the save lacks \"sharepoint\":true: %s", logs)
	}
	// An unchanged save does not verify the list again or mention it.
	asked := f.provider.Asked("sharepoint")
	if code, body := post("/admin/auditing", on); code != http.StatusOK || !strings.Contains(body, `role="status">Successfully saved the settings.</p>`) || f.provider.Asked("sharepoint") != asked {
		t.Errorf("saving the same values a second time: status %d, body %s; want 200, \"Successfully saved the settings.\" and no new request to SharePoint", code, body)
	}
	if registration := f.request("GET", "/admin/m365", session, nil).Body.String(); !strings.Contains(registration, "<td><code>Sites.Selected</code></td>") ||
		strings.Contains(registration, "the SharePoint visitor log is disabled") {
		t.Errorf("/admin/m365 while the visitor log is enabled lacks Sites.Selected or says that the SharePoint visitor log is disabled: %s", registration)
	} else if strings.Count(registration, "<td>Granted</td>") != 3 || strings.Contains(registration, `class="tag off"`) {
		t.Errorf("/admin/m365 while the visitor log is enabled does not show its permission and the 2 of the sign-in as \"Granted\", or shows a tag: %s", registration)
	}

	// The per-minute job writes the visit to the list.
	f.checkIn(1, "Grace Hopper", "Acme", f.now)
	if err := f.audit.Follow(ctx, f.now); err != nil {
		t.Fatal(err)
	}
	if items := f.provider.Items(site, "Visitor Log"); len(items) != 1 || items[0]["VisitorName"] != "Grace Hopper" || items[0]["VisitState"] != "On site" {
		t.Fatalf("the SharePoint list has the items %+v; want one item with the VisitorName \"Grace Hopper\" and the VisitState \"On site\"", items)
	}
	if page := f.request("GET", "/admin/auditing", session, nil).Body.String(); !strings.Contains(page, "Status: No errors.") || slices.Contains(f.alerts.List(), web.SharePointFailed) {
		t.Errorf("after a visit was written to the list, the Auditing page lacks \"Status: No errors.\", or the SharePoint alert is raised: alerts %v, page %s", f.alerts.List(), page)
	}

	// A rejected visit: the page shows since when and why; the alert is a
	// banner on every page.
	site.Grant = "read"
	f.checkIn(2, "Ada Lovelace", "Acme", f.now)
	if err := f.audit.Follow(ctx, f.now); err != nil {
		t.Fatal(err)
	}
	page = f.request("GET", "/admin/auditing", session, nil).Body.String()
	if !strings.Contains(page, `<p class="problem">No visits written since Dec 10, 2026, 12:00:00 PM. Last error: Microsoft returned 403 accessDenied. Later visits are pending`) {
		t.Errorf("the Auditing page does not show since when no visits were written and the last error, 403 accessDenied: %s", page)
	}
	page = f.request("GET", "/admin/visits", session, nil).Body.String()
	if words := f.admin.AlertSays(web.SharePointFailed); words != "A visit could not be written to the SharePoint list. No visits are written to the list until the error is resolved. See the Auditing page." || !strings.Contains(page, words) {
		t.Errorf("the text of the SharePoint alert is %q; it differs from the expected text or is not shown on /admin/visits: %s", words, page)
	}
	if logs := f.logs.String(); strings.Contains(logs, "Lovelace") || strings.Contains(logs, "Hopper") {
		t.Errorf("the log contains a guest's name: %s", logs)
	}

	// Verify again with a column missing, then restored.
	delete(list.Columns, "VisitHost")
	if code, body := post("/admin/auditing/list", nil); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">SharePoint: Missing or invalid columns (internal names): VisitHost (Single line of text).`) {
		t.Errorf("verifying a list without the VisitHost column: status %d, body %s; want 400 and the alert that names the missing column", code, body)
	}
	list.Columns["VisitHost"] = oidctest.TextColumn
	if code, body := post("/admin/auditing/list", nil); code != http.StatusOK || !strings.Contains(body, `role="status">Successfully verified the list.`) {
		t.Errorf("verifying the list with the column restored: status %d, body %s; want 200 and \"Successfully verified the list.\"", code, body)
	}
	site.Grant = "write"
	if err := f.audit.Follow(ctx, f.now); err != nil {
		t.Fatal(err)
	}
	if items := f.provider.Items(site, "Visitor Log"); len(items) != 2 || slices.Contains(f.alerts.List(), web.SharePointFailed) {
		t.Errorf("after the write permission was restored: list items %+v, alerts %v; want 2 items and no SharePoint alert", items, f.alerts.List())
	}

	// Off again: the list name kept, no status.
	code, body = post("/admin/auditing", url.Values{"sharepoint_site": {address}, "sharepoint_list": {"Visitor Log"}})
	if code != http.StatusOK || !strings.Contains(body, `role="status">Successfully saved the settings.</p>`) || strings.Contains(body, "Verify List") || strings.Contains(body, "Status:") || strings.Contains(body, "No visits written since") ||
		!strings.Contains(body, `name="sharepoint_list" value="Visitor Log"`) || strings.Contains(body, `name="sharepoint" checked`) || f.audit.Listing().On {
		t.Errorf("disabling the visitor log: status %d, body %s; want 200, \"Successfully saved the settings.\", no list status, the list name in the form, the box not ticked, and the visitor log off", code, body)
	}
}
