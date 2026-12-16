package admin

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/syslogtest"
	"github.com/agentoranger/belvedere/internal/web"
)

// Where the log is forwarded to is set on the Auditing page, which says
// whether the collector takes it.
func TestTheLogIsForwardedAsTheAuditingPageSays(t *testing.T) {
	f := setup(t)
	session := f.signIn()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		f.forward.Run(ctx)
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
	// shows waits for the page to say something, which it does once the
	// sender has got there by itself.
	shows := func(want string) string {
		t.Helper()
		page := ""
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if page = f.request("GET", "/admin/auditing", session, nil).Body.String(); strings.Contains(page, want) {
				return page
			}
			if time.Now().After(deadline) {
				t.Fatalf("the page never said %q: %s", want, page)
			}
		}
	}

	page := f.request("GET", "/admin/auditing", session, nil).Body.String()
	for _, want := range []string{"<h1>Auditing</h1>", `href="/admin/auditing"`, `<option value="">Disabled</option>`, `<option value="tls">TLS (port 6514, recommended)</option>`, "<h2>Syslog Forwarding</h2>"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, "Status:") || strings.Contains(page, "Not connected since") || strings.Contains(page, "Encryption is disabled") {
		t.Errorf("while forwarding is off the page speaks of a collector: %s", page)
	}

	// What is refused is shown again as it was typed.
	code, body := post(url.Values{"syslog_way": {"tls"}, "syslog_host": {"logs example"}, "syslog_port": {"six"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Syslog: A valid hostname is required.`) ||
		!strings.Contains(body, `name="syslog_host" value="logs example"`) || f.audit.Settings().Syslog.Way != audit.Off {
		t.Errorf("a collector's name that is none: %d %s", code, body)
	}
	if code, body := post(url.Values{"syslog_way": {"tls"}, "syslog_host": {"logs.example.com"}, "syslog_port": {"six"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, `role="alert">Syslog: Port must be between 1 and 65535.`) {
		t.Errorf("a port that is none: %d %s", code, body)
	}

	// Over TLS, to a collector of a private authority, which the page is
	// given.
	server, err := syslogtest.Start("127.0.0.1:0", syslogtest.TLS)
	if err != nil {
		t.Fatal(err)
	}
	address := url.Values{"syslog_host": {server.Host()}, "syslog_port": {strconv.Itoa(server.Port())}}
	form := url.Values{"syslog_way": {"tls"}, "syslog_host": address["syslog_host"], "syslog_port": address["syslog_port"], "syslog_ca": {string(server.CA())}}
	code, body = post(form)
	if code != http.StatusOK || !strings.Contains(body, `role="status">Settings saved. Forwarding starts with the next log line.`) ||
		!strings.Contains(body, `<option value="tls" selected>`) || !strings.Contains(body, "Trusted CA certificates: a syslog collector (expires") ||
		!strings.Contains(body, `name="syslog_port" value="`+strconv.Itoa(server.Port())+`"`) {
		t.Fatalf("forwarding over TLS: %d %s", code, body)
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"auditing":"save"`) || !strings.Contains(logs, `"syslog":"tls"`) || !strings.Contains(logs, `"plain_syslog":false`) {
		t.Errorf("the log of the save: %s", logs)
	}
	shows("Status: Connected.")
	if _, err := f.forward.Write([]byte(`{"time":"2026-12-11T15:00:00Z","level":"INFO","msg":"a line"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); len(server.Lines()) != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the line never arrived")
		}
	}

	// The collector goes: the page says since when, and how many lines
	// wait and were lost. The alert's words are a banner on every page.
	server.Close()
	shows("Not connected since Dec 10, 2026, 12:00:00 PM EST.")
	for range audit.Waiting + 3 {
		if _, err := f.forward.Write([]byte("a line\n")); err != nil {
			t.Fatal(err)
		}
	}
	page = shows("Messages dropped since the service started: 3. The local service log is complete.")
	if !strings.Contains(page, "Queued messages: 1000.") {
		t.Errorf("the page of a collector that is away: %s", page)
	}
	f.alerts.Set(web.SyslogFailed, true)
	page = f.request("GET", "/admin/visits", session, nil).Body.String()
	if words := f.admin.AlertSays(web.SyslogFailed); words != "The syslog server has not accepted messages for five minutes. See the Auditing page." || !strings.Contains(page, words) {
		t.Errorf("the alert's words %q are not on a page: %s", words, page)
	}

	// Without encryption the page warns, and the log of the save says so.
	// The port is the way's own again where none is typed.
	code, body = post(url.Values{"syslog_way": {"udp"}, "syslog_host": {"logs.example.com"}})
	if code != http.StatusOK || !strings.Contains(body, `<p class="problem">Not encrypted.`) || !strings.Contains(body, `name="syslog_port" value=""`) ||
		!strings.Contains(body, "Status: Sending. UDP delivery is not acknowledged") || f.audit.Settings().Syslog.Port != 514 ||
		!strings.Contains(f.logs.String(), `"plain_syslog":true`) {
		t.Errorf("forwarding as datagrams: %d %+v %s", code, f.audit.Settings(), body)
	}

	// Off again, the page says nothing of a collector, and keeps its name.
	code, body = post(url.Values{"syslog_host": {"logs.example.com"}})
	if code != http.StatusOK || !strings.Contains(body, `role="status">Settings saved.</p>`) || strings.Contains(body, "Not connected since") || strings.Contains(body, "Status:") || strings.Contains(body, "Encryption is disabled") ||
		!strings.Contains(body, `name="syslog_host" value="logs.example.com"`) || f.audit.Forwarding().On {
		t.Errorf("forwarding turned off: %d %s", code, body)
	}
}

// The visitor log in SharePoint is turned on on the Auditing page, which
// finds the list before it stores anything, says how the list stands, and
// asks for it once more on request.
func TestTheVisitsAreWrittenAsTheAuditingPageSays(t *testing.T) {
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
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, "Verify List") || strings.Contains(page, "Status:") || strings.Contains(page, "No visits written since") {
		t.Errorf("while the visitor log is off the page speaks of its list: %s", page)
	}
	if registration := f.request("GET", "/admin/m365", session, nil).Body.String(); !strings.Contains(registration, "<td><code>Sites.Selected</code></td>") ||
		!strings.Contains(registration, "<td>SharePoint visitor log</td>") || !strings.Contains(registration, "<td>Granted, not in use</td>") {
		t.Errorf("the registration's page before the visitor log is on: %s", registration)
	}
	if code, body := post("/admin/auditing/list", nil); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">SharePoint: The visitor log is disabled.`) {
		t.Errorf("the list asked for while the visitor log is off: %d %s", code, body)
	}

	// A list that is not found stores nothing, and is shown as it was typed.
	code, body := post("/admin/auditing", url.Values{"sharepoint": {"on"}, "sharepoint_site": {address}, "sharepoint_list": {"Guests"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert">SharePoint: Site or list not found.`) ||
		!strings.Contains(body, `name="sharepoint" checked`) || !strings.Contains(body, `name="sharepoint_list" value="Guests"`) || f.audit.Settings().SharePoint.On {
		t.Errorf("a list that is not there: %d %s", code, body)
	}
	on := url.Values{"sharepoint": {"on"}, "sharepoint_site": {" " + address + " "}, "sharepoint_list": {"Visitor Log"}}
	code, body = post("/admin/auditing", on)
	if code != http.StatusOK || !strings.Contains(body, `role="status">Settings saved. List verified. New visits are written to the list.</p>`) ||
		!strings.Contains(body, `name="sharepoint_site" value="`+address+`"`) || !strings.Contains(body, "Status: No errors.") || !strings.Contains(body, "<h2>Verify List</h2>") {
		t.Fatalf("the visitor log turned on: %d %s", code, body)
	}
	// The visits are kept elsewhere from here on, which ends the notice of
	// an installation without a backup that leaves it.
	if !strings.Contains(page, "Visit data is stored only on this server.") || strings.Contains(body, "Visit data is stored only on this server.") {
		t.Error("the backup notice does not end with the visitor log")
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"sharepoint":true`) {
		t.Errorf("the log of the save: %s", logs)
	}
	// A second save of the same says nothing of the list, which it did not
	// ask for.
	asked := f.provider.Asked("sharepoint")
	if code, body := post("/admin/auditing", on); code != http.StatusOK || !strings.Contains(body, `role="status">Settings saved.</p>`) || f.provider.Asked("sharepoint") != asked {
		t.Errorf("a second save: %d %s", code, body)
	}
	if registration := f.request("GET", "/admin/m365", session, nil).Body.String(); !strings.Contains(registration, "<td><code>Sites.Selected</code></td>") ||
		strings.Contains(registration, "the SharePoint visitor log is disabled") {
		t.Errorf("the registration's page while the visitor log is on: %s", registration)
	}

	// A visit is written at the minute's run.
	f.checkIn(1, "Grace Hopper", "Acme", f.now)
	if err := f.audit.Follow(ctx, f.now); err != nil {
		t.Fatal(err)
	}
	if items := f.provider.Items(site, "Visitor Log"); len(items) != 1 || items[0]["VisitorName"] != "Grace Hopper" || items[0]["VisitState"] != "open" {
		t.Fatalf("the list has %+v", items)
	}

	// SharePoint refuses the next one: the page says since when and why,
	// and the alert's words are a banner on every page.
	site.Grant = "read"
	f.checkIn(2, "Ada Lovelace", "Acme", f.now)
	if err := f.audit.Follow(ctx, f.now); err != nil {
		t.Fatal(err)
	}
	page = f.request("GET", "/admin/auditing", session, nil).Body.String()
	if !strings.Contains(page, `<p class="problem">No visits written since Dec 10, 2026, 12:00:00 PM EST. Last error: Microsoft returned 403 accessDenied. Later visits are pending`) {
		t.Errorf("the page of a list that refuses: %s", page)
	}
	page = f.request("GET", "/admin/visits", session, nil).Body.String()
	if words := f.admin.AlertSays(web.SharePointFailed); words != "A visit could not be written to the SharePoint list. No visits are written to the list until the error is resolved. See the Auditing page." || !strings.Contains(page, words) {
		t.Errorf("the alert's words %q are not on a page: %s", words, page)
	}
	if logs := f.logs.String(); strings.Contains(logs, "Lovelace") || strings.Contains(logs, "Hopper") {
		t.Errorf("the log names a guest: %s", logs)
	}

	// The list is asked for once more: it lacks a column, and then it does
	// not.
	delete(list.Columns, "VisitHost")
	if code, body := post("/admin/auditing/list", nil); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">SharePoint: Missing or invalid columns (internal names): VisitHost (Single line of text).`) {
		t.Errorf("a list that lost a column: %d %s", code, body)
	}
	list.Columns["VisitHost"] = oidctest.TextColumn
	if code, body := post("/admin/auditing/list", nil); code != http.StatusOK || !strings.Contains(body, `role="status">List verified.`) {
		t.Errorf("the list as it should be: %d %s", code, body)
	}
	site.Grant = "write"
	if err := f.audit.Follow(ctx, f.now); err != nil {
		t.Fatal(err)
	}
	if items := f.provider.Items(site, "Visitor Log"); len(items) != 2 || slices.Contains(f.alerts.List(), web.SharePointFailed) {
		t.Errorf("once the grant is back: %+v, alerts %v", items, f.alerts.List())
	}

	// Off again, the page keeps the list's name and says nothing of it.
	code, body = post("/admin/auditing", url.Values{"sharepoint_site": {address}, "sharepoint_list": {"Visitor Log"}})
	if code != http.StatusOK || !strings.Contains(body, `role="status">Settings saved.</p>`) || strings.Contains(body, "Verify List") || strings.Contains(body, "Status:") || strings.Contains(body, "No visits written since") ||
		!strings.Contains(body, `name="sharepoint_list" value="Visitor Log"`) || f.audit.Listing().On {
		t.Errorf("the visitor log turned off: %d %s", code, body)
	}
}
