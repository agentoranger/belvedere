package audit

import (
	"errors"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// The IDs of the test tenant and its registration, and the URL of the site
// that has the list.
const (
	tenant = "11111111-2222-3333-4444-555555555555"
	client = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	desk   = "https://example.sharepoint.com/sites/desk"
)

var t0 = time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

// fixture is auditing over a record and a fake tenant. The tenant's
// SharePoint has one site with the visitor log's list, and the
// registration has write access to it.
type fixture struct {
	t        *testing.T
	dir      string
	now      time.Time
	store    *store.Store
	nda      store.NDA
	kiosk    store.Kiosk
	provider *oidctest.Provider
	site     *oidctest.Site
	list     *oidctest.SiteList
	m365     *m365.Service
	audit    *Service
	// failing is the last value passed to Alert, and logs holds the
	// service log.
	failing bool
	logs    *strings.Builder
}

// listed builds the fixture. If registered is true, the registration is
// set up and has the single permission the list requires.
func listed(t *testing.T, registered bool) *fixture {
	t.Helper()
	ctx := t.Context()
	f := &fixture{t: t, dir: t.TempDir(), now: t0, logs: &strings.Builder{}}
	var err error
	f.store = storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open)
	if f.nda, err = f.store.PublishNDA(ctx, "Keep it confidential.", "admin@example.com", t0); err != nil {
		t.Fatal(err)
	}
	_, code, err := f.store.CreateKiosk(ctx, "NYC", "Lobby", t0)
	if err != nil {
		t.Fatal(err)
	}
	token, err := f.store.Enroll(ctx, code, t0)
	if err != nil {
		t.Fatal(err)
	}
	if f.kiosk, err = f.store.KioskByToken(ctx, token); err != nil {
		t.Fatal(err)
	}

	if f.provider, err = oidctest.New(tenant, client, ""); err != nil {
		t.Fatal(err)
	}
	f.provider.Permissions = []string{oidctest.SitesSelected}
	f.list = &oidctest.SiteList{Name: "Visitor Log", Columns: map[string]string{}}
	for _, column := range Columns()[1:] {
		f.list.Columns[column.Name] = column.Kind
	}
	f.site = &oidctest.Site{Host: "example.sharepoint.com", Path: "/sites/desk", Grant: "write", Lists: []*oidctest.SiteList{f.list}}
	f.provider.Sites = []*oidctest.Site{f.site}
	idp := httptest.NewTLSServer(f.provider.Handler())
	t.Cleanup(idp.Close)
	f.provider.Base = idp.URL
	if registered {
		credential, err := oidctest.Credential()
		if err != nil {
			t.Fatal(err)
		}
		f.provider.Certificate = func() []byte { return credential }
		if err := os.Mkdir(filepath.Join(f.dir, "m365"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(f.dir, "m365", "credential.pem"), credential, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	if f.m365, err = m365.Open(m365.Options{Root: root, Client: idp.Client()}); err != nil || f.m365.Fault() != nil {
		t.Fatal(err, f.m365.Fault())
	}
	if registered {
		if err := f.m365.Save(m365.Settings{Cloud: m365.Other, Tenant: tenant, ClientID: client, Login: f.provider.Login(), Graph: f.provider.Graph()}); err != nil {
			t.Fatal(err)
		}
	}
	f.audit = f.open()
	return f
}

// open loads the data directory as the service does at startup.
func (f *fixture) open() *Service {
	f.t.Helper()
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { root.Close() })
	s, err := Open(Options{Root: root, Forward: NewForwarder("belvedere", nil), Store: f.store, M365: f.m365,
		Alert: func(failing bool) { f.failing = failing }, Logger: slog.New(slog.NewJSONHandler(f.logs, nil)), Now: func() time.Time { return f.now }})
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// id is a valid version 4 UUID that ends in a digit.
func id(n int) string {
	return "3f2b8c1e-5d4a-4f6b-9a7c-00000000000" + strconv.Itoa(n)
}

// checkIn checks in a guest at the fixture's current time.
func (f *fixture) checkIn(n int, name string) {
	f.t.Helper()
	d := visit.Detail{VisitID: id(n), Name: name, Company: "Acme", Email: "guest@example.org", Host: "Sam Host", Purpose: "Meeting", USPerson: n%2 == 1}
	if _, err := f.store.CheckIn(f.t.Context(), f.kiosk, d, f.nda.ID, "", true, f.now); err != nil {
		f.t.Fatal(err)
	}
}

// follow runs the scheduler's job one minute later.
func (f *fixture) follow() {
	f.t.Helper()
	f.now = f.now.Add(time.Minute)
	if err := f.audit.Follow(f.t.Context(), f.now); err != nil {
		f.t.Fatal(err)
	}
}

// on turns the visitor log on, for the fixture's list.
func (f *fixture) on() {
	f.t.Helper()
	if err := f.audit.Save(f.t.Context(), Settings{SharePoint: SharePoint{On: true, Site: desk, List: "Visitor Log"}}); err != nil {
		f.t.Fatal(err)
	}
}

// item returns the list item of a visit, or nil if there is none.
func (f *fixture) item(n int) map[string]any {
	for _, item := range f.provider.Items(f.site, "Visitor Log") {
		if item["Title"] == id(n) {
			return item
		}
	}
	return nil
}

// Every visit from the time the visitor log is turned on gets an item in
// the list, with the export's columns, and the item follows the visit
// through check-out, reopening and closing. When the details are purged
// here, the item is marked and SharePoint's copy is left unchanged.
func TestEveryVisitGoesToTheList(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := listed(t, true)
	f.checkIn(1, "Early Bird")
	f.follow()
	if f.provider.Asked("sharepoint") != 0 {
		t.Fatal("SharePoint was asked while the visitor log is off")
	}
	f.on()
	f.now = f.now.Add(time.Hour)
	f.checkIn(2, "Grace Hopper")
	in := f.now
	f.follow()
	if items := f.provider.Items(f.site, "Visitor Log"); len(items) != 1 {
		t.Fatalf("the list has %+v", items)
	}
	want := map[string]any{
		"Title": id(2), "VisitSite": "NYC", "CheckedIn": in.Format(time.RFC3339), "VisitorName": "Grace Hopper", "VisitorCompany": "Acme",
		"VisitorEmail": "guest@example.org", "VisitHost": "Sam Host", "VisitPurpose": "Meeting", "USPerson": false, "NDAVersion": float64(f.nda.ID),
		"VisitState": "open", "KioskID": float64(f.kiosk.ID), "DetailsPurged": false,
	}
	got := f.item(2)
	for name, value := range want {
		if got[name] != value {
			t.Errorf("the item's %s is %v, want %v", name, got[name], value)
		}
	}
	if len(got) != len(want) {
		t.Errorf("the item is %+v", got)
	}

	// A run with no new changes sends no request to SharePoint.
	asked := f.provider.Asked("sharepoint")
	f.follow()
	if now := f.provider.Asked("sharepoint"); now != asked {
		t.Errorf("a run with nothing new asked SharePoint %d times", now-asked)
	}

	// Check-out, then the check-out undone: several changes to one visit in
	// one run produce a single write of the visit's current state.
	out := f.now.Add(time.Hour)
	if err := f.store.CheckOut(ctx, f.kiosk, id(2), t0.Add(-time.Hour), out); err != nil {
		t.Fatal(err)
	}
	f.now = out
	f.follow()
	if got := f.item(2); got["VisitState"] != "checked out" || got["VisitEnded"] != out.Format(time.RFC3339) || got["VisitorName"] != "Grace Hopper" {
		t.Errorf("after the check-out: %+v", got)
	}
	wrote := len(f.provider.Writings())
	if err := f.store.UndoCheckOut(ctx, f.kiosk, id(2), out.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := f.store.CheckOut(ctx, f.kiosk, id(2), t0.Add(-time.Hour), out.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := f.store.UndoCheckOut(ctx, f.kiosk, id(2), out.Add(15*time.Second)); err != nil {
		t.Fatal(err)
	}
	f.follow()
	got = f.item(2)
	if _, ended := got["VisitEnded"]; ended || got["VisitState"] != "open" {
		t.Errorf("after the check-out was undone: %+v", got)
	}
	if now := len(f.provider.Writings()); now != wrote+1 {
		t.Errorf("three changes of one visit were %d writings", now-wrote)
	}

	// The visit from before the visitor log was turned on gets its item
	// when it ends. Both visits are closed at midnight.
	closing := f.now.Add(6 * time.Hour)
	if closed, err := f.store.AutoClose(ctx, "NYC", closing, closing); err != nil || closed != 2 {
		t.Fatalf("closed %d, %v", closed, err)
	}
	f.now = closing
	f.follow()
	if early := f.item(1); early["VisitorName"] != "Early Bird" || early["VisitState"] != "closed by the system" || early["USPerson"] != true || early["VisitEnded"] == nil {
		t.Errorf("the visit from before: %+v", early)
	}
	if got := f.item(2); got["VisitState"] != "closed by the system" {
		t.Errorf("after midnight: %+v", got)
	}

	// The local purge marks the item and leaves SharePoint's copy of the
	// details.
	if purged, err := f.store.Purge(ctx, f.now, f.now); err != nil || purged != 2 {
		t.Fatalf("purged %d, %v", purged, err)
	}
	f.follow()
	if got := f.item(2); got["DetailsPurged"] != true || got["VisitorName"] != "Grace Hopper" || got["VisitorEmail"] != "guest@example.org" || got["VisitState"] != "closed by the system" {
		t.Errorf("after the purge: %+v", got)
	}
	// The list's position is the record's chain head.
	head, err := f.store.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if kept, err := f.store.Kept(ctx, "audit_sharepoint"); err != nil || kept != strconv.FormatInt(head.Seq, 10) {
		t.Errorf("the list's place is %q at the head %d, %v", kept, head.Seq, err)
	}
	if f.failing || f.logs.Len() != 0 || !f.audit.Listing().On || !f.audit.Listing().Since.IsZero() {
		t.Errorf("a list that works: failing %v, %+v, log %s", f.failing, f.audit.Listing(), f.logs)
	}

	// While the visitor log is off, nothing is owed, then or later: when it
	// is turned on again, the list starts at that moment. Visits added by a
	// restore are not written either.
	if err := f.audit.Save(ctx, Settings{SharePoint: SharePoint{Site: desk, List: "Visitor Log"}}); err != nil {
		t.Fatal(err)
	}
	f.checkIn(3, "While Off")
	f.follow()
	if kept, err := f.store.Kept(ctx, "audit_sharepoint"); err != nil || kept != "" {
		t.Errorf("while off the list keeps the place %q, %v", kept, err)
	}
	f.on()
	f.checkIn(4, "After On")
	if err := f.audit.Skip(ctx); err != nil {
		t.Fatal(err)
	}
	f.checkIn(5, "After Restore")
	f.follow()
	if f.item(3) != nil || f.item(4) != nil || f.item(5) != nil {
		t.Errorf("visits from while the list was off, or from before a restore, were written: %+v", f.provider.Items(f.site, "Visitor Log"))
	}
	f.checkIn(6, "Later")
	f.follow()
	if f.item(6) == nil {
		t.Error("the visit after the restore has no item")
	}
}

// A visit that SharePoint rejects blocks the list: every later change waits,
// in record order. The alert stays raised, and the log records the failure
// once, without a guest's name. For a rejection, the log contains only
// Microsoft's status code and error code.
func TestSharePointThatFailsHoldsTheLine(t *testing.T) {
	t.Parallel()
	f := listed(t, true)
	f.on()
	f.checkIn(1, "Grace Hopper")
	f.provider.Down = true
	f.follow()
	since := f.now
	if standing := f.audit.Listing(); !f.failing || !standing.Since.Equal(since) || !strings.Contains(standing.Fault, "503 serviceNotAvailable") {
		t.Errorf("SharePoint is away: failing %v, %+v", f.failing, standing)
	}
	f.checkIn(2, "Ada Lovelace")
	f.follow()
	if standing := f.audit.Listing(); !f.failing || !standing.Since.Equal(since) {
		t.Errorf("a minute later: failing %v, %+v", f.failing, standing)
	}
	if logs := f.logs.String(); strings.Count(logs, "\n") != 1 || !strings.Contains(logs, `"visit":"`+id(1)+`"`) || !strings.Contains(logs, `"site":"NYC"`) ||
		!strings.Contains(logs, `"level":"ERROR"`) || strings.Contains(logs, "Hopper") {
		t.Errorf("the log of a list that is away: %s", logs)
	}
	f.provider.Down = false
	f.follow()
	items := f.provider.Items(f.site, "Visitor Log")
	if len(items) != 2 || items[0]["VisitorName"] != "Grace Hopper" || items[1]["VisitorName"] != "Ada Lovelace" {
		t.Errorf("once SharePoint is back the list has %+v", items)
	}
	if standing := f.audit.Listing(); f.failing || !standing.Since.IsZero() || standing.Fault != "" || !strings.Contains(f.logs.String(), "is accepting visits for the visitor log again") {
		t.Errorf("SharePoint is back: failing %v, %+v, log %s", f.failing, standing, f.logs)
	}

	// The write grant is removed: a rejection, whose error description from
	// Microsoft is not shown or logged.
	f.logs.Reset()
	f.site.Grant = "read"
	f.checkIn(3, "Katherine Johnson")
	f.follow()
	if standing := f.audit.Listing(); !f.failing || standing.Fault != "Microsoft returned 403 accessDenied" {
		t.Errorf("a list that may not be written: failing %v, %+v", f.failing, standing)
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"sharepoint_error":"Microsoft returned 403 accessDenied"`) || strings.Contains(logs, "Access denied") || strings.Contains(logs, "Johnson") {
		t.Errorf("the log of a refusal: %s", logs)
	}
	// A column removed after the save also causes a rejection.
	f.site.Grant = "write"
	delete(f.list.Columns, "VisitPurpose")
	f.follow()
	if standing := f.audit.Listing(); !f.failing || standing.Fault != "Microsoft returned 400 invalidRequest" || f.item(3) != nil {
		t.Errorf("a list that lost a column: failing %v, %+v", f.failing, standing)
	}
	f.list.Columns["VisitPurpose"] = oidctest.TextColumn
	f.follow()
	if f.failing || f.item(3) == nil {
		t.Errorf("the column is back: failing %v, %+v", f.failing, f.audit.Listing())
	}

	// An item that was created but whose response was lost is found at
	// the next run and not created twice.
	f.checkIn(4, "Mary Jackson")
	f.follow()
	if err := f.store.Keep(t.Context(), "audit_sharepoint", "0"); err != nil {
		t.Fatal(err)
	}
	f.follow()
	if items := f.provider.Items(f.site, "Visitor Log"); len(items) != 4 {
		t.Errorf("the record walked twice made %d items", len(items))
	}
	// Turning the visitor log off clears the alert it raised.
	f.provider.Down = true
	f.checkIn(5, "Dorothy Vaughan")
	f.follow()
	if !f.failing {
		t.Fatal("SharePoint is away and no alert stands")
	}
	if err := f.audit.Save(t.Context(), Settings{SharePoint: SharePoint{Site: desk, List: "Visitor Log"}}); err != nil {
		t.Fatal(err)
	}
	f.follow()
	if standing := f.audit.Listing(); f.failing || standing.On || !standing.Since.IsZero() {
		t.Errorf("turned off: failing %v, %+v", f.failing, standing)
	}
}

// The list is looked up when the page is saved. A missing site or list, a
// site on which the registration has no grant, and a list that lacks a
// column are reported then, worded for the page, and nothing is stored.
func TestTheListIsFoundAtTheSave(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := listed(t, true)
	other := &oidctest.SiteList{Name: "Guests", Columns: map[string]string{"VisitSite": oidctest.TextColumn, "VisitEnded": oidctest.TextColumn}}
	f.site.Lists = append(f.site.Lists, other)
	f.provider.Sites = append(f.provider.Sites, &oidctest.Site{Host: "example.sharepoint.com", Path: "/sites/hr", Lists: []*oidctest.SiteList{f.list}})
	for name, c := range map[string]struct {
		to   SharePoint
		want string
	}{
		"no site":                {SharePoint{On: true, List: "Visitor Log"}, "SharePoint: Site URL is required and must start with https://."},
		"a site by its name":     {SharePoint{On: true, Site: "desk", List: "Visitor Log"}, "SharePoint: Site URL is required and must start with https://."},
		"a site with a query":    {SharePoint{On: true, Site: desk + "?web=1", List: "Visitor Log"}, "SharePoint: Site URL must start with https://."},
		"no list":                {SharePoint{On: true, Site: desk}, "SharePoint: List name is required."},
		"a site that is none":    {SharePoint{On: true, Site: "https://example.sharepoint.com/sites/nowhere", List: "Visitor Log"}, "SharePoint: Site or list not found."},
		"a list that is none":    {SharePoint{On: true, Site: desk, List: "Visitors"}, "SharePoint: Site or list not found."},
		"a site without a grant": {SharePoint{On: true, Site: "https://example.sharepoint.com/sites/hr", List: "Visitor Log"}, "SharePoint: Access denied (403 accessDenied). The app registration requires the Sites.Selected permission"},
		"a list without columns": {SharePoint{On: true, Site: desk, List: "Guests"}, "SharePoint: Missing or invalid columns (internal names): CheckedIn (Date and time), VisitorName (Single line of text), "},
		"an address too long":    {SharePoint{Site: "https://" + strings.Repeat("a", 400)}, "SharePoint: Site URL is too long."},
	} {
		err := f.audit.Save(ctx, Settings{SharePoint: c.to})
		if problem, is := errors.AsType[Problem](err); !is || !strings.HasPrefix(string(problem), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A column of the wrong type is reported with its required type.
	err := f.audit.Save(ctx, Settings{SharePoint: SharePoint{On: true, Site: desk, List: "Guests"}})
	if problem, _ := errors.AsType[Problem](err); !strings.Contains(string(problem), "VisitEnded (wrong type, must be Date and time)") || strings.Contains(string(problem), "VisitSite") {
		t.Errorf("a column of another kind: %v", err)
	}
	f.provider.Down = true
	if problem, _ := errors.AsType[Problem](f.audit.Save(ctx, Settings{SharePoint: SharePoint{On: true, Site: desk, List: "Visitor Log"}})); !strings.HasPrefix(string(problem), "SharePoint: Microsoft 365 did not respond.") {
		t.Errorf("SharePoint is away at the save: %v", problem)
	}
	f.provider.Down = false
	if f.audit.Settings() != (Settings{}) {
		t.Errorf("a refused save changed something: %+v", f.audit.Settings())
	}
	if _, err := os.Stat(filepath.Join(f.dir, "audit", "settings.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused save left a file: %v", err)
	}

	// Incomplete settings are stored while the visitor log is off, and the
	// list's IDs are stored with them once it is on.
	if err := f.audit.Save(ctx, Settings{SharePoint: SharePoint{Site: " " + desk + " "}}); err != nil || f.audit.Settings().SharePoint != (SharePoint{Site: desk}) {
		t.Fatalf("half filled in: %+v, %v", f.audit.Settings(), err)
	}
	f.on()
	stored := f.audit.Settings()
	if found := stored.SharePoint.Found; found.Site != f.site.ID() || found.ID == "" || !stored.SharePoint.On {
		t.Errorf("stored %+v", stored)
	}
	if again := f.open(); again.Fault() != nil || again.Settings() != stored || !again.Listing().On {
		t.Errorf("the next start has %+v, %v", again.Settings(), again.Fault())
	}
	// A save that leaves the list unchanged sends no request to
	// SharePoint, even while SharePoint is unavailable.
	f.provider.Down = true
	asked := f.provider.Asked("sharepoint")
	stored.Syslog.Host = "logs.example.com"
	if err := f.audit.Save(ctx, Settings{Syslog: stored.Syslog, SharePoint: SharePoint{On: true, Site: desk, List: "Visitor Log"}}); err != nil || f.audit.Settings() != stored || f.provider.Asked("sharepoint") != asked {
		t.Errorf("a save of the forwarding alone: %+v, %v", f.audit.Settings(), err)
	}
	f.provider.Down = false

	// Find looks up the list again on request: it reports the current
	// problem, and finds a list that was recreated under the same name.
	if err := f.audit.Find(ctx); err != nil {
		t.Errorf("the list as it was stored: %v", err)
	}
	delete(f.list.Columns, "KioskID")
	if problem, _ := errors.AsType[Problem](f.audit.Find(ctx)); !strings.Contains(string(problem), "Missing or invalid columns (internal names): KioskID (Number).") {
		t.Errorf("a list that lost a column: %v", problem)
	}
	f.list.Columns["KioskID"] = oidctest.NumberColumn
	f.list.Name = "visitor log"
	if err := f.audit.Find(ctx); err != nil || f.audit.Settings() != stored {
		t.Errorf("the list under its name in other letters: %+v, %v", f.audit.Settings(), err)
	}
	f.site.Lists = []*oidctest.SiteList{{Name: "Old Log"}, f.list}
	f.list.Name = "Visitor Log"
	if err := f.audit.Find(ctx); err != nil {
		t.Errorf("the list beside another: %v", err)
	}

	// A settings file with the visitor log on and no list does not prevent
	// startup, and turns nothing on.
	if err := os.WriteFile(filepath.Join(f.dir, "audit", "settings.json"), []byte(`{"sharepoint":{"on":true,"site":"`+desk+`","list":"Visitor Log"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	again := f.open()
	if again.Fault() == nil || again.Settings() != (Settings{}) {
		t.Errorf("a file without the list: %+v, %v", again.Settings(), again.Fault())
	}
	if problem, _ := errors.AsType[Problem](again.Find(ctx)); problem != "SharePoint: The visitor log is disabled." {
		t.Errorf("a list asked for while the visitor log is off: %v", problem)
	}

	// Without a registration, the list cannot be looked up.
	bare := listed(t, false)
	if problem, _ := errors.AsType[Problem](bare.audit.Save(ctx, Settings{SharePoint: SharePoint{On: true, Site: desk, List: "Visitor Log"}})); problem != "SharePoint: The Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page." {
		t.Errorf("without a registration: %v", problem)
	}
}

// A single-line text column holds 255 UTF-16 code units. Longer text is
// truncated at a character boundary.
func TestATextIsCutToOneLine(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]int{
		"A demonstration":                       15,
		strings.Repeat("a", 200):                200,
		strings.Repeat("\u00e9", 200):           200,
		strings.Repeat("\U0001F600", 127):       127,
		strings.Repeat("\U0001F600", 200):       127,
		"a" + strings.Repeat("\U0001F600", 200): 128,
	} {
		if got := []rune(oneLine(text)); len(got) != want || !strings.HasPrefix(text, string(got)) {
			t.Errorf("%d characters are cut to %d, not %d", len([]rune(text)), len(got), want)
		}
	}
}
