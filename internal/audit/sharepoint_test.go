package audit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/m365test"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// desk is the URL of the site that has the list.
const desk = "https://example.sharepoint.com/sites/desk"

var t0 = time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

// fixture is auditing over a record and a fake tenant with one site holding
// the visitor log's list, which the registration may write.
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
	// failing and away are the last values passed to Alert and Away.
	failing bool
	away    bool
	logs    *strings.Builder
	// made holds each item-creating request's body. Each moves the clock
	// by tick, summed in late, so a test decides how long a run takes.
	mu   sync.Mutex
	made []string
	tick time.Duration
	late time.Duration
	// stop, if set, is called by the next such request, which then waits
	// for its caller to go and creates nothing.
	stop func()
}

// clock is the service's clock.
func (f *fixture) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now.Add(f.late)
}

// listed builds the fixture, registered with the list's one permission if
// registered is true.
func listed(t *testing.T, registered bool) *fixture {
	t.Helper()
	return listedOn(t, registered, storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open))
}

// listedOn is listed over an empty database that the caller opened.
func listedOn(t *testing.T, registered bool, db *store.Store) *fixture {
	t.Helper()
	ctx := t.Context()
	f := &fixture{t: t, dir: t.TempDir(), now: t0, logs: &strings.Builder{}, store: db}
	var err error
	if f.nda, err = f.store.PublishNDA(ctx, "Keep it confidential.", "admin@example.com", t0); err != nil {
		t.Fatal(err)
	}
	_, code, err := f.store.CreateKiosk(ctx, "NYC", "Lobby", t0)
	if err != nil {
		t.Fatal(err)
	}
	token, err := f.store.Enroll(ctx, code, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	if f.kiosk, err = f.store.KioskByToken(ctx, token); err != nil {
		t.Fatal(err)
	}

	// The stand-in drops a new item's empty columns, so keep the request.
	f.provider, _, f.m365 = m365test.Tenant(t, f.dir, func(stand http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/items") {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				f.mu.Lock()
				f.made = append(f.made, string(body))
				f.late += f.tick
				stop := f.stop
				f.stop = nil
				f.mu.Unlock()
				if stop != nil {
					stop()
					select {
					case <-r.Context().Done():
					case <-time.After(10 * time.Second):
					}
					return
				}
			}
			stand.ServeHTTP(w, r)
		})
	}, registered)
	f.provider.Permissions = []string{oidctest.SitesSelected}
	f.list = &oidctest.SiteList{Name: "Visitor Log", Columns: map[string]string{}}
	for _, column := range Columns()[1:] {
		f.list.Columns[column.Name] = column.Kind
	}
	f.site = &oidctest.Site{Host: "example.sharepoint.com", Path: "/sites/desk", Grant: "write", Lists: []*oidctest.SiteList{f.list}}
	f.provider.Sites = []*oidctest.Site{f.site}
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
	s, err := Open(Options{Root: root, Log: "visitor.log", Host: func() string { return "" }, Store: f.store, M365: f.m365,
		Alert: func(failing bool) { f.failing = failing }, Away: func(failing bool) { f.away = failing },
		Logger: slog.New(slog.NewJSONHandler(f.logs, nil)), Now: f.clock})
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// checkIn checks in a guest at the fixture's current time.
func (f *fixture) checkIn(n int, name string) {
	f.t.Helper()
	d := visit.Detail{VisitID: storetest.VisitID(n), Name: name, Company: "Acme", Email: "guest@example.org", Host: "Sam Host", Purpose: "Meeting", USPerson: n%2 == 1}
	if _, err := f.store.CheckIn(f.t.Context(), f.kiosk, d, f.nda.SHA256, "", true, f.now); err != nil {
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

// creations returns the item-creating request bodies, in order.
func (f *fixture) creations() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.made...)
}

// item returns the list item of a visit, or nil if there is none.
func (f *fixture) item(n int) map[string]any {
	for _, item := range f.provider.Items(f.site, "Visitor Log") {
		if item["Title"] == storetest.VisitID(n) {
			return item
		}
	}
	return nil
}

// The item follows the visit through check-out, reopening and closing; a
// purge here marks the item and leaves SharePoint's copy.
func TestSharePointListFollowsEveryVisit(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := listed(t, true)
	f.checkIn(1, "Early Bird")
	f.follow()
	if f.provider.Asked("sharepoint") != 0 {
		t.Fatal("a request was sent to SharePoint while the visitor log is off")
	}
	f.on()
	f.now = f.now.Add(time.Hour)
	f.checkIn(2, "Grace Hopper")
	in := f.now
	f.follow()
	if items := f.provider.Items(f.site, "Visitor Log"); len(items) != 1 {
		t.Fatalf("items in the list: %+v, want 1", items)
	}
	want := map[string]any{
		"Title": storetest.VisitID(2), "VisitSite": "NYC", "CheckedIn": in.Format(time.RFC3339), "VisitorName": "Grace Hopper", "VisitorCompany": "Acme",
		"VisitorEmail": "guest@example.org", "VisitHost": "Sam Host", "VisitPurpose": "Meeting", "USPerson": false, "NDAVersion": float64(f.nda.ID),
		"VisitState": "On site", "KioskID": float64(f.kiosk.ID), "DetailsPurged": false,
	}
	got := f.item(2)
	for name, value := range want {
		if got[name] != value {
			t.Errorf("the item's column %s is %v, want %v", name, got[name], value)
		}
	}
	if len(got) != len(want) {
		t.Errorf("the item has more or fewer columns than expected: %+v", got)
	}
	// An open visit's new item does not name the end time column.
	if made := f.creations(); len(made) != 1 || !strings.Contains(made[0], storetest.VisitID(2)) || strings.Contains(made[0], "VisitEnded") {
		t.Errorf("requests that created the item of an open visit: %v, want one request with the visit ID and without the column VisitEnded", made)
	}

	asked := f.provider.Asked("sharepoint")
	f.follow()
	if now := f.provider.Asked("sharepoint"); now != asked {
		t.Errorf("a run with no new changes sent %d requests to SharePoint, want 0", now-asked)
	}

	// Several changes to one visit in one run make one write.
	out := f.now.Add(time.Hour)
	if err := f.store.CheckOut(ctx, f.kiosk, storetest.VisitID(2), t0.Add(-time.Hour), out); err != nil {
		t.Fatal(err)
	}
	f.now = out
	f.follow()
	if got := f.item(2); got["VisitState"] != "Checked out" || got["VisitEnded"] != out.Format(time.RFC3339) || got["VisitorName"] != "Grace Hopper" {
		t.Errorf("the item after the check-out: %+v, want VisitState \"Checked out\", VisitEnded the check-out time, and the guest's name kept", got)
	}
	wrote := len(f.provider.Writings())
	if err := f.store.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(2), out.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := f.store.CheckOut(ctx, f.kiosk, storetest.VisitID(2), t0.Add(-time.Hour), out.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := f.store.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(2), out.Add(15*time.Second)); err != nil {
		t.Fatal(err)
	}
	f.follow()
	got = f.item(2)
	if _, ended := got["VisitEnded"]; ended || got["VisitState"] != "On site" {
		t.Errorf("the item after the check-out was undone: %+v, want VisitState \"On site\" and no VisitEnded", got)
	}
	if now := len(f.provider.Writings()); now != wrote+1 {
		t.Errorf("three changes to one visit in one run caused %d writes, want 1", now-wrote)
	}

	// The visit from before the log was on gets its item when it ends; the
	// automatic close ends both.
	closing := f.now.Add(6 * time.Hour)
	if closed, err := f.store.AutoClose(ctx, "NYC", closing, closing); err != nil || closed != 2 {
		t.Fatalf("AutoClose closed %d visits, error %v; want 2", closed, err)
	}
	f.now = closing
	f.follow()
	if early := f.item(1); early["VisitorName"] != "Early Bird" || early["VisitState"] != "Closed by system" || early["USPerson"] != true || early["VisitEnded"] == nil {
		t.Errorf("the item of the visit from before the visitor log was turned on: %+v, want it written with VisitState \"Closed by system\" and VisitEnded set", early)
	}
	if got := f.item(2); got["VisitState"] != "Closed by system" {
		t.Errorf("the item after the automatic close: %+v, want VisitState \"Closed by system\"", got)
	}

	if purged, err := f.store.Purge(ctx, f.now, f.now); err != nil || purged != 2 {
		t.Fatalf("Purge purged %d visits, error %v; want 2", purged, err)
	}
	f.follow()
	if got := f.item(2); got["DetailsPurged"] != true || got["VisitorName"] != "Grace Hopper" || got["VisitorEmail"] != "guest@example.org" || got["VisitState"] != "Closed by system" {
		t.Errorf("the item after the purge: %+v, want DetailsPurged true and the details in SharePoint unchanged", got)
	}
	head, err := f.store.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if kept, err := f.store.Kept(ctx, "audit_sharepoint"); err != nil || kept != strconv.FormatInt(head.Seq, 10) {
		t.Errorf("the list's stored position is %q, the chain head is %d, error %v; want the position at the chain head", kept, head.Seq, err)
	}
	if f.failing || f.logs.Len() != 0 || !f.audit.Listing().On || !f.audit.Listing().Since.IsZero() {
		t.Errorf("with a working list: failing %v, status %+v, log %s; want no alert, the visitor log on, no outage and an empty log", f.failing, f.audit.Listing(), f.logs)
	}

	// A check-in from while the log is off, or from before a restore, is not
	// written. One from between the restore and the first run is.
	if err := f.audit.Save(ctx, Settings{SharePoint: SharePoint{Site: desk, List: "Visitor Log"}}); err != nil {
		t.Fatal(err)
	}
	f.checkIn(3, "While Off")
	f.follow()
	for _, after := range []string{"a run", "a restore"} {
		if after == "a restore" {
			if err := f.audit.Skip(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if kept, err := f.store.Kept(ctx, "audit_sharepoint"); err != nil || kept != "" {
			t.Errorf("the list's stored position after %s while the visitor log is off: %q, error %v; want \"\"", after, kept, err)
		}
	}
	f.on()
	f.checkIn(4, "On Site")
	f.follow()
	f.checkIn(5, "After On")
	if err := f.audit.Skip(ctx); err != nil {
		t.Fatal(err)
	}
	f.checkIn(6, "After Restore")
	// Nothing would write this end later: a visit's last change is its purge.
	if err := f.store.CheckOut(ctx, f.kiosk, storetest.VisitID(4), t0.Add(-time.Hour), f.now); err != nil {
		t.Fatal(err)
	}
	f.follow()
	if f.item(3) != nil || f.item(5) != nil || f.item(6) == nil {
		t.Errorf("the list after a restore: %+v, want an item for the visit checked in since, and none for those from while the visitor log was off or from before the restore", f.provider.Items(f.site, "Visitor Log"))
	}
	if got := f.item(4); got["VisitState"] != "Checked out" || got["VisitEnded"] == nil {
		t.Errorf("the item of a visit that ended between the restore and the first run: %+v, want VisitState \"Checked out\" and VisitEnded set", got)
	}
	// Skip reports an unreadable record, so the caller does not take the
	// position as cleared.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := f.audit.Skip(gone); err == nil {
		t.Error("Skip with a cancelled context returned no error")
	}
}

// A snapshot holds visits open that ended since. After the restore, a close by
// staff, the midnight close and in time the purge leave the end an item
// already has, and give one to the item that has none. A guest who checks out
// is there, so that end counts.
func TestRestoreLeavesTheEndsInTheList(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := listed(t, true)
	f.on()
	for n := 1; n <= 5; n++ {
		f.checkIn(n, "Grace Hopper")
	}
	snapshot := filepath.Join(t.TempDir(), "visitor.db")
	if err := f.store.Snapshot(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	checkOut := func(n int) {
		t.Helper()
		if err := f.store.CheckOut(ctx, f.kiosk, storetest.VisitID(n), t0.Add(-time.Hour), f.now); err != nil {
			t.Fatal(err)
		}
	}
	f.now = f.now.Add(time.Hour)
	out := f.now
	checkOut(1)
	checkOut(3)
	checkOut(5)
	f.follow()

	restored, err := store.Open(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	f.store = restored
	f.audit = f.open()
	if err := f.audit.Skip(ctx); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Hour)
	since := f.now
	for _, n := range []int{3, 4} {
		if err := f.store.StaffCheckOut(ctx, storetest.VisitID(n), store.User{Role: store.RoleAdministrator}, since); err != nil {
			t.Fatal(err)
		}
	}
	checkOut(5)
	f.follow()
	f.now = f.now.Add(48 * time.Hour)
	closing := f.now
	if closed, err := f.store.AutoClose(ctx, "NYC", closing, closing); err != nil || closed != 2 {
		t.Fatalf("AutoClose closed %d visits, error %v; want 2", closed, err)
	}
	for _, change := range []string{"the automatic close", "the purge"} {
		purged := change == "the purge"
		if purged {
			if n, err := f.store.Purge(ctx, f.now, f.now); err != nil || n != 5 {
				t.Fatalf("Purge purged %d visits, error %v; want 5", n, err)
			}
		}
		f.follow()
		for n, want := range map[int]struct {
			guest, state string
			ended        time.Time
		}{
			1: {"had checked out", "Checked out", out},
			2: {"was still on site", "Closed by system", closing},
			3: {"had checked out and was closed by staff", "Checked out", out},
			4: {"was still on site and was closed by staff", "Closed by staff", since},
			5: {"had checked out and does so again", "Checked out", since},
		} {
			if got := f.item(n); got["VisitState"] != want.state || got["VisitEnded"] != want.ended.Format(time.RFC3339) || got["DetailsPurged"] != purged {
				t.Errorf("after a restore and %s, the item of a guest who %s: %+v, want VisitState %q, VisitEnded %s and DetailsPurged %v", change, want.guest, got, want.state, want.ended.Format(time.RFC3339), purged)
			}
		}
	}
}

// A person can edit an item. The midnight close, and in time the purge, leave
// an end with any state that says that the visit has ended, and give the item
// of a guest who is on site by its state both, whatever its end time.
func TestEndEnteredByHandIsKeptWithItsState(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := listed(t, true)
	f.on()
	const entered = "2026-12-10T16:00:00Z"
	edits := []map[string]any{
		{"VisitState": "Checked out", "VisitEnded": entered},
		{"VisitState": "Closed by staff", "VisitEnded": entered},
		{"VisitState": "Closed by system", "VisitEnded": entered},
		// Not an edit: what an earlier release wrote at the midnight close.
		{"VisitState": "closed by the system", "VisitEnded": entered},
		{"VisitEnded": entered},
		{"VisitState": nil, "VisitEnded": entered},
	}
	for i := range edits {
		f.checkIn(i+1, "Grace Hopper")
	}
	f.follow()
	for i, edit := range edits {
		if err := f.m365.SetListItem(ctx, f.audit.Settings().SharePoint.Found, strconv.Itoa(i+1), edit); err != nil {
			t.Fatal(err)
		}
	}
	f.now = f.now.Add(9 * time.Hour)
	closing := f.now.Format(time.RFC3339)
	if closed, err := f.store.AutoClose(ctx, "NYC", f.now, f.now); err != nil || closed != len(edits) {
		t.Fatalf("AutoClose closed %d visits, error %v; want %d", closed, err, len(edits))
	}
	for _, change := range []string{"the automatic close", "the purge"} {
		if change == "the purge" {
			if n, err := f.store.Purge(ctx, f.now, f.now); err != nil || n != len(edits) {
				t.Fatalf("Purge purged %d visits, error %v; want %d", n, err, len(edits))
			}
		}
		f.follow()
		for i, edit := range edits {
			// The first four say that the visit has ended.
			state, ended := "Closed by system", closing
			if i < 4 {
				state, ended = edit["VisitState"].(string), entered
			}
			if got := f.item(i + 1); got["VisitState"] != state || got["VisitEnded"] != ended {
				t.Errorf("after %s, the item that was set to %v: %+v, want VisitState %q and VisitEnded %s", change, edit, got, state, ended)
			}
		}
	}
}

// lines returns the number of lines in the service log.
func (f *fixture) lines() int {
	return strings.Count(f.logs.String(), "\n")
}

// stored returns the failure start the record keeps for the next start.
func (f *fixture) stored() time.Time {
	f.t.Helper()
	since, err := f.store.Follower("audit_sharepoint").Resume(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	return since
}

// Later changes wait in record order. A rejection raises the alert at once,
// another failure on the second failed run. The log records it once,
// without a guest's name, and of a rejection only Microsoft's status and
// error code.
func TestSharePointFailureBlocksLaterWrites(t *testing.T) {
	t.Parallel()
	f := listed(t, true)
	f.on()
	f.checkIn(1, "Grace Hopper")
	f.provider.Down = true
	f.follow()
	since := f.now
	if standing := f.audit.Listing(); f.failing || !standing.Since.Equal(since) || !strings.Contains(standing.Fault, "503 serviceNotAvailable") || f.lines() != 0 || !f.stored().IsZero() {
		t.Errorf("after one run that found SharePoint unavailable: failing %v, status %+v, log %s, stored failure %v; want no alert yet, the failure's time and a fault with \"503 serviceNotAvailable\" for the page, an empty log and nothing stored", f.failing, standing, f.logs, f.stored())
	}
	f.checkIn(2, "Ada Lovelace")
	f.follow()
	if standing := f.audit.Listing(); !f.failing || !standing.Since.Equal(since) || !f.stored().Equal(since) {
		t.Errorf("after a second run in a row that found SharePoint unavailable: failing %v, status %+v, stored failure %v; want the alert raised, and the outage since the first failure, %v, on the page and stored", f.failing, standing, f.stored(), since)
	}
	// A save that keeps the list keeps its alert.
	f.on()
	if !f.failing || !f.stored().Equal(since) {
		t.Errorf("after a save that did not change the visitor log, during an outage: failing %v, stored failure %v; want the alert still raised and stored", f.failing, f.stored())
	}
	f.follow()
	if logs := f.logs.String(); f.lines() != 1 || !strings.Contains(logs, `"visit":"`+storetest.VisitID(1)+`"`) || !strings.Contains(logs, `"site":"NYC"`) ||
		!strings.Contains(logs, `"level":"ERROR"`) || !strings.Contains(logs, "a visit could not be written to the SharePoint visitor log") || strings.Contains(logs, "Hopper") {
		t.Errorf("the log after three failing runs: %s, want one ERROR line that a visit could not be written, with the visit ID and the site, and without the guest's name", logs)
	}
	f.provider.Down = false
	f.follow()
	items := f.provider.Items(f.site, "Visitor Log")
	if len(items) != 2 || items[0]["VisitorName"] != "Grace Hopper" || items[1]["VisitorName"] != "Ada Lovelace" {
		t.Errorf("items in the list after SharePoint is available again: %+v, want Grace Hopper, then Ada Lovelace", items)
	}
	if standing := f.audit.Listing(); f.failing || !standing.Since.IsZero() || standing.Fault != "" || !f.stored().IsZero() || f.lines() != 2 || !strings.Contains(f.logs.String(), "is accepting visits for the visitor log again") {
		t.Errorf("after SharePoint is available again: failing %v, status %+v, stored failure %v, log %s; want no alert, no fault, nothing stored and a second log line, for the recovery", f.failing, standing, f.stored(), f.logs)
	}

	// Without the write grant the visit is rejected: the alert rises at
	// once, and Microsoft's description is neither shown nor logged.
	f.logs.Reset()
	f.site.Grant = "read"
	f.checkIn(3, "Katherine Johnson")
	f.follow()
	if standing := f.audit.Listing(); !f.failing || standing.Fault != "Microsoft returned 403 accessDenied" || !f.stored().Equal(f.now) {
		t.Errorf("after the write grant was removed: failing %v, status %+v, stored failure %v; want an alert at once, the fault \"Microsoft returned 403 accessDenied\" and the failure stored with its time, %v", f.failing, standing, f.stored(), f.now)
	}
	if logs := f.logs.String(); f.lines() != 1 || !strings.Contains(logs, `"level":"ERROR"`) || !strings.Contains(logs, "SharePoint rejected a visit for the visitor log") ||
		!strings.Contains(logs, `"sharepoint_error":"Microsoft returned 403 accessDenied"`) || strings.Contains(logs, "Access denied") || strings.Contains(logs, "Johnson") {
		t.Errorf("the log of a rejection: %s, want one ERROR line that SharePoint rejected a visit, with the status code and error code as sharepoint_error, and neither Microsoft's error description nor the guest's name", logs)
	}
	// A column removed after the save is rejected too; the alert is up, so
	// nothing is logged again.
	f.site.Grant = "write"
	delete(f.list.Columns, "VisitPurpose")
	f.follow()
	if standing := f.audit.Listing(); !f.failing || standing.Fault != "Microsoft returned 400 invalidRequest" || f.item(3) != nil || f.lines() != 1 {
		t.Errorf("after a column was removed from the list: failing %v, status %+v, log %s; want an alert, the fault \"Microsoft returned 400 invalidRequest\", no item for the visit and no second log line", f.failing, standing, f.logs)
	}
	f.list.Columns["VisitPurpose"] = oidctest.TextColumn
	f.follow()
	if f.failing || f.item(3) == nil {
		t.Errorf("after the column was added again: failing %v, status %+v; want no alert and the visit's item written", f.failing, f.audit.Listing())
	}

	// An item whose creation response was lost is not created twice.
	f.checkIn(4, "Mary Jackson")
	f.follow()
	if err := f.store.Keep(t.Context(), "audit_sharepoint", "0"); err != nil {
		t.Fatal(err)
	}
	f.follow()
	if items := f.provider.Items(f.site, "Visitor Log"); len(items) != 4 {
		t.Errorf("after the record was processed a second time the list has %d items, want 4", len(items))
	}
	// Turning the log off clears its alert and stored state.
	f.provider.Down = true
	f.checkIn(5, "Dorothy Vaughan")
	f.follow()
	f.follow()
	if !f.failing || f.stored().IsZero() {
		t.Fatalf("SharePoint was unavailable in two runs: failing %v, stored failure %v; want the alert raised and stored", f.failing, f.stored())
	}
	if err := f.audit.Save(t.Context(), Settings{SharePoint: SharePoint{Site: desk, List: "Visitor Log"}}); err != nil {
		t.Fatal(err)
	}
	if f.failing {
		t.Error("the alert is still raised after the save that turned the visitor log off")
	}
	f.follow()
	if standing := f.audit.Listing(); f.failing || standing.On || !standing.Since.IsZero() || !f.stored().IsZero() {
		t.Errorf("after the visitor log was turned off: failing %v, status %+v, stored failure %v; want no alert, the visitor log off, no outage and nothing stored", f.failing, standing, f.stored())
	}
}

// A visit that waits while an Administrator names another list is written to
// that one: the visitor log was on when the guest checked in.
func TestWaitingVisitIsWrittenToTheListNamedMeanwhile(t *testing.T) {
	t.Parallel()
	f := listed(t, true)
	f.on()
	other := &oidctest.SiteList{Name: "Visitors", Columns: f.list.Columns}
	f.site.Lists = append(f.site.Lists, other)
	f.checkIn(1, "Grace Hopper")
	f.provider.Down = true
	f.follow()
	f.provider.Down = false
	if err := f.audit.Save(t.Context(), Settings{SharePoint: SharePoint{On: true, Site: desk, List: other.Name}}); err != nil {
		t.Fatal(err)
	}
	f.follow()
	if items := f.provider.Items(f.site, other.Name); len(items) != 1 || items[0]["VisitorName"] != "Grace Hopper" {
		t.Errorf("items in the list that was named while a visit waited: %+v, want one, of Grace Hopper", items)
	}
}

// An outage longer than the retention period: the details of a waiting
// visit are purged before SharePoint takes it, and its item has what the
// record still holds. A visit that ended before the list was turned on is
// owed nothing for its purge.
func TestVisitPurgedWhileWaitingStillGetsAnItem(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := listed(t, true)
	f.checkIn(1, "Early Bird")
	f.now = f.now.Add(6 * time.Hour)
	if closed, err := f.store.AutoClose(ctx, "NYC", f.now, f.now); err != nil || closed != 1 {
		t.Fatalf("AutoClose closed %d visits, error %v; want 1", closed, err)
	}
	f.on()
	f.provider.Down = true
	f.checkIn(2, "Grace Hopper")
	in := f.now
	f.follow()
	f.follow()
	if !f.failing {
		t.Fatal("SharePoint was unavailable in two runs, and the alert is not raised")
	}
	if purged, err := f.store.Purge(ctx, f.now, f.now); err != nil || purged != 2 {
		t.Fatalf("Purge purged %d visits, error %v; want 2", purged, err)
	}
	f.provider.Down = false
	f.follow()
	if early := f.item(1); early != nil {
		t.Errorf("the item of the visit that ended before the visitor log was turned on: %+v, want none", early)
	}
	want := map[string]any{
		"Title": storetest.VisitID(2), "VisitSite": "NYC", "CheckedIn": in.Format(time.RFC3339), "NDAVersion": float64(f.nda.ID),
		"VisitState": "On site", "KioskID": float64(f.kiosk.ID), "DetailsPurged": true,
	}
	got := f.item(2)
	for name, value := range want {
		if got[name] != value {
			t.Errorf("the purged visit's column %s is %v, want %v", name, got[name], value)
		}
	}
	if len(got) != len(want) {
		t.Errorf("the purged visit's item: %+v, want only the columns the record still holds", got)
	}
	if f.failing || !strings.Contains(f.logs.String(), "is accepting visits for the visitor log again") {
		t.Errorf("after SharePoint took the purged visit: failing %v, log %s; want no alert and the recovery logged", f.failing, f.logs)
	}
}

// Nor is anything logged. A run the shutdown interrupts is no failure.
func TestSingleUnavailableRunRaisesNoAlert(t *testing.T) {
	t.Parallel()
	f := listed(t, true)
	f.on()
	for n := 1; n <= 2; n++ {
		f.checkIn(n, "Grace Hopper")
		f.provider.Down = true
		f.follow()
		if f.failing || f.audit.Listing().Since.IsZero() {
			t.Errorf("failure %d, after a run that worked: failing %v, status %+v; want no alert, and the failure's time for the page", n, f.failing, f.audit.Listing())
		}
		f.provider.Down = false
		f.follow()
		if standing := f.audit.Listing(); f.failing || !standing.Since.IsZero() || standing.Fault != "" || f.item(n) == nil || f.lines() != 0 {
			t.Errorf("after the run that followed failure %d: failing %v, status %+v, log %s; want no alert, no fault, the visit's item and an empty log", n, f.failing, standing, f.logs)
		}
	}
	f.checkIn(3, "Ada Lovelace")
	for n := 1; n <= 2; n++ {
		gone, cancel := context.WithCancel(t.Context())
		f.mu.Lock()
		f.stop = cancel
		f.mu.Unlock()
		f.now = f.now.Add(time.Minute)
		_ = f.audit.Follow(gone, f.now)
		if standing := f.audit.Listing(); gone.Err() == nil || f.failing || !standing.Since.IsZero() || standing.Fault != "" || f.lines() != 0 {
			t.Errorf("after interrupted run %d: context error %v, failing %v, status %+v, log %s; want the run cancelled while it wrote the visit, no alert, no failure and an empty log", n, gone.Err(), f.failing, standing, f.logs)
		}
	}
	f.follow()
	if f.failing || f.item(3) == nil {
		t.Errorf("after the run that followed the interrupted ones: failing %v, items %+v; want no alert and the visit's item", f.failing, f.provider.Items(f.site, "Visitor Log"))
	}
}

// The next run raises it again from the record, with its start, without a
// second log line; the list accepting the visit clears and logs it.
func TestSharePointAlertSurvivesRestart(t *testing.T) {
	t.Parallel()
	f := listed(t, true)
	f.on()
	f.checkIn(1, "Grace Hopper")
	f.site.Grant = "read"
	f.follow()
	since := f.now
	if !f.failing || f.lines() != 1 {
		t.Fatalf("after SharePoint rejected a visit: failing %v, log %s; want the alert and one log line", f.failing, f.logs)
	}

	// The new process starts with no alert raised.
	f.failing = false
	f.audit = f.open()
	if standing := f.audit.Listing(); f.failing || !standing.Since.IsZero() {
		t.Errorf("after a restart, before the follower ran: failing %v, status %+v; want nothing yet", f.failing, standing)
	}
	f.follow()
	if standing := f.audit.Listing(); !f.failing || !standing.Since.Equal(since) || standing.Fault != "Microsoft returned 403 accessDenied" || f.lines() != 1 || !f.stored().Equal(since) {
		t.Errorf("after a restart during the outage: failing %v, status %+v, stored failure %v, log %s; want the alert raised again, the outage since %v, its fault, and no second log line", f.failing, standing, f.stored(), f.logs, since)
	}

	// SharePoint is down at the restart: the alert rises before the run's
	// own failure, which alone would not raise it.
	f.failing = false
	f.site.Grant = "write"
	f.provider.Down = true
	f.audit = f.open()
	f.follow()
	if standing := f.audit.Listing(); !f.failing || !standing.Since.Equal(since) || f.lines() != 1 {
		t.Errorf("after a second restart during the outage: failing %v, status %+v, log %s; want the alert raised again, the outage since %v and no second log line", f.failing, standing, f.logs, since)
	}

	f.provider.Down = false
	f.audit = f.open()
	f.follow()
	if standing := f.audit.Listing(); f.failing || !standing.Since.IsZero() || f.item(1) == nil || !f.stored().IsZero() || f.lines() != 2 || !strings.Contains(f.logs.String(), "is accepting visits for the visitor log again") {
		t.Errorf("after the list accepted the visit: failing %v, status %+v, stored failure %v, log %s; want no alert, no outage, the visit's item, nothing stored and the log line for the recovery", f.failing, standing, f.stored(), f.logs)
	}
	f.failing = true
	f.audit = f.open()
	f.follow()
	if f.failing || f.lines() != 2 {
		t.Errorf("after a restart with a working list: failing %v, log %s; want the alert cleared and no new log line", f.failing, f.logs)
	}

	// A restore or reset clears the state and alert, skipping the blocking
	// visit, and logs no recovery.
	f.site.Grant = "read"
	f.checkIn(2, "Ada Lovelace")
	f.follow()
	if !f.failing || f.stored().IsZero() || f.lines() != 3 {
		t.Fatalf("after SharePoint rejected a second visit: failing %v, stored failure %v, log %s; want the alert, stored, and a third log line", f.failing, f.stored(), f.logs)
	}
	if err := f.store.Follower("audit_syslog").Fail(t.Context(), true, since); err != nil {
		t.Fatal(err)
	}
	if err := f.audit.Skip(t.Context()); err != nil {
		t.Fatal(err)
	}
	away, err := f.store.Follower("audit_syslog").Resume(t.Context())
	if err != nil || !away.IsZero() || !f.stored().IsZero() {
		t.Errorf("after Skip: the list's stored failure %v, the collector's stored failure %v, error %v; want none stored", f.stored(), away, err)
	}
	f.follow()
	if f.failing || f.item(2) != nil || f.lines() != 3 {
		t.Errorf("after Skip and a run: failing %v, items %+v, log %s; want no alert, no item for the skipped visit and no new log line", f.failing, f.provider.Items(f.site, "Visitor Log"), f.logs)
	}
}

func TestFollowStopsStartingVisitsAfterTwentySeconds(t *testing.T) {
	t.Parallel()
	f := listed(t, true)
	f.on()
	for n := 1; n <= 5; n++ {
		f.checkIn(n, "Guest "+strconv.Itoa(n))
	}
	// Ten seconds per item starts the third at exactly twenty seconds.
	f.mu.Lock()
	f.tick = 10 * time.Second
	f.mu.Unlock()
	f.follow()
	if items := f.provider.Items(f.site, "Visitor Log"); len(items) != 3 || f.item(3) == nil || f.failing {
		t.Fatalf("after one run in which each item took ten seconds: %d items in the list, failing %v; want the first 3 visits and no alert", len(items), f.failing)
	}
	head, err := f.store.Head(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if kept, err := f.store.Kept(t.Context(), "audit_sharepoint"); err != nil || kept != strconv.FormatInt(head.Seq-2, 10) {
		t.Errorf("the list's stored position after the run that ran out of time: %q, error %v; want %d, the third of the five visits", kept, err, head.Seq-2)
	}
	f.mu.Lock()
	f.tick = 0
	f.mu.Unlock()
	f.follow()
	if items := f.provider.Items(f.site, "Visitor Log"); len(items) != 5 {
		t.Errorf("after the next run: %d items in the list, want all 5", len(items))
	}
}

// A waiting run changes nothing: the failure stays on the page without an
// alert, and the alert rises only if the next writing run fails too.
func TestSharePointWaitsAsLongAsMicrosoftAsks(t *testing.T) {
	t.Parallel()
	f := listed(t, true)
	f.on()
	f.checkIn(1, "Grace Hopper")
	f.provider.Down, f.provider.RetryAfter = true, "180"
	f.follow()
	since, asked := f.now, f.provider.Asked("sharepoint")
	f.provider.Down = false
	for range 2 {
		f.follow()
		if standing := f.audit.Listing(); f.provider.Asked("sharepoint") != asked || f.failing || !standing.Since.Equal(since) || f.item(1) != nil {
			t.Errorf("within the three minutes SharePoint asked for: calls to SharePoint %d, failing %v, status %+v; want none, no alert and the failure since %v on the page", f.provider.Asked("sharepoint")-asked, f.failing, standing, since)
		}
	}
	f.follow()
	if standing := f.audit.Listing(); f.failing || !standing.Since.IsZero() || f.item(1) == nil || f.lines() != 0 {
		t.Errorf("once the three minutes have passed: failing %v, status %+v, log %s; want no alert, no failure, the visit's item and an empty log", f.failing, standing, f.logs)
	}

	f.checkIn(2, "Ada Lovelace")
	f.provider.Down, f.provider.RetryAfter = true, "120"
	f.follow()
	f.follow()
	if f.failing {
		t.Error("the alert is raised after a run that failed and a run that waited, want it raised only when a run that writes fails again")
	}
	f.follow()
	if !f.failing || f.lines() != 1 {
		t.Errorf("after the run that wrote again and failed again: failing %v, log %s; want the alert and one log line", f.failing, f.logs)
	}
	// A save that changes the visitor log (off and on) ends the wait.
	f.provider.Down = false
	if err := f.audit.Save(t.Context(), Settings{SharePoint: SharePoint{Site: desk, List: "Visitor Log"}}); err != nil {
		t.Fatal(err)
	}
	f.on()
	f.checkIn(3, "Katherine Johnson")
	f.follow()
	if f.failing || f.item(3) == nil {
		t.Errorf("a minute after SharePoint asked for two, and a save in between: failing %v, items %+v; want no alert and the new visit's item", f.failing, f.provider.Items(f.site, "Visitor Log"))
	}
}

// A visit the list accepts ends a failure. A catch-up that SharePoint stops
// in every run, each time at a later visit, is accepting visits: no alert,
// and nothing in the log.
func TestSharePointStoppedAtALaterVisitEachRunIsNoOutage(t *testing.T) {
	t.Parallel()
	f := listed(t, true)
	f.on()
	for n, name := range []string{"Grace Hopper", "Ada Lovelace", "Katherine Johnson"} {
		f.checkIn(n+1, name)
	}
	for n := 1; n <= 3; n++ {
		f.provider.DownFor = storetest.VisitID(n)
		f.follow()
		if standing := f.audit.Listing(); f.failing || f.lines() != 0 || !standing.Since.Equal(f.now) || (n > 1 && f.item(n-1) == nil) || f.item(n) != nil {
			t.Fatalf("the run that SharePoint stopped at visit %d: failing %v, status %+v, log %s; want no alert, an empty log, a failure since this run, and the visit before it listed", n, f.failing, standing, f.logs)
		}
	}
	f.provider.DownFor = ""
	f.follow()
	if standing := f.audit.Listing(); f.failing || !standing.Since.IsZero() || f.item(3) == nil {
		t.Errorf("once SharePoint answers for every visit: failing %v, status %+v; want no alert, no failure and the last visit listed", f.failing, standing)
	}
}

// A SharePoint that never answers holds the list one visit's deadline; like
// one timeout, the page shows it and no alert rises.
func TestStalledSharePointIsGivenUpAtTheDeadline(t *testing.T) {
	t.Parallel()
	f := listed(t, true)
	f.on()
	f.checkIn(1, "Grace Hopper")
	const deadline = 300 * time.Millisecond
	f.audit.gate = pace.New(f.clock, deadline)
	f.provider.Stalled.Store(true)
	begun := time.Now()
	f.follow()
	if took := time.Since(begun); took > 5*time.Second {
		t.Errorf("a run while SharePoint never answers took %v, want it to end at the deadline of %v", took, deadline)
	}
	if standing := f.audit.Listing(); f.failing || standing.Since.IsZero() || f.item(1) != nil || f.lines() != 0 {
		t.Errorf("after a run while SharePoint never answers: failing %v, status %+v, log %s; want no alert, the failure on the page, no item and an empty log", f.failing, standing, f.logs)
	}
	f.provider.Stalled.Store(false)
	f.audit.gate = pace.New(f.clock, pace.Deadline)
	f.follow()
	if standing := f.audit.Listing(); f.failing || !standing.Since.IsZero() || f.item(1) == nil {
		t.Errorf("after SharePoint answers again: failing %v, status %+v; want no alert, no failure and the visit's item", f.failing, standing)
	}
}

// A missing site or list, a missing grant or a missing column is reported
// for the page, and nothing is stored.
func TestSaveValidatesSharePointList(t *testing.T) {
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
		"no site URL":                  {SharePoint{On: true, List: "Visitor Log"}, "SharePoint: Site URL is required and must start with https://."},
		"a site name instead of a URL": {SharePoint{On: true, Site: "desk", List: "Visitor Log"}, "SharePoint: Site URL is required and must start with https://."},
		"a site URL with a query":      {SharePoint{On: true, Site: desk + "?web=1", List: "Visitor Log"}, "SharePoint: Site URL must contain only https://, a hostname, and a path: no port, query (?), or fragment (#)."},
		"a list name with a slash":     {SharePoint{On: true, Site: desk, List: "Visitor/Log"}, `SharePoint: List name is required and must not contain / \ ? # or %.`},
		"no list name":                 {SharePoint{On: true, Site: desk}, "SharePoint: List name is required."},
		"a site that does not exist":   {SharePoint{On: true, Site: "https://example.sharepoint.com/sites/nowhere", List: "Visitor Log"}, "SharePoint: Site or list not found."},
		"a list that does not exist":   {SharePoint{On: true, Site: desk, List: "Visitors"}, "SharePoint: Site or list not found."},
		"a site without a grant":       {SharePoint{On: true, Site: "https://example.sharepoint.com/sites/hr", List: "Visitor Log"}, "SharePoint: Access denied (403 accessDenied). The app registration requires the Sites.Selected permission"},
		"a list that lacks columns":    {SharePoint{On: true, Site: desk, List: "Guests"}, "SharePoint: Missing or invalid columns (internal names): CheckedIn (Date and time), VisitorName (Single line of text), "},
		"a site URL that is too long":  {SharePoint{Site: "https://" + strings.Repeat("a", 400)}, "SharePoint: Site URL is too long."},
	} {
		err := f.audit.Save(ctx, Settings{SharePoint: c.to})
		if problem, is := errors.AsType[web.Problem](err); !is || !strings.HasPrefix(string(problem), c.want) {
			t.Errorf("saving SharePoint settings with %s: error %v, want the page's validation message for it", name, err)
		}
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"level":"WARN"`) || !strings.Contains(logs, "list in SharePoint was not found") ||
		!strings.Contains(logs, `"sharepoint_error":"Microsoft returned 403 accessDenied"`) {
		t.Errorf("the log after saves that did not find the list: %s, want WARN lines that the list was not found, one of them with the sharepoint_error \"Microsoft returned 403 accessDenied\"", logs)
	}
	err := f.audit.Save(ctx, Settings{SharePoint: SharePoint{On: true, Site: desk, List: "Guests"}})
	if problem, is := errors.AsType[web.Problem](err); !is || !strings.Contains(string(problem), "VisitEnded (wrong type, must be Date and time)") || strings.Contains(string(problem), "VisitSite") {
		t.Errorf("saving a list that has a column of the wrong type: error %v, want a Problem with \"VisitEnded (wrong type, must be Date and time)\" and no mention of VisitSite", err)
	}
	f.provider.Down = true
	err = f.audit.Save(ctx, Settings{SharePoint: SharePoint{On: true, Site: desk, List: "Visitor Log"}})
	if problem, is := errors.AsType[web.Problem](err); !is || string(problem) != "SharePoint: Microsoft returned an error (503). Try again later." {
		t.Errorf("saving while SharePoint is unavailable: error %v, want the Problem \"SharePoint: Microsoft returned an error (503). Try again later.\"", err)
	}
	f.provider.Down = false
	if f.audit.Settings() != (Settings{}) {
		t.Errorf("the rejected saves changed the settings: %+v", f.audit.Settings())
	}
	if _, err := os.Stat(filepath.Join(f.dir, "audit", "settings.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the rejected saves created a settings file: stat error %v, want os.ErrNotExist", err)
	}

	// While off, incomplete settings are stored without a position; once
	// on, the list's IDs are stored too.
	if err := f.audit.Save(ctx, Settings{SharePoint: SharePoint{Site: " " + desk + " "}}); err != nil || f.audit.Settings().SharePoint != (SharePoint{Site: desk}) {
		t.Fatalf("saving incomplete settings while the visitor log is off: stored %+v, error %v; want only the trimmed site URL", f.audit.Settings(), err)
	}
	if kept, err := f.store.Kept(ctx, "audit_sharepoint"); err != nil || kept != "" {
		t.Errorf("the list's stored position after a save that leaves the visitor log off: %q, error %v; want \"\"", kept, err)
	}
	f.on()
	stored := f.audit.Settings()
	if found := stored.SharePoint.Found; found.Site != f.site.ID() || found.ID == "" || !stored.SharePoint.On {
		t.Errorf("stored settings: %+v, want the visitor log on, with the site ID and the list ID that were found", stored)
	}
	if again := f.open(); again.Fault() != nil || again.Settings() != stored || !again.Listing().On {
		t.Errorf("after a restart: settings %+v, fault %v; want the stored settings, no fault and the visitor log on", again.Settings(), again.Fault())
	}
	// An unchanged list sends no request, even while SharePoint is down.
	f.provider.Down = true
	asked := f.provider.Asked("sharepoint")
	stored.Syslog.Host = "logs.example.com"
	if err := f.audit.Save(ctx, Settings{Syslog: stored.Syslog, SharePoint: SharePoint{On: true, Site: desk, List: "Visitor Log"}}); err != nil || f.audit.Settings() != stored || f.provider.Asked("sharepoint") != asked {
		t.Errorf("saving a change to the syslog settings only: settings %+v, error %v; want the stored settings unchanged and no request to SharePoint", f.audit.Settings(), err)
	}
	f.provider.Down = false
	// Another list is looked up, also while on; if not found, nothing is
	// stored.
	for name, c := range map[string]struct {
		to   SharePoint
		want string
	}{
		"another list on the same site":      {SharePoint{On: true, Site: desk, List: "Visitors"}, "SharePoint: Site or list not found."},
		"the same list name on another site": {SharePoint{On: true, Site: "https://example.sharepoint.com/sites/hr", List: "Visitor Log"}, "SharePoint: Access denied (403 accessDenied)."},
	} {
		err := f.audit.Save(ctx, Settings{Syslog: stored.Syslog, SharePoint: c.to})
		if problem, is := errors.AsType[web.Problem](err); !is || !strings.HasPrefix(string(problem), c.want) || f.audit.Settings() != stored {
			t.Errorf("saving %s while the visitor log is on: settings %+v, error %v; want the page's message that it was not found, and the stored settings unchanged", name, f.audit.Settings(), err)
		}
	}

	// Find reports the current problem.
	if err := f.audit.Find(ctx); err != nil {
		t.Errorf("Find for the list as it was stored: %v", err)
	}
	delete(f.list.Columns, "KioskID")
	err = f.audit.Find(ctx)
	if problem, is := errors.AsType[web.Problem](err); !is || !strings.Contains(string(problem), "Missing or invalid columns (internal names): KioskID (Number).") {
		t.Errorf("Find for a list that lost a column: error %v, want a Problem with \"Missing or invalid columns (internal names): KioskID (Number).\"", err)
	}
	f.list.Columns["KioskID"] = oidctest.NumberColumn
	f.list.Name = "visitor log"
	if err := f.audit.Find(ctx); err != nil || f.audit.Settings() != stored {
		t.Errorf("Find for the list after its name changed to lowercase: settings %+v, error %v; want the stored settings unchanged", f.audit.Settings(), err)
	}
	f.site.Lists = []*oidctest.SiteList{{Name: "Old Log"}, f.list}
	f.list.Name = "Visitor Log"
	if err := f.audit.Find(ctx); err != nil {
		t.Errorf("Find with another list on the site: %v", err)
	}
	// Find stores a recreated list's new IDs. The stand-in derives IDs
	// from the path as written, so another case gives the same URL and
	// name with other IDs.
	f.site.Path = "/sites/Desk"
	if err := f.audit.Find(ctx); err != nil || f.audit.Settings().SharePoint.Found == stored.SharePoint.Found || f.audit.Settings().SharePoint.Found.Site != f.site.ID() {
		t.Errorf("Find for a list that was created again: stored IDs %+v, error %v; want no error, the new site ID %s, and a list ID other than %s", f.audit.Settings().SharePoint.Found, err, f.site.ID(), stored.SharePoint.Found.ID)
	}

	// A file with the log on and no list starts with nothing on.
	if err := os.WriteFile(filepath.Join(f.dir, "audit", "settings.json"), []byte(`{"sharepoint":{"on":true,"site":"`+desk+`","list":"Visitor Log"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	again := f.open()
	if again.Fault() == nil || again.Settings() != (Settings{}) {
		t.Errorf("a settings file with the visitor log on and no list IDs: settings %+v, fault %v; want empty settings and a fault", again.Settings(), again.Fault())
	}
	if problem, _ := errors.AsType[web.Problem](again.Find(ctx)); problem != "SharePoint: The visitor log is disabled." {
		t.Errorf("Find while the visitor log is off: problem %v, want \"SharePoint: The visitor log is disabled.\"", problem)
	}

	// Without a registration, the list cannot be looked up.
	bare := listed(t, false)
	if problem, _ := errors.AsType[web.Problem](bare.audit.Save(ctx, Settings{SharePoint: SharePoint{On: true, Site: desk, List: "Visitor Log"}})); problem != "SharePoint: The Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page." {
		t.Errorf("saving without a registration: problem %v, want the message that the Microsoft 365 app registration is not configured", problem)
	}
}

// A lookup refused with 401 or 403 is that of a registration without the
// permission or the site's grant. For both the page must say what to grant:
// the bare status of any other refusal would leave the reader to guess.
func TestListRefusedForLackOfAccessSaysWhatToGrant(t *testing.T) {
	t.Parallel()
	const grant = " The app registration requires the Sites.Selected permission with admin consent, and a write grant on this site."
	for status, want := range map[int]string{
		http.StatusUnauthorized: "SharePoint: Access denied (401 Some_Code)." + grant,
		http.StatusForbidden:    "SharePoint: Access denied (403 Some_Code)." + grant,
		http.StatusBadRequest:   "SharePoint: Microsoft Graph returned 400 Some_Code.",
		http.StatusConflict:     "SharePoint: Microsoft Graph returned 409 Some_Code.",
	} {
		err := unfound(&m365.Refused{Status: status, Code: "Some_Code", Detail: "Some words."})
		if problem, is := errors.AsType[web.Problem](err); !is || string(problem) != want {
			t.Errorf("the reason for the page when Microsoft Graph refuses the list's lookup with the status %d: %v, want the Problem %q", status, err, want)
		}
	}
	// A refusal of the registration itself is no lack of a grant, whatever
	// its status: the page names the page on which it is corrected.
	err := unfound(&m365.Refused{Status: http.StatusUnauthorized, Code: "invalid_client", Registration: true})
	if problem, is := errors.AsType[web.Problem](err); !is || string(problem) != "SharePoint: Microsoft rejected the app registration. See the Microsoft 365 page." {
		t.Errorf("the reason for the page when Microsoft rejects the registration: %v, want that it was rejected and where to look", err)
	}
}

func TestFollowCopiesAtMostTwoHundredChangesPerRun(t *testing.T) {
	t.Parallel()
	f := listed(t, true)
	f.on()
	for n := range 201 {
		f.checkIn(n, "Guest "+strconv.Itoa(n))
	}
	f.follow()
	if items := f.provider.Items(f.site, "Visitor Log"); len(items) != 200 || f.failing {
		t.Fatalf("after one run with 201 visits waiting: %d items in the list, failing %v; want 200 items and no alert", len(items), f.failing)
	}
	f.follow()
	if items := f.provider.Items(f.site, "Visitor Log"); len(items) != 201 || f.item(200) == nil {
		t.Errorf("after the next run: %d items in the list, want 201 with the last visit among them", len(items))
	}
}

// Truncation falls on a character boundary.
func TestOneLineTruncatesTo255UTF16Units(t *testing.T) {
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
			t.Errorf("oneLine truncated a text of %d characters to %d, want %d and a prefix of the text", len([]rune(text)), len(got), want)
		}
	}
}
