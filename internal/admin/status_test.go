package admin

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// On site is the same tag on Dashboard, Visits and the record; an ended
// visit is plain text on all three.
func TestOnSiteIsATagOnEveryPageThatShowsAVisit(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", f.now)
	f.checkIn(2, "Raj Patel", "Initech", f.now)
	if w := f.request("POST", "/admin/visits/"+storetest.VisitID(2)+"/checkout", session, url.Values{}); w.Code >= http.StatusBadRequest {
		t.Fatalf("closing the second visit: status %d, body %s, want a status below 400", w.Code, w.Body)
	}
	const tag = `<span class="tag">On site</span>`
	for _, page := range []struct {
		name, path string
		tags       int
		closed     string
	}{
		{"the Dashboard", "/admin/", 1, "<td>Closed by staff</td>"},
		{"Visits", "/admin/visits", 1, "<td>Closed by staff</td>"},
		{"the record of the open visit", "/admin/visits/" + storetest.VisitID(1), 1, ""},
		{"the record of the closed visit", "/admin/visits/" + storetest.VisitID(2), 0, "<dd>Closed by staff, "},
	} {
		w := f.request("GET", page.path, session, nil)
		body := w.Body.String()
		if got := strings.Count(body, tag); w.Code != http.StatusOK || got != page.tags || !strings.Contains(body, page.closed) {
			t.Errorf("%s: status %d, %d times %s, want 200, %d times and the text %q: %s", page.name, w.Code, got, tag, page.tags, page.closed, body)
		}
	}
}

// At twenty past midnight in New York it is still the evening in St. Louis,
// and the Dashboard has to show the guest there as on site. New York's guest
// is closed by the system, which the Visit Record never words as a check-out:
// the one check-out it lists is the guest's own, undone.
func TestStaffPagesAfterMidnightAtOneOfTwoSites(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	midnight := time.Date(2026, 12, 11, 5, 0, 0, 0, time.UTC)
	side, _, err := f.store.CreateKiosk(ctx, "STL", "Side door", f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.checkIn(1, "Jane Doe", "Acme", midnight.Add(-3*time.Hour))
	out := midnight.Add(-2 * time.Hour)
	if err := f.store.CheckOut(ctx, f.kiosk, storetest.VisitID(1), midnight.Add(-24*time.Hour), out); err != nil {
		t.Fatal(err)
	}
	if err := f.store.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(1), out.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	late := visit.Detail{VisitID: storetest.VisitID(2), Name: "Nora Late", Host: "Sam Host", Purpose: "Meeting"}
	if _, err := f.store.CheckIn(ctx, side, late, f.nda.SHA256, "", true, midnight.Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if closed, err := f.store.AutoClose(ctx, "NYC", midnight, midnight); err != nil || closed != 1 {
		t.Fatalf("AutoClose at NYC: closed %d, error %v, want 1 and no error", closed, err)
	}
	f.now = midnight.Add(20 * time.Minute)
	session := f.signIn()

	page := f.request("GET", "/admin/", session, nil).Body.String()
	for what, pattern := range map[string]string{
		"nobody at NYC, whose day has just begun": `<td>NYC</td><td>0</td><td>0</td><td>0</td>`,
		"one guest at STL, whose day goes on":     `<td>STL</td><td>1</td><td>1</td><td>0</td>`,
		"the guest at STL on site, with the time": `Nora Late</a></td><td class="words">Sam Host</td>\s*<td>11:30 PM</td>\s*<td><span class="tag">On site</span></td>`,
		"the guest of NYC closed, with the date":  `Jane Doe</a></td><td class="words">Sam Host</td>\s*<td>Dec 10, 2026</td>\s*<td>Closed by system</td>`,
	} {
		if !regexp.MustCompile(pattern).MatchString(page) {
			t.Errorf("the Dashboard at 12:20 AM in New York does not show %s (pattern %s): %s", what, pattern, page)
		}
	}

	path := "/admin/visits/" + storetest.VisitID(1)
	record := f.request("GET", path, session, nil).Body.String()
	for _, want := range []string{
		"<dd>Closed by system, Dec 11, 2026, 12:00:00 AM</dd>",
		"<td>Checked out</td><td>Dec 10, 2026, 10:00:00 PM</td><td>Kiosk 1</td>",
		"<td>Check-out undone</td><td>Dec 10, 2026, 10:00:03 PM</td><td>Kiosk 1</td>",
		"<td>Closed by system</td><td>Dec 11, 2026, 12:00:00 AM</td><td></td>",
	} {
		if !strings.Contains(record, want) {
			t.Errorf("the record of the visit that the system closed lacks %s: %s", want, record)
		}
	}
	if n := strings.Count(record, "Checked out"); n != 1 || strings.Contains(record, `action="`+path+`/checkout"`) {
		t.Errorf("the record of the visit that the system closed says \"Checked out\" %d times, or offers the check-out, want once, for the check-out that was undone, and no form: %s", n, record)
	}
	if w := f.request("POST", path+"/checkout", session, url.Values{}); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "<dd>Closed by system, ") {
		t.Errorf("a staff check-out of the visit that the system closed: status %d, body %s, want 409 and the visit still closed by the system", w.Code, w.Body)
	}
}
