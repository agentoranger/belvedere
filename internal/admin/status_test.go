package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/storetest"
)

// A guest who is on site has the same tag on the Dashboard, on Visits and
// on the visit's record. A visit that has ended is plain text on all three.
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
