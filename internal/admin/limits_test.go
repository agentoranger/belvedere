package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
)

// Routes that wait for a directory or run database maintenance get five
// minutes each way, as file transfers do.
func TestDirectoryAndDatabaseRoutesExtendDeadlines(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	for _, route := range []struct {
		what, path string
		form       url.Values
	}{
		{"saving the Authentication page", "/admin/sources", url.Values{"oidc_on": {"on"}, "oidc_admins": {adminGroup}, "oidc_hosts": {hostGroup}}},
		{"Sync directories on the Authentication page", "/admin/sources", url.Values{"action": {"sync"}}},
		{"Sync directories on the Users page", "/admin/users", url.Values{"action": {"sync"}}},
		{"database maintenance", "/admin/database/run", url.Values{"action": {store.Optimize}}},
	} {
		began := time.Now()
		w := f.patiently("POST", route.path, session, route.form)
		if w.Code != http.StatusOK || !w.extended(began) {
			t.Errorf("%s (POST %s): status %d, read deadline %s after the request, write deadline %s after the request; want status 200 and both deadlines %s after the request",
				route.what, route.path, w.Code, w.read.Sub(began).Round(time.Second), w.write.Sub(began).Round(time.Second), patient)
		}
	}
}

// A checklist step completes only with its own setting; the checklist hides
// once all are.
func TestHomePageSetupChecklistSteps(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	session := f.signIn()
	f.local("boss", store.RoleAdministrator)
	boss := f.as("boss")
	home := func(session map[string]string) string {
		t.Helper()
		w := f.request("GET", "/admin/", session, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /admin/: status %d, want 200", w.Code)
		}
		return w.Body.String()
	}
	// An open step links to the page that completes it.
	open := func(step, path, page string) string {
		return fmt.Sprintf(`<span>%s</span> <a href="%s">%s</a></li>`, step, path, page)
	}

	// A password account has one more step: its own second factor.
	factor := open("Enable two-factor authentication for your account", "/admin/account", "Account")
	if page := home(boss); !strings.Contains(page, "4 of 7 steps completed.") || !strings.Contains(page, factor) {
		t.Errorf("the home page of a local Administrator without two-factor authentication lacks \"4 of 7 steps completed.\" or the open step %s:\n%s", factor, page)
	}
	if page := home(session); !strings.Contains(page, "4 of 6 steps completed.") || strings.Contains(page, "Enable two-factor authentication") {
		t.Errorf("the home page of an Entra ID Administrator lacks \"4 of 6 steps completed.\" or lists the two-factor step:\n%s", page)
	}

	// With the last two settings, the Entra ID Administrator's checklist is
	// gone; the local Administrator still has one step.
	if err := f.settings.SaveGeneral(ctx, settings.General{Organization: "Example Aerospace", Address: origin, Retention: "365"}); err != nil {
		t.Fatal(err)
	}
	if err := f.audit.Save(ctx, audit.Settings{Syslog: audit.Syslog{Way: audit.UDP, Host: "127.0.0.1", Port: 514}}); err != nil {
		t.Fatal(err)
	}
	if page := home(session); strings.Contains(page, "Setup Checklist") || strings.Contains(page, "steps completed") {
		t.Errorf("the home page of an Entra ID Administrator shows the setup checklist after every step was completed:\n%s", page)
	}
	if page := home(boss); !strings.Contains(page, "6 of 7 steps completed.") || !strings.Contains(page, factor) {
		t.Errorf("the home page of a local Administrator after every other step was completed lacks \"6 of 7 steps completed.\" or the open step %s:\n%s", factor, page)
	}

	// A revoked kiosk, a removed site or a cleared retention reopens its
	// step.
	if err := f.store.RevokeKiosk(ctx, f.kiosk.ID, f.now); err != nil {
		t.Fatal(err)
	}
	kiosk := open("Register and enroll a kiosk", "/admin/kiosks", "Kiosks")
	if page := home(session); !strings.Contains(page, "5 of 6 steps completed.") || !strings.Contains(page, kiosk) {
		t.Errorf("the home page after the only kiosk was revoked lacks \"5 of 6 steps completed.\" or the open step %s:\n%s", kiosk, page)
	}
	for _, code := range []string{"NYC", "STL"} {
		if err := f.settings.RemoveSite(ctx, code, f.now); err != nil {
			t.Fatal(err)
		}
	}
	site := open("Add a site", "/admin/sites", "Sites")
	if page := home(session); !strings.Contains(page, "4 of 6 steps completed.") || !strings.Contains(page, site) {
		t.Errorf("the home page after every site was removed lacks \"4 of 6 steps completed.\" or the open step %s:\n%s", site, page)
	}
	if err := f.settings.SaveGeneral(ctx, settings.General{Organization: "Example Aerospace", Address: origin}); err != nil {
		t.Fatal(err)
	}
	retention := open("Set the retention period", "/admin/settings", "Settings")
	if page := home(session); !strings.Contains(page, "3 of 6 steps completed.") || !strings.Contains(page, retention) {
		t.Errorf("the home page after the retention period was cleared lacks \"3 of 6 steps completed.\" or the open step %s:\n%s", retention, page)
	}

	// The dismissal is a logged settings change.
	if w := f.request("POST", "/admin/setup/dismiss", session, nil); w.Code != http.StatusOK || !strings.Contains(f.logs.String(), `"changed":"setup checklist dismissed"`) {
		t.Errorf("dismissing the checklist: status %d, want 200 and a log line with \"changed\":\"setup checklist dismissed\"; log %s", w.Code, f.logs)
	}
}

// The home page lists today: an earlier day's visit is not on site, today's
// rows show a time and earlier rows a date, extra rows fill only up to the
// length, and the unlisted-guests note shows only when there are some.
func TestHomePageListDatesAndLimits(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	session := f.signIn()
	yesterday := f.now.Add(-24 * time.Hour)
	f.checkIn(1, "Guest Stale", "Acme", yesterday)
	f.checkIn(2, "Guest Gone", "Acme", yesterday)
	if err := f.store.CheckOut(ctx, f.kiosk, storetest.VisitID(2), yesterday, yesterday.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.checkIn(3, "Guest Today", "Acme", f.now)
	// expect registers guests for today, up to guests, and returns the page.
	registered := 0
	expect := func(guests int) string {
		t.Helper()
		for ; registered < guests; registered++ {
			guest := store.Expected{Site: "NYC", Day: f.day(0), Name: fmt.Sprintf("Expected %02d", registered+1), Host: "Sam Host", Purpose: "Meeting", EnteredBy: "admin@example.com"}
			if _, err := f.store.Expect(ctx, guest, f.now); err != nil {
				t.Fatal(err)
			}
		}
		w := f.request("GET", "/admin/", session, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /admin/ with %d guests expected today: status %d, want 200", guests, w.Code)
		}
		return w.Body.String()
	}
	counts := func(page string, guests int, wants map[string]int) {
		t.Helper()
		for want, times := range wants {
			if got := strings.Count(page, want); got != times {
				t.Errorf("the home page list with %d guests expected today contains %q %d times, want %d", guests, want, got, times)
			}
		}
	}

	// Yesterday's unclosed guest is not today's; yesterday's ended visit
	// fills the short list, with its date.
	page := expect(0)
	counts(page, 0, map[string]int{"Guest Stale": 0, `<span class="tag">On site</span>`: 1, "<td>Checked out</td>": 1})
	for row, pattern := range map[string]string{
		"a visit of today shows its time of day":   `Guest Today</a></td><td class="words">Sam Host</td>\s*<td>12:00 PM</td>\s*<td><span class="tag">On site</span></td>`,
		"a visit of an earlier day shows its date": `Guest Gone</a></td><td class="words">Sam Host</td>\s*<td>Dec 9, 2026</td>\s*<td>Checked out</td>`,
	} {
		if !regexp.MustCompile(pattern).MatchString(page) {
			t.Errorf("the home page list: want that %s (pattern %s); page:\n%s", row, pattern, page)
		}
	}

	// One short, the ended visit fills it; exactly full gets no other row.
	counts(expect(listRows-2), listRows-2, map[string]int{"<td>Today</td>": listRows - 2, "<td>Checked out</td>": 1, "additional guest": 0})
	counts(expect(listRows-1), listRows-1, map[string]int{"<td>Today</td>": listRows - 1, "<td>Checked out</td>": 0, "additional guest": 0})

	// Up to the maximum all are listed; beyond it, counted instead.
	counts(expect(listMost), listMost, map[string]int{"<td>Today</td>": listMost, "additional guest": 0})
	counts(expect(listMost+1), listMost+1, map[string]int{"<td>Today</td>": listMost, "1 additional guest expected.": 1, "additional guest": 1})
}

// The longest text a notice states is accepted, and one character more is
// refused with that notice. The count is of characters, not bytes, so a
// name in another script gets the same room.
func TestNamesAreAcceptedUpToTheLengthTheNoticeStates(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	for _, test := range []struct {
		what, path, field string
		form              url.Values
		most              int
		rule, done        string
	}{
		{"a kiosk label", "/admin/kiosks", "label", url.Values{"site": {"NYC"}}, 50,
			"Label must be 1 to 50 characters.", "Successfully registered the kiosk."},
		{"a display name", "/admin/users", "name", url.Values{"signin": {"jo"}, "role": {store.RoleHost}, "password": {"a first password"}}, 100,
			"Display name must be 1 to 100 characters.", "Successfully created the account jo."},
	} {
		test.form.Set(test.field, strings.Repeat("é", test.most+1))
		if w := f.request("POST", test.path, session, test.form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">`+test.rule) {
			t.Errorf("%s of %d characters: status %d, body %s; want 400 and the alert %q", test.what, test.most+1, w.Code, w.Body, test.rule)
		}
		test.form.Set(test.field, strings.Repeat("é", test.most))
		if w := f.request("POST", test.path, session, test.form); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">`+test.done) {
			t.Errorf("%s of %d characters: status %d, body %s; want 200 and the status %q", test.what, test.most, w.Code, w.Body, test.done)
		}
	}
}
