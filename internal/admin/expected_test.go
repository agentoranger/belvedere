package admin

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// day returns the test clock's date in America/New_York plus ahead days.
func (f *fixture) day(ahead int) string {
	f.t.Helper()
	eastern, err := time.LoadLocation("America/New_York")
	if err != nil {
		f.t.Fatal(err)
	}
	return f.now.In(eastern).AddDate(0, 0, ahead).Format(time.DateOnly)
}

// The date field accepts every date that one of the sites accepts: just
// after midnight in New York it is still the day before in St. Louis.
func TestExpectedDatesCoverEverySite(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.now = time.Date(2026, 12, 11, 5, 30, 0, 0, time.UTC)
	body := f.request("GET", "/admin/expected", f.signIn(), nil).Body.String()
	if want := `min="2026-12-10" max="2027-03-11" value="2026-12-11"`; !strings.Contains(body, want) {
		t.Errorf("the date field lacks %s: %s", want, body)
	}
}

func guest(site, day, name string) url.Values {
	return url.Values{"site": {site}, "day": {day}, "name": {name}, "company": {"Analytical Engines"},
		"host": {"Sam Host"}, "purpose": {"A demonstration"}}
}

// A Host can enter the guest's email address, and the list shows it.
func TestExpectedGuestEmailIsStoredAndValidated(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("here", store.RoleHost, "NYC")
	here := f.as("here")
	form := guest("NYC", f.day(0), "Ada Lovelace")
	form.Set("email", " ada@example.org ")
	w := f.request("POST", "/admin/expected", here, form)
	list, err := f.store.ExpectedGuests(t.Context(), nil)
	if w.Code != http.StatusOK || err != nil || len(list) != 1 || list[0].Email != "ada@example.org" {
		t.Fatalf("registering a guest with an email address: status %d, expected guests %+v, error %v; want 200 and one guest with the email ada@example.org", w.Code, list, err)
	}
	if !strings.Contains(w.Body.String(), `<td class="words">Ada Lovelace<small class="facts"><span>Analytical Engines</span><span>ada@example.org</span></small></td><td class="words">Sam Host<small class="facts"><span>Registered by The here</span></small></td>`) {
		t.Errorf("the Expected Guests list does not show the guest's email address: %s", w.Body)
	}
	// An invalid address is rejected and kept in the form for correction.
	form = guest("NYC", f.day(0), "Di Lane")
	form.Set("email", "di at example.org")
	w = f.request("POST", "/admin/expected", here, form)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">Email is not valid.`) || !strings.Contains(w.Body.String(), `value="di at example.org"`) {
		t.Errorf("registering a guest with an invalid email address: status %d, body %s; want 400, the alert \"Email is not valid.\" and the form with the entered address", w.Code, w.Body)
	}
}

// A Host can answer the US person question or leave it for check-in.
func TestExpectedGuestUSPersonAnswer(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("here", store.RoleHost, "NYC")
	here := f.as("here")
	answers := map[string]string{"Ada Lovelace": "", "Bea Arthur": "yes", "Cy Young": "no"}
	for name, answer := range answers {
		form := guest("NYC", f.day(0), name)
		form.Set("us_person", answer)
		if w := f.request("POST", "/admin/expected", here, form); w.Code != http.StatusOK {
			t.Fatalf("registering the guest %s: status %d, body %s; want 200", name, w.Code, w.Body)
		}
	}
	list, err := f.store.ExpectedGuests(t.Context(), nil)
	if err != nil || len(list) != 3 {
		t.Fatalf("expected guests after three registrations: %+v, error %v; want 3 guests", list, err)
	}
	for _, e := range list {
		got := ""
		if e.USPerson != nil {
			got = map[bool]string{true: "yes", false: "no"}[*e.USPerson]
		}
		if got != answers[e.Name] {
			t.Errorf("guest %s: the stored US person answer is %q, want the submitted answer %q", e.Name, got, answers[e.Name])
		}
	}
	page := f.request("GET", "/admin/expected", here, nil).Body.String()
	for _, want := range []string{`<td class="text">A demonstration</td><td></td>`, `<td class="text">A demonstration</td><td>Yes</td>`, `<td class="text">A demonstration</td><td>No</td>`,
		`<option value="" selected>Ask at check-in</option>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Expected Guests page does not contain %s", want)
		}
	}
	// An invalid answer is rejected, and the form keeps the other fields.
	form := guest("NYC", f.day(0), "Di Lane")
	form.Set("us_person", "maybe")
	w := f.request("POST", "/admin/expected", here, form)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "U.S. person must be Ask at check-in, Yes, or No.") || !strings.Contains(w.Body.String(), `value="Di Lane"`) {
		t.Errorf("registering a guest with the invalid US person answer \"maybe\": status %d, body %s; want 400, the validation message and the form with the guest name", w.Code, w.Body)
	}
}

func TestHostRegistersExpectedGuestsAtOwnSitesOnly(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.local("boss", store.RoleAdministrator)
	f.local("here", store.RoleHost, "NYC")
	f.local("there", store.RoleHost, "STL")
	f.local("nowhere", store.RoleHost)
	here, there, boss := f.as("here"), f.as("there"), f.as("boss")
	expected := func() []store.Expected {
		t.Helper()
		list, err := f.store.ExpectedGuests(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}

	// The form offers the Host's sites, fills in the Host as the person
	// visited, and accepts today to 90 days ahead.
	page := f.request("GET", "/admin/expected", here, nil)
	body := page.Body.String()
	if page.Code != http.StatusOK || !strings.Contains(body, `<option value="NYC"`) || strings.Contains(body, `<option value="STL"`) ||
		!strings.Contains(body, `name="host" required maxlength="360" list="people" autocomplete="off" value="The here"`) ||
		!strings.Contains(body, `min="`+f.day(0)+`" max="`+f.day(90)+`" value="`+f.day(0)+`"`) || !strings.Contains(body, "No expected guests.") {
		t.Fatalf("GET /admin/expected as a Host of NYC: status %d, body %s; want 200, only the NYC site, the Host as the person visited, dates from today to 90 days ahead, and \"No expected guests.\"", page.Code, body)
	}
	// A Host without a site is told none is assigned, not that none exists.
	if page := f.request("GET", "/admin/expected", f.as("nowhere"), nil); page.Code != http.StatusOK || strings.Contains(page.Body.String(), "<form method=\"post\" action=\"/admin/expected\"") ||
		!strings.Contains(page.Body.String(), "No sites are assigned to your account.") || strings.Contains(page.Body.String(), "No sites configured.") {
		t.Errorf("GET /admin/expected as a Host without a site: status %d, body %s; want 200, no registration form, \"No sites are assigned to your account.\" and not \"No sites configured.\"", page.Code, page.Body)
	}
	// The Visits page says the same in place of a search that finds nothing,
	// and only to that Host.
	for user, told := range map[string]bool{"nowhere": true, "here": false} {
		if page := f.request("GET", "/admin/visits", f.as(user), nil).Body.String(); strings.Contains(page, "No sites are assigned to your account.") != told || strings.Contains(page, `name="q"`) == told {
			t.Errorf("GET /admin/visits as the Host %s: \"No sites are assigned to your account.\" in place of the search must be %v:\n%s", user, told, page)
		}
	}

	w := f.request("POST", "/admin/expected", here, guest("NYC", f.day(0), "  Ada   Lovelace "))
	list := expected()
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully registered the guest.`) || len(list) != 1 {
		t.Fatalf("registering a guest: status %d, body %s, expected guests %+v; want 200, the status \"Successfully registered the guest.\" and one guest", w.Code, w.Body, list)
	}
	ada := list[0]
	if ada.Name != "Ada Lovelace" || ada.Site != "NYC" || ada.Day != f.day(0) || ada.Company != "Analytical Engines" ||
		ada.Host != "Sam Host" || ada.Purpose != "A demonstration" || ada.EnteredBy != "The here" {
		t.Errorf("the stored expected guest does not match the submitted form: %+v", ada)
	}
	if !strings.Contains(f.logs.String(), `"admin":"The here"`) || !strings.Contains(f.logs.String(), `"expected":"`+ada.ID+`"`) {
		t.Errorf("the log does not record the Host and the id of the expected guest: %s", f.logs)
	}

	refused := []struct {
		why  string
		form url.Values
		says string
	}{
		{"a site assigned to another Host", guest("STL", f.day(0), "Mallory"), "Select one of your sites."},
		{"an unknown site", guest("XXX", f.day(0), "Mallory"), "Select one of your sites."},
		{"a visit date of yesterday", guest("NYC", f.day(-1), "Mallory"), "Visit date must be between today and 90 days from today."},
		{"a visit date 91 days ahead", guest("NYC", f.day(91), "Mallory"), "Visit date must be between today and 90 days from today."},
		{"no visit date", guest("NYC", "", "Mallory"), "Visit date must be between today and 90 days from today."},
		{"a blank guest name", guest("NYC", f.day(0), " "), "Guest name is required."},
		{"a guest name of 101 characters", guest("NYC", f.day(0), strings.Repeat("M", 101)), "Guest name must be at most 100 characters."},
	}
	for _, tt := range refused {
		w := f.request("POST", "/admin/expected", here, tt.form)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tt.says) {
			t.Errorf("registering a guest with %s: status %d; want 400 and a body that contains %q", tt.why, w.Code, tt.says)
		}
		// The form keeps the submitted values.
		if name := strings.TrimSpace(tt.form.Get("name")); name != "" && !strings.Contains(w.Body.String(), `value="`+name+`"`) {
			t.Errorf("registering a guest with %s: the returned form does not keep the submitted guest name", tt.why)
		}
	}
	if w := f.request("POST", "/admin/expected", here, guest("NYC", f.day(90), "Far Ahead")); w.Code != http.StatusOK {
		t.Errorf("registering a guest 90 days ahead: status %d, body %s; want 200", w.Code, w.Body)
	}
	if list = expected(); len(list) != 2 {
		t.Fatalf("expected guests after the rejected registrations: %+v; want 2 guests", list)
	}

	// A Host sees and removes the expected guests of their own sites only.
	if page := f.request("GET", "/admin/expected", here, nil); !strings.Contains(page.Body.String(), "Ada Lovelace") || !strings.Contains(page.Body.String(), `action="/admin/expected/`+ada.ID+`/remove"`) {
		t.Errorf("the Host's Expected Guests page lacks the guest of the Host's site or the form that removes the guest: %s", page.Body)
	}
	if page := f.request("GET", "/admin/expected", there, nil); page.Code != http.StatusOK || strings.Contains(page.Body.String(), "Ada Lovelace") {
		t.Errorf("GET /admin/expected as a Host of another site: status %d; want 200 and no guest of the NYC site", page.Code)
	}
	for who, path := range map[string]string{
		"an expected guest of the NYC site": "/admin/expected/" + ada.ID + "/remove",
		"an unknown id":                     "/admin/expected/" + strings.Repeat("A", 26) + "/remove",
		"a malformed id":                    "/admin/expected/1/remove",
	} {
		if w := f.request("POST", path, there, url.Values{}); w.Code != http.StatusNotFound {
			t.Errorf("removing %s as a Host of the STL site: status %d, want 404", who, w.Code)
		}
	}
	if list = expected(); len(list) != 2 {
		t.Fatalf("expected guests after the rejected removals: %+v; want 2 guests", list)
	}
	if page := f.request("GET", "/admin/expected", boss, nil); !strings.Contains(page.Body.String(), "Ada Lovelace") || !strings.Contains(page.Body.String(), `<option value="STL"`) {
		t.Errorf("an Administrator's Expected Guests page lacks the guest or the STL site option: %s", page.Body)
	}
	if w := f.request("POST", "/admin/expected/"+ada.ID+"/remove", boss, url.Values{}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully removed the expected guest.`) {
		t.Errorf("removing the guest as an Administrator: status %d, body %s; want 200 and the status \"Successfully removed the expected guest.\"", w.Code, w.Body)
	}
	// Removing an already removed guest shows the error on that page.
	if w := f.request("POST", "/admin/expected/"+ada.ID+"/remove", here, url.Values{}); w.Code != http.StatusNotFound ||
		!strings.Contains(w.Body.String(), `role="alert">Failed to remove the expected guest: it was not found`) || !strings.Contains(w.Body.String(), "<h1>Expected Guests</h1>") {
		t.Errorf("removing a guest that was already removed: status %d; want 404 and the alert \"Failed to remove the expected guest: it was not found\" on the Expected Guests page", w.Code)
	}
	if list = expected(); len(list) != 1 || list[0].Name != "Far Ahead" {
		t.Errorf("expected guests after the removal: %+v; want only the guest \"Far Ahead\"", list)
	}
}

func TestStaffCheckOutClosesVisit(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(1, "Jane Doe", "Acme", f.now)
	f.local("here", store.RoleHost, "NYC")
	f.local("there", store.RoleHost, "STL")
	here, there := f.as("here"), f.as("there")
	record, close := "/admin/visits/"+storetest.VisitID(1), "/admin/visits/"+storetest.VisitID(1)+"/checkout"

	// The record of an open visit offers the check-out.
	if page := f.request("GET", record, here, nil); !strings.Contains(page.Body.String(), `action="`+close+`"`) {
		t.Fatalf("the Visit Record page of an open visit lacks the check-out form: %s", page.Body)
	}
	// Another site's Host, an unknown or a malformed id: 404.
	for who, path := range map[string]string{
		"a visit of the NYC site": close,
		"an unknown visit id":     "/admin/visits/" + storetest.VisitID(2) + "/checkout",
		"a malformed visit id":    "/admin/visits/1/checkout",
	} {
		if w := f.request("POST", path, there, url.Values{}); w.Code != http.StatusNotFound {
			t.Errorf("checking out %s as a Host of the STL site: status %d, want 404", who, w.Code)
		}
	}
	if rec, err := f.store.Record(ctx, storetest.VisitID(1)); err != nil || rec.Visit.State != store.StateOpen {
		t.Fatalf("the visit after the rejected check-outs: %+v, error %v; want the state open", rec.Visit, err)
	}

	f.now = f.now.Add(10 * time.Minute)
	w := f.request("POST", close, here, url.Values{})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully checked out the guest.`) || !strings.Contains(w.Body.String(), "<h1>Visit Record</h1>") {
		t.Fatalf("checking the guest out as a Host of the site: status %d, body %s; want 200, the status \"Successfully checked out the guest.\" and the Visit Record page", w.Code, w.Body)
	}
	rec, err := f.store.Record(ctx, storetest.VisitID(1))
	if err != nil || rec.Visit.State != store.StateClosedByStaff || !rec.Visit.Ended.Equal(f.now) ||
		rec.Events[len(rec.Events)-1].Type != visit.StaffCheckOut {
		t.Fatalf("the visit after the staff check-out: %+v, error %v; want the state closed by staff, the end time of the check-out, and a last event of type staff check-out", rec, err)
	}
	// The log records who checked the guest out, and the visit.
	if !strings.Contains(f.logs.String(), `"route":"POST /admin/visits/{id}/checkout"`) || !strings.Contains(f.logs.String(), `"admin":"The here"`) || !strings.Contains(f.logs.String(), `"visit":"`+storetest.VisitID(1)+`"`) {
		t.Errorf("the log lacks the route, the Host or the visit id of the staff check-out: %s", f.logs)
	}

	// Pages and export show staff closed the visit, never a guest check-out,
	// and no second check-out is offered.
	page := f.request("GET", record, here, nil).Body.String()
	if !strings.Contains(page, "Closed by staff") || strings.Contains(page, `action="`+close+`"`) || strings.Contains(page, "Checked out") {
		t.Errorf("the Visit Record page after the staff check-out must show \"Closed by staff\", no check-out form and no \"Checked out\": %s", page)
	}
	// Events name the check-in's kiosk, and none for the staff event.
	for _, event := range []string{
		"<td>Checked in; accepted the Agreement</td><td>Dec 10, 2026, 12:00:00 PM</td><td>Kiosk 1</td>",
		"<td>Closed by staff (guest left without checking out)</td><td>Dec 10, 2026, 12:10:00 PM</td><td></td>",
	} {
		if !strings.Contains(page, event) {
			t.Errorf("the Visit Record page after the staff check-out lacks the event row %s: %s", event, page)
		}
	}
	for _, path := range []string{"/admin/visits", "/admin/export.csv"} {
		if body := f.request("GET", path, here, nil).Body.String(); !strings.Contains(body, "Closed by staff") || strings.Contains(body, "Checked out") {
			t.Errorf("GET %s after the staff check-out must show \"Closed by staff\" and not \"Checked out\": %s", path, body)
		}
	}
	if w := f.request("POST", close, here, url.Values{}); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Failed to check out the guest: the visit is already closed") {
		t.Errorf("checking out a visit that staff already closed: status %d, body %s; want 409 and \"Failed to check out the guest: the visit is already closed\"", w.Code, w.Body)
	}
	if err := f.store.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(1), f.now); !errors.Is(err, store.ErrUndo) {
		t.Errorf("undoing a staff check-out from the kiosk: error %v, want store.ErrUndo", err)
	}
	if report, err := f.store.Verify(ctx, nil); err != nil || !report.OK() || report.Events != 3 {
		t.Errorf("Verify after the staff check-out: report %+v, error %v; want an intact record of 3 events", report, err)
	}
}

// A host matching one of the site's people links the guest to that person,
// storing their name.
func TestExpectedGuestHostMatchesSitePeople(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.local("here", store.RoleHost, "NYC")
	here := f.as("here")
	alan := store.Person{Key: "alan@example.com", Name: "Alan Turing", Mail: "alan.turing@example.com", UPN: "alan@example.com", Entra: "0a0a0a0a-0000-4000-8000-00000000000a"}
	twin := store.Person{Key: "alan2@example.com", Name: "Alan Turing", UPN: "alan2@example.com"}
	grace := store.Person{Key: "ldap:guid-grace", Name: "Grace Hopper", Mail: "grace@example.com"}
	if err := f.store.SetSitePeople(ctx, "NYC", []store.Person{alan, twin, grace}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetSitePeople(ctx, "STL", []store.Person{{Key: "name:Other Site", Name: "Other Site"}}); err != nil {
		t.Fatal(err)
	}

	// A new form offers what its host field finds: the Host.
	page := f.request("GET", "/admin/expected", here, nil).Body.String()
	if !strings.Contains(page, `<datalist id="people"><option value="The here"></datalist>`) {
		t.Fatalf("the \"people\" datalist of a new form does not offer exactly the Host: %s", page)
	}
	// Only Find host is answered with what the host field found.
	const found, none = "The Host field lists ", "No people of the selected site match the Host text."
	if strings.Contains(page, found) || strings.Contains(page, none) {
		t.Errorf("a new form says what Find host found, although nothing was searched for: %s", page)
	}
	// Find host returns the form as sent, without a notice, offering each
	// match by name plus what tells namesakes apart, and says below the form
	// how many the field lists, which shows nothing until it is opened.
	// Empty finds everyone.
	find := func(host string) (list, said string) {
		t.Helper()
		w := f.request("POST", "/admin/expected", here, url.Values{"site": {"NYC"}, "name": {"Zoe Partial"}, "host": {host}, "find": {"1"}})
		body := w.Body.String()
		if w.Code != http.StatusOK || !strings.Contains(body, `value="Zoe Partial"`) ||
			!strings.Contains(body, `class="problem" role="alert"></p>`) || !strings.Contains(body, `class="ok" role="status"></p>`) {
			t.Fatalf("Find host for %q: status %d, body %s; want 200, the form as it was sent, and no notice", host, w.Code, body)
		}
		_, list, _ = strings.Cut(body, `<datalist id="people">`)
		list, after, _ := strings.Cut(list, `</datalist>`)
		if _, said, _ = strings.Cut(after, `<p class="note" role="status">`); said != "" {
			said, _, _ = strings.Cut(said, `</p>`)
		}
		return list, said
	}
	all := `<option value="Alan Turing (alan2@example.com)"><option value="Alan Turing (alan@example.com)">` +
		`<option value="Grace Hopper (grace@example.com)"><option value="The here">`
	for host, want := range map[string][2]string{
		"":                  {all, found + "4 matching people."},
		"ALAN":              {`<option value="Alan Turing (alan2@example.com)"><option value="Alan Turing (alan@example.com)">`, found + "2 matching people."},
		"grace@example.com": {`<option value="Grace Hopper (grace@example.com)">`, found + "1 matching person."},
		"Other Site":        {"", none},
	} {
		if list, said := find(host); list != want[0] || said != want[1] {
			t.Errorf("Find host for %q offers %s and says %q, want %s and %q", host, list, said, want[0], want[1])
		}
	}

	enter := func(guest, host string) (*store.Expected, int, string) {
		t.Helper()
		form := url.Values{"site": {"NYC"}, "day": {f.day(0)}, "name": {guest}, "host": {host}, "purpose": {"A demonstration"}}
		w := f.request("POST", "/admin/expected", here, form)
		list, err := f.store.ExpectedGuests(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range list {
			if e.Name == guest {
				return &e, w.Code, w.Body.String()
			}
		}
		return nil, w.Code, w.Body.String()
	}
	// An entry as the list offers it, in any letter case.
	e, code, body := enter("Ada Lovelace", "alan turing (ALAN@example.com)")
	alan.Key = ""
	if code != http.StatusOK || e == nil || e.Host != "Alan Turing" || e.Person != alan {
		t.Fatalf("entering a host as the datalist offers it, in another letter case: status %d, expected guest %+v; want 200 and the guest linked to Alan Turing (alan@example.com)", code, e)
	}
	if !strings.Contains(body, `<td class="words">Alan Turing<small class="facts"><span>alan@example.com</span><span>Registered by `) {
		t.Errorf("the Expected Guests list does not show the linked person's name and address: %s", body)
	}
	// A name that only one person has.
	e, code, _ = enter("Bea Arthur", "  Grace   Hopper ")
	grace.Key = ""
	if code != http.StatusOK || e == nil || e.Host != "Grace Hopper" || e.Person != grace {
		t.Errorf("entering a host by a name that only one person has: status %d, expected guest %+v; want 200 and the guest linked to Grace Hopper", code, e)
	}
	// A user principal name or an email address, which Find host searches as
	// well.
	for guest, typed := range map[string]string{"Bo Derek": "GRACE@example.com", "Bix Beiderbecke": "alan@example.com", "Bob Hope": "alan.turing@example.com"} {
		want := alan
		if typed == "GRACE@example.com" {
			want = grace
		}
		if e, code, _ := enter(guest, typed); code != http.StatusOK || e == nil || e.Host != want.Name || e.Person != want {
			t.Errorf("entering the host as %s: status %d, expected guest %+v; want 200 and the guest linked to %s", typed, code, e, want.Name)
		}
	}
	// A shared name is rejected until one person is selected.
	e, code, body = enter("Cy Young", "Alan Turing")
	if code != http.StatusBadRequest || e != nil || !strings.Contains(body, `role="alert">More than one person at NYC matches the Host text. Select the host from the list.`) ||
		!strings.Contains(body, `list="people" autocomplete="off" value="Alan Turing"`) || strings.Contains(body, found) {
		t.Errorf("entering a host by a name that two people share: status %d, expected guest %+v, body %s; want 400, no guest stored, the alert alone, and the form as it was sent", code, e, body)
	}
	// Other text, such as no match or another site's person, is a plain
	// name, as a guest might type at the tablet.
	for guest, host := range map[string]string{"Di Lane": "Somebody Else", "Ed Wynn": "Other Site"} {
		e, code, _ = enter(guest, host)
		if code != http.StatusOK || e == nil || e.Host != host || e.Person != (store.Person{}) {
			t.Errorf("registering %s with the host %s, who is not a person of the site: status %d, expected guest %+v; want 200 and the host stored as a plain name", guest, host, code, e)
		}
	}
	// The Host is also offered as the person visited, by name.
	e, code, _ = enter("Flo Rida", "The here")
	if code != http.StatusOK || e == nil || e.Host != "The here" || e.Person != (store.Person{}) {
		t.Errorf("entering the signed-in Host as the person visited: status %d, expected guest %+v; want 200 and the host stored as a plain name", code, e)
	}
	// Unmatched text over the name length limit is rejected.
	e, code, body = enter("Gil Scott", strings.Repeat("x", 120))
	if code != http.StatusBadRequest || e != nil || !strings.Contains(body, "Host must be at most 100 characters.") {
		t.Errorf("entering a host of 120 characters that matches no one: status %d, expected guest %+v; want 400 and no guest stored", code, e)
	}

	// Text with an address in it, of another site's person or anyone else,
	// is rejected: as a plain name it would show the address on the tablet.
	// So are a listed person's name and address in another form than the
	// list's. The name alone is accepted.
	if err := f.store.SetSitePeople(ctx, "STL", []store.Person{{Key: "eve@example.com", Name: "Eve Elsewhere", Mail: "eve@example.com"}}); err != nil {
		t.Fatal(err)
	}
	f.local("both", store.RoleHost, "NYC", "STL")
	both := f.as("both")
	form := url.Values{"site": {"NYC"}, "day": {f.day(0)}, "name": {"Hal Roach"}, "host": {"eve elsewhere (EVE@example.com)"}, "purpose": {"A demonstration"}}
	for _, host := range []string{"eve elsewhere (EVE@example.com)", "Nobody Listed (nobody@example.net)", "eve@example.com", "eve @example.com", "Grace Hopper <grace@example.com>"} {
		form.Set("host", host)
		if w := f.request("POST", "/admin/expected", both, form); w.Code != http.StatusBadRequest ||
			!strings.Contains(w.Body.String(), `role="alert">Host must be a person listed at NYC, or a name without an @ sign.`) {
			t.Errorf("entering %q, which matches nobody at NYC: status %d, body %s; want 400 and the alert", host, w.Code, w.Body.String())
		}
	}
	form.Set("host", "Jane Doe (Contractor)")
	if w := f.request("POST", "/admin/expected", both, form); w.Code != http.StatusOK {
		t.Errorf("entering a plain name with a note in parentheses: status %d, want 200", w.Code)
	}
	form.Set("name", "Hal Roach Again")
	form.Set("host", "Eve Elsewhere")
	if w := f.request("POST", "/admin/expected", both, form); w.Code != http.StatusOK {
		t.Errorf("entering a person of another site by name only: status %d, want 200", w.Code)
	}
	// A person of both sites is accepted as the list shows them. An address
	// that two people share is rejected until one of them is selected.
	if err := f.store.SetSitePeople(ctx, "STL", []store.Person{{Key: "ldap:guid-grace", Name: "Grace Hopper", Mail: "grace@example.com"},
		{Key: "ldap:guid-ann", Name: "Ann One", Mail: "desk@example.com"}, {Key: "ldap:guid-bob", Name: "Bob Two", Mail: "desk@example.com"}}); err != nil {
		t.Fatal(err)
	}
	shared := url.Values{"site": {"STL"}, "day": {f.day(0)}, "name": {"Joan Crawford"}, "host": {"desk@example.com"}, "purpose": {"A demonstration"}}
	if w := f.request("POST", "/admin/expected", both, shared); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">More than one person at STL matches the Host text. Select the host from the list.`) {
		t.Errorf("entering an address that two people share: status %d, body %s; want 400 and the alert", w.Code, w.Body)
	}
	form.Set("name", "Ida Lupino")
	form.Set("host", "Grace Hopper (grace@example.com)")
	if w := f.request("POST", "/admin/expected", both, form); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully registered the guest.`) {
		t.Errorf("entering a person who is listed at both sites, as the datalist offers them: status %d, body %s; want 200 and the status \"Successfully registered the guest.\"", w.Code, w.Body)
	}
	list, err := f.store.ExpectedGuests(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		if strings.Contains(e.Host, "@") {
			t.Errorf("the host of an expected guest contains an email address: %+v", e)
		}
	}
}

// The form lists at most 20 matches and says when there are more, nobody of
// another user's site, and on rejection the matches, so a shared name
// offers both.
func TestExpectedGuestFormListsAtMost20People(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.local("here", store.RoleHost, "NYC")
	here := f.as("here")
	var many []store.Person
	for i := range 25 {
		key := fmt.Sprintf("person%02d@example.com", i)
		many = append(many, store.Person{Key: key, Name: fmt.Sprintf("Person %02d", i), UPN: key})
	}
	if err := f.store.SetSitePeople(ctx, "STL", many); err != nil {
		t.Fatal(err)
	}
	// people is how many of them NYC has. With exactly 20 the list is whole,
	// and the note must not send the Host to search for more.
	for _, c := range []struct {
		people     int
		site, host string
		listed     int
		said       string
	}{
		{25, "NYC", "person", 20, "The Host field lists the first 20 matching people. Enter more of the name and find again."},
		{21, "NYC", "person", 20, "The Host field lists the first 20 matching people. Enter more of the name and find again."},
		{20, "NYC", "person", 20, "The Host field lists 20 matching people."},
		{25, "NYC", "Person 2", 5, "The Host field lists 5 matching people."},
		{25, "STL", "person", 0, "No people of the selected site match the Host text."},
	} {
		if err := f.store.SetSitePeople(ctx, "NYC", many[:c.people]); err != nil {
			t.Fatal(err)
		}
		w := f.request("POST", "/admin/expected", here, url.Values{"site": {c.site}, "host": {c.host}, "find": {"1"}})
		body := w.Body.String()
		_, said, _ := strings.Cut(body, `<p class="note" role="status">`)
		said, _, _ = strings.Cut(said, `</p>`)
		if n := strings.Count(body, `<option value="Person `); w.Code != http.StatusOK || n != c.listed || said != c.said {
			t.Errorf("Find host for %q at %s, where NYC has %d people: status %d, %d people listed, the note %q; want 200, %d, and the note %q", c.host, c.site, c.people, w.Code, n, said, c.listed, c.said)
		}
	}
	if err := f.store.SetSitePeople(ctx, "NYC", append(many, store.Person{Key: "twin@example.com", Name: "Person 03", UPN: "twin@example.com"})); err != nil {
		t.Fatal(err)
	}
	w := f.request("POST", "/admin/expected", here, url.Values{"site": {"NYC"}, "day": {f.day(0)}, "name": {"Ada Lovelace"}, "host": {"person 03"}, "purpose": {"A visit"}})
	if body := w.Body.String(); w.Code != http.StatusBadRequest ||
		!strings.Contains(body, `<datalist id="people"><option value="Person 03 (person03@example.com)"><option value="Person 03 (twin@example.com)"></datalist>`) {
		t.Errorf("registering a guest for a name that two people share: status %d, body %s; want 400 and a list of the two", w.Code, body)
	}
}
