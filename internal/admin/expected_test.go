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

// day returns a date in the NYC site's time zone (America/New_York): the
// test clock's date plus the given number of days.
func (f *fixture) day(ahead int) string {
	f.t.Helper()
	eastern, err := time.LoadLocation("America/New_York")
	if err != nil {
		f.t.Fatal(err)
	}
	return f.now.In(eastern).AddDate(0, 0, ahead).Format(time.DateOnly)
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
	if !strings.Contains(w.Body.String(), "<td>Analytical Engines</td><td>ada@example.org</td><td>Sam Host</td>") {
		t.Errorf("the Expected Guests list does not show the guest's email address: %s", w.Body)
	}
	// An invalid address is rejected, and the form keeps it so that it can
	// be corrected.
	form = guest("NYC", f.day(0), "Di Lane")
	form.Set("email", "di at example.org")
	w = f.request("POST", "/admin/expected", here, form)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">Email is not valid.`) || !strings.Contains(w.Body.String(), `value="di at example.org"`) {
		t.Errorf("registering a guest with an invalid email address: status %d, body %s; want 400, the alert \"Email is not valid.\" and the form with the entered address", w.Code, w.Body)
	}
}

// A Host can answer the US person question for the guest, or leave it for
// the guest to answer at check-in.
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
	// visited, and accepts dates from today to 90 days ahead.
	page := f.request("GET", "/admin/expected", here, nil)
	body := page.Body.String()
	if page.Code != http.StatusOK || !strings.Contains(body, `<option value="NYC"`) || strings.Contains(body, `<option value="STL"`) ||
		!strings.Contains(body, `name="host" required maxlength="360" list="people" autocomplete="off" value="The here"`) ||
		!strings.Contains(body, `min="`+f.day(0)+`" max="`+f.day(90)+`" value="`+f.day(0)+`"`) || !strings.Contains(body, "No expected guests.") {
		t.Fatalf("GET /admin/expected as a Host of NYC: status %d, body %s; want 200, only the NYC site, the Host as the person visited, dates from today to 90 days ahead, and \"No expected guests.\"", page.Code, body)
	}
	// A Host without a site is told that no site is assigned to them, not
	// that an Administrator has yet to add one.
	if page := f.request("GET", "/admin/expected", f.as("nowhere"), nil); page.Code != http.StatusOK || strings.Contains(page.Body.String(), "<form method=\"post\" action=\"/admin/expected\"") ||
		!strings.Contains(page.Body.String(), "No sites are assigned to your account.") || strings.Contains(page.Body.String(), "No sites configured.") {
		t.Errorf("GET /admin/expected as a Host without a site: status %d, body %s; want 200, no registration form, \"No sites are assigned to your account.\" and not \"No sites configured.\"", page.Code, page.Body)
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
	// Removing a guest who is already gone shows the error on the Expected
	// Guests page.
	if w := f.request("POST", "/admin/expected/"+ada.ID+"/remove", here, url.Values{}); w.Code != http.StatusNotFound ||
		!strings.Contains(w.Body.String(), `role="alert">Expected guest not found`) || !strings.Contains(w.Body.String(), "<h1>Expected Guests</h1>") {
		t.Errorf("removing a guest that was already removed: status %d; want 404 and the alert \"Expected guest not found\" on the Expected Guests page", w.Code)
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
	// A Host of another site gets 404, and so does an unknown or malformed
	// id.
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

	// The pages and the export show that staff closed the visit, never that
	// the guest checked out. The record offers no second check-out.
	page := f.request("GET", record, here, nil).Body.String()
	if !strings.Contains(page, "Closed by staff") || strings.Contains(page, `action="`+close+`"`) || strings.Contains(page, "Checked out") {
		t.Errorf("the Visit Record page after the staff check-out must show \"Closed by staff\", no check-out form and no \"Checked out\": %s", page)
	}
	// The list of events names the kiosk of the check-in, and no kiosk for
	// the event that staff added.
	for _, event := range []string{
		"<td>Checked in; agreed to the NDA</td><td>Dec 10, 2026, 12:00:00 PM EST</td><td>Kiosk 1</td>",
		"<td>Closed by staff (guest left without checking out)</td><td>Dec 10, 2026, 12:10:00 PM EST</td><td></td>",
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
	if w := f.request("POST", close, here, url.Values{}); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "The visit is already closed") {
		t.Errorf("checking out a visit that staff already closed: status %d, body %s; want 409 and \"The visit is already closed\"", w.Code, w.Body)
	}
	if err := f.store.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(1), f.now); !errors.Is(err, store.ErrUndo) {
		t.Errorf("undoing a staff check-out from the kiosk: error %v, want store.ErrUndo", err)
	}
	if report, err := f.store.Verify(ctx, nil); err != nil || !report.OK() || report.Events != 3 {
		t.Errorf("Verify after the staff check-out: report %+v, error %v; want an intact record of 3 events", report, err)
	}
}

// When the host entered on the form matches one of the site's people, the
// expected guest is linked to that person, and the entry stores their name.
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

	// The form offers the people of its site that its host field finds: for
	// a new form, the Host, who is one of them.
	page := f.request("GET", "/admin/expected", here, nil).Body.String()
	if !strings.Contains(page, `<datalist id="people"><option value="The here"></datalist>`) {
		t.Fatalf("the \"people\" datalist of a new form does not offer exactly the Host: %s", page)
	}
	// Find host offers the people that the host field finds, and shows the
	// form as it was sent, without a notice. Each entry shows the name and,
	// where needed, what tells two people of the same name apart. An empty
	// field finds everyone.
	find := func(host string) string {
		t.Helper()
		w := f.request("POST", "/admin/expected", here, url.Values{"site": {"NYC"}, "name": {"Zoe Partial"}, "host": {host}, "find": {"1"}})
		if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, `value="Zoe Partial"`) ||
			!strings.Contains(body, `class="problem" role="alert"></p>`) || !strings.Contains(body, `class="ok" role="status"></p>`) {
			t.Fatalf("Find host for %q: status %d, body %s; want 200, the form as it was sent, and no notice", host, w.Code, body)
		}
		_, list, _ := strings.Cut(w.Body.String(), `<datalist id="people">`)
		list, _, _ = strings.Cut(list, `</datalist>`)
		return list
	}
	all := `<option value="Alan Turing (alan2@example.com)"><option value="Alan Turing (alan@example.com)">` +
		`<option value="Grace Hopper (grace@example.com)"><option value="The here">`
	for host, want := range map[string]string{
		"":                  all,
		"ALAN":              `<option value="Alan Turing (alan2@example.com)"><option value="Alan Turing (alan@example.com)">`,
		"grace@example.com": `<option value="Grace Hopper (grace@example.com)">`,
		"Other Site":        "",
	} {
		if got := find(host); got != want {
			t.Errorf("the people that Find host offers for %q: %s, want %s", host, got, want)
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
	if !strings.Contains(body, "<td>Alan Turing<small>alan@example.com</small></td>") {
		t.Errorf("the Expected Guests list does not show the linked person's name and address: %s", body)
	}
	// A name that only one person has.
	e, code, _ = enter("Bea Arthur", "  Grace   Hopper ")
	grace.Key = ""
	if code != http.StatusOK || e == nil || e.Host != "Grace Hopper" || e.Person != grace {
		t.Errorf("entering a host by a name that only one person has: status %d, expected guest %+v; want 200 and the guest linked to Grace Hopper", code, e)
	}
	// A name that two people share is rejected until one of them is
	// selected, and the form is returned as it was sent.
	e, code, body = enter("Cy Young", "Alan Turing")
	if code != http.StatusBadRequest || e != nil || !strings.Contains(body, `role="alert">More than one person at NYC has that name. Select the host from the list.`) ||
		!strings.Contains(body, `list="people" autocomplete="off" value="Alan Turing"`) {
		t.Errorf("entering a host by a name that two people share: status %d, expected guest %+v, body %s; want 400, no guest stored, the alert, and the form as it was sent", code, e, body)
	}
	// Any other text is stored as a plain name, as a guest might type one
	// at the tablet: a name that matches no one, or a person of another
	// site.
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
	// Text that matches no one and exceeds the name length limit is
	// rejected.
	e, code, body = enter("Gil Scott", strings.Repeat("x", 120))
	if code != http.StatusBadRequest || e != nil || !strings.Contains(body, "Host must be at most 100 characters.") {
		t.Errorf("entering a host of 120 characters that matches no one: status %d, expected guest %+v; want 400 and no guest stored", code, e)
	}

	// A person of another site, entered as the list shows them after a Find
	// at that site, is rejected, as is any other text written that way:
	// stored as a plain name, that text would show an email address on the
	// tablet. The name alone is accepted as a plain name.
	if err := f.store.SetSitePeople(ctx, "STL", []store.Person{{Key: "eve@example.com", Name: "Eve Elsewhere", Mail: "eve@example.com"}}); err != nil {
		t.Fatal(err)
	}
	f.local("both", store.RoleHost, "NYC", "STL")
	both := f.as("both")
	form := url.Values{"site": {"NYC"}, "day": {f.day(0)}, "name": {"Hal Roach"}, "host": {"eve elsewhere (EVE@example.com)"}, "purpose": {"A demonstration"}}
	for _, host := range []string{"eve elsewhere (EVE@example.com)", "Nobody Listed (nobody@example.net)"} {
		form.Set("host", host)
		if w := f.request("POST", "/admin/expected", both, form); w.Code != http.StatusBadRequest ||
			!strings.Contains(w.Body.String(), `role="alert">The selected host is not listed at NYC. Select a host at NYC, or enter the name only.`) {
			t.Errorf("entering %q, written as the list shows a person, at a site that has nobody of that name: status %d, body %s; want 400 and the alert", host, w.Code, w.Body.String())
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
	// A person listed at both sites is a person of the selected site, and is
	// accepted as the list shows them.
	if err := f.store.SetSitePeople(ctx, "STL", []store.Person{{Key: "ldap:guid-grace", Name: "Grace Hopper", Mail: "grace@example.com"}}); err != nil {
		t.Fatal(err)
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

// The form lists at most 20 of the people that its host field finds, and
// says when it finds more. It lists nobody of a site that is not the
// user's. A rejected form lists the people that its host field finds, so
// that a name two people share offers both.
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
	if err := f.store.SetSitePeople(ctx, "NYC", many); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetSitePeople(ctx, "STL", many); err != nil {
		t.Fatal(err)
	}
	const more = "Showing the first 20 matching people."
	for _, c := range []struct {
		site, host string
		listed     int
		more       bool
	}{
		{"NYC", "person", 20, true},
		{"NYC", "Person 2", 5, false},
		{"STL", "person", 0, false},
	} {
		w := f.request("POST", "/admin/expected", here, url.Values{"site": {c.site}, "host": {c.host}, "find": {"1"}})
		body := w.Body.String()
		if n := strings.Count(body, `<option value="Person `); w.Code != http.StatusOK || n != c.listed || strings.Contains(body, more) != c.more {
			t.Errorf("Find host for %q at %s: status %d, %d people listed, the note %v; want 200, %d, and the note %v", c.host, c.site, w.Code, n, strings.Contains(body, more), c.listed, c.more)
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
