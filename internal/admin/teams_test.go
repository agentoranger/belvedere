package admin

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/store"
)

// Whether people are told in Teams is one choice on the Notifications page,
// beside how email leaves. The test notification goes to whoever asks, and
// its answer says which of the steps in Teams is still owed.
func TestPeopleAreToldInTeamsAsTheNotificationsPageSays(t *testing.T) {
	f := setup(t)
	session := f.signIn()
	me := oidctest.Person("admin@example.com", "")
	post := func(path string, as map[string]string, form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", path, as, form)
		return w.Code, w.Body.String()
	}
	const test = "/admin/notifications/teams"

	page := f.request("GET", "/admin/notifications", session, nil).Body.String()
	for _, want := range []string{"<h2>Teams</h2>", `<input type="checkbox" name="teams"> Enable Teams notifications`, "<h2>Test Teams Notification</h2>", `<p class="note">Teams notifications are disabled or not configured.</p>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, test) || strings.Contains(page, "Teams rejected") || strings.Contains(page, "app registration is not configured") {
		t.Errorf("while nobody is told in Teams the page offers the test, or warns: %s", page)
	}
	if code, body := post(test, session, nil); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Teams notifications are disabled or not configured. Enable them and save.`) {
		t.Errorf("a test while Teams is off: %d %s", code, body)
	}

	// Turned on, with email off: the choice is kept by itself, and whoever
	// tells people is woken.
	code, body := post("/admin/notifications", session, url.Values{"teams": {"on"}})
	if code != http.StatusOK || !f.mail.Settings().Teams || f.mail.On() || f.told != 1 || !strings.Contains(body, `name="teams" checked> Enable Teams notifications`) ||
		!strings.Contains(body, `action="`+test+`"`) || strings.Contains(body, "app registration is not configured") || !strings.Contains(f.logs.String(), `"teams":true`) {
		t.Fatalf("turning Teams on: %d, woken %d times, %+v: %s", code, f.told, f.mail.Settings(), body)
	}

	// The app is not installed for whoever asks: the answer says so, and the
	// log has Microsoft's number and not its words.
	code, body = post(test, session, nil)
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Teams rejected the notification. The Teams app is not installed for this account.`) {
		t.Errorf("a test without the app: %d %s", code, body)
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"notifications":"test notification"`) || !strings.Contains(logs, `"teams_error":"Microsoft returned 403 Forbidden"`) ||
		strings.Contains(logs, "not authorized") || strings.Contains(logs, me.ID) {
		t.Errorf("the log of a refused test: %s", logs)
	}
	// Installed, the notification arrives in the Teams of the account that
	// is signed in.
	f.provider.Installed = map[string]bool{me.UPN: true}
	code, body = post(test, session, nil)
	told := f.provider.Activities()
	if code != http.StatusOK || !strings.Contains(body, `role="status">Test notification sent. Check Activity in Teams.`) || len(told) != 1 {
		t.Fatalf("a test with the app: %d, %+v: %s", code, told, body)
	}
	organization := f.settings.Get().Headline()
	if got := told[0]; got.Person != me.UPN || got.Kind != m365.TeamsTest || len(got.Values) != 1 || got.Values["organization"] != organization || got.Topic != organization ||
		got.Preview != "This is a test notification from Belvedere. Guest notifications appear here." {
		t.Errorf("the test notification: %+v", got)
	}
	// Teams is busy, and then does not know the account.
	f.provider.Busy = true
	if code, body := post(test, session, nil); code != http.StatusBadGateway || !strings.Contains(body, `role="alert">Microsoft did not respond. The test notification was not sent.`) {
		t.Errorf("a test while Teams is busy: %d %s", code, body)
	}
	f.provider.Busy = false
	f.provider.Groups[adminGroup] = nil
	if code, body := post(test, session, nil); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Teams rejected the notification. This account was not found in Teams.`) {
		t.Errorf("a test for an account Teams does not know: %d %s", code, body)
	}
	if len(f.provider.Activities()) != 1 {
		t.Errorf("a refused test arrived: %+v", f.provider.Activities())
	}
	// A local account is nobody in Teams.
	f.local("boss", store.RoleAdministrator)
	if code, body := post(test, f.as("boss"), nil); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">This account has no Entra ID or Active Directory identity`) {
		t.Errorf("a test for a local account: %d %s", code, body)
	}

	// For how many people Teams refused a notification is on the page.
	for missed, want := range map[int]string{1: "Rejected by Teams in the last seven days: 1 user.", 3: "Rejected by Teams in the last seven days: 3 users."} {
		f.missed = missed
		if page := f.request("GET", "/admin/notifications", session, nil).Body.String(); !strings.Contains(page, want) {
			t.Errorf("with %d missed the page lacks %q", missed, want)
		}
	}

	// A save without the choice turns Teams off, and the count goes with it.
	if code, body := post("/admin/notifications", session, url.Values{}); code != http.StatusOK || f.mail.Settings().Teams || strings.Contains(body, "Teams rejected") || strings.Contains(body, test) {
		t.Errorf("turning Teams off: %d %s", code, body)
	}

	// A cloud whose Teams address is not entered tells nobody, and the page
	// says where that is put right.
	now := f.m365.Settings()
	now.Teams = ""
	if err := f.m365.Save(now); err != nil {
		t.Fatal(err)
	}
	code, body = post("/admin/notifications", session, url.Values{"teams": {"on"}})
	if code != http.StatusOK || !f.mail.Settings().Teams || strings.Contains(body, test) ||
		!strings.Contains(body, `No Teams notifications are sent. Enter the Teams endpoint on the <a href="/admin/m365">Microsoft 365</a> page.`) {
		t.Errorf("Teams chosen in a cloud without its address: %d %s", code, body)
	}
}

// Without a registration the choice is kept and nobody is told.
func TestTeamsNeedsTheRegistration(t *testing.T) {
	f := install(t, false)
	f.local("boss", store.RoleAdministrator)
	w := f.request("POST", "/admin/notifications", f.as("boss"), url.Values{"teams": {"on"}})
	if body := w.Body.String(); w.Code != http.StatusOK || !f.mail.Settings().Teams || strings.Contains(body, "/admin/notifications/teams") ||
		!strings.Contains(body, `No Teams notifications are sent. Configure the app registration on the <a href="/admin/m365">Microsoft 365</a> page.`) {
		t.Errorf("Teams chosen without a registration: %d %s", w.Code, body)
	}
}

// The Expected guests page says by which ways the person visited is told,
// and an entry owes each way by itself.
func TestAnEntrySaysByWhichWaysThePersonIsTold(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	session := f.signIn()
	me := oidctest.Person("admin@example.com", "")
	people := []store.Person{
		{Key: "alan@example.com", Name: "Alan Turing", Mail: "alan.turing@example.com", UPN: "alan@example.com"},
		{Key: "name:Mail Only", Name: "Mail Only", Mail: "only@example.com"},
		{Key: "grace@example.com", Name: "Grace Hopper", Entra: "0f0f0f0f-0000-4000-8000-0000000000aa"},
		{Key: me.UPN, Name: "Admin Self", UPN: me.UPN, Entra: me.ID},
	}
	if err := f.store.SetSitePeople(ctx, "NYC", people); err != nil {
		t.Fatal(err)
	}
	enter := func(guest, visiting string) string {
		t.Helper()
		form := url.Values{"site": {"NYC"}, "day": {f.day(0)}, "name": {guest}, "host": {visiting}, "purpose": {"A demonstration"}}
		w := f.request("POST", "/admin/expected", session, form)
		body, said := w.Body.String(), ""
		if w.Code != http.StatusOK {
			t.Fatalf("%s visiting %s: %d %s", guest, visiting, w.Code, body)
		}
		if at := strings.Index(body, `role="status">`); at >= 0 {
			said = body[at+len(`role="status">`):]
			said = said[:strings.Index(said, "</p>")]
		}
		return said
	}
	owed := func(way string) string {
		t.Helper()
		list, err := f.store.Untold(ctx, way, f.now.Add(-1))
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, e := range list {
			names = append(names, e.Name)
		}
		// Entries of one moment come in no order of their own.
		slices.Sort(names)
		return strings.Join(names, ", ")
	}
	save := func(form url.Values) {
		t.Helper()
		if w := f.request("POST", "/admin/notifications", session, form); w.Code != http.StatusOK {
			t.Fatalf("the Notifications page: %d %s", w.Code, w.Body)
		}
	}

	// In Teams alone: whom Teams can name is told there, and nobody by email.
	save(url.Values{"teams": {"on"}})
	woken := f.told
	for _, c := range []struct{ guest, visiting, said string }{
		{"Ann One", "Alan Turing", "Guest registered. Alan Turing is notified in Teams now, and again when the guest checks in."},
		{"Bob Two", "Grace Hopper", "Guest registered. Grace Hopper is notified in Teams now, and again when the guest checks in."},
		{"Cat Three", "Mail Only", "Guest registered."},
		{"Dan Four", "Admin Self", "Guest registered. You are notified in Teams when the guest checks in."},
		{"Eve Five", "Somebody Else", "Guest registered."},
	} {
		if said := enter(c.guest, c.visiting); said != c.said {
			t.Errorf("%s visiting %s, in Teams alone: %q", c.guest, c.visiting, said)
		}
	}
	if teams, mail := owed(store.ByTeams), owed(store.ByMail); teams != "Ann One, Bob Two" || mail != "" || f.told != woken+2 {
		t.Errorf("in Teams alone the entries owe Teams %q and email %q, woken %d times", teams, mail, f.told-woken)
	}

	// Both ways: each reaches whom it can.
	save(url.Values{"way": {"graph"}, "from": {"visitors@example.com"}, "teams": {"on"}})
	for _, c := range []struct{ guest, visiting, said string }{
		{"Fay Six", "Alan Turing", "Guest registered. Alan Turing is notified by email and in Teams now, and again when the guest checks in."},
		{"Gus Seven", "Grace Hopper", "Guest registered. Grace Hopper is notified in Teams now, and again when the guest checks in."},
		{"Hal Eight", "Mail Only", "Guest registered. Mail Only is notified by email now, and again when the guest checks in."},
	} {
		if said := enter(c.guest, c.visiting); said != c.said {
			t.Errorf("%s visiting %s, both ways: %q", c.guest, c.visiting, said)
		}
	}
	if teams, mail := owed(store.ByTeams), owed(store.ByMail); teams != "Ann One, Bob Two, Fay Six, Gus Seven" || mail != "Fay Six, Hal Eight" {
		t.Errorf("with both ways the entries owe Teams %q and email %q", teams, mail)
	}
}

// A person is found in Teams by what Entra ID calls them, and one that only
// Active Directory knows by the user principal name it said, whatever the
// name they sign in with.
func TestWhoAPersonIsInTeams(t *testing.T) {
	directory := store.Identity{Source: store.SourceLDAP, Subject: "guid-pat", SignIn: "pat", UPN: "pat@example.com"}
	for want, identities := range map[string][]store.Identity{
		"object-pat":       {directory, {Source: store.SourceOIDC, Subject: "object-pat", SignIn: "pat@example.com", UPN: "pat@example.com"}},
		"pat@example.com":  {directory},
		"pat@corp.example": {{Source: store.SourceLDAP, Subject: "guid-pat", SignIn: "pat@corp.example"}},
		"":                 {{Source: store.SourceLDAP, Subject: "guid-pat", SignIn: "pat"}},
	} {
		if got := inTeams(store.User{Identities: identities}); got != want {
			t.Errorf("%+v is %q in Teams, not %q", identities, got, want)
		}
	}
}
