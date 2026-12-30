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
	"github.com/agentoranger/belvedere/internal/web"
)

// Teams is one setting beside the email method. The test notification goes
// to the signed-in user, and the response names any missing setup step.
func TestNotificationsPageTeamsSettingAndTest(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	me := oidctest.Person("admin@example.com", "")
	post := func(path string, as map[string]string, form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", path, as, form)
		return w.Code, w.Body.String()
	}
	const test = "/admin/notifications/teams"

	// Teams rejected the user, whom the page counts only while Teams is on.
	f.missed[store.ByTeams] = []string{me.ID}
	page := f.request("GET", "/admin/notifications", session, nil).Body.String()
	for _, want := range []string{"<legend>Teams</legend>", `<input type="checkbox" name="teams"> Enable Teams notifications`, "<legend>Test Teams Notification</legend>", `<p class="note full">Teams notifications are disabled or not configured.</p>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Notifications page does not contain %q", want)
		}
	}
	const warning = "No Teams notifications are sent."
	if strings.Contains(page, test) || strings.Contains(page, "Rejected by Teams") || strings.Contains(page, warning) {
		t.Errorf("while Teams notifications are disabled, the Notifications page offers the test notification or shows a Teams warning: %s", page)
	}
	if code, body := post(test, session, nil); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Failed to send the test notification: Teams notifications are disabled or not configured. Enable them and save.`) {
		t.Errorf("sending a test notification while Teams is disabled: status %d, body %s; want 400 and the alert that Teams notifications are disabled or not configured", code, body)
	}

	// Teams on, email off: saved on its own, and the notifier is woken.
	code, body := post("/admin/notifications", session, url.Values{"teams": {"on"}})
	if code != http.StatusOK || !f.mail.Settings().Teams || f.mail.On() || f.told != 1 || !strings.Contains(body, `name="teams" checked> Enable Teams notifications`) ||
		!strings.Contains(body, `action="`+test+`"`) || strings.Contains(body, warning) || !strings.Contains(f.logs.String(), `"teams":true`) {
		t.Fatalf("enabling Teams with email disabled: status %d, notifier woken %d times, settings %+v, body %s; want 200, one wake-up, Teams on, email off, the check box checked, the test form, no Teams warning, and \"teams\":true in the log", code, f.told, f.mail.Settings(), body)
	}

	// App not installed: the response says so; the log keeps Microsoft's
	// status code, not its error text.
	code, body = post(test, session, nil)
	if code != http.StatusBadRequest || len(f.reached) != 0 || !strings.Contains(body, `role="alert">Failed to send the test notification: the Teams app is not installed for this account.`) {
		t.Errorf("sending a test notification without the Teams app installed: status %d, body %s; want 400 and the alert that the Teams app is not installed for this account", code, body)
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"notifications":"test notification"`) || !strings.Contains(logs, `"teams_error":"Microsoft returned 403 Forbidden"`) ||
		strings.Contains(logs, "not authorized") || strings.Contains(logs, me.ID) {
		t.Errorf("the log of a rejected test notification must contain \"notifications\":\"test notification\" and \"teams_error\":\"Microsoft returned 403 Forbidden\", and neither Microsoft's error text nor the user's object ID: %s", logs)
	}
	// With the app installed, the notification arrives and clears the
	// delivery alert, which was raised before a restart and says so.
	f.provider.Installed = map[string]bool{me.UPN: true}
	f.alerts.Set(web.TeamsFailed, true)
	const restarted = "Teams notification delivery failed or was not confirmed before the service restarted. Teams notifications may not arrive. Send a test notification on the Notifications page for details."
	if words := f.admin.AlertSays(web.TeamsFailed); words != restarted {
		t.Errorf("the text of the Teams delivery alert after a restart is %q, want %q", words, restarted)
	}
	code, body = post(test, session, nil)
	if !slices.Equal(f.reached, []string{store.ByTeams + ": " + me.ID}) || strings.Contains(body, "Rejected by Teams") {
		t.Errorf("after Teams accepted a test notification: accepted for %q, page %s; want it noted for the user's object ID, and the page without the user among the rejected", f.reached, body)
	}
	told := f.provider.Activities()
	if code != http.StatusOK || !strings.Contains(body, `role="status">Successfully sent a test notification. Check Activity in Teams.`) || len(told) != 1 {
		t.Fatalf("sending a test notification with the Teams app installed: status %d, activities %+v, body %s; want 200, the status \"Successfully sent a test notification. Check Activity in Teams.\" and one activity", code, told, body)
	}
	if slices.Contains(f.alerts.List(), web.TeamsFailed) {
		t.Errorf("alerts after Teams accepted a test notification: %v, want web.TeamsFailed cleared", f.alerts.List())
	}
	organization := f.settings.Get().Headline()
	if got := told[0]; got.Person != me.UPN || got.Kind != m365.TeamsTest || len(got.Values) != 1 || got.Values["organization"] != organization || got.Topic != organization ||
		got.Preview != "This is a test notification from Belvedere. Guest notifications appear here." {
		t.Errorf("the test notification that Teams received: %+v; want the signed-in user as the recipient, the kind TeamsTest, the organization as the topic and as the only value, and the test preview text", got)
	}
	// Teams takes a notification and does not confirm it. It may arrive, so the
	// page does not say that the send failed, nor the banner that none is sent.
	f.alerts.Set(web.TeamsFailed, true)
	f.provider.Late = true
	const doubtful = "Microsoft does not confirm Teams notifications. They may not arrive. Send a test notification on the Notifications page for details."
	if code, body := post(test, session, nil); code != http.StatusGatewayTimeout || len(f.reached) != 1 || !f.alerts.Raised(web.TeamsFailed) || !strings.Contains(body, doubtful) ||
		!strings.Contains(body, `role="alert">The test notification was sent, but Microsoft did not confirm it. Check Activity in Teams.`) {
		t.Errorf("sending a test notification that Microsoft does not confirm: status %d, body %s; want 504, that Microsoft did not confirm it, and the alert's text %q", code, body, doubtful)
	}
	f.provider.Late = false
	// Teams is busy, and then does not find the account.
	f.provider.Busy = true
	if code, body := post(test, session, nil); code != http.StatusBadGateway || !strings.Contains(body, `role="alert">Failed to send the test notification: Microsoft is limiting requests. Try again in a few minutes.`) ||
		!strings.Contains(body, "Teams notification delivery failed. No Teams notifications are sent until delivery succeeds.") {
		t.Errorf("sending a test notification while Teams is busy: status %d, body %s; want 502, the alert that Microsoft is limiting requests, and the text of the delivery alert for a failure", code, body)
	}
	f.provider.Busy = false
	// The email that it was cleared does not tell of another fault than the
	// one that it was raised.
	f.alerts.Set(web.TeamsFailed, false)
	if words := f.admin.AlertSays(web.TeamsFailed); words != "Teams notification delivery failed or was not confirmed." {
		t.Errorf("the text of the Teams delivery alert once it is cleared: %q, want one that holds for both of its reasons", words)
	}
	f.provider.Groups[adminGroup] = nil
	if code, body := post(test, session, nil); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Failed to send the test notification: this account was not found in Teams.`) {
		t.Errorf("sending a test notification to an account that Teams does not find: status %d, body %s; want 400 and the alert \"Failed to send the test notification: this account was not found in Teams.\"", code, body)
	}
	if len(f.provider.Activities()) != 2 {
		t.Errorf("a rejected test notification reached Teams: activities %+v, want the accepted one and the one that was not confirmed", f.provider.Activities())
	}
	// A local account has no identity in Teams.
	f.local("boss", store.RoleAdministrator)
	if code, body := post(test, f.as("boss"), nil); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Failed to send the test notification: this account has no Entra ID identity or user principal name. Sign in with an account that has one.`) {
		t.Errorf("sending a test notification as a local account: status %d, body %s; want 400 and the alert that the account has no Entra ID identity or user principal name", code, body)
	}

	// A rejected registration is not an answer of Microsoft Graph's. Another
	// client ID ends the use of the token that was issued before.
	registered := f.m365.Settings()
	other := registered
	other.ClientID = "00000000-0000-4000-8000-000000000001"
	if err := f.m365.Save(other); err != nil {
		t.Fatal(err)
	}
	if code, body := post(test, session, nil); code != http.StatusBadGateway || !strings.Contains(body, `role="alert">Failed to send the test notification: Microsoft rejected the app registration. See the Microsoft 365 page.`) {
		t.Errorf("sending a test notification with a rejected registration: status %d, body %s; want 502 and the alert that Microsoft rejected the app registration", code, body)
	}
	if err := f.m365.Save(registered); err != nil {
		t.Fatal(err)
	}

	// The page counts users whose notification Teams rejected.
	for missed, want := range map[int]string{1: "Rejected by Teams in the last seven days: 1 user.", 3: "Rejected by Teams in the last seven days: 3 users."} {
		f.missed[store.ByTeams] = make([]string, missed)
		if page := f.request("GET", "/admin/notifications", session, nil).Body.String(); !strings.Contains(page, want) {
			t.Errorf("with %d users rejected by Teams, the Notifications page does not contain %q", missed, want)
		}
	}

	// Without the box, Teams is off and the count is gone.
	if code, body := post("/admin/notifications", session, url.Values{}); code != http.StatusOK || f.mail.Settings().Teams || strings.Contains(body, "Rejected by Teams") || strings.Contains(body, test) || strings.Contains(body, `name="teams" checked`) {
		t.Errorf("disabling Teams: status %d, body %s; want 200, Teams off, the box not ticked, no rejection count and no test form", code, body)
	}

	// Without the cloud's Teams endpoint nothing is sent, and the page links
	// to where it is fixed.
	now := f.m365.Settings()
	now.Teams = ""
	if err := f.m365.Save(now); err != nil {
		t.Fatal(err)
	}
	code, body = post("/admin/notifications", session, url.Values{"teams": {"on"}})
	if code != http.StatusOK || !f.mail.Settings().Teams || strings.Contains(body, test) ||
		!strings.Contains(body, `No Teams notifications are sent. Enter the Teams endpoint on the <a href="/admin/m365">Microsoft 365</a> page.`) {
		t.Errorf("enabling Teams without a Teams endpoint for the cloud: status %d, body %s; want 200, the setting saved, no test form, and the note that links to the Microsoft 365 page", code, body)
	}
}

// Without a registration the Teams setting saves, but nothing is sent.
func TestTeamsRequiresAppRegistration(t *testing.T) {
	t.Parallel()
	f := install(t, false)
	f.local("boss", store.RoleAdministrator)
	w := f.request("POST", "/admin/notifications", f.as("boss"), url.Values{"teams": {"on"}})
	if body := w.Body.String(); w.Code != http.StatusOK || !f.mail.Settings().Teams || strings.Contains(body, "/admin/notifications/teams") ||
		!strings.Contains(body, `No Teams notifications are sent. Configure the app registration on the <a href="/admin/m365">Microsoft 365</a> page.`) {
		t.Errorf("enabling Teams without an app registration: status %d, body %s; want 200, the setting saved, no test form, and the note to configure the app registration", w.Code, body)
	}
}

// The Expected Guests page names the channels that notify the person
// visited; each tracks an entry's pending notifications separately.
func TestExpectedGuestConfirmationNamesNotificationChannels(t *testing.T) {
	t.Parallel()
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
			t.Fatalf("registering %s with the host %s: status %d, body %s; want 200", guest, visiting, w.Code, body)
		}
		if _, after, ok := strings.Cut(body, `role="status">`); ok {
			said = after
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
		// Entries with the same timestamp have no defined order.
		slices.Sort(names)
		return strings.Join(names, ", ")
	}
	save := func(form url.Values) {
		t.Helper()
		if w := f.request("POST", "/admin/notifications", session, form); w.Code != http.StatusOK {
			t.Fatalf("saving the Notifications page: status %d, body %s; want 200", w.Code, w.Body)
		}
	}

	// Teams only: people with a Teams identity, no email.
	save(url.Values{"teams": {"on"}})
	woken, saves := f.owed, f.told
	for _, c := range []struct{ guest, visiting, said string }{
		{"Ann One", "Alan Turing", "Successfully registered the guest. Alan Turing is notified in Teams now, and again when the guest checks in."},
		{"Bob Two", "Grace Hopper", "Successfully registered the guest. Grace Hopper is notified in Teams now, and again when the guest checks in."},
		{"Cat Three", "Mail Only", "Successfully registered the guest. Mail Only is not notified."},
		{"Dan Four", "Admin Self", "Successfully registered the guest. You are notified in Teams when the guest checks in."},
		{"Eve Five", "Somebody Else", "Successfully registered the guest. Somebody Else is not notified."},
	} {
		if said := enter(c.guest, c.visiting); said != c.said {
			t.Errorf("registering %s with the host %s, with only Teams enabled: the status message is %q", c.guest, c.visiting, said)
		}
	}
	if teams, mail := owed(store.ByTeams), owed(store.ByMail); teams != "Ann One, Bob Two" || mail != "" || f.owed != woken+2 || f.told != saves {
		t.Errorf("with only Teams enabled: pending Teams notifications for %q, pending email notifications for %q, deliveries started for a guest %d, wake-ups of the Notifications page %d; want \"Ann One, Bob Two\", none, 2 and 0", teams, mail, f.owed-woken, f.told-saves)
	}

	// Both channels: each channel notifies the people it can reach.
	save(url.Values{"way": {"graph"}, "from": {"visitors@example.com"}, "teams": {"on"}})
	for _, c := range []struct{ guest, visiting, said string }{
		{"Fay Six", "Alan Turing", "Successfully registered the guest. Alan Turing is notified by email and in Teams now, and again when the guest checks in."},
		{"Gus Seven", "Grace Hopper", "Successfully registered the guest. Grace Hopper is notified in Teams now, and again when the guest checks in."},
		{"Hal Eight", "Mail Only", "Successfully registered the guest. Mail Only is notified by email now, and again when the guest checks in."},
	} {
		if said := enter(c.guest, c.visiting); said != c.said {
			t.Errorf("registering %s with the host %s, with email and Teams enabled: the status message is %q", c.guest, c.visiting, said)
		}
	}
	if teams, mail := owed(store.ByTeams), owed(store.ByMail); teams != "Ann One, Bob Two, Fay Six, Gus Seven" || mail != "Fay Six, Hal Eight" {
		t.Errorf("with email and Teams enabled: pending Teams notifications for %q, pending email notifications for %q; want \"Ann One, Bob Two, Fay Six, Gus Seven\" and \"Fay Six, Hal Eight\"", teams, mail)
	}

	// A person whom a channel rejected in the last week is not promised a
	// message through it.
	for _, c := range []struct{ way, guest, visiting, said string }{
		{store.ByTeams, "Kay Eleven", "Alan Turing", "Successfully registered the guest. Alan Turing is notified by email now, and again when the guest checks in."},
		{store.ByTeams, "Leo Twelve", "Grace Hopper", "Successfully registered the guest. Notification delivery is failing, so Grace Hopper may not be notified."},
		{store.ByMail, "Mia Thirteen", "Alan Turing", "Successfully registered the guest. Alan Turing is notified in Teams now, and again when the guest checks in."},
		{store.ByMail, "Ned Fourteen", "Mail Only", "Successfully registered the guest. Notification delivery is failing, so Mail Only may not be notified."},
	} {
		f.rejected[c.way] = c.visiting
		if said := enter(c.guest, c.visiting); said != c.said {
			t.Errorf("registering %s with the host %s, whom the channel %s rejected: the status message is %q", c.guest, c.visiting, c.way, said)
		}
		delete(f.rejected, c.way)
	}

	// While one channel fails, the other is still promised.
	f.alerts.Set(web.TeamsFailed, true)
	for _, c := range []struct{ guest, visiting, said string }{
		{"Ivy Nine", "Alan Turing", "Successfully registered the guest. Alan Turing is notified by email now, and again when the guest checks in."},
		{"Jon Ten", "Grace Hopper", "Successfully registered the guest. Notification delivery is failing, so Grace Hopper may not be notified."},
	} {
		if said := enter(c.guest, c.visiting); said != c.said {
			t.Errorf("registering %s with the host %s, while Teams delivery fails: the status message is %q", c.guest, c.visiting, said)
		}
	}
}

// Teams identifies a person by Entra ID object ID; an AD-only person by the
// UPN the directory returned, whatever their sign-in name.
func TestInTeamsIdentity(t *testing.T) {
	t.Parallel()
	directory := store.Identity{Source: store.SourceLDAP, Subject: "guid-pat", SignIn: "pat", UPN: "pat@example.com"}
	for want, identities := range map[string][]store.Identity{
		"object-pat":      {directory, {Source: store.SourceOIDC, Subject: "object-pat", SignIn: "pat@example.com", UPN: "pat@example.com"}},
		"pat@example.com": {directory},
		"":                {{Source: store.SourceLDAP, Subject: "guid-pat", SignIn: "pat"}},
	} {
		if got := inTeams(store.User{Identities: identities}); got != want {
			t.Errorf("inTeams for the identities %+v returned %q, want %q", identities, got, want)
		}
	}
}
