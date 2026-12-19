package notify

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// inTeams sets whether people are notified in Teams, leaving the other
// email settings unchanged.
func (f *fixture) inTeams(on bool) {
	f.t.Helper()
	settings := f.mail.Settings()
	settings.Teams = on
	if err := f.mail.Save(settings, ""); err != nil {
		f.t.Fatal(err)
	}
}

// notified returns the notifications the tenant's Teams accepted since the
// last call.
func (f *fixture) notified(seen *int) []oidctest.Activity {
	all := f.tenant.Activities()
	list := all[*seen:]
	*seen = len(all)
	return list
}

// kept returns the values stored in the settings, by key.
func (f *fixture) kept() map[string]string {
	f.t.Helper()
	all, err := f.store.Settings(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	return all
}

// A person is notified by email and in Teams of a scheduled guest and of
// the arrival. Teams reaches only the users the app is installed for. A
// user that Teams rejects is counted, raises no alert and blocks nobody,
// and the front desk is notified by email only.
func TestHostNotifiedInTeamsAndByEmail(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	ada, bob := oidctest.Person("ada@example.com", "Ada Lovelace"), oidctest.Person("bob@example.com", "Bob Typed")
	f.tenant.Groups = map[string][]oidctest.Member{"0f0f0f0f-0000-4000-8000-000000000001": {ada, bob}}
	f.tenant.Installed = map[string]bool{ada.UPN: true}
	// Ada is identified by her object ID. Bob, listed only by Active
	// Directory, is identified by the UPN both directories share.
	people := []store.Person{
		{Key: ada.UPN, Name: ada.Name, Mail: ada.Mail, UPN: ada.UPN, Entra: ada.ID},
		{Key: bob.UPN, Name: bob.Name, Mail: bob.Mail, UPN: bob.UPN},
	}
	if err := f.store.SetSitePeople(ctx, "NYC", people); err != nil {
		t.Fatal(err)
	}
	if f.service.TeamsOn() {
		t.Fatal("TeamsOn reports true before Teams notifications were turned on")
	}
	f.inTeams(true)
	if !f.service.TeamsOn() {
		t.Fatal("TeamsOn reports false after Teams notifications were turned on")
	}
	mails, feeds := 0, 0
	f.deliver()

	entry := f.expect("Jane Doe", people[0])
	f.deliver()
	f.deliver()
	told := f.notified(&feeds)
	if len(told) != 1 || told[0].Person != ada.UPN || told[0].Kind != m365.GuestScheduled || told[0].Values["guest"] != "Jane Doe" ||
		told[0].Values["day"] != "Friday, December 11, 2026" || told[0].Topic != "Head Office" || told[0].Preview != "Hal Host registered Jane Doe from Acme Tooling as your guest at Head Office." {
		t.Fatalf("Teams notifications for a scheduled guest: %+v, want one GuestScheduled notification to the selected person", told)
	}
	if got := f.took(&mails); len(got) != 1 || got[0].to != ada.Mail || !strings.HasPrefix(got[0].subject, "Jane Doe is scheduled to visit you") {
		t.Errorf("emails for the scheduled guest: %+v, want one scheduled-guest email to the selected person", got)
	}
	for _, way := range []string{store.ByMail, store.ByTeams} {
		if owed, err := f.store.Untold(ctx, way, f.now.Add(-fresh)); err != nil || len(owed) != 0 {
			t.Errorf("expected guest entries still waiting for a notification by %s: %+v, error %v; want none", way, owed, err)
		}
	}

	f.now = f.now.Add(10 * time.Minute)
	f.arrive("NYC", "Jane Doe", ada.Name, entry.ID)
	f.deliver()
	f.deliver()
	told = f.notified(&feeds)
	if len(told) != 1 || told[0].Person != ada.UPN || told[0].Kind != m365.GuestArrived || len(told[0].Values) != 1 || told[0].Values["guest"] != "Jane Doe" ||
		told[0].Topic != "Head Office" || told[0].Preview != "Jane Doe from Acme Tooling checked in at Head Office at 10:10 AM." {
		t.Fatalf("Teams notifications for the arrival: %+v, want one GuestArrived notification to the selected person", told)
	}
	if got := f.took(&mails); len(got) != 1 || got[0].subject != "Jane Doe has arrived" {
		t.Errorf("emails for the arrival: %+v, want one with the subject \"Jane Doe has arrived\"", got)
	}

	// The app is not installed for Bob. Teams rejects him, which affects
	// only him: the email reaches him, no alert is raised, later
	// notifications proceed, and he is counted. The log has Microsoft's
	// status code and not its error description.
	f.arrive("NYC", "Walk In", "bob typed", "")
	f.arrive("NYC", "Nobody's Guest", "Charles Babbage", "")
	f.arrive("NYC", "Second Guest", ada.Name, "")
	f.deliver()
	if told = f.notified(&feeds); len(told) != 1 || told[0].Person != ada.UPN || told[0].Values["guest"] != "Second Guest" {
		t.Errorf("Teams notifications after Teams rejected one user: %+v, want one, to the other user for Second Guest", told)
	}
	got := f.took(&mails)
	if len(got) != 3 || got[0].to != bob.Mail || got[1].to != desk || got[1].subject != "Nobody's Guest has arrived for Charles Babbage" || got[2].to != ada.Mail {
		t.Errorf("emails for three arrivals: %+v, want one to the rejected user, one to the front desk and one to the other user", got)
	}
	if list := f.alerts.List(); len(list) != 0 || f.service.Missed(ctx) != 1 {
		t.Errorf("after Teams rejected one user: alerts %v, Missed %d; want no alert and Missed 1", list, f.service.Missed(ctx))
	}
	logs := f.logs.String()
	if !has(logs, `"msg":"a notification was rejected, and the next one is tried"`, `"by":"teams"`, `"teams_error":"Microsoft returned 403 Forbidden"`, `"by":"mail"`) ||
		strings.Contains(logs, bob.UPN) || strings.Contains(logs, "not authorized") {
		t.Errorf("the log of a Teams rejection lacks the rejection entry, or contains the user's UPN or Microsoft's error description: %s", logs)
	}
	// A second rejection still counts him once. Once the app is installed
	// for him, he is notified and no longer counted.
	f.arrive("NYC", "Third Guest", bob.Name, "")
	f.deliver()
	if missed, sent := f.service.Missed(ctx), f.notified(&feeds); missed != 1 || len(sent) != 0 {
		t.Errorf("after a second rejection of the same user: Missed %d, Teams notifications %+v; want Missed 1 and no Teams notification", missed, sent)
	}
	f.tenant.Installed[bob.UPN] = true
	f.arrive("NYC", "Fourth Guest", bob.Name, "")
	f.deliver()
	if told = f.notified(&feeds); len(told) != 1 || told[0].Person != bob.UPN || f.service.Missed(ctx) != 0 {
		t.Errorf("after the app was installed for the user: Teams notifications %+v, Missed %d; want one notification to that user and Missed 0", told, f.service.Missed(ctx))
	}
	if _, has := f.kept()[missedKey]; has {
		t.Errorf("no user is counted as rejected, but the list of rejected users is still stored: %v", f.kept())
	}
	// A rejection stops counting after a week.
	delete(f.tenant.Installed, bob.UPN)
	f.arrive("NYC", "Fifth Guest", bob.Name, "")
	f.deliver()
	if f.service.Missed(ctx) != 1 {
		t.Errorf("Missed after a rejection: %d, want 1", f.service.Missed(ctx))
	}
	f.now = f.now.Add(week + time.Minute)
	if f.service.Missed(ctx) != 0 {
		t.Errorf("Missed for a rejection more than a week old: %d, want 0", f.service.Missed(ctx))
	}
}

// A person Teams does not know is rejected like a person the app is not
// installed for: counted, with no alert, and nobody waits behind them. A
// rejection is counted for exactly a week, and for at most 200 people: of
// more, the person rejected longest ago is dropped.
func TestTeamsRejectionLimits(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	// The app is installed for Ada and not for Bob, and Cy is not in the
	// tenant.
	ada, bob := oidctest.Person("ada@example.com", "Ada Lovelace"), oidctest.Person("bob@example.com", "Bob Typed")
	f.tenant.Groups = map[string][]oidctest.Member{"0f0f0f0f-0000-4000-8000-000000000001": {ada, bob}}
	f.tenant.Installed = map[string]bool{ada.UPN: true}
	people := []store.Person{
		{Key: ada.UPN, Name: ada.Name, UPN: ada.UPN, Entra: ada.ID},
		{Key: bob.UPN, Name: bob.Name, UPN: bob.UPN},
		{Key: "cy@example.com", Name: "Cy Unknown", UPN: "cy@example.com"},
	}
	if err := f.store.SetSitePeople(ctx, "NYC", people); err != nil {
		t.Fatal(err)
	}
	if err := f.mail.Save(email.Settings{Teams: true}, ""); err != nil {
		t.Fatal(err)
	}
	feeds := 0
	f.deliver()

	f.arrive("NYC", "First Guest", "Cy Unknown", "")
	f.arrive("NYC", "Second Guest", ada.Name, "")
	f.deliver()
	told := f.notified(&feeds)
	if list := f.alerts.List(); len(list) != 0 || f.service.Missed(ctx) != 1 || len(told) != 1 || told[0].Values["guest"] != "Second Guest" {
		t.Errorf("after an arrival for a person Teams does not know: alerts %v, Missed %d, Teams notifications %+v; want no alert, Missed 1 and the notification for Second Guest", list, f.service.Missed(ctx), told)
	}
	if logs := f.logs.String(); !has(logs, `"msg":"a notification was rejected, and the next one is tried"`, `"teams_error":"Microsoft returned 404 NotFound"`) {
		t.Errorf("the log of a rejection for a person Teams does not know lacks the rejection entry with \"Microsoft returned 404 NotFound\": %s", logs)
	}

	// Exactly a week later the rejection still counts, also for a run that
	// stores another rejection at that moment. A second later it does not.
	f.now = f.now.Add(week)
	f.arrive("NYC", "Third Guest", bob.Name, "")
	f.deliver()
	if missed := f.service.Missed(ctx); missed != 2 {
		t.Errorf("Missed with one rejection exactly a week old and one new: %d, want 2", missed)
	}
	f.now = f.now.Add(time.Second)
	if missed := f.service.Missed(ctx); missed != 1 {
		t.Errorf("Missed with one rejection a week and a second old and one new: %d, want 1", missed)
	}

	// The stored list is written directly with 199 people. Having Teams
	// reject that many would only repeat the two rejections that follow.
	rejected := map[string]time.Time{"oldest@example.com": f.now.Add(-time.Hour)}
	for n := range 198 {
		rejected[fmt.Sprintf("person%d@example.com", n)] = f.now.Add(-time.Minute)
	}
	list, err := json.Marshal(rejected)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Keep(ctx, missedKey, string(list)); err != nil {
		t.Fatal(err)
	}
	f.arrive("NYC", "Fourth Guest", bob.Name, "")
	f.deliver()
	if missed := f.service.Missed(ctx); missed != 200 {
		t.Errorf("Missed after the 200th person was rejected: %d, want 200", missed)
	}
	f.arrive("NYC", "Fifth Guest", "Cy Unknown", "")
	f.deliver()
	if missed, kept := f.service.Missed(ctx), f.kept()[missedKey]; missed != 200 || strings.Contains(kept, "oldest@example.com") || !has(kept, bob.UPN, "cy@example.com", "person0@example.com") {
		t.Errorf("after the 201st person was rejected: Missed %d, stored list %s; want 200, without the person rejected longest ago and with the two rejected last", missed, kept)
	}
}

// Neither channel waits for the other. One run in which Teams does not
// answer is not an outage. When the next run fails too, the alert is
// raised and stays raised, the log records the failure once, the alerts
// address is notified, and the email is sent meanwhile. Teams
// notifications wait until Teams responds again.
func TestTeamsFailureDoesNotBlockEmail(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	ada := oidctest.Person("ada@example.com", "Ada Lovelace")
	f.tenant.Groups = map[string][]oidctest.Member{"0f0f0f0f-0000-4000-8000-000000000001": {ada}}
	f.tenant.Installed = map[string]bool{ada.UPN: true}
	if err := f.store.SetSitePeople(ctx, "NYC", []store.Person{{Key: ada.UPN, Name: ada.Name, Mail: ada.Mail, UPN: ada.UPN, Entra: ada.ID}}); err != nil {
		t.Fatal(err)
	}
	f.inTeams(true)
	mails, feeds := 0, 0
	f.deliver()

	// Teams is busy in one run. It did not say for how long, so the run
	// after the usual wait tries again, and Teams answers.
	f.tenant.Busy = true
	f.arrive("NYC", "Early Guest", ada.Name, "")
	f.deliver()
	if got, kept := f.took(&mails), f.kept(); len(got) != 1 || got[0].to != ada.Mail || len(f.alerts.List()) != 0 || f.failures() != 0 || kept[teamsKey+"_failed"] != "" || len(f.notified(&feeds)) != 0 {
		t.Errorf("after one run in which Teams was busy: emails %+v, alerts %v, failures logged %d, stored settings %v; want the arrival email to the host, no alert, no log line, nothing stored and no Teams notification", got, f.alerts.List(), f.failures(), kept)
	}
	f.tenant.Busy = false
	f.now = f.now.Add(pace.Unstated)
	f.deliver()
	if told := f.notified(&feeds); len(told) != 1 || told[0].Values["guest"] != "Early Guest" || len(f.alerts.List()) != 0 || f.failures() != 0 || len(f.took(&mails)) != 0 {
		t.Errorf("after the next run, in which Teams answered: Teams notifications %+v, alerts %v, failures logged %d; want the waiting notification, no alert, no log line and no email", told, f.alerts.List(), f.failures())
	}

	// Busy again: the failure before the run that worked does not count.
	f.tenant.Busy = true
	f.arrive("NYC", "First Guest", ada.Name, "")
	f.deliver()
	if got := f.took(&mails); len(got) != 1 || got[0].to != ada.Mail || len(f.alerts.List()) != 0 {
		t.Errorf("after a first failing run that follows a working one: emails %+v, alerts %v; want the arrival email to the host and no alert", got, f.alerts.List())
	}
	for range 2 {
		f.now = f.now.Add(pace.Unstated)
		f.deliver()
	}
	if got := f.took(&mails); len(got) != 1 || got[0].to != it || got[0].subject != "Belvedere: alert raised" || !has(got[0].text, "Raised: Words of teams_failed.") {
		t.Errorf("emails after Teams failed in three runs in a row: %+v, want one \"Belvedere: alert raised\" email to the alerts address", got)
	}
	if list := f.alerts.List(); len(list) != 1 || list[0] != web.TeamsFailed || len(f.notified(&feeds)) != 0 {
		t.Errorf("alerts while Teams is failing: %v, want only TeamsFailed, and no Teams notification", list)
	}
	head, err := f.store.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if kept := f.kept(); kept[placeKey] == kept[teamsKey] || kept[placeKey] == "" || kept[teamsKey] == "" || kept[teamsKey+"_failed"] == "" || kept[placeKey+"_failed"] != "" {
		t.Errorf("stored settings while Teams is failing: %v, chain head %d; want two different positions, both set, and a failure stored for Teams only", kept, head.Seq)
	}
	if logs := f.logs.String(); f.failures() != 1 || !has(logs, `"by":"teams"`, `"teams_error":"`, `Microsoft returned 429 TooManyRequests`) {
		t.Errorf("the log after Teams failed in three runs in a row: %s, want one entry for the failing Teams delivery, with Microsoft's status code", logs)
	}

	// A new process raises the alert again at its first delivery, without
	// a second log line or a second alert email.
	f.restart()
	f.deliver()
	if list := f.alerts.List(); len(list) != 1 || list[0] != web.TeamsFailed || f.failures() != 1 || len(f.took(&mails)) != 0 {
		t.Errorf("after a restart while Teams is failing: alerts %v, failures logged %d; want only TeamsFailed, raised again, no second log line and no email", list, f.failures())
	}

	// Teams responds again: the waiting notifications are sent in order,
	// and the alert is cleared.
	f.arrive("NYC", "Second Guest", ada.Name, "")
	f.tenant.Busy = false
	f.now = f.now.Add(pace.Unstated)
	f.deliver()
	told := f.notified(&feeds)
	if len(told) != 2 || told[0].Values["guest"] != "First Guest" || told[1].Values["guest"] != "Second Guest" {
		t.Errorf("Teams notifications after Teams responds again: %+v, want First Guest, then Second Guest", told)
	}
	if got := f.took(&mails); len(got) != 2 || got[0].subject != "Second Guest has arrived" || got[1].subject != "Belvedere: alert cleared" {
		t.Errorf("emails after Teams responds again: %+v, want \"Second Guest has arrived\", then \"Belvedere: alert cleared\"", got)
	}
	if kept := f.kept(); len(f.alerts.List()) != 0 || kept[placeKey] != kept[teamsKey] || kept[teamsKey+"_failed"] != "" {
		t.Errorf("after Teams responds again: alerts %v, stored settings %v; want no alert, equal positions and no failure stored", f.alerts.List(), kept)
	}

	// With Teams turned off, nothing is stored for it, and its alert is
	// cleared.
	f.tenant.Busy = true
	f.arrive("NYC", "Third Guest", ada.Name, "")
	for range 2 {
		f.now = f.now.Add(pace.Unstated)
		f.deliver()
	}
	if kept := f.kept(); !f.alerts.Raised(web.TeamsFailed) || kept[teamsKey+"_failed"] == "" {
		t.Fatalf("after Teams failed in two runs in a row: alerts %v, stored settings %v; want the TeamsFailed alert, stored", f.alerts.List(), kept)
	}
	f.inTeams(false)
	f.deliver()
	if kept := f.kept(); len(f.alerts.List()) != 0 || kept[teamsKey] != "" || kept[teamsKey+"_failed"] != "" || kept[missedKey] != "" || kept[placeKey] == "" {
		t.Errorf("with Teams turned off: alerts %v, stored settings %v; want no alert, nothing stored for Teams and the email position kept", f.alerts.List(), kept)
	}
	f.tenant.Busy = false

	// Teams only: email is off, and a person is still notified. Events
	// from while Teams was off are not notified.
	if err := f.mail.Save(email.Settings{Teams: true}, ""); err != nil {
		t.Fatal(err)
	}
	// As after every save of the page, the follower is woken, and Teams no
	// longer waits for the time its last answer asked for.
	f.service.Wake()
	f.took(&mails)
	f.notified(&feeds)
	f.deliver()
	entry := f.expect("Jane Doe", store.Person{Name: ada.Name, Mail: ada.Mail, UPN: ada.UPN, Entra: ada.ID})
	f.arrive("NYC", "Jane Doe", ada.Name, entry.ID)
	f.arrive("NYC", "Nobody's Guest", "Charles Babbage", "")
	f.deliver()
	if told = f.notified(&feeds); len(told) != 1 || told[0].Kind != m365.GuestArrived || told[0].Values["guest"] != "Jane Doe" {
		t.Errorf("Teams notifications with email off: %+v, want one GuestArrived notification for Jane Doe", told)
	}
	if kept := f.kept(); len(f.took(&mails)) != 0 || kept[placeKey] != "" || kept[alertsKey] != "" || kept[teamsKey] == "" {
		t.Errorf("with email off, an email was sent, state is stored for email, or the Teams position is not stored: stored settings %v", kept)
	}
	// After a restore, every channel starts at the end, and both the alert
	// list last emailed and the list of users that Teams rejected are
	// cleared.
	for _, key := range []string{alertsKey, missedKey} {
		if err := f.store.Keep(ctx, key, "[]"); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.service.Skip(ctx); err != nil {
		t.Fatal(err)
	}
	if kept := f.kept(); len(kept) != 0 {
		t.Errorf("stored settings after a restore: %v, want none", kept)
	}
}

// Only the per-minute job's runs count toward the Teams alert. Each check-in
// starts a run of its own, and two check-ins during one throttling answer
// are seconds apart: they are not two failed runs. Such a run between two
// per-minute runs neither counts nor ends the run of failures.
func TestTeamsFailuresOfCheckInRunsRaiseNoAlert(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	ada := oidctest.Person("ada@example.com", "Ada Lovelace")
	f.tenant.Groups = map[string][]oidctest.Member{"0f0f0f0f-0000-4000-8000-000000000001": {ada}}
	f.tenant.Installed = map[string]bool{ada.UPN: true}
	if err := f.store.SetSitePeople(ctx, "NYC", []store.Person{{Key: ada.UPN, Name: ada.Name, UPN: ada.UPN, Entra: ada.ID}}); err != nil {
		t.Fatal(err)
	}
	f.inTeams(true)
	f.deliver()
	// woken is the run that the follower makes when a check-in wakes it.
	woken := func() {
		t.Helper()
		if err := f.service.deliver(ctx, f.now, false); err != nil {
			t.Fatal(err)
		}
	}
	feeds := 0
	// Teams asks for no wait at all, so that every run tries.
	f.tenant.Busy, f.tenant.RetryAfter = true, "0"
	for _, guest := range []string{"First Guest", "Second Guest", "Third Guest"} {
		f.arrive("NYC", guest, ada.Name, "")
		woken()
	}
	if len(f.alerts.List()) != 0 || f.failures() != 0 {
		t.Errorf("after three check-ins while Teams was busy: alerts %v, failures logged %d; want no alert and no log line", f.alerts.List(), f.failures())
	}
	f.deliver()
	woken()
	if len(f.alerts.List()) != 0 || f.failures() != 0 {
		t.Errorf("after one per-minute run and one more check-in run while Teams was busy: alerts %v, failures logged %d; want no alert and no log line", f.alerts.List(), f.failures())
	}
	f.deliver()
	if list := f.alerts.List(); len(list) != 1 || list[0] != web.TeamsFailed || f.failures() != 1 {
		t.Errorf("after the second per-minute run in a row in which Teams was busy: alerts %v, failures logged %d; want only TeamsFailed and one log line", list, f.failures())
	}
	// A check-in run that Teams answers clears the alert like any other.
	f.tenant.Busy = false
	woken()
	if told := f.notified(&feeds); len(told) != 3 || len(f.alerts.List()) != 0 {
		t.Errorf("after a check-in run in which Teams answered: Teams notifications %+v, alerts %v; want the three waiting notifications and no alert", told, f.alerts.List())
	}
}

// A rejection by Microsoft that is not about one user raises the Teams
// alert in the first run: it does not pass by itself.
func TestTeamsRejectionRaisesAlertAtOnce(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	ada := oidctest.Person("ada@example.com", "Ada Lovelace")
	f.tenant.Groups = map[string][]oidctest.Member{"0f0f0f0f-0000-4000-8000-000000000001": {ada}}
	f.tenant.Installed = map[string]bool{ada.UPN: true}
	if err := f.store.SetSitePeople(ctx, "NYC", []store.Person{{Key: ada.UPN, Name: ada.Name, UPN: ada.UPN, Entra: ada.ID}}); err != nil {
		t.Fatal(err)
	}
	f.inTeams(true)
	f.deliver()
	// The registration names a Teams endpoint that is not the tenant's, so
	// Microsoft rejects the link in every notification.
	registration := f.m365.Settings()
	registration.Teams = "https://teams.example.com"
	if err := f.m365.Save(registration); err != nil {
		t.Fatal(err)
	}
	f.arrive("NYC", "First Guest", ada.Name, "")
	f.deliver()
	if logs := f.logs.String(); !f.alerts.Raised(web.TeamsFailed) || f.failures() != 1 || !has(logs, `"by":"teams"`, `"teams_error":"Microsoft returned 400 BadRequest"`) {
		t.Errorf("after one run in which Microsoft rejected the request: alerts %v, log %s; want the TeamsFailed alert and one entry for the failing Teams delivery, with \"Microsoft returned 400 BadRequest\"", f.alerts.List(), logs)
	}
	f.deliver()
	if f.failures() != 1 {
		t.Errorf("failures logged after a second run that Microsoft rejected: %d, want still 1", f.failures())
	}
}

// ada is a person at the NYC site whom Teams reaches, by email too.
func (f *fixture) ada() oidctest.Member {
	f.t.Helper()
	ada := oidctest.Person("ada@example.com", "Ada Lovelace")
	f.tenant.Groups = map[string][]oidctest.Member{"0f0f0f0f-0000-4000-8000-000000000001": {ada}}
	f.tenant.Installed = map[string]bool{ada.UPN: true}
	if err := f.store.SetSitePeople(f.t.Context(), "NYC", []store.Person{{Key: ada.UPN, Name: ada.Name, Mail: ada.Mail, UPN: ada.UPN, Entra: ada.ID}}); err != nil {
		f.t.Fatal(err)
	}
	return ada
}

// When Teams asks to be called again later, Teams is not called before
// then, also when a check-in wakes the follower, and email goes on
// meanwhile. A wait of more than fifteen minutes is cut to fifteen, and a
// save of the page ends the wait. Runs that did not call Teams do not count
// toward its alert.
func TestTeamsWaitsAsLongAsMicrosoftAsks(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	ada := f.ada()
	f.inTeams(true)
	f.deliver()
	mails, feeds := 0, 0
	woken := func() {
		t.Helper()
		if err := f.service.deliver(ctx, f.now, false); err != nil {
			t.Fatal(err)
		}
	}

	f.tenant.Busy, f.tenant.RetryAfter = true, "150"
	f.arrive("NYC", "First Guest", ada.Name, "")
	f.deliver()
	asked := f.tenant.Asked("teams")
	f.tenant.Busy = false
	for _, step := range []time.Duration{0, time.Minute, time.Minute} {
		f.now = f.now.Add(step)
		f.arrive("NYC", "Waiting Guest", ada.Name, "")
		woken()
		f.deliver()
	}
	if got := f.took(&mails); f.tenant.Asked("teams") != asked || len(f.notified(&feeds)) != 0 || len(got) != 4 || len(f.alerts.List()) != 0 {
		t.Errorf("in the 150 seconds Teams asked for: calls to Teams %d after the one that was refused, emails %d, alerts %v; want none, an email for each arrival and no alert", f.tenant.Asked("teams")-asked, len(got), f.alerts.List())
	}
	f.now = f.now.Add(30 * time.Second)
	f.deliver()
	if told := f.notified(&feeds); len(told) != 4 || told[0].Values["guest"] != "First Guest" || len(f.alerts.List()) != 0 || f.failures() != 0 {
		t.Errorf("once the 150 seconds have passed: Teams notifications %+v, alerts %v, failures logged %d; want the four waiting notifications in order, no alert and no log line", told, f.alerts.List(), f.failures())
	}

	// A day is cut to fifteen minutes. The refused call and the next one
	// that fails, after the wait, are two runs in a row that failed.
	f.tenant.Busy, f.tenant.RetryAfter = true, "86400"
	f.arrive("NYC", "Second Guest", ada.Name, "")
	f.deliver()
	asked = f.tenant.Asked("teams")
	f.now = f.now.Add(pace.Longest - time.Second)
	f.deliver()
	if f.tenant.Asked("teams") != asked || len(f.alerts.List()) != 0 {
		t.Errorf("a second short of fifteen minutes after Teams asked for a day: calls to Teams %d, alerts %v; want none and no alert", f.tenant.Asked("teams")-asked, f.alerts.List())
	}
	f.now = f.now.Add(time.Second)
	f.deliver()
	if f.tenant.Asked("teams") != asked+1 || !f.alerts.Raised(web.TeamsFailed) || f.failures() != 1 {
		t.Errorf("fifteen minutes after Teams asked for a day: calls to Teams %d, alerts %v, failures logged %d; want 1, the TeamsFailed alert and one log line", f.tenant.Asked("teams")-asked, f.alerts.List(), f.failures())
	}

	// A save of the page ends the wait.
	f.tenant.Busy = false
	f.service.Wake()
	f.deliver()
	if told := f.notified(&feeds); len(told) != 1 || told[0].Values["guest"] != "Second Guest" || len(f.alerts.List()) != 0 {
		t.Errorf("after a save of the page: Teams notifications %+v, alerts %v; want the waiting notification and no alert", told, f.alerts.List())
	}
}

// A Teams that accepts each call and never answers holds the follower for
// one message's deadline, not longer, and email is not held with it. One
// such run is like one timeout: it raises no alert.
func TestStalledTeamsIsGivenUpAtTheDeadline(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ada := f.ada()
	f.inTeams(true)
	f.deliver()
	// Teams is given a deadline the test can wait for, and email keeps its
	// own.
	const deadline = 300 * time.Millisecond
	teams := f.service.ways[slices.IndexFunc(f.service.ways, func(w *way) bool { return w.name == store.ByTeams })]
	teams.gate = pace.New(f.options.Now, deadline)
	mails, feeds := 0, 0
	f.tenant.Stalled.Store(true)
	f.arrive("NYC", "First Guest", ada.Name, "")
	begun := time.Now()
	f.deliver()
	if took := time.Since(begun); took > 5*time.Second {
		t.Errorf("a run while Teams never answers took %v, want it to end at the deadline of %v", took, deadline)
	}
	if got := f.took(&mails); len(got) != 1 || got[0].to != ada.Mail || len(f.notified(&feeds)) != 0 || len(f.alerts.List()) != 0 || f.failures() != 0 {
		t.Errorf("after a run while Teams never answers: emails %+v, alerts %v, failures logged %d; want the arrival email, no Teams notification, no alert and no log line", got, f.alerts.List(), f.failures())
	}
	f.tenant.Stalled.Store(false)
	teams.gate = pace.New(f.options.Now, pace.Deadline)
	f.deliver()
	if told := f.notified(&feeds); len(told) != 1 || len(f.alerts.List()) != 0 {
		t.Errorf("after Teams answers again: Teams notifications %+v, alerts %v; want the waiting notification and no alert", told, f.alerts.List())
	}
}
