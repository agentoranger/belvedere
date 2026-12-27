package notify

import (
	"encoding/json"
	"fmt"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// inTeams turns Teams on or off, keeping the other email settings.
func (f *fixture) inTeams(on bool) {
	f.t.Helper()
	settings := f.mail.Settings()
	settings.Teams = on
	if err := f.mail.Save(settings, ""); err != nil {
		f.t.Fatal(err)
	}
}

// notified returns what Teams accepted since the last call.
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

// Teams reaches only users the app is installed for. A rejected user is
// counted, raises no alert and blocks nobody; the front desk gets email only.
func TestHostNotifiedInTeamsAndByEmail(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	ada, bob := oidctest.Person("ada@example.com", "Ada Lovelace"), oidctest.Person("bob@example.com", "Bob Typed")
	f.tenant.Groups = map[string][]oidctest.Member{"0f0f0f0f-0000-4000-8000-000000000001": {ada, bob}}
	f.tenant.Installed = map[string]bool{ada.UPN: true}
	// Ada by object ID, as her UPN in Active Directory is another one; Bob,
	// only in Active Directory, by the shared UPN.
	people := []store.Person{
		{Key: ada.UPN, Name: ada.Name, Mail: ada.Mail, UPN: "ada@corp.example.com", Entra: ada.ID},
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

	// Teams rejects Bob, which affects only him: his email arrives, no
	// alert, later ones proceed, and he is counted. The log has the status
	// code, not Microsoft's description.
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
	// rejected is whether Ada and Bob count as rejected. A directory may
	// write a UPN with capitals.
	shouted := people[1]
	shouted.UPN = strings.ToUpper(shouted.UPN)
	rejected := func() [2]bool {
		return [2]bool{f.service.Rejected(ctx, store.ByTeams, people[0]), f.service.Rejected(ctx, store.ByTeams, shouted)}
	}
	if list := f.alerts.List(); len(list) != 0 || f.missed(store.ByTeams) != 1 || rejected() != [2]bool{false, true} {
		t.Errorf("after Teams rejected one user: alerts %v, Missed %d, Rejected for the two users %v; want no alert, Missed 1, and Rejected for that user", list, f.missed(store.ByTeams), rejected())
	}
	logs := f.logs.String()
	if !has(logs, `"msg":"a notification was rejected, and the next one is tried"`, `"by":"teams"`, `"teams_error":"Microsoft returned 403 Forbidden"`, `"by":"mail"`) ||
		strings.Contains(logs, bob.UPN) || strings.Contains(logs, "not authorized") {
		t.Errorf("the log of a Teams rejection lacks the rejection entry, or contains the user's UPN or Microsoft's error description: %s", logs)
	}
	// A second rejection counts him once; once installed, he is uncounted.
	f.arrive("NYC", "Third Guest", bob.Name, "")
	f.deliver()
	if missed, sent := f.missed(store.ByTeams), f.notified(&feeds); missed != 1 || len(sent) != 0 {
		t.Errorf("after a second rejection of the same user: Missed %d, Teams notifications %+v; want Missed 1 and no Teams notification", missed, sent)
	}
	f.tenant.Installed[bob.UPN] = true
	f.arrive("NYC", "Fourth Guest", bob.Name, "")
	f.deliver()
	if told = f.notified(&feeds); len(told) != 1 || told[0].Person != bob.UPN || f.missed(store.ByTeams) != 0 || rejected() != [2]bool{} {
		t.Errorf("after the app was installed for the user: Teams notifications %+v, Missed %d, Rejected %v; want one notification to that user, Missed 0, and Rejected for nobody", told, f.missed(store.ByTeams), rejected())
	}
	if _, has := f.kept()[teamsKey+missedList]; has {
		t.Errorf("no user is counted as rejected, but the list of rejected users is still stored: %v", f.kept())
	}
	// A rejection stops counting after a week.
	delete(f.tenant.Installed, bob.UPN)
	f.arrive("NYC", "Fifth Guest", bob.Name, "")
	f.deliver()
	if f.missed(store.ByTeams) != 1 {
		t.Errorf("Missed after a rejection: %d, want 1", f.missed(store.ByTeams))
	}
	f.now = f.now.Add(week + time.Minute)
	if f.missed(store.ByTeams) != 0 || rejected() != [2]bool{} {
		t.Errorf("for a rejection more than a week old: Missed %d, Rejected %v; want 0 and nobody", f.missed(store.ByTeams), rejected())
	}
	// Ada is known to Teams by her object ID.
	delete(f.tenant.Installed, ada.UPN)
	f.arrive("NYC", "Sixth Guest", ada.Name, "")
	f.deliver()
	if rejected() != [2]bool{true, false} {
		t.Errorf("after Teams rejected a user with an object ID: Rejected for the two users %v, want it for that user", rejected())
	}
	// The page's test notification reached her.
	f.service.Reached(ctx, store.ByTeams, ada.ID)
	if rejected() != [2]bool{} || f.missed(store.ByTeams) != 0 {
		t.Errorf("after a test notification reached the user: Rejected for the two users %v, Missed %d; want nobody and 0", rejected(), f.missed(store.ByTeams))
	}
}

// The page's test notification may end while a delivery counts others.
func TestRejectedPeopleAreCountedWhileOthersAre(t *testing.T) {
	t.Parallel()
	f := setup(t)
	const people = 20
	var counting sync.WaitGroup
	for i := range people {
		counting.Go(func() {
			f.service.reached(t.Context(), f.service.way(store.ByTeams), fmt.Sprintf("person%d@example.com", i), false)
		})
	}
	counting.Wait()
	if got := f.missed(store.ByTeams); got != people {
		t.Errorf("%d people whom Teams rejected at the same time: Missed %d, want %d", people, got, people)
	}
}

// An unknown user counts like one without the app. A rejection counts for
// exactly a week and for at most 200 people, dropping the oldest.
func TestTeamsRejectionLimits(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	// The app is installed for Ada, not Bob; Cy is not in the tenant.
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
	if list := f.alerts.List(); len(list) != 0 || f.missed(store.ByTeams) != 1 || len(told) != 1 || told[0].Values["guest"] != "Second Guest" {
		t.Errorf("after an arrival for a person Teams does not know: alerts %v, Missed %d, Teams notifications %+v; want no alert, Missed 1 and the notification for Second Guest", list, f.missed(store.ByTeams), told)
	}
	if logs := f.logs.String(); !has(logs, `"msg":"a notification was rejected, and the next one is tried"`, `"teams_error":"Microsoft returned 404 NotFound"`) {
		t.Errorf("the log of a rejection for a person Teams does not know lacks the rejection entry with \"Microsoft returned 404 NotFound\": %s", logs)
	}

	// Exactly a week later it still counts, even in a run storing another
	// rejection; a second later it does not.
	f.now = f.now.Add(week)
	f.arrive("NYC", "Third Guest", bob.Name, "")
	f.deliver()
	if missed := f.missed(store.ByTeams); missed != 2 {
		t.Errorf("Missed with one rejection exactly a week old and one new: %d, want 2", missed)
	}
	f.now = f.now.Add(time.Second)
	if missed := f.missed(store.ByTeams); missed != 1 {
		t.Errorf("Missed with one rejection a week and a second old and one new: %d, want 1", missed)
	}

	// Write 199 people directly; rejecting that many would add nothing.
	rejected := map[string]time.Time{"oldest@example.com": f.now.Add(-time.Hour)}
	for n := range 198 {
		rejected[fmt.Sprintf("person%d@example.com", n)] = f.now.Add(-time.Minute)
	}
	list, err := json.Marshal(rejected)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Keep(ctx, teamsKey+missedList, string(list)); err != nil {
		t.Fatal(err)
	}
	f.arrive("NYC", "Fourth Guest", bob.Name, "")
	f.deliver()
	if missed := f.missed(store.ByTeams); missed != 200 {
		t.Errorf("Missed after the 200th person was rejected: %d, want 200", missed)
	}
	f.arrive("NYC", "Fifth Guest", "Cy Unknown", "")
	f.deliver()
	if missed, kept := f.missed(store.ByTeams), f.kept()[teamsKey+missedList]; missed != 200 || strings.Contains(kept, "oldest@example.com") || !has(kept, bob.UPN, "cy@example.com", "person0@example.com") {
		t.Errorf("after the 201st person was rejected: Missed %d, stored list %s; want 200, without the person rejected longest ago and with the two rejected last", missed, kept)
	}
}

// One run without an answer is no outage. A second raises the alert, logged
// and emailed once, while email goes on and Teams notifications wait.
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

	// Busy for an unstated time: the run after the usual wait succeeds.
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
	// The two keys as every release stored them: under another, a channel
	// would start at the end of the record after the update.
	if kept := f.kept(); kept["notify_mail"] == kept["notify_teams"] || kept["notify_mail"] == "" || kept["notify_teams"] == "" || kept[teamsKey+"_failed"] == "" || kept[placeKey+"_failed"] != "" {
		t.Errorf("stored settings while Teams is failing: %v, chain head %d; want two different positions, both set, and a failure stored for Teams only", kept, head.Seq)
	}
	if logs := f.logs.String(); f.failures() != 1 || !has(logs, `"by":"teams"`, `"teams_error":"`, `Microsoft returned 429 TooManyRequests`) {
		t.Errorf("the log after Teams failed in three runs in a row: %s, want one entry for the failing Teams delivery, with Microsoft's status code", logs)
	}

	// A new process raises it again, with no second email. As the reason is not
	// stored, the log gets it again, after as many failing runs as raise it.
	f.restart()
	for run := range 3 {
		f.deliver()
		if list := f.alerts.List(); len(list) != 1 || list[0] != web.TeamsFailed || f.failures() != 1+min(run, 1) || len(f.took(&mails)) != 0 {
			t.Errorf("after run %d since a restart while Teams is failing: alerts %v, failures logged %d; want only TeamsFailed, raised again, one more log line from the second run on and no email", run+1, list, f.failures())
		}
		f.now = f.now.Add(pace.Unstated)
	}

	// Teams is back: the waiting ones go in order and the alert clears.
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

	// Teams off: nothing stored for it and its alert cleared.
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
	if kept := f.kept(); len(f.alerts.List()) != 0 || kept[teamsKey] != "" || kept[teamsKey+"_failed"] != "" || kept[teamsKey+missedList] != "" || kept[placeKey] == "" {
		t.Errorf("with Teams turned off: alerts %v, stored settings %v; want no alert, nothing stored for Teams and the email position kept", f.alerts.List(), kept)
	}
	f.tenant.Busy = false

	// Teams only, email off. Events from while Teams was off are skipped.
	if err := f.mail.Save(email.Settings{Teams: true}, ""); err != nil {
		t.Fatal(err)
	}
	// As every save does, wake the follower, ending Teams' last wait.
	f.service.Wake(t.Context())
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
	// A restore starts every channel that is on at the end and clears the
	// emailed alert list and the rejected users.
	for _, key := range []string{alertsKey, teamsKey + missedList} {
		if err := f.store.Keep(ctx, key, "[]"); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.service.Skip(ctx); err != nil {
		t.Fatal(err)
	}
	if kept := f.kept(); len(kept) != 1 || kept[teamsKey] == "" {
		t.Errorf("stored settings after a restore: %v, want only the position of Teams, the one channel that is on", kept)
	}
}

// Two check-ins during one throttling answer are not two failed runs. Such
// a run between per-minute runs neither counts nor ends the streak.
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
	// No wait asked, so every run tries.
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

// A rejection not about one user does not pass by itself.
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
	// A wrong Teams endpoint makes Microsoft reject every link.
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

// A registration that Microsoft rejects stops both channels and raises their
// alerts: nobody is passed over, and the arrival is sent once it works again.
func TestRejectedRegistrationLosesNoNotification(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ada, feeds := f.ada(), 0
	if err := f.mail.Save(email.Settings{Way: email.Graph, From: "kiosk@example.com", Teams: true}, ""); err != nil {
		t.Fatal(err)
	}
	f.tenant.Mailboxes = map[string]bool{"kiosk@example.com": true}
	f.deliver()
	tenant := f.tenant.Tenant
	f.tenant.Tenant = "another tenant"
	f.arrive("NYC", "Jane Doe", ada.Name, "")
	f.deliver()
	if !f.alerts.Raised(web.MailFailed) || !f.alerts.Raised(web.TeamsFailed) {
		t.Errorf("while Microsoft rejects the registration: alerts %v, want those of email and Teams", f.alerts.List())
	}
	f.tenant.Tenant = tenant
	f.deliver()
	if mail, told := f.tenant.Mail(), f.notified(&feeds); len(mail) != 1 || mail[0].To != ada.Mail || len(told) != 1 || len(f.alerts.List()) != 0 {
		t.Errorf("once Microsoft accepts it: emails %+v, Teams notifications %+v, alerts %v; want the arrival by each and no alert", mail, told, f.alerts.List())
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

// Not even a check-in calls Teams early, and email goes on. A wait over
// fifteen minutes is cut to fifteen, a save ends it, and runs that did not
// call Teams do not count toward its alert.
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
		// What a check-in and a saved expected guest call, then its run.
		f.service.Arrived()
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

	// A day is cut to fifteen minutes. The refused call and the failure
	// after the wait are two failed runs in a row.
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
	f.service.Wake(t.Context())
	f.deliver()
	if told := f.notified(&feeds); len(told) != 1 || told[0].Values["guest"] != "Second Guest" || len(f.alerts.List()) != 0 {
		t.Errorf("after a save of the page: Teams notifications %+v, alerts %v; want the waiting notification and no alert", told, f.alerts.List())
	}
}

// A Teams that never answers holds the follower one message's deadline, not
// email, and one such run raises no alert. It has the notification, which is
// not sent again.
func TestStalledTeamsIsGivenUpAtTheDeadline(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ada := f.ada()
	f.inTeams(true)
	f.deliver()
	// A short Teams deadline the test can wait for; email keeps its own.
	const deadline = 300 * time.Millisecond
	teams := f.service.way(store.ByTeams)
	teams.gate = pace.New(f.options.Now, deadline)
	mails, feeds := 0, 0
	// With a token at hand, the one request to Microsoft is the notification.
	if _, err := f.m365.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.tenant.Stalled.Store(true)
	f.arrive("NYC", "First Guest", ada.Name, "")
	var written atomic.Bool
	begun := time.Now()
	if err := f.service.Deliver(httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { written.Store(true) },
	}), f.now); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(begun); took > 5*time.Second {
		t.Errorf("a run while Teams never answers took %v, want it to end at the deadline of %v", took, deadline)
	}
	if got := f.took(&mails); len(got) != 1 || got[0].to != ada.Mail || len(f.alerts.List()) != 0 || f.failures() != 0 || written.Load() != (f.unconfirmed() == 1) {
		t.Errorf("after a run while Teams never answers: emails %+v, alerts %v, failures logged %d, the notification written %v, log %s; want the arrival email, no alert, no failure, and a line for a written notification that it is not confirmed",
			got, f.alerts.List(), f.failures(), written.Load(), f.logs)
	}
	// On a busy computer the deadline can pass before the notification is
	// written, which is then sent later, or before Teams has read it.
	for deadline := time.Now().Add(10 * time.Second); written.Load() && f.tenant.Asked("stalled") == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for Teams to have the notification")
		}
	}
	f.tenant.Stalled.Store(false)
	teams.gate = pace.New(f.options.Now, pace.Deadline)
	f.deliver()
	if told := f.notified(&feeds); len(told) != 1 || len(f.alerts.List()) != 0 {
		t.Errorf("after Teams answers again: Teams notifications since the arrival %+v, alerts %v; want it once and no alert", told, f.alerts.List())
	}
}
