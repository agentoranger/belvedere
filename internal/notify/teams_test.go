package notify

import (
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// inTeams chooses whether people are told in Teams, with email as it is.
func (f *fixture) inTeams(on bool) {
	f.t.Helper()
	settings := f.mail.Settings()
	settings.Teams = on
	if err := f.mail.Save(settings, ""); err != nil {
		f.t.Fatal(err)
	}
}

// notified returns what the tenant's Teams took since the last call.
func (f *fixture) notified(seen *int) []oidctest.Activity {
	all := f.tenant.Activities()
	list := all[*seen:]
	*seen = len(all)
	return list
}

// kept returns what the service keeps among the settings, by key.
func (f *fixture) kept() map[string]string {
	f.t.Helper()
	all, err := f.store.Settings(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	return all
}

// A person is told by email and in Teams, of a scheduled guest and of the
// arrival. Teams reaches whom the app is installed for: a person it refuses
// is counted, raises no alert and holds nobody up, and the front desk is
// told by email alone.
func TestAPersonIsToldInTeamsAndByEmail(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	ada, bob := oidctest.Person("ada@example.com", "Ada Lovelace"), oidctest.Person("bob@example.com", "Bob Typed")
	f.tenant.Groups = map[string][]oidctest.Member{"0f0f0f0f-0000-4000-8000-000000000001": {ada, bob}}
	f.tenant.Installed = map[string]bool{ada.UPN: true}
	// Ada is known by her object ID, and Bob, whom only Active Directory
	// listed, by the name both directories have for him.
	people := []store.Person{
		{Key: ada.UPN, Name: ada.Name, Mail: ada.Mail, UPN: ada.UPN, Entra: ada.ID},
		{Key: bob.UPN, Name: bob.Name, Mail: bob.Mail, UPN: bob.UPN},
	}
	if err := f.store.SetSitePeople(ctx, "NYC", people); err != nil {
		t.Fatal(err)
	}
	if f.service.TeamsOn() {
		t.Fatal("people are told in Teams before anyone chose it")
	}
	f.inTeams(true)
	if !f.service.TeamsOn() {
		t.Fatal("Teams was chosen, and nobody is told there")
	}
	mails, feeds := 0, 0
	f.deliver()

	entry := f.expect("Jane Doe", people[0])
	f.deliver()
	f.deliver()
	told := f.notified(&feeds)
	if len(told) != 1 || told[0].Person != ada.UPN || told[0].Kind != m365.GuestScheduled || told[0].Values["guest"] != "Jane Doe" ||
		told[0].Values["day"] != "Friday, December 11, 2026" || told[0].Topic != "Head Office" || told[0].Preview != "Hal Host registered Jane Doe from Acme Tooling as your guest at Head Office." {
		t.Fatalf("the notification of a guest who is scheduled: %+v", told)
	}
	if got := f.took(&mails); len(got) != 1 || got[0].to != ada.Mail || !strings.HasPrefix(got[0].subject, "Jane Doe is scheduled to visit you") {
		t.Errorf("the message beside it: %+v", got)
	}
	for _, way := range []string{store.ByMail, store.ByTeams} {
		if owed, err := f.store.Untold(ctx, way, f.now.Add(-Fresh)); err != nil || len(owed) != 0 {
			t.Errorf("still owed by %s: %+v, %v", way, owed, err)
		}
	}

	f.now = f.now.Add(10 * time.Minute)
	f.arrive("NYC", "Jane Doe", ada.Name, entry.ID)
	f.deliver()
	f.deliver()
	told = f.notified(&feeds)
	if len(told) != 1 || told[0].Person != ada.UPN || told[0].Kind != m365.GuestArrived || len(told[0].Values) != 1 || told[0].Values["guest"] != "Jane Doe" ||
		told[0].Topic != "Head Office" || told[0].Preview != "Jane Doe from Acme Tooling checked in at Head Office at 10:10 AM." {
		t.Fatalf("the notification of the arrival: %+v", told)
	}
	if got := f.took(&mails); len(got) != 1 || got[0].subject != "Jane Doe has arrived" {
		t.Errorf("the message beside it: %+v", got)
	}

	// The app is not installed for Bob. Teams refuses him, which is his
	// alone: the email reaches him, nothing is raised, the line moves on,
	// and he is counted. The log has Microsoft's number and not its words.
	f.arrive("NYC", "Walk In", "bob typed", "")
	f.arrive("NYC", "Nobody's Guest", "Charles Babbage", "")
	f.arrive("NYC", "Second Guest", ada.Name, "")
	f.deliver()
	if told = f.notified(&feeds); len(told) != 1 || told[0].Person != ada.UPN || told[0].Values["guest"] != "Second Guest" {
		t.Errorf("after a person Teams refused: %+v", told)
	}
	got := f.took(&mails)
	if len(got) != 3 || got[0].to != bob.Mail || got[1].to != desk || got[1].subject != "Nobody's Guest has arrived for Charles Babbage" || got[2].to != ada.Mail {
		t.Errorf("the messages of three arrivals: %+v", got)
	}
	if list := f.alerts.List(); len(list) != 0 || f.service.Missed(ctx) != 1 {
		t.Errorf("after a refusal the alerts are %v and Teams missed %d", list, f.service.Missed(ctx))
	}
	logs := f.logs.String()
	if !has(logs, `"msg":"a message was refused, and the next is tried"`, `"by":"teams"`, `"teams_error":"Microsoft returned 403 Forbidden"`, `"by":"mail"`) ||
		strings.Contains(logs, bob.UPN) || strings.Contains(logs, "not authorized") {
		t.Errorf("the log of a refusal: %s", logs)
	}
	// Refused again, he is one person still. Once the app is installed for
	// him he is told, and counted no longer.
	f.arrive("NYC", "Third Guest", bob.Name, "")
	f.deliver()
	if f.service.Missed(ctx) != 1 || len(f.notified(&feeds)) != 0 {
		t.Errorf("a second refusal of one person counts %d", f.service.Missed(ctx))
	}
	f.tenant.Installed[bob.UPN] = true
	f.arrive("NYC", "Fourth Guest", bob.Name, "")
	f.deliver()
	if told = f.notified(&feeds); len(told) != 1 || told[0].Person != bob.UPN || f.service.Missed(ctx) != 0 {
		t.Errorf("once the app is installed: %+v, missed %d", told, f.service.Missed(ctx))
	}
	if _, has := f.kept()[missedKey]; has {
		t.Errorf("nobody is missed, and something is kept of it: %v", f.kept())
	}
	// A refusal is forgotten after a week.
	delete(f.tenant.Installed, bob.UPN)
	f.arrive("NYC", "Fifth Guest", bob.Name, "")
	f.deliver()
	if f.service.Missed(ctx) != 1 {
		t.Errorf("a refusal counts %d", f.service.Missed(ctx))
	}
	f.now = f.now.Add(Week + time.Minute)
	if f.service.Missed(ctx) != 0 {
		t.Errorf("a refusal of more than a week ago counts %d", f.service.Missed(ctx))
	}
}

// Neither way waits for the other. While Teams fails, the email leaves and
// the alert stands, the alerts address is told of it, and the line in Teams
// is held until Teams answers again.
func TestTeamsThatFailsHoldsItsOwnLineAlone(t *testing.T) {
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

	f.tenant.Busy = true
	f.arrive("NYC", "First Guest", ada.Name, "")
	f.deliver()
	if got := f.took(&mails); len(got) != 2 || got[0].to != ada.Mail || got[1].to != it || got[1].subject != "Belvedere: alert raised" || !has(got[1].text, "Raised: Words of teams_failed.") {
		t.Errorf("while Teams fails: %+v", got)
	}
	if list := f.alerts.List(); len(list) != 1 || list[0] != web.TeamsFailed || len(f.notified(&feeds)) != 0 {
		t.Errorf("while Teams fails the alerts are %v", list)
	}
	head, err := f.store.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if kept := f.kept(); kept[placeKey] == kept[teamsKey] || kept[placeKey] == "" || kept[teamsKey] == "" {
		t.Errorf("the two ways stand at %q and %q of %d", kept[placeKey], kept[teamsKey], head.Seq)
	}
	if logs := f.logs.String(); !has(logs, `"msg":"a message could not be sent, and none leaves until that is put right"`, `"by":"teams"`, `"teams_error":"`, `Microsoft returned 429 TooManyRequests`) {
		t.Errorf("the log of Teams failing: %s", logs)
	}

	// Teams answers again: what waited is told, in order, and the alert is
	// cleared.
	f.arrive("NYC", "Second Guest", ada.Name, "")
	f.tenant.Busy = false
	f.deliver()
	told := f.notified(&feeds)
	if len(told) != 2 || told[0].Values["guest"] != "First Guest" || told[1].Values["guest"] != "Second Guest" {
		t.Errorf("once Teams answers: %+v", told)
	}
	if got := f.took(&mails); len(got) != 2 || got[0].subject != "Second Guest has arrived" || got[1].subject != "Belvedere: alert cleared" {
		t.Errorf("the messages once Teams answers: %+v", got)
	}
	if kept := f.kept(); len(f.alerts.List()) != 0 || kept[placeKey] != kept[teamsKey] {
		t.Errorf("once Teams answers the alerts are %v and the ways stand at %q and %q", f.alerts.List(), kept[placeKey], kept[teamsKey])
	}

	// Turned off, Teams keeps nothing, and its alert goes with it.
	f.tenant.Busy = true
	f.arrive("NYC", "Third Guest", ada.Name, "")
	f.deliver()
	f.inTeams(false)
	f.deliver()
	if kept := f.kept(); len(f.alerts.List()) != 0 || kept[teamsKey] != "" || kept[missedKey] != "" || kept[placeKey] == "" {
		t.Errorf("with Teams off the alerts are %v and what is kept is %v", f.alerts.List(), kept)
	}
	f.tenant.Busy = false

	// In Teams alone: email is off, and a person is told all the same. What
	// happened while Teams was off is told to nobody.
	if err := f.mail.Save(email.Settings{Teams: true}, ""); err != nil {
		t.Fatal(err)
	}
	f.took(&mails)
	f.notified(&feeds)
	f.deliver()
	entry := f.expect("Jane Doe", store.Person{Name: ada.Name, Mail: ada.Mail, UPN: ada.UPN, Entra: ada.ID})
	f.arrive("NYC", "Jane Doe", ada.Name, entry.ID)
	f.arrive("NYC", "Nobody's Guest", "Charles Babbage", "")
	f.deliver()
	if told = f.notified(&feeds); len(told) != 1 || told[0].Kind != m365.GuestArrived || told[0].Values["guest"] != "Jane Doe" {
		t.Errorf("in Teams alone: %+v", told)
	}
	if kept := f.kept(); len(f.took(&mails)) != 0 || kept[placeKey] != "" || kept[alertsKey] != "" || kept[teamsKey] == "" {
		t.Errorf("in Teams alone a message left, or something is kept for email: %v", kept)
	}
	// After a restore every way starts at the end.
	if err := f.service.Skip(ctx); err != nil {
		t.Fatal(err)
	}
	if kept := f.kept(); len(kept) != 0 {
		t.Errorf("after a restore the service keeps %v", kept)
	}
}
