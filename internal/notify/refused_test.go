package notify

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/web"
)

// gone and sam are two hosts at the NYC site beside Pat Smith. The directory
// writes the first address with a capital.
const (
	gone = "gone@example.com"
	sam  = "sam@example.com"
)

// hosts lists the three hosts at the NYC site, and returns the fixture.
func (f *fixture) hosts() *fixture {
	f.t.Helper()
	err := f.store.SetSitePeople(f.t.Context(), "NYC", []store.Person{
		{Key: pat, Name: "Pat Smith", Mail: pat}, {Key: sam, Name: "Sam Host", Mail: sam}, {Key: gone, Name: "Gone Away", Mail: "Gone@example.com"},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return f
}

// lines returns each message the server received since the last call as its
// recipient and subject.
func (f *fixture) lines(seen *int) (list []string) {
	f.t.Helper()
	for _, m := range f.took(seen) {
		list = append(list, m.to+": "+m.subject)
	}
	return list
}

// holds makes an email wait for its recipient's mailbox.
func (f *fixture) holds() {
	f.t.Helper()
	f.server.Refuse(pat, "452 4.2.2 Mailbox full")
	f.arrive("NYC", "Dee Four", "Pat Smith", "")
	f.deliver()
	if f.kept()[placeKey+waitingList] == "" {
		f.t.Fatal("no email waits for the full mailbox")
	}
}

const (
	raised  = it + ": Belvedere: alert raised"
	cleared = it + ": Belvedere: alert cleared"
)

// The host was not told, and nobody else is told in the host's place: the
// Administrators learn that an address was refused, by the alert and its one
// email, until something shows that the address may work.
func TestRefusedAddressRaisesItsAlertUntilItIsSettled(t *testing.T) {
	t.Parallel()
	for what, test := range map[string]struct {
		settle func(f *fixture)
		// at says that the alert is cleared at once, and not by the next run.
		at bool
		// emails are those that the next run sends.
		emails []string
	}{
		"an email to it is accepted": {func(f *fixture) {
			f.server.Refuse(gone, "")
			f.arrive("NYC", "Eve Five", "Gone Away", "")
		}, false, []string{"Gone@example.com: Eve Five has arrived", cleared}},
		"the page's test email to it is accepted": {func(f *fixture) { f.service.Reached(f.t.Context(), store.ByMail, "GONE@example.com") }, true, []string{cleared}},
		"the page is saved":                       {func(f *fixture) { f.service.Wake(f.t.Context()) }, true, []string{cleared}},
		"a week has passed":                       {func(f *fixture) { f.now = f.now.Add(week + time.Second) }, false, []string{cleared}},
		"email is turned off": {func(f *fixture) {
			f.holds()
			if err := f.mail.Save(email.Settings{}, ""); err != nil {
				f.t.Fatal(err)
			}
		}, false, nil},
		"the record is replaced": {func(f *fixture) {
			f.holds()
			f.restart()
			if err := f.service.Skip(f.t.Context()); err != nil {
				f.t.Fatal(err)
			}
		}, true, nil},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			f, seen := setup(t).hosts(), 0
			ctx := t.Context()
			f.deliver()
			f.server.Refuse(gone, "550 5.1.1 No such user "+gone)
			f.arrive("NYC", "Ada One", "Gone Away", "")
			f.arrive("NYC", "Bob Two", "Pat Smith", "")
			f.deliver()
			if got := f.lines(&seen); !slices.Equal(got, []string{pat + ": Bob Two has arrived", raised}) || !slices.Equal(f.alerts.List(), []string{web.MailRefused}) {
				t.Errorf("after one of two hosts' addresses was refused: emails %q, alerts %v; want the other host's and the one of the alert, and only MailRefused", got, f.alerts.List())
			}
			if missed := f.service.Missed(ctx, store.ByMail); !slices.Equal(missed, []string{gone}) || !f.service.Rejected(ctx, store.ByMail, store.Person{Mail: "Gone@Example.com"}) ||
				f.service.Rejected(ctx, store.ByMail, store.Person{Mail: pat}) || f.missed(store.ByTeams) != 0 {
				t.Errorf("the refused addresses: %q, want only that one, for its person alone and not for Teams", missed)
			}
			// It is refused again, and the service starts again.
			f.arrive("NYC", "Cy Three", "Gone Away", "")
			f.deliver()
			f.restart()
			f.deliver()
			if got := f.lines(&seen); len(got) != 0 || !slices.Equal(f.alerts.List(), []string{web.MailRefused}) {
				t.Errorf("after a second refusal and a restart: emails %q, alerts %v; want none and still MailRefused", got, f.alerts.List())
			}

			test.settle(f)
			if test.at == f.alerts.Raised(web.MailRefused) {
				t.Errorf("once %s: alerts %v, want MailRefused cleared at once: %v", what, f.alerts.List(), test.at)
			}
			for range 2 {
				f.deliver()
			}
			if got := f.lines(&seen); !slices.Equal(got, test.emails) || len(f.alerts.List()) != 0 || f.missed(store.ByMail) != 0 ||
				f.kept()[placeKey+missedList]+f.kept()[placeKey+waitingList] != "" {
				t.Errorf("two runs after %s: emails %q, alerts %v, stored settings %v; want %q, no alert, no address and no message that waits", what, got, f.alerts.List(), f.kept(), test.emails)
			}
			if logs := f.logs.String(); strings.Contains(strings.ToLower(logs), gone) || strings.Contains(logs, "No such user") {
				t.Errorf("the log names the refused address or quotes the server: %s", logs)
			}
		})
	}
}

// Two addresses are refused, and one alert stands for both: it is cleared only
// with the second.
func TestAlertStandsWhileOneOfTwoAddressesIsRefused(t *testing.T) {
	t.Parallel()
	f, seen := setup(t).hosts(), 0
	f.deliver()
	for _, to := range []string{gone, sam} {
		f.server.Refuse(to, "550 5.1.1 No such user")
	}
	f.arrive("NYC", "Ada One", "Gone Away", "")
	f.arrive("NYC", "Bob Two", "Sam Host", "")
	f.deliver()
	f.server.Refuse(gone, "")
	f.arrive("NYC", "Cy Three", "Gone Away", "")
	f.deliver()
	if got := f.lines(&seen); !slices.Equal(got, []string{raised, "Gone@example.com: Cy Three has arrived"}) || !f.alerts.Raised(web.MailRefused) || !slices.Equal(f.service.Missed(t.Context(), store.ByMail), []string{sam}) {
		t.Errorf("once one of two refused addresses works: emails %q, alerts %v, refused %q; want one email about the alert, which stands for the other address", got, f.alerts.List(), f.service.Missed(t.Context(), store.ByMail))
	}
}

// Nothing keeps a refused address or a rejected person for longer than the
// week, also where no message goes out meanwhile. A save of the page is about
// the mail server and leaves the people whom Teams rejected.
func TestMissedRecipientsAreForgottenAfterAWeek(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.email("")
	f.inTeams(true)
	f.deliver()
	miss := func(way string) { f.service.reached(t.Context(), f.service.way(way), gone, false) }
	miss(store.ByMail)
	miss(store.ByTeams)
	f.service.Wake(t.Context())
	if f.missed(store.ByMail) != 0 || f.missed(store.ByTeams) != 1 {
		t.Errorf("after a save of the page: %d refused addresses and %d people rejected by Teams, want none and one", f.missed(store.ByMail), f.missed(store.ByTeams))
	}
	miss(store.ByMail)
	f.now = f.now.Add(week)
	f.deliver()
	if f.missed(store.ByMail) != 1 || f.missed(store.ByTeams) != 1 {
		t.Errorf("a week later: %d refused addresses and %d people rejected by Teams, want one each", f.missed(store.ByMail), f.missed(store.ByTeams))
	}
	f.now = f.now.Add(time.Second)
	f.deliver()
	if kept := f.kept(); kept[placeKey+missedList] != "" || kept[teamsKey+missedList] != "" {
		t.Errorf("stored settings after the week: %v, want neither list", kept)
	}
}

// An email that the server takes and does not confirm says nothing about its
// address, which may still be the wrong one.
func TestUnconfirmedEmailLeavesItsAddressRefused(t *testing.T) {
	t.Parallel()
	f := setup(t).hosts()
	f.email("")
	f.deliver()
	f.service.reached(t.Context(), f.service.byMail, pat, false)
	f.server.Mute(true)
	f.arrive("NYC", "Ada One", "Pat Smith", "")
	f.deliver()
	if f.missed(store.ByMail) != 1 || !f.alerts.Raised(web.MailRefused) {
		t.Errorf("after an email to a refused address that was not confirmed: %d refused addresses, alerts %v; want it still there", f.missed(store.ByMail), f.alerts.List())
	}
}

// The page's test email may be accepted while a run settles the alert, which
// then must not stand for the list as it was before.
func TestAlertIsNotRaisedForAListThatHasChanged(t *testing.T) {
	t.Parallel()
	db, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
	f := setupOn(t, db)
	f.service.reached(t.Context(), f.service.byMail, gone, false)
	tested := make(chan struct{})
	faults.After("SELECT value FROM setting", func() {
		go func() {
			f.service.Reached(t.Context(), store.ByMail, gone)
			close(tested)
		}()
		// It ends within this time unless it has to wait for the run.
		select {
		case <-tested:
		case <-time.After(100 * time.Millisecond):
		}
	})
	err := f.service.settle(t.Context())
	<-tested
	if err != nil || len(f.alerts.List()) != 0 || f.missed(store.ByMail) != 0 {
		t.Errorf("a refused address was accepted while the alert was settled: error %v, alerts %v, %d refused addresses; want none", err, f.alerts.List(), f.missed(store.ByMail))
	}
}

// A mailbox that is full or disabled for now holds back only its own emails:
// everybody else's go at once. They are tried again after the usual wait, over
// a restart too, and then go once each and in order.
func TestFullMailboxHoldsBackOnlyItsOwnEmails(t *testing.T) {
	t.Parallel()
	f, seen := setup(t).hosts(), 0
	f.deliver()
	f.server.Refuse(pat, "452 4.2.2 Mailbox full")
	f.arrive("NYC", "Ada One", "Pat Smith", "")
	f.arrive("NYC", "Bob Two", "Sam Host", "")
	f.arrive("NYC", "Cy Three", "Pat Smith", "")
	f.expect("Dee Four", store.Person{Name: "Pat Smith", Mail: pat})
	f.expect("Eve Five", store.Person{Name: "Sam Host", Mail: sam})
	f.deliver()
	const day = " is scheduled to visit you on Friday, December 11, 2026"
	if got := f.lines(&seen); !slices.Equal(got, []string{sam + ": Bob Two has arrived", sam + ": Eve Five" + day, raised}) || !slices.Equal(f.alerts.List(), []string{web.MailRefused}) ||
		!slices.Equal(f.service.Missed(t.Context(), store.ByMail), []string{pat}) {
		t.Errorf("while one of two hosts' mailboxes is full: emails %q, alerts %v; want both of the other host's and the one of the alert, and only MailRefused, for the full mailbox", got, f.alerts.List())
	}
	waits := func() int {
		return f.logged("a notification waits, because its recipient's mailbox takes none for now, and the next one is tried")
	}
	if waits() != 3 || f.failures() != 0 || strings.Contains(f.logs.String(), pat) || strings.Contains(f.logs.String(), "Mailbox full") {
		t.Errorf("the log of three emails for a full mailbox: %s; want a line for each that names neither the address nor the server's words, and no failure", f.logs)
	}

	// There is room again, and nobody asks before the wait is over. A guest who
	// arrives meanwhile is announced at once.
	f.server.Refuse(pat, "")
	f.now = f.now.Add(pace.Unstated - time.Second)
	f.restart()
	f.arrive("NYC", "Flo Six", "Sam Host", "")
	f.deliver()
	if got := f.lines(&seen); !slices.Equal(got, []string{sam + ": Flo Six has arrived"}) {
		t.Errorf("a second before the wait is over: emails %q, want only the new arrival's", got)
	}
	f.now = f.now.Add(time.Second)
	for range 2 {
		f.deliver()
	}
	if got := f.lines(&seen); !slices.Equal(got, []string{pat + ": Ada One has arrived", pat + ": Cy Three has arrived", pat + ": Dee Four" + day, cleared}) || len(f.alerts.List()) != 0 {
		t.Errorf("once the wait is over: emails %q, alerts %v; want the three that waited, once and in order, then the one that the alert is cleared, and no alert", got, f.alerts.List())
	}
	if kept := f.kept(); kept[placeKey+waitingList] != "" || kept[placeKey+missedList] != "" || waits() != 3 {
		t.Errorf("once the emails that waited are sent: stored settings %v, log %s; want neither list and no new line", kept, f.logs)
	}
}

// The position is past an email that waits, and past later ones that were
// sent. If the mail server fails when it is tried again, it neither is lost
// nor takes them back.
func TestEmailThatWaitedMeetsAnOutage(t *testing.T) {
	t.Parallel()
	f, seen := setup(t).hosts(), 0
	f.email("")
	f.deliver()
	f.server.Refuse(pat, "452 4.2.2 Mailbox full")
	f.arrive("NYC", "Ada One", "Pat Smith", "")
	f.arrive("NYC", "Bob Two", "Sam Host", "")
	f.deliver()
	f.server.Refuse(pat, "")
	f.server.RefuseAll("451 4.3.0 Try again later")
	f.now = f.now.Add(pace.Unstated)
	f.deliver()
	f.server.RefuseAll("")
	f.now = f.now.Add(pace.Unstated)
	for range 2 {
		f.deliver()
	}
	if got := f.lines(&seen); !slices.Equal(got, []string{sam + ": Bob Two has arrived", pat + ": Ada One has arrived"}) {
		t.Errorf("emails before and after an outage: %q, want the one that did not wait, then the one that did, once each", got)
	}
}

// A mailbox that stays full costs one attempt for each message in five
// minutes, and none once the message is an hour old. The log has one line for
// it. The address counts as refused after that, too.
func TestEmailForAFullMailboxIsGivenUpAfterAnHour(t *testing.T) {
	t.Parallel()
	f, seen := setup(t).hosts(), 0
	f.email("")
	f.deliver()
	tries := 0
	send := f.service.byMail.send
	full := &email.Failure{Recipient: true, Later: true}
	f.service.byMail.send = func(ctx context.Context, to string, n notice) error {
		if to == pat {
			tries++
			return full
		}
		return send(ctx, to, n)
	}
	f.arrive("NYC", "Ada One", "Pat Smith", "")
	f.expect("Bob Two", store.Person{Name: "Pat Smith", Mail: pat})
	for range 61 {
		f.deliver()
		f.now = f.now.Add(time.Minute)
	}
	// At the minutes 0, 5, 10 and so on to 60.
	if tries != 2*13 || f.logged("a notification waits, because its recipient's mailbox takes none for now, and the next one is tried") != 2 {
		t.Errorf("attempts to send two emails to a full mailbox in an hour: %d, log %s; want 26 and a line for each email", tries, f.logs)
	}
	f.service.byMail.send = send
	for range 6 {
		f.deliver()
		f.now = f.now.Add(time.Minute)
	}
	if got := f.lines(&seen); len(got) != 0 || tries != 2*13 || !slices.Equal(f.alerts.List(), []string{web.MailRefused}) {
		t.Errorf("more than an hour after two messages for a full mailbox, which now has room: emails %q, alerts %v; want none, and MailRefused", got, f.alerts.List())
	}
	f.now = f.now.Add(fresh)
	f.deliver()
	if kept := f.kept(); kept[placeKey+waitingList] != "" || kept[placeKey+missedList] == "" {
		t.Errorf("stored settings an hour later: %v, want no message that waits, and the address", kept)
	}
}

// The alerts address has a mailbox, too. Its email waits like any other, and
// then tells what the alerts are by that time.
func TestAlertEmailForAFullMailboxTellsTheLatest(t *testing.T) {
	t.Parallel()
	f, seen := setup(t).hosts(), 0
	f.deliver()
	f.server.Refuse(it, "450 4.2.1 Mailbox disabled")
	f.alerts.Set(web.BackupFailed, true)
	f.deliver()
	f.alerts.Set(web.UpdateFailed, true)
	f.server.Refuse(it, "")
	f.now = f.now.Add(pace.Unstated - time.Second)
	f.deliver()
	f.arrive("NYC", "Ada One", "Pat Smith", "")
	f.deliver()
	if got := f.lines(&seen); !slices.Equal(got, []string{pat + ": Ada One has arrived"}) || !f.alerts.Raised(web.MailRefused) {
		t.Errorf("while the mailbox of the alerts address takes nothing: emails %q, alerts %v; want only the arrival's, and MailRefused among them", got, f.alerts.List())
	}
	f.now = f.now.Add(time.Second)
	f.deliver()
	got := f.took(&seen)
	if len(got) != 1 || got[0].to != it || !has(got[0].text, "Raised: Words of backup_failed.", "Raised: Words of update_failed.", "Raised: Words of mail_refused.") {
		t.Errorf("once its wait is over: emails %+v, want one that names every alert", got)
	}
	f.deliver()
	f.deliver()
	if got := f.lines(&seen); !slices.Equal(got, []string{cleared}) || !slices.Equal(f.alerts.List(), []string{web.BackupFailed, web.UpdateFailed}) {
		t.Errorf("in the two runs after it: emails %q, alerts %v; want one, that the address is no longer refused, and the other two alerts", got, f.alerts.List())
	}
}

// On a full disk the list of the messages that wait cannot be stored. The
// position then does not pass the message, which would be lost with it.
func TestMessageThatWaitsSurvivesAFullDisk(t *testing.T) {
	t.Parallel()
	db, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
	f, seen := setupOn(t, db).hosts(), 0
	f.email("")
	f.deliver()
	f.server.Refuse(pat, "452 4.2.2 Mailbox full")
	f.arrive("NYC", "Ada One", "Pat Smith", "")
	f.arrive("NYC", "Bob Two", "Sam Host", "")
	full := errors.New("database or disk is full")
	// The first write is that of the refused address.
	faults.Fail("INSERT INTO setting", 1, full)
	if err := f.service.Deliver(t.Context(), f.now); !errors.Is(err, full) {
		t.Fatalf("a run that cannot store the list: error %v, want that of the database", err)
	}
	f.restart()
	f.server.Refuse(pat, "")
	f.deliver()
	if got := f.lines(&seen); !slices.Equal(got, []string{pat + ": Ada One has arrived", sam + ": Bob Two has arrived"}) {
		t.Errorf("emails once the disk has room: %q, want both arrivals' in order", got)
	}

	// Of the email about the alerts, neither the address nor the wait can be
	// stored. The one is in the log and the other fails the run.
	f.email(it)
	f.server.Refuse(it, "452 4.2.2 Mailbox full")
	f.alerts.Set(web.BackupFailed, true)
	faults.Fail("INSERT INTO setting", 0, full)
	faults.Fail("INSERT INTO setting", 0, full)
	if err := f.service.Deliver(t.Context(), f.now); !errors.Is(err, full) || f.logged("the list of rejected recipients could not be changed") != 1 {
		t.Errorf("an alert email for a full mailbox on a full disk: error %v, log %s; want that of the database, and a line for the address", err, f.logs)
	}
	f.server.Refuse(it, "")
	f.deliver()
	if got := f.lines(&seen); !slices.Equal(got, []string{raised}) {
		t.Errorf("emails once the disk has room again: %q, want the one of the alert", got)
	}
}
