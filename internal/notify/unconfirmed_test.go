package notify

import (
	"context"
	"net/http/httptrace"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// graph turns email on through the tenant in place of the mail server.
func (f *fixture) graph() {
	f.t.Helper()
	f.tenant.Mailboxes = map[string]bool{sender: true}
	if err := f.mail.Save(email.Settings{Way: email.Graph, From: sender, Alerts: it}, ""); err != nil {
		f.t.Fatal(err)
	}
}

// unconfirmed returns how often the log says that an email was not confirmed.
func (f *fixture) unconfirmed() int {
	return f.logged("the mail server did not confirm a notification, which may have been delivered and is not sent again")
}

// A server that took a message's data and did not confirm it, in time or at all,
// may have delivered it. The message is not sent again each minute, which would
// deliver a copy every minute for an hour, and the channel is not failing.
func TestEmailUnconfirmedAfterItsDataIsNotSentAgain(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if err := f.store.SetSitePeople(t.Context(), "NYC", []store.Person{{Key: pat, Name: "Pat Smith", Mail: pat}}); err != nil {
		t.Fatal(err)
	}
	f.deliver()
	seen := len(f.server.Messages())
	f.server.Mute(true)
	f.arrive("NYC", "Ada One", "Pat Smith", "")
	for range 3 {
		f.deliver()
		f.now = f.now.Add(time.Minute)
	}
	if got := f.took(&seen); len(got) != 1 || f.alerts.Raised(web.MailFailed) || f.failures() != 0 || f.unconfirmed() != 1 {
		t.Errorf("an arrival whose email the server took and did not confirm, after three runs: emails taken %+v, alerts %v, failures logged %d, log %s; want one, no alert, no failure, and one line for the email",
			got, f.alerts.List(), f.failures(), f.logs)
	}
}

// doubtful returns how often the log says that no email is confirmed.
func (f *fixture) doubtful() int {
	return f.logged("the mail server does not confirm notifications, which may not arrive")
}

// Microsoft's gateway answers 504 once it has waited too long for Exchange
// Online, which may send the message all the same. If it also asks to be
// called later, the next message waits until then. The second such answer in
// a row raises the alert.
func TestEmailAnsweredTooLateByMicrosoftIsNotSentAgain(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.graph()
	f.deliver()
	f.tenant.Late, f.tenant.RetryAfter = true, "120"
	f.arrive("NYC", "Ada One", "Somebody Typed", "")
	f.arrive("NYC", "Bob Two", "Somebody Typed", "")
	for minute, want := range []int{1, 1, 2, 2, 2} {
		f.deliver()
		if got := len(f.tenant.Mail()); got != want || f.alerts.Raised(web.MailFailed) != (want == 2) || f.doubtful() != want-1 || f.failures() != 0 {
			t.Errorf("two arrivals whose emails Microsoft answers with 504 and a request to wait two minutes, %d minutes later: emails sent %d, alerts %v, log %s; want %d, and with the second the MailFailed alert and one line that no email is confirmed",
				minute, got, f.alerts.List(), f.logs, want)
		}
		f.now = f.now.Add(time.Minute)
	}
}

// An email that is not confirmed may arrive all the same. After the second in
// a row the server confirms none, and each may be lost: the alert is raised
// and the reason logged once, also over a restart, until an email is
// confirmed. Neither time without an email nor a rejected address ends the
// row.
func TestSecondUnconfirmedEmailInARowRaisesTheAlert(t *testing.T) {
	t.Parallel()
	f := setup(t)
	people := []store.Person{{Key: pat, Name: "Pat Smith", Mail: pat}, {Key: "gone@example.com", Name: "Gone Away", Mail: "gone@example.com"}}
	if err := f.store.SetSitePeople(t.Context(), "NYC", people); err != nil {
		t.Fatal(err)
	}
	f.server.Refuse("gone@example.com", "550 5.1.1 No such user")
	f.deliver()
	seen := len(f.server.Messages())
	const again = "the service starts again"
	for i, step := range []struct {
		what string
		// host is told of an arrival, if one is named, by a server that
		// confirms emails or does not.
		host     string
		confirms bool
		// emails is how many the server takes, raised whether the alert is
		// then raised, and reasons how often the log has had its reason.
		emails  int
		raised  bool
		reasons int
	}{
		{"one is not confirmed", "Pat Smith", false, 1, false, 0},
		{"the next one is confirmed", "Pat Smith", true, 1, false, 0},
		{"one is not confirmed after it", "Pat Smith", false, 1, false, 0},
		{"nothing is due", "", false, 0, false, 0},
		{"an address is rejected", "Gone Away", false, 0, false, 0},
		{"the second in a row is not confirmed", "Pat Smith", false, 1, true, 1},
		{"the third in a row is not confirmed", "Pat Smith", false, 1, true, 1},
		{again, "", false, 0, true, 1},
		{"one is confirmed", "Pat Smith", true, 1, false, 1},
		{"one is not confirmed after it", "Pat Smith", false, 1, false, 1},
	} {
		if step.what == again {
			f.restart()
		}
		f.server.Mute(!step.confirms)
		if step.host != "" {
			f.arrive("NYC", "Guest "+strconv.Itoa(i), step.host, "")
		}
		f.deliver()
		if got := f.took(&seen); len(got) != step.emails || f.alerts.Raised(web.MailFailed) != step.raised || f.doubtful() != step.reasons || f.failures() != 0 {
			t.Errorf("step %d, %s: emails taken %d, alerts %v, log %s; want %d, the MailFailed alert raised %v, and its reason logged %d times",
				i, step.what, len(got), f.alerts.List(), f.logs, step.emails, step.raised, step.reasons)
		}
		f.now = f.now.Add(time.Minute)
	}
}

// The alert of emails that are not confirmed says nothing about a failure that
// follows them. The log gets its reason, once, although the alert stands.
func TestFailureAfterUnconfirmedEmailsIsLoggedOnce(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.deliver()
	f.server.Mute(true)
	for _, guest := range []string{"Ada One", "Bob Two"} {
		f.arrive("NYC", guest, "Somebody Typed", "")
		f.deliver()
	}
	if !f.alerts.Raised(web.MailFailed) || f.doubtful() != 1 || f.failures() != 0 {
		t.Fatalf("after two emails that the server did not confirm: alerts %v, log %s; want the MailFailed alert, one line that no email is confirmed and no failure", f.alerts.List(), f.logs)
	}
	for i, code := range []string{"554", "553", "550"} {
		if code == "550" {
			// The service starts again and raises the alert, whose reason is
			// not stored.
			f.restart()
		}
		f.server.RefuseAll(code + " 5.7.1 Relaying denied")
		f.arrive("NYC", "Guest "+code, "Somebody Typed", "")
		for range 3 {
			f.deliver()
		}
		if !f.alerts.Raised(web.MailFailed) || f.failures() != i+1 || !has(f.logs.String(), `"mail_error":"the SMTP server did not accept the message (`+code+`)"`) {
			t.Errorf("an email that the server refuses with %s in three runs, after one that it did not confirm: alerts %v, log %s; want the MailFailed alert and the reason in the log once", code, f.alerts.List(), f.logs)
		}
		// The server takes the email and does not confirm it.
		f.server.RefuseAll("")
		f.deliver()
	}
}

// While a server takes emails and confirms none, each can cost its whole time
// limit, and Teams and every other per-minute job wait for the run to end. So
// one email goes in a run, each once and in order, the alert email last, and
// nothing else is held back.
func TestUnconfirmedEmailIsTheLastOfItsRun(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ada, feeds := f.ada(), 0
	f.inTeams(true)
	f.deliver()
	seen := len(f.server.Messages())
	f.server.Mute(true)
	f.arrive("NYC", "Bob Two", ada.Name, "")
	f.arrive("NYC", "Cy Three", ada.Name, "")
	f.expect("Jane Doe", store.Person{Name: ada.Name, Mail: ada.Mail, Entra: ada.ID})
	f.alerts.Set(web.BackupFailed, true)
	for run, want := range []string{"Bob Two has arrived", "Cy Three has arrived", "Jane Doe is scheduled to visit you on Friday, December 11, 2026", "Belvedere: alert raised"} {
		f.deliver()
		if got := f.took(&seen); len(got) != 1 || got[0].subject != want {
			t.Errorf("run %d while the server confirms no email: emails taken %+v, want only %q", run+1, got, want)
		}
		if run == 0 {
			if told := f.notified(&feeds); len(told) != 3 {
				t.Errorf("Teams notifications in the same run: %+v, want all three", told)
			}
		}
	}
	f.server.Mute(false)
	f.arrive("NYC", "Dee Four", ada.Name, "")
	f.arrive("NYC", "Eve Five", ada.Name, "")
	f.deliver()
	if got := f.took(&seen); len(got) != 2 || got[0].subject != "Dee Four has arrived" || got[1].subject != "Eve Five has arrived" {
		t.Errorf("a run once the server confirms emails again: emails taken %+v, want both arrivals", got)
	}
}

// Microsoft has the email and has not answered yet when the service stops. A
// stop says nothing about the email, so it is sent after the restart: nobody
// goes without it, and somebody may get it twice.
func TestEmailInterruptedByAStopIsSentAfterTheRestart(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.graph()
	f.deliver()
	// With a token at hand, the one request of the delivery is the email.
	if _, err := f.m365.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.arrive("NYC", "Ada One", "Somebody Typed", "")
	f.tenant.Stalled.Store(true)
	var written atomic.Bool
	run, stop := context.WithCancel(httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { written.Store(true) },
	}))
	defer stop()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		// It reports the stop, which the scheduler does not log.
		_ = f.service.Deliver(run, f.now)
	}()
	for deadline := time.Now().Add(10 * time.Second); !written.Load() || len(f.tenant.Mail()) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for Microsoft to have the email")
		}
	}
	stop()
	<-stopped
	f.restart()
	f.tenant.Stalled.Store(false)
	for range 2 {
		f.deliver()
	}
	if got := len(f.tenant.Mail()); got != 2 || f.unconfirmed() != 0 || len(f.alerts.List()) != 0 {
		t.Errorf("an email that Microsoft had taken when the service stopped: sent %d times, lines that it is not confirmed %d, alerts %v; want once more after the restart, and neither", got, f.unconfirmed(), f.alerts.List())
	}
}
