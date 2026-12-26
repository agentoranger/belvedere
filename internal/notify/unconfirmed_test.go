package notify

import (
	"context"
	"net/http/httptrace"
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

// Microsoft's gateway answers 504 once it has waited too long for Exchange
// Online, which may send the message all the same. If it also asks to be
// called later, the next message waits until then.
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
		if got := len(f.tenant.Mail()); got != want || f.alerts.Raised(web.MailFailed) || f.failures() != 0 {
			t.Errorf("two arrivals whose emails Microsoft answers with 504 and a request to wait two minutes, %d minutes later: emails sent %d, alerts %v, failures logged %d; want %d, no alert and none logged",
				minute, got, f.alerts.List(), f.failures(), want)
		}
		f.now = f.now.Add(time.Minute)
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
	// With a token at hand, the one request of the delivery is the email, and
	// it goes over a connection made for it.
	if _, err := f.m365.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.m365.Client().CloseIdleConnections()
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
