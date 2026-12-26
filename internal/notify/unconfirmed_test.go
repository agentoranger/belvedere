package notify

import (
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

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
	if got := f.took(&seen); len(got) != 1 || f.alerts.Raised(web.MailFailed) || f.failures() != 0 {
		t.Errorf("an arrival whose email the server took and did not confirm, after three runs: emails taken %+v, alerts %v, failures logged %d; want one, no alert and none logged",
			got, f.alerts.List(), f.failures())
	}
	if !strings.Contains(f.logs.String(), `"msg":"the mail server did not confirm a notification, which may have been delivered and is not sent again"`) {
		t.Errorf("the log lacks the line for a notification the server did not confirm: %s", f.logs)
	}
}

// Microsoft's gateway answers 504 once it has waited too long for Exchange
// Online, which may send the message all the same. If it also asks to be
// called later, the next message waits until then.
func TestEmailAnsweredTooLateByMicrosoftIsNotSentAgain(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.tenant.Mailboxes = map[string]bool{sender: true}
	if err := f.mail.Save(email.Settings{Way: email.Graph, From: sender}, ""); err != nil {
		t.Fatal(err)
	}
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
