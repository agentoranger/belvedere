package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/smtptest"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// Recipients are set on three pages: front desk on Sites, alert address on
// Notifications, person visited on Expected Guests, which says who is told.
func TestNotificationRecipientSettings(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	session := f.signIn()
	post := func(path string, as map[string]string, form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", path, as, form)
		return w.Code, w.Body.String()
	}

	// The front desk address is optional; an invalid one is rejected.
	site := url.Values{"code": {"NYC"}, "name": {"New York"}, "zone": {"America/New_York"}, "desk": {" FrontDesk@example.com "}}
	code, body := post("/admin/sites", session, site)
	if now, _ := f.settings.Get().Site("NYC"); code != http.StatusOK || now.Desk != "FrontDesk@example.com" ||
		!strings.Contains(body, `name="desk" value="FrontDesk@example.com"`) || !strings.Contains(body, `name="desk" value="" maxlength="254" placeholder="None"`) {
		t.Errorf("saving a front desk email address for NYC: status %d, site %+v, body %s; want 200, the trimmed address stored and shown, and an empty front desk field with its placeholder", code, now, body)
	}
	site.Set("desk", "the front desk")
	if code, body := post("/admin/sites", session, site); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Front desk email must be a single email address`) ||
		!strings.Contains(body, `name="desk" value="the front desk" maxlength="254" placeholder="None" spellcheck="false" autocomplete="off" form="site-NYC"`) {
		t.Errorf("saving an invalid front desk email address: status %d, body %s; want 400, the alert \"Front desk email must be a single email address\" and the row as it was sent", code, body)
	}
	added := url.Values{"add": {"1"}, "code": {"LAX"}, "zone": {"America/Gotham"}, "desk": {"lax@example.com"}}
	if code, body := post("/admin/sites", session, added); code != http.StatusBadRequest || !strings.Contains(body, `name="desk" value="lax@example.com"`) {
		t.Errorf("adding a site with an unknown time zone: status %d, body %s; want 400 and the form with the entered front desk email address", code, body)
	}
	site.Set("desk", "")
	if code, _ := post("/admin/sites", session, site); code != http.StatusOK {
		t.Errorf("clearing the front desk email address: status %d, want 200", code)
	} else if now, _ := f.settings.Get().Site("NYC"); now.Desk != "" {
		t.Errorf("the front desk email address was not cleared: site %+v", now)
	}

	// The alert address saves with email on or off and must be one address.
	if code, body := post("/admin/notifications", session, url.Values{"alerts": {" it@example.com "}}); code != http.StatusOK || f.mail.Settings().Alerts != "it@example.com" ||
		!strings.Contains(body, `name="alerts" value="it@example.com"`) || f.mail.On() {
		t.Errorf("saving the alert email address with email disabled: status %d, settings %+v, body %s; want 200, the trimmed address stored and shown, and email still off", code, f.mail.Settings(), body)
	}
	if code, body := post("/admin/notifications", session, url.Values{"alerts": {"it and ops"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, `role="alert">Alert email address must be a single email address`) || f.mail.Settings().Alerts != "it@example.com" {
		t.Errorf("saving an invalid alert email address: status %d, body %s; want 400, the alert \"Alert email address must be a single email address\", and the stored address unchanged", code, body)
	}

	// The person visited: a site person with an address, the entering Host,
	// and a name matching no one.
	here := f.local("here", store.RoleHost, "NYC")
	if err := f.store.SetUserMail(ctx, here.ID, "Here@example.com"); err != nil {
		t.Fatal(err)
	}
	alan := store.Person{Key: "alan@example.com", Name: "Alan Turing", Mail: "alan.turing@example.com", UPN: "alan@example.com"}
	if err := f.store.SetSitePeople(ctx, "NYC", []store.Person{alan, {Key: "name:No Address", Name: "No Address"}}); err != nil {
		t.Fatal(err)
	}
	host := f.as("here")
	enter := func(guest, visiting string) string {
		t.Helper()
		form := url.Values{"site": {"NYC"}, "day": {f.day(0)}, "name": {guest}, "host": {visiting}, "purpose": {"A demonstration"}}
		code, body := post("/admin/expected", host, form)
		said := ""
		if _, after, ok := strings.Cut(body, `role="status">`); ok {
			said = after
			said = said[:strings.Index(said, "</p>")]
		}
		if code != http.StatusOK {
			t.Fatalf("registering %s with the host %s: status %d, body %s; want 200", guest, visiting, code, body)
		}
		return said
	}
	owed := func() (names []string) {
		t.Helper()
		list, err := f.store.Untold(ctx, store.ByMail, f.now.Add(-1))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range list {
			names = append(names, e.Name)
		}
		return names
	}

	// Saving delivery settings wakes the notifier, which ends a channel's
	// wait. A new guest's message only starts a delivery, so a server that
	// asked to be called later is not called early. With email off, a new
	// guest's response promises nothing and wakes nothing.
	if f.told != 1 {
		t.Errorf("the saves of the Notifications page woke the notifier %d times, want 1", f.told)
	}
	if said := enter("Ada Lovelace", "Alan Turing"); said != "Successfully registered the guest." || f.told != 1 || f.owed != 0 {
		t.Errorf("registering a guest while email is disabled: status message %q, the page's wake-ups %d, deliveries started for a guest %d; want \"Successfully registered the guest.\", 1 and 0", said, f.told, f.owed)
	}

	server, err := smtptest.Start("127.0.0.1:0", smtptest.StartTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	smtp := url.Values{"way": {"smtp"}, "from": {"visitors@example.com"}, "smtp_host": {server.Host()}, "smtp_port": {strconv.Itoa(server.Port())},
		"smtp_ca": {string(server.CA())}, "alerts": {"it@example.com"}}
	if code, body := post("/admin/notifications", session, smtp); code != http.StatusOK || !f.mail.On() || f.told != 2 {
		t.Fatalf("enabling email through SMTP: status %d, notifier woken %d times, body %s; want 200, email on, and 2", code, f.told, body)
	}
	if said := enter("Bea Arthur", "Alan Turing"); said != "Successfully registered the guest. Alan Turing is notified by email now, and again when the guest checks in." || f.told != 2 || f.owed != 1 {
		t.Errorf("registering a guest for a person with an email address: status message %q, the page's wake-ups %d, deliveries started for a guest %d; want the message that Alan Turing is notified by email, 2 and 1", said, f.told, f.owed)
	}
	if said := enter("Cy Young", "The here"); said != "Successfully registered the guest. You are notified by email when the guest checks in." || f.told != 2 || f.owed != 1 {
		t.Errorf("registering a guest for the Host who enters the guest: status message %q, the page's wake-ups %d, deliveries started for a guest %d; want \"Successfully registered the guest. You are notified by email when the guest checks in.\", 2 and 1", said, f.told, f.owed)
	}
	for guest, visiting := range map[string]string{"Di Lane": "No Address", "Ed Wynn": "Somebody Else"} {
		if said := enter(guest, visiting); said != "Successfully registered the guest. "+visiting+" is not notified." || f.told != 2 || f.owed != 1 {
			t.Errorf("registering %s with the host %s, for whom no email address is known: status message %q, the page's wake-ups %d, deliveries started for a guest %d; want that the host is not notified, 2 and 1", guest, visiting, said, f.told, f.owed)
		}
	}
	// Only one "guest scheduled" email is pending: entered with email on,
	// for a person with an address who did not enter the guest.
	if names := owed(); len(names) != 1 || names[0] != "Bea Arthur" {
		t.Errorf("expected guests with a pending email notification: %v, want only \"Bea Arthur\"", names)
	}
	if len(server.Messages()) != 0 {
		t.Errorf("a page request sent an email directly: %+v; want no message at the SMTP server", server.Messages())
	}

	// The delivery alert is on every page, in an alert email's words. Raised
	// while no email had a result yet, it is from before a restart, and it can
	// stand for either of the two things that raise it.
	f.alerts.Set(web.MailFailed, true)
	page := f.request("GET", "/admin/notifications", session, nil).Body.String()
	if words := f.admin.AlertSays(web.MailFailed); words != "Email delivery failed or was not confirmed before the service restarted. Emails may not arrive. Send a test email on the Notifications page for details." || !strings.Contains(page, words) {
		t.Errorf("the text of the email delivery alert after a restart is %q; it is not the expected one or not shown on the Notifications page: %s", words, page)
	}
	// A server that takes emails and confirms none gets each one all the same,
	// so the banner does not say that none is sent.
	server.Mute(true)
	const doubtful = "The mail server does not confirm emails. They may not arrive. Send a test email on the Notifications page for details."
	test := url.Values{"to": {"it@example.com"}}
	if code, body := post("/admin/notifications/test", session, test); code != http.StatusGatewayTimeout || !strings.Contains(body, doubtful) || strings.Contains(body, "No email is sent") {
		t.Errorf("a test email that the mail server does not confirm, while the alert is raised: status %d, body %s; want 504 and the alert's text %q", code, body, doubtful)
	}
	if words := f.admin.AlertSays(web.BackupFailed); words != "The last backup failed. See the Backups page." {
		t.Errorf("the text of the backup alert while the mail server confirms no email is %q, want its own", words)
	}
	server.RefuseAll("554 5.7.1 Relaying denied")
	if code, body := post("/admin/notifications/test", session, test); code != http.StatusBadGateway || !strings.Contains(body, "No email is sent until delivery succeeds.") || strings.Contains(body, doubtful) {
		t.Errorf("a test email that fails after it: status %d, body %s; want 502 and the alert's text for a failing delivery", code, body)
	}
	// A Host sees no alert, so the response does not promise an email either.
	// The delivery is tried all the same: the server may work again.
	if said := enter("Flo Rida", "Alan Turing"); said != "Successfully registered the guest. Notification delivery is failing, so Alan Turing may not be notified." || f.owed != 2 {
		t.Errorf("registering a guest while email delivery fails: status message %q, deliveries started for a guest %d; want that Alan Turing may not be notified, and 2", said, f.owed)
	}
}
