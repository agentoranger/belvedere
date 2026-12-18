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

// Notification recipients are set on three pages: a site's front desk on
// Sites, the alert address on Notifications, and the person visited on
// Expected Guests, whose response says who is notified.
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

	// A site's front desk email address is optional, and an invalid address
	// is rejected.
	site := url.Values{"code": {"NYC"}, "name": {"New York"}, "zone": {"America/New_York"}, "desk": {" FrontDesk@example.com "}}
	code, body := post("/admin/sites", session, site)
	if now, _ := f.settings.Get().Site("NYC"); code != http.StatusOK || now.Desk != "FrontDesk@example.com" ||
		!strings.Contains(body, `name="desk" value="FrontDesk@example.com"`) || !strings.Contains(body, `name="desk" value="" maxlength="254" placeholder="No front desk email"`) {
		t.Errorf("saving a front desk email address for NYC: status %d, site %+v, body %s; want 200, the trimmed address stored and shown, and an empty front desk field with its placeholder", code, now, body)
	}
	site.Set("desk", "the front desk")
	if code, body := post("/admin/sites", session, site); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Front desk email address must be a single email address`) {
		t.Errorf("saving an invalid front desk email address: status %d, body %s; want 400 and the alert \"Front desk email address must be a single email address\"", code, body)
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

	// The alert address is saved whether email is on or off, and must be a
	// single address.
	if code, body := post("/admin/notifications", session, url.Values{"alerts": {" it@example.com "}}); code != http.StatusOK || f.mail.Settings().Alerts != "it@example.com" ||
		!strings.Contains(body, `name="alerts" value="it@example.com"`) || f.mail.On() {
		t.Errorf("saving the alert email address with email disabled: status %d, settings %+v, body %s; want 200, the trimmed address stored and shown, and email still off", code, f.mail.Settings(), body)
	}
	if code, body := post("/admin/notifications", session, url.Values{"alerts": {"it and ops"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, `role="alert">Alert email address must be a single email address`) || f.mail.Settings().Alerts != "it@example.com" {
		t.Errorf("saving an invalid alert email address: status %d, body %s; want 400, the alert \"Alert email address must be a single email address\", and the stored address unchanged", code, body)
	}

	// The person visited: one of the site's people with an email address,
	// the Host who enters the guest, and a name that matches no one.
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
		if at := strings.Index(body, `role="status">`); at >= 0 {
			said = body[at+len(`role="status">`):]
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

	// Saving the delivery settings wakes the notifier. While email is off,
	// the response for a new expected guest promises no notification, and
	// the notifier is not woken.
	if f.told != 1 {
		t.Errorf("the saves of the Notifications page woke the notifier %d times, want 1", f.told)
	}
	if said := enter("Ada Lovelace", "Alan Turing"); said != "Successfully registered the guest." || f.told != 1 {
		t.Errorf("registering a guest while email is disabled: status message %q, notifier woken %d times; want \"Successfully registered the guest.\" and 1", said, f.told)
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
	if said := enter("Bea Arthur", "Alan Turing"); said != "Successfully registered the guest. Alan Turing is notified by email now, and again when the guest checks in." || f.told != 3 {
		t.Errorf("registering a guest for a person with an email address: status message %q, notifier woken %d times; want the message that Alan Turing is notified by email, and 3", said, f.told)
	}
	if said := enter("Cy Young", "The here"); said != "Successfully registered the guest. You are notified by email when the guest checks in." || f.told != 3 {
		t.Errorf("registering a guest for the Host who enters the guest: status message %q, notifier woken %d times; want \"Successfully registered the guest. You are notified by email when the guest checks in.\" and 3", said, f.told)
	}
	for guest, visiting := range map[string]string{"Di Lane": "No Address", "Ed Wynn": "Somebody Else"} {
		if said := enter(guest, visiting); said != "Successfully registered the guest." || f.told != 3 {
			t.Errorf("registering %s with the host %s, for whom no email address is known: status message %q, notifier woken %d times; want \"Successfully registered the guest.\" and 3", guest, visiting, said, f.told)
		}
	}
	// Only one entry has a pending "guest scheduled" email: the one entered
	// while email was on, for a person with an address who did not enter the
	// guest.
	if names := owed(); len(names) != 1 || names[0] != "Bea Arthur" {
		t.Errorf("expected guests with a pending email notification: %v, want only \"Bea Arthur\"", names)
	}
	if len(server.Messages()) != 0 {
		t.Errorf("a page request sent an email directly: %+v; want no message at the SMTP server", server.Messages())
	}

	// The email delivery alert appears on every page, with the same text
	// that an alert email would use.
	f.alerts.Set(web.MailFailed, true)
	page := f.request("GET", "/admin/notifications", session, nil).Body.String()
	if words := f.admin.AlertSays(web.MailFailed); !strings.HasPrefix(words, "Email delivery failed. No email is sent until delivery succeeds.") || !strings.Contains(page, words) {
		t.Errorf("the text of the email delivery alert is %q; it lacks the expected prefix or is not shown on the Notifications page: %s", words, page)
	}
}
