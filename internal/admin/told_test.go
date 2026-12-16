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

// Who is told is set on three pages: a site's front desk on Sites, the
// alerts address on Notifications, and the person visited on Expected
// guests, whose answer says who is told.
func TestWhoIsToldIsSetOnThePages(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	session := f.signIn()
	post := func(path string, as map[string]string, form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", path, as, form)
		return w.Code, w.Body.String()
	}

	// A site's front desk has an address or none, and what is no address is
	// refused.
	site := url.Values{"code": {"NYC"}, "name": {"New York"}, "zone": {"America/New_York"}, "desk": {" FrontDesk@example.com "}}
	code, body := post("/admin/sites", session, site)
	if now, _ := f.settings.Get().Site("NYC"); code != http.StatusOK || now.Desk != "FrontDesk@example.com" ||
		!strings.Contains(body, `name="desk" value="FrontDesk@example.com"`) || !strings.Contains(body, `name="desk" value="" maxlength="254" placeholder="No front desk email address"`) {
		t.Errorf("a front desk's address: %d %+v %s", code, now, body)
	}
	site.Set("desk", "the front desk")
	if code, body := post("/admin/sites", session, site); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Front desk email address must be a single email address`) {
		t.Errorf("a front desk's address that is none: %d %s", code, body)
	}
	added := url.Values{"code": {"LAX"}, "zone": {"America/Gotham"}, "desk": {"lax@example.com"}}
	if code, body := post("/admin/sites", session, added); code != http.StatusBadRequest || !strings.Contains(body, `name="desk" value="lax@example.com"`) {
		t.Errorf("a refused new site does not keep its front desk's address: %d %s", code, body)
	}
	site.Set("desk", "")
	if code, _ := post("/admin/sites", session, site); code != http.StatusOK {
		t.Errorf("no front desk's address: %d", code)
	} else if now, _ := f.settings.Get().Site("NYC"); now.Desk != "" {
		t.Errorf("the address stayed: %+v", now)
	}

	// The alerts address is kept whether email is on or off, and has to be
	// one address.
	if code, body := post("/admin/notifications", session, url.Values{"alerts": {" it@example.com "}}); code != http.StatusOK || f.mail.Settings().Alerts != "it@example.com" ||
		!strings.Contains(body, `name="alerts" value="it@example.com"`) || f.mail.On() {
		t.Errorf("the alerts address: %d %+v %s", code, f.mail.Settings(), body)
	}
	if code, body := post("/admin/notifications", session, url.Values{"alerts": {"it and ops"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, `role="alert">Alert email address must be a single email address`) || f.mail.Settings().Alerts != "it@example.com" {
		t.Errorf("an alerts address that is none: %d %s", code, body)
	}

	// The person visited: one of the site's people with an address, the Host
	// in person, and a name that is nobody's.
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
			t.Fatalf("%s visiting %s: %d %s", guest, visiting, code, body)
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

	// A save of how messages leave wakes whoever tells people. While email
	// is off, a guest's entry promises nothing and wakes nobody.
	if f.told != 1 {
		t.Errorf("the saves of the Notifications page woke %d times", f.told)
	}
	if said := enter("Ada Lovelace", "Alan Turing"); said != "Guest registered." || f.told != 1 {
		t.Errorf("while email is off: %q, woken %d times", said, f.told)
	}

	server, err := smtptest.Start("127.0.0.1:0", smtptest.StartTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	smtp := url.Values{"way": {"smtp"}, "from": {"visitors@example.com"}, "smtp_host": {server.Host()}, "smtp_port": {strconv.Itoa(server.Port())},
		"smtp_ca": {string(server.CA())}, "alerts": {"it@example.com"}}
	if code, body := post("/admin/notifications", session, smtp); code != http.StatusOK || !f.mail.On() || f.told != 2 {
		t.Fatalf("turning email on: %d, woken %d times: %s", code, f.told, body)
	}
	if said := enter("Bea Arthur", "Alan Turing"); said != "Guest registered. Alan Turing is notified by email now, and again when the guest checks in." || f.told != 3 {
		t.Errorf("a person with an address: %q, woken %d times", said, f.told)
	}
	if said := enter("Cy Young", "The here"); said != "Guest registered. You are notified by email when the guest checks in." || f.told != 3 {
		t.Errorf("the Host's own guest: %q, woken %d times", said, f.told)
	}
	for guest, visiting := range map[string]string{"Di Lane": "No Address", "Ed Wynn": "Somebody Else"} {
		if said := enter(guest, visiting); said != "Guest registered." || f.told != 3 {
			t.Errorf("%s visiting %s: %q, woken %d times", guest, visiting, said, f.told)
		}
	}
	// Owed the message that a guest is scheduled: the one entered while
	// email is on for a person with an address who did not enter the guest.
	if names := owed(); len(names) != 1 || names[0] != "Bea Arthur" {
		t.Errorf("owed a message: %v", names)
	}
	if len(server.Messages()) != 0 {
		t.Errorf("a page sent a message by itself: %+v", server.Messages())
	}

	// The alert that no message leaves stands on every page, in the words a
	// message of the alerts would have for it.
	f.alerts.Set(web.MailFailed, true)
	page := f.request("GET", "/admin/notifications", session, nil).Body.String()
	if words := f.admin.AlertSays(web.MailFailed); !strings.HasPrefix(words, "Email delivery failed. No email is sent until delivery succeeds.") || !strings.Contains(page, words) {
		t.Errorf("the alert's words %q are not on the page: %s", words, page)
	}
}
