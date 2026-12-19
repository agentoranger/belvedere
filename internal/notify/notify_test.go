package notify

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/m365test"
	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/smtptest"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
	frontend "github.com/agentoranger/belvedere/web"
)

// start is 10:00 AM in New York on the test date, a Thursday.
var start = time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

// The email addresses used in the tests.
const (
	sender = "visitors@example.com"
	it     = "it@example.com"
	desk   = "frontdesk@example.com"
	pat    = "pat@example.com"
)

// fixture is the service over a database with two sites (one with a front
// desk address), a mail server that accepts every message, and a tenant
// with Teams.
type fixture struct {
	t       *testing.T
	store   *store.Store
	live    *settings.Live
	mail    *email.Service
	m365    *m365.Service
	tenant  *oidctest.Provider
	server  *smtptest.Server
	alerts  *web.Alerts
	service *Service
	// options is the complete set of options the service was made with,
	// and mailing the options of the email service. dir is the data
	// directory.
	options Options
	mailing email.Options
	dir     string
	logs    *bytes.Buffer
	nda     store.NDA
	kiosks  map[string]store.Kiosk
	now     time.Time
	visits  int
}

func setup(t *testing.T) *fixture {
	t.Helper()
	ctx := t.Context()
	f := &fixture{t: t, alerts: &web.Alerts{}, logs: &bytes.Buffer{}, kiosks: map[string]store.Kiosk{}, now: start}
	var err error
	f.store = storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open)
	pictures, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pictures.Close() })
	library, err := media.Open(pictures)
	if err != nil {
		t.Fatal(err)
	}
	if f.live, err = settings.Load(ctx, f.store, "v0-test", library); err != nil {
		t.Fatal(err)
	}
	for code, site := range map[string][2]string{"NYC": {"Head Office", desk}, "PIT": {"The Works", ""}} {
		if err := f.live.SaveSite(ctx, code, site[0], "America/New_York", site[1]); err != nil {
			t.Fatal(err)
		}
		_, enroll, err := f.store.CreateKiosk(ctx, code, "Lobby", start)
		if err != nil {
			t.Fatal(err)
		}
		token, err := f.store.Enroll(ctx, enroll, nil, start)
		if err != nil {
			t.Fatal(err)
		}
		kiosk, err := f.store.KioskByToken(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		f.kiosks[kiosk.Site] = kiosk
	}
	if f.nda, err = f.store.PublishNDA(ctx, "Keep it confidential.", "admin@example.com", start); err != nil {
		t.Fatal(err)
	}

	// The tenant, and a registration in it with an uploaded certificate.
	dir := t.TempDir()
	f.tenant, _, f.m365 = m365test.Tenant(t, dir, nil, true)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	f.dir, f.mailing = dir, email.Options{Root: root, M365: f.m365, Templates: frontend.Templates, Now: func() time.Time { return f.now }}
	if f.mail, err = email.Open(f.mailing); err != nil {
		t.Fatal(err)
	}
	if f.server, err = smtptest.Start("127.0.0.1:0", smtptest.StartTLS); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.server.Close() })
	f.email(it)

	f.options = Options{
		Store: f.store, Mail: f.mail, M365: f.m365, Settings: f.live, Alerts: f.alerts, Now: func() time.Time { return f.now },
		Words:  func(code string) string { return "Words of " + code + "." },
		Logger: slog.New(slog.NewJSONHandler(f.logs, nil)),
	}
	if f.service, err = New(f.options); err != nil {
		t.Fatal(err)
	}
	return f
}

// email turns email on, through the fixture's server, with the given
// alerts address, which may be empty.
func (f *fixture) email(alerts string) {
	f.t.Helper()
	err := f.mail.Save(email.Settings{Way: email.SMTP, From: sender, Host: f.server.Host(), Port: f.server.Port(), Security: email.StartTLS,
		CA: string(f.server.CA()), Alerts: alerts}, "")
	if err != nil {
		f.t.Fatal(err)
	}
}

// restart starts the service again, as a new process does: with no alert
// raised, over the same record and the same data directory.
func (f *fixture) restart() {
	f.t.Helper()
	var err error
	if f.mail, err = email.Open(f.mailing); err != nil {
		f.t.Fatal(err)
	}
	f.alerts = &web.Alerts{}
	f.options.Mail, f.options.Alerts = f.mail, f.alerts
	if f.service, err = New(f.options); err != nil {
		f.t.Fatal(err)
	}
}

// failures returns how often the log says that a channel fails.
func (f *fixture) failures() int {
	return strings.Count(f.logs.String(), `"msg":"a notification could not be sent, and none is sent until the problem is fixed"`)
}

// deliver runs the scheduler's per-minute job.
func (f *fixture) deliver() {
	f.t.Helper()
	if err := f.service.Deliver(f.t.Context(), f.now); err != nil {
		f.t.Fatal(err)
	}
}

// arrive checks in a guest at a site to visit a host, with or without an
// expected guest entry.
func (f *fixture) arrive(site, guest, host, expected string) string {
	f.t.Helper()
	f.visits++
	id := storetest.VisitID(10 + f.visits)
	d := visit.Detail{VisitID: id, Name: guest, Company: "Acme Tooling", Host: host, Purpose: "Meeting", USPerson: true}
	if _, err := f.store.CheckIn(f.t.Context(), f.kiosks[site], d, f.nda.ID, expected, true, f.now); err != nil {
		f.t.Fatal(err)
	}
	return id
}

// expect enters an expected guest, for a selected person or for a name
// only.
func (f *fixture) expect(guest string, person store.Person) store.Expected {
	f.t.Helper()
	e, err := f.store.Expect(f.t.Context(), store.Expected{Site: "NYC", Day: "2026-12-11", Name: guest, Company: "Acme Tooling",
		Host: person.Name, Person: person, Purpose: "Meeting", EnteredBy: "Hal Host"}, f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	return e
}

// letter is a received message, as its recipient sees it.
type letter struct {
	to, subject, text string
}

// took returns the messages the server received since the last call.
func (f *fixture) took(seen *int) []letter {
	f.t.Helper()
	var list []letter
	messages := f.server.Messages()
	for _, m := range messages[*seen:] {
		subject, text, err := smtptest.Read(m.Data)
		if err != nil || len(m.To) != 1 || m.From != sender {
			f.t.Fatalf("received message: from %s, to %v, read error %v; want the configured sender and exactly one recipient", m.From, m.To, err)
		}
		list = append(list, letter{to: m.To[0], subject: subject, text: text})
	}
	*seen = len(messages)
	return list
}

// has reports whether text contains every one of the given strings.
func has(text string, words ...string) bool {
	return !slices.ContainsFunc(words, func(word string) bool { return !strings.Contains(text, word) })
}

// The person a Host selected is notified once when the guest is scheduled
// and once when the guest arrives, and the log names neither of them.
func TestSelectedHostNotifiedWhenScheduledAndOnArrival(t *testing.T) {
	t.Parallel()
	f := setup(t)
	seen := 0
	f.deliver()
	entry := f.expect("Jane Doe", store.Person{Name: "Pat Smith", Mail: pat, UPN: pat})
	// A Host who entered their own guest is notified only of the arrival.
	own, err := f.store.Expect(t.Context(), store.Expected{Site: "NYC", Day: "2026-12-11", Name: "Own Guest", Host: "Hal Host",
		Person: store.Person{Name: "Hal Host", Mail: "hal@example.com"}, Purpose: "Meeting", EnteredBy: "Hal Host", Told: true}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	// A name that matches nobody has no address to notify.
	f.expect("Typed Guest", store.Person{Name: "Somebody Typed"})

	for range 2 {
		f.deliver()
	}
	got := f.took(&seen)
	if len(got) != 1 || got[0].to != pat || got[0].subject != "Jane Doe is scheduled to visit you on Friday, December 11, 2026" ||
		!has(got[0].text, "A guest is scheduled for you", "Jane Doe from Acme Tooling is expected at Head Office on Friday, December 11, 2026.",
			"Guest: Jane Doe", "Company: Acme Tooling", "Site: Head Office", "Registered by: Hal Host", "You will be notified again when the guest checks in.") {
		t.Fatalf("emails sent for a scheduled guest: %+v, want one scheduled-guest email to the selected person", got)
	}

	f.now = f.now.Add(10 * time.Minute)
	arrived := f.arrive("NYC", "Jane Doe", "Pat Smith", entry.ID)
	f.arrive("NYC", "Own Guest", "Hal Host", own.ID)
	for range 2 {
		f.deliver()
	}
	got = f.took(&seen)
	if len(got) != 2 || got[0].to != pat || got[0].subject != "Jane Doe has arrived" ||
		!has(got[0].text, "Your guest checked in at Head Office at 10:10 AM.", "Guest: Jane Doe", "Company: Acme Tooling", "Site: Head Office",
			"Checked in: Dec 10, 2026, 10:10 AM EST", "Registered by: Hal Host", "You received this notification because you are the host for this visit.") {
		t.Errorf("emails sent after two arrivals: %+v, want two, the first an arrival email to the selected person", got)
	}
	if len(got) == 2 && (got[1].to != "hal@example.com" || got[1].subject != "Own Guest has arrived") {
		t.Errorf("arrival email to the Host who entered their own guest: %+v, want recipient hal@example.com and subject \"Own Guest has arrived\"", got[1])
	}

	logs := f.logs.String()
	if !has(logs, `"msg":"a notification was sent"`, `"message":"scheduled"`, `"expected":"`+entry.ID+`"`, `"message":"arrival"`, `"visit":"`+arrived+`"`, `"site":"NYC"`) {
		t.Errorf("the log lacks the entries for the scheduled and the arrival notification: %s", logs)
	}
	for _, private := range []string{pat, "Pat Smith", "Jane Doe", "hal@example.com"} {
		if strings.Contains(logs, private) {
			t.Errorf("the log contains the name or address %s: %s", private, logs)
		}
	}
	if len(f.alerts.List()) != 0 {
		t.Errorf("alerts: %v, want none", f.alerts.List())
	}
}

// An unexpected guest's arrival is notified to the one person at the site
// whose name matches the name the guest entered, otherwise to the site's
// front desk, otherwise to nobody.
func TestUnexpectedGuestArrivalNotifiesNameMatchOrFrontDesk(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	seen := 0
	people := []store.Person{
		{Key: pat, Name: "Pat Smith", Mail: pat, UPN: pat},
		{Key: "lee1@example.com", Name: "Lee Wong", Mail: "lee1@example.com"},
		{Key: "lee2@example.com", Name: "Lee Wong", Mail: "lee2@example.com"},
		{Key: "name:No Address", Name: "No Address"},
	}
	for _, site := range []string{"NYC", "PIT"} {
		if err := f.store.SetSitePeople(ctx, site, people); err != nil {
			t.Fatal(err)
		}
	}
	f.deliver()

	f.arrive("NYC", "Ada One", "pat smith", "")
	f.arrive("NYC", "Bob Two", "Lee Wong", "")
	f.arrive("NYC", "Cy Three", "No Address", "")
	f.arrive("NYC", "Dee Four", "Somebody Else", "")
	f.arrive("PIT", "Eve Five", "Somebody Else", "")
	f.arrive("PIT", "Fay Six", "Pat Smith", "")
	// The selected person has no email address here, so the name match
	// decides, as for any guest.
	entry := f.expect("Gus Seven", store.Person{Name: "Pat Smith", UPN: pat})
	f.arrive("NYC", "Gus Seven", "Pat Smith", entry.ID)
	// The guest enters a different person from the one the Host selected.
	other := f.expect("Ivy Eight", store.Person{Name: "Pat Smith", Mail: pat})
	f.arrive("NYC", "Ivy Eight", "Somebody Else", other.ID)
	f.deliver()

	got := f.took(&seen)
	var to []string
	for _, m := range got {
		to = append(to, m.to)
	}
	if want := []string{pat, desk, desk, desk, pat, pat, desk}; !slices.Equal(to, want) {
		t.Fatalf("recipients of the arrival emails: %v, want %v", to, want)
	}
	if got[0].subject != "Ada One has arrived" || !has(got[0].text, "You received this notification because the guest entered your name as their host.") || strings.Contains(got[0].text, "Registered by") {
		t.Errorf("arrival email to the person an unexpected guest named: %+v, want subject \"Ada One has arrived\", the name-match reason and no \"Registered by\" line", got[0])
	}
	if got[1].subject != "Bob Two has arrived for Lee Wong" ||
		!has(got[1].text, "A guest for Lee Wong checked in at Head Office at 10:00 AM.", "Host: Lee Wong", "The front desk received this notification because the host could not be matched to an email address at this site.") {
		t.Errorf("arrival email to the front desk for a host name that matches two people: %+v", got[1])
	}
	if !has(got[4].text, "Your guest checked in at The Works") || !has(got[5].text, "Registered by: Hal Host") || !has(got[6].text, "Host: Somebody Else") {
		t.Errorf("the last three arrival emails lack expected text: %+v", got[4:])
	}
}

// Nothing old is notified: not events in the record before the follower
// started, not events while email was off, not events added by a restore,
// and not an arrival or an entry that waited for more than an hour.
func TestOldEventsAreNotNotified(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	seen := 0
	people := []store.Person{{Key: pat, Name: "Pat Smith", Mail: pat}}
	if err := f.store.SetSitePeople(ctx, "NYC", people); err != nil {
		t.Fatal(err)
	}
	place := func() string {
		t.Helper()
		kept, err := f.store.Kept(ctx, placeKey)
		if err != nil {
			t.Fatal(err)
		}
		return kept
	}
	head := func() string {
		t.Helper()
		h, err := f.store.Head(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return strconv.FormatInt(h.Seq, 10)
	}
	// quiet runs a minute in which nothing is sent, and checks the
	// follower's position afterwards: at the end of the record, or unset.
	quiet := func(why string, started bool) {
		t.Helper()
		f.deliver()
		at := ""
		if started {
			at = head()
		}
		if got := f.took(&seen); len(got) != 0 || place() != at {
			t.Errorf("%s: emails sent %+v, follower position %q; want no email and the position %q", why, got, place(), at)
		}
	}

	f.arrive("NYC", "Before One", "Pat Smith", "")
	quiet("after an arrival from before the follower started", true)

	// While email is off, the follower stores nothing in the settings.
	if err := f.mail.Save(email.Settings{}, ""); err != nil {
		t.Fatal(err)
	}
	f.arrive("NYC", "While Off", "Pat Smith", "")
	quiet("after an arrival while email is off", false)
	if all, err := f.store.Settings(ctx); err != nil || len(all) != 0 {
		t.Errorf("settings stored while email is off: %v, error %v; want none", all, err)
	}
	f.email(it)
	quiet("after email was turned on again, for an arrival from while it was off", true)

	f.arrive("NYC", "Too Late", "Pat Smith", "")
	f.expect("Entered Late", people[0])
	f.now = f.now.Add(fresh + time.Minute)
	quiet("for an arrival and an expected guest entry that are more than an hour old", true)

	f.arrive("NYC", "Restored One", "Pat Smith", "")
	if err := f.service.Skip(ctx); err != nil {
		t.Fatal(err)
	}
	if place() != "" {
		t.Errorf("follower position after a restore: %q, want \"\"", place())
	}
	// The alert list last emailed is cleared with the position.
	if all, err := f.store.Settings(ctx); err != nil || len(all) != 0 {
		t.Errorf("settings stored after a restore: %v, error %v; want none", all, err)
	}
	quiet("for an arrival that a restore added", true)

	// A reset leaves a stored position beyond the end of the new record.
	if err := f.store.Keep(ctx, placeKey, "100000"); err != nil {
		t.Fatal(err)
	}
	quiet("with a stored position beyond the end of the record", true)

	// A current event is notified.
	f.arrive("NYC", "Right Now", "Pat Smith", "")
	f.deliver()
	if got := f.took(&seen); len(got) != 1 || got[0].subject != "Right Now has arrived" || place() != head() {
		t.Errorf("for a current arrival: emails sent %+v, follower position %s, chain head %s; want one arrival email and the position at the chain head", got, place(), head())
	}
	// An arrival that waited exactly an hour is still notified.
	f.arrive("NYC", "Just In Time", "Pat Smith", "")
	f.now = f.now.Add(fresh)
	f.deliver()
	if got := f.took(&seen); len(got) != 1 || got[0].subject != "Just In Time has arrived" {
		t.Errorf("for an arrival that is exactly an hour old: emails sent %+v, want one arrival email", got)
	}
	// A day later, no visit has a selected person any more.
	entry := f.expect("Kept One", people[0])
	f.arrive("NYC", "Kept One", "Pat Smith", entry.ID)
	f.now = f.now.Add(remembered + time.Minute)
	f.deliver()
	if arrivals, err := f.store.Arrivals(ctx, 0, 100); err != nil || slices.ContainsFunc(arrivals, func(a store.Arrival) bool { return a.Person != (store.Person{}) }) {
		t.Errorf("arrivals a day later: %+v, error %v; want none with a selected person", arrivals, err)
	}
}

// A message rejected for one address fails only that message. A failing
// delivery channel blocks every later notification, raises the alert, and
// sends the waiting notifications in record order once it is fixed.
func TestFailingEmailBlocksLaterNotificationsUntilFixed(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	seen := 0
	people := []store.Person{{Key: pat, Name: "Pat Smith", Mail: pat}, {Key: "gone@example.com", Name: "Gone Away", Mail: "gone@example.com"}}
	if err := f.store.SetSitePeople(ctx, "NYC", people); err != nil {
		t.Fatal(err)
	}
	f.deliver()

	f.server.Refuse("gone@example.com", "550 5.1.1 No such user gone@example.com")
	f.arrive("NYC", "Ada One", "Gone Away", "")
	f.arrive("NYC", "Bob Two", "Pat Smith", "")
	f.expect("Cy Three", people[1])
	f.deliver()
	if got := f.took(&seen); len(got) != 1 || got[0].subject != "Bob Two has arrived" || len(f.alerts.List()) != 0 {
		t.Errorf("after one address was rejected: emails sent %+v, alerts %v; want only the arrival email for Bob Two and no alert", got, f.alerts.List())
	}
	if untold, err := f.store.Untold(ctx, store.ByMail, f.now.Add(-fresh)); err != nil || len(untold) != 0 {
		t.Errorf("expected guest entries still waiting for an email after the address was rejected: %+v, error %v; want none", untold, err)
	}
	logs := f.logs.String()
	if !has(logs, `"msg":"a notification was rejected, and the next one is tried"`, `"mail_error":"the message was refused (550)"`) || strings.Contains(logs, "gone@example.com") {
		t.Errorf("the log after a rejected address lacks the rejection entry or contains the address: %s", logs)
	}

	f.server.RefuseAll("451 4.3.0 Try again later")
	f.arrive("NYC", "Dee Four", "Pat Smith", "")
	f.arrive("NYC", "Eve Five", "Pat Smith", "")
	f.expect("Fay Six", people[0])
	f.alerts.Set(web.BackupFailed, true)
	for range 2 {
		f.deliver()
	}
	if got := f.took(&seen); len(got) != 0 || !slices.Equal(f.alerts.List(), []string{web.BackupFailed, web.MailFailed}) {
		t.Errorf("while the SMTP server rejects every message: emails sent %+v, alerts %v; want no email and the alerts BackupFailed and MailFailed", got, f.alerts.List())
	}
	// The log has the server's reply code and never its text, which can
	// contain the recipient.
	if logs := f.logs.String(); !has(logs, `"msg":"a notification could not be sent, and none is sent until the problem is fixed"`, `"mail_error":"the SMTP server did not accept the message (451)"`) ||
		strings.Contains(logs, "Try again later") {
		t.Errorf("the log of a failing delivery lacks the failure entry or contains the server's reply text: %s", logs)
	}

	// The server asked to be tried again later without saying when, so
	// nothing is sent before the usual wait has passed, although the
	// server would now accept.
	f.server.RefuseAll("")
	f.now = f.now.Add(time.Minute)
	f.deliver()
	if got := f.took(&seen); len(got) != 0 {
		t.Errorf("a minute after the SMTP server asked to wait: emails sent %+v, want none", got)
	}
	f.now = f.now.Add(pace.Unstated - time.Minute)
	f.deliver()
	got := f.took(&seen)
	var subjects []string
	for _, m := range got {
		subjects = append(subjects, m.subject)
	}
	want := []string{"Dee Four has arrived", "Eve Five has arrived", "Fay Six is scheduled to visit you on Friday, December 11, 2026", "Belvedere: alert raised"}
	if !slices.Equal(subjects, want) || !slices.Equal(f.alerts.List(), []string{web.BackupFailed}) {
		t.Errorf("after the SMTP server accepts messages again: subjects %v, alerts %v; want the waiting notifications in record order, then the alert email, and only the BackupFailed alert", subjects, f.alerts.List())
	}
	f.deliver()
	if got := f.took(&seen); len(got) != 0 {
		t.Errorf("a second run sent the emails again: %+v", got)
	}
}

// The alerts address is notified when the alert list changes: which alerts
// were raised, which were cleared and which are still active. It is never
// notified of the alert that email is failing.
func TestAlertAddressNotifiedWhenAlertListChanges(t *testing.T) {
	t.Parallel()
	f := setup(t)
	seen := 0
	f.deliver()
	if got := f.took(&seen); len(got) != 0 {
		t.Fatalf("emails sent with no alert: %+v, want none", got)
	}

	f.alerts.Set(web.BackupFailed, true)
	// A run woken by a check-in leaves alerts to the per-minute job.
	if err := f.service.deliver(t.Context(), f.now, false); err != nil {
		t.Fatal(err)
	}
	if got := f.took(&seen); len(got) != 0 {
		t.Fatalf("a run triggered by a check-in sent an alert email: %+v", got)
	}
	for range 2 {
		f.deliver()
	}
	got := f.took(&seen)
	if len(got) != 1 || got[0].to != it || got[0].subject != "Belvedere: alert raised" ||
		!has(got[0].text, "Alert raised", "Raised: Words of backup_failed.", "this address is the alert email address on the Notifications page") {
		t.Fatalf("emails after an alert was raised: %+v, want one \"Belvedere: alert raised\" email to the alerts address", got)
	}

	f.alerts.Set(web.ChainBroken, true)
	f.alerts.Set(web.UpdateFailed, true)
	f.deliver()
	if got = f.took(&seen); len(got) != 1 || got[0].subject != "Belvedere: 2 alerts raised" ||
		!has(got[0].text, "Raised: Words of chain_broken.", "Raised: Words of update_failed.", "Still active: Words of backup_failed.") {
		t.Errorf("emails after two more alerts were raised: %+v, want one \"Belvedere: 2 alerts raised\" email that also lists the alert still active", got)
	}

	f.alerts.Set(web.BackupFailed, false)
	f.alerts.Set(web.DefaultPassword, true)
	f.alerts.Set(web.MailFailed, true)
	f.deliver()
	if got = f.took(&seen); len(got) != 1 || got[0].subject != "Belvedere: alerts updated" || strings.Contains(got[0].text, web.MailFailed) ||
		!has(got[0].text, "Raised: Words of default_password.", "Cleared: Words of backup_failed.", "Still active: Words of chain_broken.") {
		t.Errorf("emails after one alert was raised and one cleared: %+v, want one \"Belvedere: alerts updated\" email that does not mention the MailFailed alert", got)
	}

	for _, code := range []string{web.ChainBroken, web.UpdateFailed, web.DefaultPassword} {
		f.alerts.Set(code, false)
	}
	f.deliver()
	if got = f.took(&seen); len(got) != 1 || got[0].subject != "Belvedere: 3 alerts cleared" || strings.Contains(got[0].text, "Raised") {
		t.Errorf("emails after all alerts were cleared: %+v, want one \"Belvedere: 3 alerts cleared\" email without a \"Raised\" line", got)
	}

	// Without an address nobody is notified, either then or after an
	// address is set.
	f.email("")
	f.alerts.Set(web.BackupFailed, true)
	f.deliver()
	f.email(it)
	f.deliver()
	if got = f.took(&seen); len(got) != 0 {
		t.Errorf("emails for an alert raised while no alerts address was set: %+v, want none", got)
	}
	f.alerts.Set(web.BackupFailed, false)
	f.deliver()
	if got = f.took(&seen); len(got) != 1 || got[0].subject != "Belvedere: alert cleared" {
		t.Errorf("emails after that alert was cleared: %+v, want one \"Belvedere: alert cleared\" email", got)
	}

	// While email is off nothing is stored, and an alert raised meanwhile
	// is not notified after email is turned on. Its clearing is notified.
	if err := f.mail.Save(email.Settings{}, ""); err != nil {
		t.Fatal(err)
	}
	f.alerts.Set(web.ChainBroken, true)
	f.alerts.Set(web.MailFailed, true)
	f.deliver()
	if all, err := f.store.Settings(t.Context()); err != nil || len(all) != 0 || slices.Contains(f.alerts.List(), web.MailFailed) {
		t.Errorf("while email is off: stored settings %v, error %v, alerts %v; want nothing stored and no MailFailed alert", all, err, f.alerts.List())
	}
	f.email(it)
	for range 2 {
		f.deliver()
	}
	if got = f.took(&seen); len(got) != 0 {
		t.Errorf("emails for an alert raised while email was off: %+v, want none", got)
	}
	f.alerts.Set(web.ChainBroken, false)
	f.deliver()
	if got = f.took(&seen); len(got) != 1 || got[0].subject != "Belvedere: alert cleared" || !has(got[0].text, "Cleared: Words of chain_broken.") {
		t.Errorf("emails after an alert raised while email was off was cleared: %+v, want one \"Belvedere: alert cleared\" email that names chain_broken", got)
	}
}

// A check-in wakes the follower, which sends the notification immediately,
// without waiting for the per-minute job.
func TestCheckInWakesFollower(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if err := f.store.SetSitePeople(t.Context(), "NYC", []store.Person{{Key: pat, Name: "Pat Smith", Mail: pat}}); err != nil {
		t.Fatal(err)
	}
	f.deliver()
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		f.service.Follow(ctx)
		close(done)
	}()
	f.arrive("NYC", "Ada One", "Pat Smith", "")
	for range 3 {
		f.service.Arrived()
	}
	for wait := 0; len(f.server.Messages()) == 0 && wait < 500; wait++ {
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	<-done
	seen := 0
	if got := f.took(&seen); len(got) != 1 || got[0].to != pat || got[0].subject != "Ada One has arrived" {
		t.Errorf("emails after a check-in woke the follower: %+v, want one \"Ada One has arrived\" email to the host", got)
	}
}

// New fails if any option is missing.
func TestNewRejectsMissingOption(t *testing.T) {
	t.Parallel()
	if _, err := New(Options{}); err == nil {
		t.Error("New with empty options returned no error")
	}
	complete := setup(t).options
	for name, drop := range map[string]func(*Options){
		"Store":    func(o *Options) { o.Store = nil },
		"Mail":     func(o *Options) { o.Mail = nil },
		"M365":     func(o *Options) { o.M365 = nil },
		"Settings": func(o *Options) { o.Settings = nil },
		"Alerts":   func(o *Options) { o.Alerts = nil },
		"Words":    func(o *Options) { o.Words = nil },
		"Logger":   func(o *Options) { o.Logger = nil },
		"Now":      func(o *Options) { o.Now = nil },
	} {
		o := complete
		drop(&o)
		if _, err := New(o); err == nil {
			t.Errorf("New without the option %s: error nil, want an error", name)
		}
	}
}

// stopper is a log that cancels a context when a line with a given text is
// written to it. A test uses it to cancel a delivery at a known step.
type stopper struct {
	bytes.Buffer
	at     string
	cancel context.CancelFunc
}

func (s *stopper) Write(p []byte) (int, error) {
	if strings.Contains(string(p), s.at) {
		s.cancel()
	}
	return s.Buffer.Write(p)
}

// A delivery that cannot use the record returns the error to the scheduler,
// which logs it, and so does a clearing of the positions. A follower that is
// being stopped logs nothing about the delivery it abandons.
func TestRecordErrorsReachTheCaller(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if err := f.store.SetSitePeople(t.Context(), "NYC", []store.Person{{Key: pat, Name: "Pat Smith", Mail: pat}}); err != nil {
		t.Fatal(err)
	}
	f.deliver()
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if err := f.service.Deliver(gone, f.now); err == nil {
		t.Error("Deliver with a cancelled context returned no error")
	}
	if err := f.service.Skip(gone); err == nil {
		t.Error("Skip with a cancelled context returned no error")
	}

	// The context is cancelled once the first email is sent, so the record
	// fails for one channel in the middle of the delivery: the position
	// behind that email is still stored, and the next read fails.
	f.arrive("NYC", "Ada One", "Pat Smith", "")
	stopped := func() (*Service, *stopper, context.Context) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		logs := &stopper{at: "a notification was sent", cancel: cancel}
		o := f.options
		o.Logger = slog.New(slog.NewJSONHandler(logs, nil))
		service, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		return service, logs, ctx
	}
	service, logs, ctx := stopped()
	if err := service.Deliver(ctx, f.now); err == nil || ctx.Err() == nil {
		t.Errorf("Deliver whose context was cancelled after the first email: error %v, context error %v; want an error from each", err, ctx.Err())
	}
	if !strings.Contains(logs.String(), "a notification was sent") {
		t.Fatalf("the log of that delivery: %s, want the line for the email that was sent", logs)
	}

	// The delivery above stored its position behind that email, so the
	// follower gets an arrival of its own to send.
	f.arrive("NYC", "Bea Two", "Pat Smith", "")
	service, logs, ctx = stopped()
	done := make(chan struct{})
	go func() {
		service.Follow(ctx)
		close(done)
	}()
	service.Wake()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the follower to stop after its context was cancelled")
	}
	if text := logs.String(); !strings.Contains(text, "a notification was sent") || strings.Contains(text, "sending notifications failed") {
		t.Errorf("the log of a follower stopped in the middle of a delivery: %s, want the line for the email that was sent and no line that sending failed", text)
	}
}

// A channel's alert survives a restart of the service: the next delivery
// raises it again from the stored state. The log records the failure once,
// however long it lasts and across a restart. The stored state is cleared
// when a message is sent, by a restore, and while the channel is off.
func TestChannelAlertSurvivesRestart(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	seen := 0
	if err := f.store.SetSitePeople(ctx, "NYC", []store.Person{{Key: pat, Name: "Pat Smith", Mail: pat}}); err != nil {
		t.Fatal(err)
	}
	f.deliver()
	if kept := f.kept(); kept[placeKey+"_failed"] != "" {
		t.Fatalf("stored settings of a working channel: %v, want no failure stored", kept)
	}

	// No arrival waits. The alerts address is owed an email for a change
	// of the alert list, which is tried again in every run.
	f.server.RefuseAll("451 4.3.0 Try again later")
	f.alerts.Set(web.BackupFailed, true)
	for range 3 {
		f.now = f.now.Add(time.Minute)
		f.deliver()
	}
	if kept := f.kept(); !f.alerts.Raised(web.MailFailed) || kept[placeKey+"_failed"] == "" || f.failures() != 1 {
		t.Fatalf("after three runs in which the mail server refused the alert email: alerts %v, stored settings %v, failures logged %d; want the MailFailed alert, stored, and one log line", f.alerts.List(), kept, f.failures())
	}

	f.restart()
	f.alerts.Set(web.BackupFailed, true)
	if f.alerts.Raised(web.MailFailed) {
		t.Fatal("the MailFailed alert is raised in a new process before its first delivery")
	}
	for range 2 {
		f.now = f.now.Add(time.Minute)
		f.deliver()
	}
	if kept := f.kept(); !f.alerts.Raised(web.MailFailed) || kept[placeKey+"_failed"] == "" || f.failures() != 1 || len(f.took(&seen)) != 0 {
		t.Errorf("after a restart while the mail server still refuses: alerts %v, stored settings %v, failures logged %d; want the MailFailed alert raised again, still stored, no second log line and no email", f.alerts.List(), kept, f.failures())
	}

	// The mail server accepts the alert email of the first run after the
	// wait it asked for.
	f.server.RefuseAll("")
	f.now = f.now.Add(pace.Unstated)
	f.deliver()
	if got, kept := f.took(&seen), f.kept(); len(got) != 1 || got[0].subject != "Belvedere: alert raised" || f.alerts.Raised(web.MailFailed) || kept[placeKey+"_failed"] != "" {
		t.Errorf("after the mail server accepted a message: emails %+v, alerts %v, stored settings %v; want the alert email, no MailFailed alert and no failure stored", got, f.alerts.List(), kept)
	}
	f.restart()
	f.alerts.Set(web.BackupFailed, true)
	f.deliver()
	if f.alerts.Raised(web.MailFailed) || len(f.took(&seen)) != 0 {
		t.Errorf("after a restart with a working mail server: alerts %v; want no MailFailed alert and no email", f.alerts.List())
	}

	// A restore clears the stored failure with the position.
	fail := func() {
		t.Helper()
		f.server.RefuseAll("451 4.3.0 Try again later")
		f.arrive("NYC", "Ada One", "Pat Smith", "")
		f.deliver()
		if kept := f.kept(); !f.alerts.Raised(web.MailFailed) || kept[placeKey+"_failed"] == "" {
			t.Fatalf("after the mail server refused an arrival email: alerts %v, stored settings %v; want the MailFailed alert, stored", f.alerts.List(), kept)
		}
	}
	fail()
	if err := f.service.Skip(ctx); err != nil {
		t.Fatal(err)
	}
	if kept := f.kept(); len(kept) != 0 {
		t.Errorf("stored settings after a restore: %v, want none", kept)
	}
	// Turning the channel off clears it too, and the alert with it.
	f.deliver()
	fail()
	if err := f.mail.Save(email.Settings{}, ""); err != nil {
		t.Fatal(err)
	}
	f.service.Wake()
	if f.alerts.Raised(web.MailFailed) {
		t.Error("the MailFailed alert is still raised after the save that turned email off")
	}
	f.deliver()
	if kept := f.kept(); len(kept) != 0 || f.alerts.Raised(web.MailFailed) {
		t.Errorf("with email off: alerts %v, stored settings %v; want no MailFailed alert and nothing stored", f.alerts.List(), kept)
	}
	f.restart()
	f.deliver()
	if f.alerts.Raised(web.MailFailed) {
		t.Error("the MailFailed alert is raised after a restart with email off")
	}
}

// Stored email settings that do not load turn email off. From the first
// delivery until the page is saved again, the MailFailed alert is raised,
// so that notifications that stopped are not silent. The save that
// replaces the settings clears the alert at once, whatever it stores.
func TestUnreadEmailSettingsRaiseAlertUntilSaved(t *testing.T) {
	t.Parallel()
	for name, save := range map[string]func(f *fixture) error{
		"with everything empty": func(f *fixture) error { return f.mail.Save(email.Settings{}, "") },
		"with Teams only":       func(f *fixture) error { return f.mail.Save(email.Settings{Teams: true}, "") },
		"with email on": func(f *fixture) error {
			return f.mail.Save(email.Settings{Way: email.SMTP, From: sender, Host: f.server.Host(), Port: f.server.Port(), Security: email.StartTLS, CA: string(f.server.CA())}, "")
		},
	} {
		f := setup(t)
		if err := os.WriteFile(filepath.Join(f.dir, "mail", "settings.json"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		f.restart()
		if f.mail.Fault() == nil || f.mail.On() || f.alerts.Raised(web.MailFailed) {
			t.Fatalf("a new process over a settings file that is not JSON: fault %v, email on %v, alerts %v; want a fault, email off and no alert before the first delivery", f.mail.Fault(), f.mail.On(), f.alerts.List())
		}
		// A check-in only wakes the follower: the alert is settled by a
		// delivery and by the page's save, not by a tablet's request.
		f.service.Arrived()
		if len(f.alerts.List()) != 0 {
			t.Errorf("alerts after a check-in, before the first delivery: %v, want none", f.alerts.List())
		}
		for range 2 {
			f.deliver()
			f.service.Wake()
			if kept := f.kept(); !f.alerts.Raised(web.MailFailed) || f.alerts.Raised(web.TeamsFailed) || len(kept) != 0 {
				t.Errorf("after a delivery with email settings that did not load: alerts %v, stored settings %v; want only the MailFailed alert and nothing stored", f.alerts.List(), kept)
			}
		}
		if err := save(f); err != nil {
			t.Fatal(err)
		}
		// The page's save wakes the follower, and that call settles the
		// alert before the page is shown again.
		f.service.Wake()
		if f.alerts.Raised(web.MailFailed) {
			t.Errorf("the MailFailed alert is still raised after the page was saved %s", name)
		}
		f.deliver()
		if len(f.alerts.List()) != 0 || f.failures() != 0 {
			t.Errorf("after the page was saved %s, and a delivery: alerts %v, failures logged %d; want no alert and none logged", name, f.alerts.List(), f.failures())
		}
	}
	// Email that an Administrator turned off raises nothing.
	f := setup(t)
	if err := f.mail.Save(email.Settings{}, ""); err != nil {
		t.Fatal(err)
	}
	f.restart()
	f.deliver()
	f.service.Wake()
	if len(f.alerts.List()) != 0 {
		t.Errorf("alerts with email turned off: %v, want none", f.alerts.List())
	}
}

// A send that the service's shutdown interrupts says nothing about the
// channel: it raises no alert and logs no failure, on either channel.
func TestInterruptedSendIsNoFailure(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.inTeams(true)
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	n := notice{kind: "arrival", letter: email.Letter{Subject: "Ada One has arrived", Heading: "Ada One has arrived"},
		activity: m365.Activity{Kind: m365.GuestArrived, Values: map[string]string{"guest": "Ada One"}, Topic: "Head Office", Preview: "Ada One checked in."}}
	for _, w := range f.service.ways {
		for range 2 {
			if f.service.send(gone, w, pat, n) {
				t.Errorf("send by %s with a cancelled context reported that the next notification can be sent", w.name)
			}
		}
		if w.misses != 0 {
			t.Errorf("failing runs counted for %s after two interrupted sends: %d, want 0", w.name, w.misses)
		}
	}
	if len(f.alerts.List()) != 0 || f.logs.Len() != 0 {
		t.Errorf("after interrupted sends: alerts %v, log %s; want no alert and an empty log", f.alerts.List(), f.logs)
	}
}

// A message that the server accepted just before the service began to stop
// is recorded as sent, so the restarted service does not send it again: a
// scheduled guest, an arrival and an alert list alike.
func TestMessageAcceptedAsServiceStopsIsNotSentAgain(t *testing.T) {
	t.Parallel()
	f := setup(t)
	seen := 0
	// stopping runs a delivery in which the stop arrives the moment the
	// server has accepted a message, then starts the service again and runs
	// the per-minute job.
	stopping := func(raised ...string) {
		t.Helper()
		run, stop := context.WithCancel(t.Context())
		defer stop()
		accept := f.service.byMail.send
		f.service.byMail.send = func(ctx context.Context, to string, n notice) error {
			err := accept(ctx, to, n)
			stop()
			return err
		}
		// The interrupted delivery reports the stop, which the scheduler
		// does not log.
		_ = f.service.Deliver(run, f.now)
		f.restart()
		for _, code := range raised {
			f.alerts.Set(code, true)
		}
		f.deliver()
	}

	f.deliver()
	entry := f.expect("Jane Doe", store.Person{Name: "Pat Smith", Mail: pat})
	stopping()
	if got := f.took(&seen); len(got) != 1 || !strings.HasPrefix(got[0].subject, "Jane Doe is scheduled") {
		t.Errorf("emails for a scheduled guest across a stop: %+v, want one", got)
	}

	f.now = f.now.Add(10 * time.Minute)
	f.arrive("NYC", "Jane Doe", "Pat Smith", entry.ID)
	stopping()
	if got := f.took(&seen); len(got) != 1 || got[0].subject != "Jane Doe has arrived" {
		t.Errorf("emails for an arrival across a stop: %+v, want one", got)
	}

	f.alerts.Set(web.BackupFailed, true)
	stopping(web.BackupFailed)
	if got := f.took(&seen); len(got) != 1 || got[0].subject != "Belvedere: alert raised" {
		t.Errorf("emails for a raised alert across a stop: %+v, want one", got)
	}
}
