package notify

import (
	"bytes"
	"context"
	"io/fs"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/oidctest"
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
	if f.live, err = settings.Load(ctx, f.store, "v0-test"); err != nil {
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
		token, err := f.store.Enroll(ctx, enroll, start)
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
	const tenant, client = "5f0f5a4e-0a44-4f2e-9d0c-1d3b6c7e8f90", "9b1c2d3e-4f50-4a6b-8c7d-0e1f2a3b4c5d"
	if f.tenant, err = oidctest.New(tenant, client, ""); err != nil {
		t.Fatal(err)
	}
	cloud := httptest.NewTLSServer(f.tenant.Handler())
	t.Cleanup(cloud.Close)
	f.tenant.Base = cloud.URL
	pair, err := oidctest.Credential()
	if err != nil {
		t.Fatal(err)
	}
	f.tenant.Certificate = func() []byte { return pair }
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "m365"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "m365", "credential.pem"), pair, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	if f.m365, err = m365.Open(m365.Options{Root: root, Client: cloud.Client()}); err != nil || f.m365.Fault() != nil {
		t.Fatal(err, f.m365.Fault())
	}
	if err := f.m365.Save(m365.Settings{Cloud: m365.Other, Tenant: tenant, ClientID: client, Login: f.tenant.Login(), Graph: f.tenant.Graph(), Teams: f.tenant.Teams()}); err != nil {
		t.Fatal(err)
	}
	templates, err := fs.Sub(frontend.Files, "templates")
	if err != nil {
		t.Fatal(err)
	}
	if f.mail, err = email.Open(email.Options{Root: root, M365: f.m365, Templates: templates, Now: func() time.Time { return f.now }}); err != nil {
		t.Fatal(err)
	}
	if f.server, err = smtptest.Start("127.0.0.1:0", smtptest.StartTLS); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.server.Close() })
	f.email(it)

	f.service, err = New(Options{
		Store: f.store, Mail: f.mail, M365: f.m365, Settings: f.live, Alerts: f.alerts, Now: func() time.Time { return f.now },
		Words:  func(code string) string { return "Words of " + code + "." },
		Logger: slog.New(slog.NewJSONHandler(f.logs, nil)),
	})
	if err != nil {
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
	id := "3f2b8c1e-5d4a-4f6b-9a7c-0000000000" + strconv.Itoa(10+f.visits)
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
			f.t.Fatalf("a message from %s to %v: %v", m.From, m.To, err)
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
func TestThePersonPickedIsToldTwice(t *testing.T) {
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
		t.Fatalf("the message of a guest who is scheduled: %+v", got)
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
		t.Errorf("the message of a guest who arrived: %+v", got)
	}
	if len(got) == 2 && (got[1].to != "hal@example.com" || got[1].subject != "Own Guest has arrived") {
		t.Errorf("the message to whoever entered their own guest: %+v", got[1])
	}

	logs := f.logs.String()
	if !has(logs, `"msg":"a notification was sent"`, `"message":"scheduled"`, `"expected":"`+entry.ID+`"`, `"message":"arrival"`, `"visit":"`+arrived+`"`, `"site":"NYC"`) {
		t.Errorf("the log does not say what was sent: %s", logs)
	}
	for _, private := range []string{pat, "Pat Smith", "Jane Doe", "hal@example.com"} {
		if strings.Contains(logs, private) {
			t.Errorf("the log names %s: %s", private, logs)
		}
	}
	if len(f.alerts.List()) != 0 {
		t.Errorf("alerts: %v", f.alerts.List())
	}
}

// An unexpected guest's arrival is notified to the one person at the site
// whose name matches the name the guest entered, otherwise to the site's
// front desk, otherwise to nobody.
func TestAWalkInIsToldToWhoeverHasTheName(t *testing.T) {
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
		t.Fatalf("told: %v, not %v", to, want)
	}
	if got[0].subject != "Ada One has arrived" || !has(got[0].text, "You received this notification because the guest entered your name as their host.") || strings.Contains(got[0].text, "Registered by") {
		t.Errorf("the message to the person a walk-in named: %+v", got[0])
	}
	if got[1].subject != "Bob Two has arrived for Lee Wong" ||
		!has(got[1].text, "A guest for Lee Wong checked in at Head Office at 10:00 AM.", "Host: Lee Wong", "The front desk received this notification because the host could not be matched to an email address at this site.") {
		t.Errorf("the message to the front desk: %+v", got[1])
	}
	if !has(got[4].text, "Your guest checked in at The Works") || !has(got[5].text, "Registered by: Hal Host") || !has(got[6].text, "Host: Somebody Else") {
		t.Errorf("the other messages: %+v", got[4:])
	}
}

// Nothing old is notified: not events in the record before the follower
// started, not events while email was off, not events added by a restore,
// and not an arrival or an entry that waited for more than an hour.
func TestNothingOldIsTold(t *testing.T) {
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
			t.Errorf("%s: %+v, at %q, not %q", why, got, place(), at)
		}
	}

	f.arrive("NYC", "Before One", "Pat Smith", "")
	quiet("an arrival from before the follower started", true)

	// While email is off, the follower stores nothing in the settings.
	if err := f.mail.Save(email.Settings{}, ""); err != nil {
		t.Fatal(err)
	}
	f.arrive("NYC", "While Off", "Pat Smith", "")
	quiet("an arrival while email is off", false)
	if all, err := f.store.Settings(ctx); err != nil || len(all) != 0 {
		t.Errorf("while email is off the settings hold %v, %v", all, err)
	}
	f.email(it)
	quiet("an arrival from while email was off", true)

	f.arrive("NYC", "Too Late", "Pat Smith", "")
	f.expect("Entered Late", people[0])
	f.now = f.now.Add(Fresh + time.Minute)
	quiet("an arrival and an entry that waited for more than an hour", true)

	f.arrive("NYC", "Restored One", "Pat Smith", "")
	if err := f.service.Skip(ctx); err != nil {
		t.Fatal(err)
	}
	if place() != "" {
		t.Errorf("after a restore the follower still stands at %q", place())
	}
	quiet("an arrival a restore brought", true)

	// A reset leaves a stored position beyond the end of the new record.
	if err := f.store.Keep(ctx, placeKey, "100000"); err != nil {
		t.Fatal(err)
	}
	quiet("a place beyond the end of the record", true)

	// A current event is notified.
	f.arrive("NYC", "Right Now", "Pat Smith", "")
	f.deliver()
	if got := f.took(&seen); len(got) != 1 || got[0].subject != "Right Now has arrived" || place() != head() {
		t.Errorf("an arrival of this minute: %+v, at %s of %s", got, place(), head())
	}
	// A day later, no visit has a selected person any more.
	entry := f.expect("Kept One", people[0])
	f.arrive("NYC", "Kept One", "Pat Smith", entry.ID)
	f.now = f.now.Add(Remembered + time.Minute)
	f.deliver()
	if arrivals, err := f.store.Arrivals(ctx, 0, 100); err != nil || slices.ContainsFunc(arrivals, func(a store.Arrival) bool { return a.Person != (store.Person{}) }) {
		t.Errorf("a day later: %+v, %v", arrivals, err)
	}
}

// A message rejected for one address fails only that message. A failing
// delivery channel blocks every later notification, raises the alert, and
// sends the waiting notifications in record order once it is fixed.
func TestAWayOutThatFailsHoldsTheLine(t *testing.T) {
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
		t.Errorf("after a refused address: %+v, alerts %v", got, f.alerts.List())
	}
	if untold, err := f.store.Untold(ctx, store.ByMail, f.now.Add(-Fresh)); err != nil || len(untold) != 0 {
		t.Errorf("an entry whose address was refused is still owed: %+v, %v", untold, err)
	}
	logs := f.logs.String()
	if !has(logs, `"msg":"a notification was rejected, and the next one is tried"`, `"mail_error":"the message was refused (550)"`) || strings.Contains(logs, "gone@example.com") {
		t.Errorf("the log of a refused address: %s", logs)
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
		t.Errorf("while the server takes nothing: %+v, alerts %v", got, f.alerts.List())
	}
	// The log has the server's reply code and never its text, which can
	// contain the recipient.
	if logs := f.logs.String(); !has(logs, `"msg":"a notification could not be sent, and none is sent until the problem is fixed"`, `"mail_error":"The SMTP server did not accept the message (451)"`) ||
		strings.Contains(logs, "Try again later") {
		t.Errorf("the log of a way out that fails: %s", logs)
	}

	f.server.RefuseAll("")
	f.now = f.now.Add(2 * time.Minute)
	f.deliver()
	got := f.took(&seen)
	var subjects []string
	for _, m := range got {
		subjects = append(subjects, m.subject)
	}
	want := []string{"Dee Four has arrived", "Eve Five has arrived", "Fay Six is scheduled to visit you on Friday, December 11, 2026", "Belvedere: alert raised"}
	if !slices.Equal(subjects, want) || !slices.Equal(f.alerts.List(), []string{web.BackupFailed}) {
		t.Errorf("once the server takes messages again: %v, alerts %v", subjects, f.alerts.List())
	}
	f.deliver()
	if got := f.took(&seen); len(got) != 0 {
		t.Errorf("a second run sent again: %+v", got)
	}
}

// The alerts address is notified when the alert list changes: which alerts
// were raised, which were cleared and which are still active. It is never
// notified of the alert that email is failing.
func TestTheAlertsAddressIsToldOfAChange(t *testing.T) {
	t.Parallel()
	f := setup(t)
	seen := 0
	f.deliver()
	if got := f.took(&seen); len(got) != 0 {
		t.Fatalf("with no alert: %+v", got)
	}

	f.alerts.Set(web.BackupFailed, true)
	// A run woken by a check-in leaves alerts to the per-minute job.
	if err := f.service.deliver(t.Context(), f.now, false); err != nil {
		t.Fatal(err)
	}
	if got := f.took(&seen); len(got) != 0 {
		t.Fatalf("a check-in's run told of an alert: %+v", got)
	}
	for range 2 {
		f.deliver()
	}
	got := f.took(&seen)
	if len(got) != 1 || got[0].to != it || got[0].subject != "Belvedere: alert raised" ||
		!has(got[0].text, "Alert raised", "Raised: Words of backup_failed.", "this address is the alert email address on the Notifications page") {
		t.Fatalf("an alert that was raised: %+v", got)
	}

	f.alerts.Set(web.ChainBroken, true)
	f.alerts.Set(web.UpdateFailed, true)
	f.deliver()
	if got = f.took(&seen); len(got) != 1 || got[0].subject != "Belvedere: 2 alerts raised" ||
		!has(got[0].text, "Raised: Words of chain_broken.", "Raised: Words of update_failed.", "Still active: Words of backup_failed.") {
		t.Errorf("two more: %+v", got)
	}

	f.alerts.Set(web.BackupFailed, false)
	f.alerts.Set(web.DefaultPassword, true)
	f.alerts.Set(web.MailFailed, true)
	f.deliver()
	if got = f.took(&seen); len(got) != 1 || got[0].subject != "Belvedere: alerts updated" || strings.Contains(got[0].text, web.MailFailed) ||
		!has(got[0].text, "Raised: Words of default_password.", "Cleared: Words of backup_failed.", "Still active: Words of chain_broken.") {
		t.Errorf("one raised and one cleared: %+v", got)
	}

	for _, code := range []string{web.ChainBroken, web.UpdateFailed, web.DefaultPassword} {
		f.alerts.Set(code, false)
	}
	f.deliver()
	if got = f.took(&seen); len(got) != 1 || got[0].subject != "Belvedere: 3 alerts cleared" || strings.Contains(got[0].text, "Raised") {
		t.Errorf("all cleared: %+v", got)
	}

	// Without an address nobody is notified, either then or after an
	// address is set.
	f.email("")
	f.alerts.Set(web.BackupFailed, true)
	f.deliver()
	f.email(it)
	f.deliver()
	if got = f.took(&seen); len(got) != 0 {
		t.Errorf("an alert from while there was no address: %+v", got)
	}
	f.alerts.Set(web.BackupFailed, false)
	f.deliver()
	if got = f.took(&seen); len(got) != 1 || got[0].subject != "Belvedere: alert cleared" {
		t.Errorf("its clearing: %+v", got)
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
		t.Errorf("while email is off the settings hold %v, %v, and the alerts are %v", all, err, f.alerts.List())
	}
	f.email(it)
	for range 2 {
		f.deliver()
	}
	if got = f.took(&seen); len(got) != 0 {
		t.Errorf("an alert from while email was off: %+v", got)
	}
	f.alerts.Set(web.ChainBroken, false)
	f.deliver()
	if got = f.took(&seen); len(got) != 1 || got[0].subject != "Belvedere: alert cleared" || !has(got[0].text, "Cleared: Words of chain_broken.") {
		t.Errorf("the clearing of an alert from while email was off: %+v", got)
	}
}

// A check-in wakes the follower, which sends the notification immediately,
// without waiting for the per-minute job.
func TestACheckInWakesTheFollower(t *testing.T) {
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
	id := f.arrive("NYC", "Ada One", "Pat Smith", "")
	for range 3 {
		f.service.CheckedIn(ctx, id, "NYC")
	}
	for wait := 0; len(f.server.Messages()) == 0 && wait < 500; wait++ {
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	<-done
	seen := 0
	if got := f.took(&seen); len(got) != 1 || got[0].to != pat || got[0].subject != "Ada One has arrived" {
		t.Errorf("after a check-in: %+v", got)
	}
}

// New fails if any option is missing.
func TestAServiceNeedsEveryPart(t *testing.T) {
	t.Parallel()
	if _, err := New(Options{}); err == nil {
		t.Error("a service of nothing was made")
	}
}
