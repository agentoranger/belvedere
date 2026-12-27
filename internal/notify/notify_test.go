package notify

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"mime/quotedprintable"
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

// fixture is the service over two sites (one with a front desk address), a
// mail server that accepts everything, and a tenant with Teams.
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
	// options, mailing and registering are what the service, email and the
	// registration at Microsoft were made with.
	options     Options
	mailing     email.Options
	registering m365.Options
	dir         string
	logs        *bytes.Buffer
	nda         store.NDA
	kiosks      map[string]store.Kiosk
	now         time.Time
	visits      int
}

func setup(t *testing.T) *fixture {
	t.Helper()
	return setupOn(t, storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open))
}

// setupOn is setup over a record that the test opened.
func setupOn(t *testing.T, record *store.Store) *fixture {
	t.Helper()
	ctx := t.Context()
	f := &fixture{t: t, store: record, alerts: &web.Alerts{}, logs: &bytes.Buffer{}, kiosks: map[string]store.Kiosk{}, now: start}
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
	tenant, microsoft, registration := m365test.Tenant(t, dir, nil, true)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	f.tenant, f.m365, f.registering = tenant, registration, m365.Options{Root: root, Client: microsoft.Client()}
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

// email turns email on through the fixture's server; alerts may be empty.
func (f *fixture) email(alerts string) {
	f.t.Helper()
	err := f.mail.Save(email.Settings{Way: email.SMTP, From: sender, Host: f.server.Host(), Port: f.server.Port(), Security: email.StartTLS,
		CA: string(f.server.CA()), Alerts: alerts}, "")
	if err != nil {
		f.t.Fatal(err)
	}
}

// restart starts the service again as a new process does: no alert raised,
// same record and data directory.
func (f *fixture) restart() {
	f.t.Helper()
	var err error
	if f.m365, err = m365.Open(f.registering); err != nil {
		f.t.Fatal(err)
	}
	f.mailing.M365 = f.m365
	if f.mail, err = email.Open(f.mailing); err != nil {
		f.t.Fatal(err)
	}
	f.alerts = &web.Alerts{}
	f.options.M365, f.options.Mail, f.options.Alerts = f.m365, f.mail, f.alerts
	if f.service, err = New(f.options); err != nil {
		f.t.Fatal(err)
	}
}

// logged returns how often the log holds a message.
func (f *fixture) logged(message string) int {
	return strings.Count(f.logs.String(), `"msg":"`+message+`"`)
}

// missed returns how many recipients count as rejected by a channel.
func (f *fixture) missed(way string) int {
	return len(f.service.Missed(f.t.Context(), way))
}

// failures returns how often the log says that a channel fails.
func (f *fixture) failures() int {
	return f.logged("a notification could not be sent, and none is sent until the problem is fixed")
}

// deliver runs the scheduler's per-minute job.
func (f *fixture) deliver() {
	f.t.Helper()
	if err := f.service.Deliver(f.t.Context(), f.now); err != nil {
		f.t.Fatal(err)
	}
}

// arrive checks in a guest, with or without an expected guest entry.
func (f *fixture) arrive(site, guest, host, expected string) string {
	f.t.Helper()
	f.visits++
	id := storetest.VisitID(10 + f.visits)
	d := visit.Detail{VisitID: id, Name: guest, Company: "Acme Tooling", Host: host, Purpose: "Meeting", USPerson: true}
	if _, err := f.store.CheckIn(f.t.Context(), f.kiosks[site], d, f.nda.SHA256, expected, true, f.now); err != nil {
		f.t.Fatal(err)
	}
	return id
}

// expect enters an expected guest for a selected person or a name only.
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

func has(text string, words ...string) bool {
	return !slices.ContainsFunc(words, func(word string) bool { return !strings.Contains(text, word) })
}

// Once each, and the log names neither person.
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

// A message leaves the installation, for a mailbox and a phone. It never holds
// the guest's email address, the purpose of the visit or the answer to the US
// person question, although the entry and the visit have all three.
func TestNotificationsLeaveOutTheGuestsEmailPurposeAndAnswer(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	ada := f.ada()
	f.inTeams(true)
	f.deliver()
	yes := true
	entry, err := f.store.Expect(ctx, store.Expected{Site: "NYC", Day: "2026-12-10", Name: "Jane Doe", Company: "Acme Tooling", Email: "jane@example.org",
		Host: ada.Name, Person: store.Person{Name: ada.Name, Mail: ada.Mail, UPN: ada.UPN, Entra: ada.ID}, Purpose: "Export audit", USPerson: &yes, EnteredBy: "Hal Host"}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.deliver()
	// She arrives, and once more for a host whom only the front desk may know.
	for n, visited := range []struct{ host, entry string }{{ada.Name, entry.ID}, {"Nobody Known", ""}} {
		d := visit.Detail{VisitID: storetest.VisitID(n), Name: "Jane Doe", Company: "Acme Tooling", Email: "jane@example.org", Host: visited.host, Purpose: "Export audit", USPerson: true}
		if _, err := f.store.CheckIn(ctx, f.kiosks["NYC"], d, f.nda.SHA256, visited.entry, true, f.now); err != nil {
			t.Fatal(err)
		}
	}
	f.deliver()

	feeds := 0
	var texts []string
	for _, m := range f.server.Messages() {
		// Both parts: only the HTML one has the line that a mail program
		// shows beside the subject.
		whole, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(m.Data)))
		if err != nil {
			t.Fatal(err)
		}
		texts = append(texts, string(whole))
	}
	for _, a := range f.notified(&feeds) {
		text := a.Topic + "\n" + a.Preview
		for _, value := range a.Values {
			text += "\n" + value
		}
		texts = append(texts, text)
	}
	if len(texts) != 5 {
		t.Fatalf("messages about a scheduled guest, her arrival and that of a guest for an unknown host: %q, want three emails and two Teams notifications", texts)
	}
	for _, text := range texts {
		for _, private := range []string{"jane@example.org", "Export audit", "U.S. person", "US person"} {
			if !strings.Contains(text, "Jane Doe") || strings.Contains(text, private) {
				t.Errorf("a message about Jane Doe: %s; want her name in it and not %q", text, private)
			}
		}
	}
}

// Only a unique name match at the site counts; with no desk, nobody is told.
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
	// The selected person has no email address, so the name match decides.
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

// A message that waits is addressed when it is sent. The person a Host picked
// stays that person, even when the site's list has since given the name to
// somebody else; a name that the guest only typed is looked up in the list as
// it is now. Otherwise a namesake would learn who is in the lobby.
func TestWaitingMessagesReachThePickedPersonOrTheCurrentList(t *testing.T) {
	t.Parallel()
	f := setup(t)
	lee := store.Person{Key: "lee1@example.com", Name: "Lee Wong", Mail: "lee1@example.com"}
	list := func(people ...store.Person) {
		t.Helper()
		if err := f.store.SetSitePeople(t.Context(), "NYC", people); err != nil {
			t.Fatal(err)
		}
	}
	list(lee, store.Person{Key: "pat", Name: "Pat Smith", Mail: pat})
	f.deliver()
	entry := f.expect("Jane Doe", lee)
	f.deliver()
	seen := len(f.server.Messages())

	f.server.RefuseAll("451 4.3.0 Try again later")
	f.arrive("NYC", "Jane Doe", lee.Name, entry.ID)
	f.arrive("NYC", "Ada One", "Pat Smith", "")
	f.expect("Bob Two", lee)
	f.deliver()
	// Another Lee Wong has taken the place of the first, and Pat Smith has a
	// new address.
	list(store.Person{Key: "lee2@example.com", Name: lee.Name, Mail: "lee2@example.com"},
		store.Person{Key: "pat", Name: "Pat Smith", Mail: "pat.smith@example.com"})
	f.server.RefuseAll("")
	f.now = f.now.Add(pace.Unstated)
	f.deliver()
	var got []string
	for _, m := range f.took(&seen) {
		got = append(got, m.to+": "+m.subject)
	}
	want := []string{
		"lee1@example.com: Jane Doe has arrived",
		"pat.smith@example.com: Ada One has arrived",
		"lee1@example.com: Bob Two is scheduled to visit you on Friday, December 11, 2026",
	}
	if !slices.Equal(got, want) {
		t.Errorf("emails that waited while the site's list of people changed: %q, want %q", got, want)
	}
}

// Not events before the follower started, while email was off or added by a
// restore, nor any that waited over an hour.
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
	// quiet runs a minute that sends nothing and checks the position: at
	// the end of the record, or unset.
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
	// The alert list last emailed is cleared.
	if all, err := f.store.Settings(ctx); err != nil || len(all) != 1 || place() != head() {
		t.Errorf("settings stored after a restore: %v, error %v; want only the follower's position, at the end of the record (%s)", all, err, head())
	}
	quiet("for an arrival that a restore added", true)

	// A guest can check in before the first run after a restore, and an entry
	// that the restore brought still owes its message within the hour.
	f.arrive("NYC", "Restored Two", "Pat Smith", "")
	f.expect("Kept Entry", people[0])
	if err := f.service.Skip(ctx); err != nil {
		t.Fatal(err)
	}
	f.arrive("NYC", "First After", "Pat Smith", "")
	f.deliver()
	if got := f.took(&seen); len(got) != 2 || got[0].subject != "First After has arrived" || !strings.HasPrefix(got[1].subject, "Kept Entry is scheduled to visit you") {
		t.Errorf("at the first run after a restore: emails sent %+v, want one for the arrival since the restore and one for the entry", got)
	}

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

// A rejected address fails only its message. Once fixed, the waiting
// notifications go in record order.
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
	if got := f.took(&seen); len(got) != 2 || got[0].subject != "Bob Two has arrived" || got[1].to != it || f.alerts.Raised(web.MailFailed) {
		t.Errorf("after one address was rejected: emails sent %+v, alerts %v; want the arrival email for Bob Two and one to the alerts address, and no MailFailed alert", got, f.alerts.List())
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
	if got := f.took(&seen); len(got) != 0 || !slices.Equal(f.alerts.List(), []string{web.BackupFailed, web.MailFailed, web.MailRefused}) {
		t.Errorf("while the SMTP server rejects every message: emails sent %+v, alerts %v; want no email and the alerts BackupFailed, MailFailed and MailRefused", got, f.alerts.List())
	}
	// The log has the reply code, never the text, which may name the
	// recipient.
	if logs := f.logs.String(); !has(logs, `"msg":"a notification could not be sent, and none is sent until the problem is fixed"`, `"mail_error":"the SMTP server did not accept the message (451)"`) ||
		strings.Contains(logs, "Try again later") {
		t.Errorf("the log of a failing delivery lacks the failure entry or contains the server's reply text: %s", logs)
	}

	// The server asked for an unstated wait, so nothing goes before the
	// usual wait, though it would now accept.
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
	if !slices.Equal(subjects, want) || !slices.Equal(f.alerts.List(), []string{web.BackupFailed, web.MailRefused}) {
		t.Errorf("after the SMTP server accepts messages again: subjects %v, alerts %v; want the waiting notifications in record order, then the alert email, and the alerts BackupFailed and MailRefused", subjects, f.alerts.List())
	}
	f.deliver()
	if got := f.took(&seen); len(got) != 0 {
		t.Errorf("a second run sent the emails again: %+v", got)
	}
}

// After an outage of the mail server, every arrival of the last hour is
// emailed once and in record order, even when more wait than one read of the
// record returns: the position then moves to the end of the record, so one
// left out would never be told. Teams told its hosts meanwhile, and once.
func TestOutageLosesOnlyArrivalsOlderThanAnHour(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ada := f.ada()
	f.inTeams(true)
	f.deliver()
	// The channels run in parallel, so each has a list of its own.
	var mails, feeds []string
	down := error(&email.Failure{Words: "the SMTP server did not respond."})
	for _, w := range f.service.ways {
		w.send = func(_ context.Context, _ string, n notice) error {
			switch {
			case w != f.service.byMail:
				feeds = append(feeds, n.letter.Subject)
			case down != nil:
				return down
			default:
				mails = append(mails, n.letter.Subject)
			}
			return nil
		}
	}
	arrive := func(guests int) (subjects []string) {
		t.Helper()
		for range guests {
			guest := "Guest " + strconv.Itoa(f.visits+1)
			f.arrive("NYC", guest, ada.Name, "")
			subjects = append(subjects, guest+" has arrived")
		}
		return subjects
	}

	late := arrive(2)
	f.deliver()
	f.now = f.now.Add(30 * time.Minute)
	inTime := arrive(batch + 2)
	f.deliver()
	if all := slices.Concat(late, inTime); len(mails) != 0 || !slices.Equal(feeds, all) || !slices.Equal(f.alerts.List(), []string{web.MailFailed}) {
		t.Errorf("while the mail server is down: emails %v, Teams notifications %v, alerts %v; want no email, the Teams notifications %v and only the MailFailed alert", mails, feeds, f.alerts.List(), all)
	}

	// The first two have now waited 61 minutes and the others 31.
	down, feeds = nil, nil
	f.now = f.now.Add(31 * time.Minute)
	for range 2 {
		f.deliver()
	}
	if kept := f.kept(); !slices.Equal(mails, inTime) || len(feeds) != 0 || len(f.alerts.List()) != 0 || kept[placeKey] != kept[teamsKey] {
		t.Errorf("once the mail server is back: emails %v, Teams notifications %v, alerts %v, stored settings %v; want the emails %v, each once, no second Teams notification, no alert and both channels at one position", mails, feeds, f.alerts.List(), kept, inTime)
	}
}

// A site can be removed while its messages wait. The person picked for its
// guest is still told, with the site's code for its name and the time on the
// first remaining site's clock; its expected guest is not announced. An error
// over the missing site would hold back every other site's messages, too.
func TestArrivalAtASiteRemovedMeanwhileIsStillNotified(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	picked := store.Person{Key: pat, Name: "Pat Smith", Mail: pat}
	if err := f.store.SetSitePeople(ctx, "PIT", []store.Person{picked}); err != nil {
		t.Fatal(err)
	}
	if err := f.live.SaveSite(ctx, "PIT", "The Works", "America/Chicago", ""); err != nil {
		t.Fatal(err)
	}
	f.deliver()
	entry := f.expect("Jane Doe", picked)
	f.deliver()
	seen := len(f.server.Messages())

	f.server.RefuseAll("451 4.3.0 Try again later")
	f.arrive("NYC", "Jane Doe", picked.Name, entry.ID)
	f.expect("Cy Three", picked)
	f.arrive("PIT", "Bob Two", picked.Name, "")
	f.deliver()
	if err := f.store.RevokeKiosk(ctx, f.kiosks["NYC"].ID, f.now); err != nil {
		t.Fatal(err)
	}
	if err := f.live.RemoveSite(ctx, "NYC", f.now); err != nil {
		t.Fatal(err)
	}
	f.server.RefuseAll("")
	f.now = f.now.Add(pace.Unstated)
	f.deliver()
	got := f.took(&seen)
	if len(got) != 2 || got[0].to != pat || got[0].subject != "Jane Doe has arrived" || got[1].to != pat || got[1].subject != "Bob Two has arrived" || len(f.alerts.List()) != 0 {
		t.Fatalf("emails sent after the site NYC was removed while they waited: %+v, alerts %v; want the arrivals of Jane Doe and Bob Two, nothing about Cy Three and no alert", got, f.alerts.List())
	}
	if !has(got[0].text, "Your guest checked in at NYC at 9:00 AM.", "Site: NYC", "Checked in: Dec 10, 2026, 9:00 AM CST") || !has(got[1].text, "Your guest checked in at The Works at 9:00 AM.") {
		t.Errorf("text of the emails after the removal: %+v, want the code NYC and 9:00 AM CST in the first, and The Works in the second", got)
	}
}

// Raised, cleared and still active, but never email's own failure.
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

	// Without an address nobody is told, then or after one is set.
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

	// An alert raised while email is off is not told when it comes on;
	// its clearing is.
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

// stopper is a log that cancels a context when a given text is written, to
// cancel a delivery at a known step.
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

// The scheduler logs them, also from clearing the positions; a stopping
// follower logs nothing about the delivery it abandons.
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

	// Cancel after the first email, so the record fails mid-delivery: the
	// position behind that email is stored and the next read fails.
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

	// The position is behind that email, so the follower needs a new
	// arrival to send.
	f.arrive("NYC", "Bea Two", "Pat Smith", "")
	service, logs, ctx = stopped()
	done := make(chan struct{})
	go func() {
		service.Follow(ctx)
		close(done)
	}()
	service.Wake(t.Context())
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the follower to stop after its context was cancelled")
	}
	if text := logs.String(); !strings.Contains(text, "a notification was sent") || strings.Contains(text, "sending notifications failed") {
		t.Errorf("the log of a follower stopped in the middle of a delivery: %s, want the line for the email that was sent and no line that sending failed", text)
	}
}

// The log records the failure once, and once more after a restart: the stored
// alert may stand for emails that were not confirmed, and nobody would learn the
// reason. The stored state is cleared by a sent message, a restore, or turning
// the channel off.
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

	// No arrival waits; the alert email is retried in every run.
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
	if kept := f.kept(); !f.alerts.Raised(web.MailFailed) || kept[placeKey+"_failed"] == "" || f.failures() != 2 || len(f.took(&seen)) != 0 {
		t.Errorf("after two runs since a restart while the mail server still refuses: alerts %v, stored settings %v, failures logged %d; want the MailFailed alert raised again, still stored, one more log line and no email", f.alerts.List(), kept, f.failures())
	}

	// The first run after the asked-for wait gets through.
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
	if kept := f.kept(); len(kept) != 1 || kept[placeKey] == "" {
		t.Errorf("stored settings after a restore: %v, want only the follower's position", kept)
	}
	// Turning the channel off clears it too, and the alert with it.
	f.deliver()
	fail()
	if err := f.mail.Save(email.Settings{}, ""); err != nil {
		t.Fatal(err)
	}
	f.service.Wake(t.Context())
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

// Notifications that stopped are not silent. The save clears the alert at
// once, whatever it stores.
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
		// A check-in only wakes the follower; a tablet's request settles
		// no alert.
		f.service.Arrived()
		if len(f.alerts.List()) != 0 {
			t.Errorf("alerts after a check-in, before the first delivery: %v, want none", f.alerts.List())
		}
		for range 2 {
			f.deliver()
			f.service.Wake(t.Context())
			if kept := f.kept(); !f.alerts.Raised(web.MailFailed) || f.alerts.Raised(web.TeamsFailed) || len(kept) != 0 {
				t.Errorf("after a delivery with email settings that did not load: alerts %v, stored settings %v; want only the MailFailed alert and nothing stored", f.alerts.List(), kept)
			}
		}
		if err := save(f); err != nil {
			t.Fatal(err)
		}
		// Wake settles the alert before the page is shown again.
		f.service.Wake(t.Context())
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
	f.service.Wake(t.Context())
	if len(f.alerts.List()) != 0 {
		t.Errorf("alerts with email turned off: %v, want none", f.alerts.List())
	}
}

// No alert and no logged failure, on either channel.
func TestInterruptedSendIsNoFailure(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.inTeams(true)
	f.deliver()
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	n := notice{kind: "arrival", letter: email.Letter{Subject: "Ada One has arrived", Heading: "Ada One has arrived"},
		activity: m365.Activity{Kind: m365.GuestArrived, Values: map[string]string{"guest": "Ada One"}, Topic: "Head Office", Preview: "Ada One checked in."}}
	for _, w := range f.service.ways {
		for range 2 {
			if f.service.send(gone, w, "1", pat, n) {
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

// A channel turned off while a message was on its way has not failed. A send
// that failed meanwhile raises no alert, which would stand over a channel
// that is off, and logs no failure.
func TestSendThatFailsAsItsChannelIsTurnedOffIsNoFailure(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.deliver()
	f.expect("Jane Doe", store.Person{Name: "Pat Smith", Mail: pat})
	f.server.RefuseAll("554 5.7.1 Relaying denied")
	send := f.service.byMail.send
	var refused error
	f.service.byMail.send = func(ctx context.Context, to string, n notice) error {
		refused = send(ctx, to, n)
		// An Administrator saves the Notifications page with email off.
		if err := f.mail.Save(email.Settings{}, ""); err != nil {
			t.Error(err)
		}
		return refused
	}
	f.deliver()
	if refused == nil || len(f.alerts.List()) != 0 || f.failures() != 0 {
		t.Errorf("after email was turned off during a send that the server refused: the send's error %v, alerts %v, failures logged %d; want the refusal, no alert and none logged", refused, f.alerts.List(), f.failures())
	}
}

// A panic while one channel delivers is that delivery's failure: the service
// goes on, and the message goes out once the fault is gone.
func TestPanicInADeliveryFailsOnlyTheDelivery(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.deliver()
	f.expect("Jane Doe", store.Person{Name: "Pat Smith", Mail: pat})
	send := f.service.byMail.send
	f.service.byMail.send = func(context.Context, string, notice) error { panic("a fault in a letter") }
	if err := f.service.Deliver(t.Context(), f.now); err == nil || !strings.Contains(err.Error(), "panic: a fault in a letter") {
		t.Fatalf("a delivery that panicked returned %v, want the panic as its error", err)
	}
	f.service.byMail.send = send
	f.deliver()
	seen := 0
	if got := f.took(&seen); len(got) != 1 || !strings.HasPrefix(got[0].subject, "Jane Doe is scheduled") {
		t.Errorf("emails after the fault was gone: %+v, want the one for the scheduled guest", got)
	}
}

// A scheduled guest, an arrival and an alert list alike.
func TestMessageAcceptedAsServiceStopsIsNotSentAgain(t *testing.T) {
	t.Parallel()
	f := setup(t)
	seen := 0
	// stopping stops a delivery the moment the server accepts a message,
	// then restarts the service and runs the per-minute job.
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
		// It reports the stop, which the scheduler does not log.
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

	// The address counted as refused until now, which the stop does not keep.
	f.now = f.now.Add(10 * time.Minute)
	f.service.reached(t.Context(), f.service.byMail, pat, false)
	f.arrive("NYC", "Jane Doe", "Pat Smith", entry.ID)
	stopping()
	if got := f.took(&seen); len(got) != 1 || got[0].subject != "Jane Doe has arrived" || f.missed(store.ByMail) != 0 {
		t.Errorf("emails for an arrival across a stop: %+v, refused addresses %d; want one and none", got, f.missed(store.ByMail))
	}

	f.alerts.Set(web.BackupFailed, true)
	stopping(web.BackupFailed)
	if got := f.took(&seen); len(got) != 1 || got[0].subject != "Belvedere: alert raised" {
		t.Errorf("emails for a raised alert across a stop: %+v, want one", got)
	}
}
