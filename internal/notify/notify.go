// Package notify tells people what happened: the person a guest is
// scheduled for, the person a guest arrived for, and whoever watches the
// installation's alerts. A person is told by email and in Teams, each where
// it is on, and neither waits for the other.
//
// Nothing is queued. The record already holds every check-in in order, so
// this package follows it: each way, while it is on, remembers the last
// event it handled and walks on from there, and it starts at the end. An
// expected guest's entry says by itself what is owed of it, and the alerts
// are compared with the list last told. A check-in wakes the follower at
// once, and the scheduler's minute is the retry.
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// Notifier is told of a visit after its check-in is committed. It must not
// block: a notification problem never delays the guest.
type Notifier interface {
	CheckedIn(ctx context.Context, visitID, site string)
}

// Fresh is for how long something that happened is still told. An arrival
// or an entry older than this is passed over: a message that the way out
// kept back for an hour is news to nobody.
const Fresh = time.Hour

// Remembered is for how long the person picked for a guest stays beside
// the visit.
const Remembered = 24 * time.Hour

// Week is for how long a person Teams refused is counted among those it
// does not reach.
const Week = 7 * 24 * time.Hour

// The keys this package keeps its places under, among the settings: how
// far each way came in the record, the alerts last told, and the people
// Teams refused.
const (
	placeKey  = "notify_mail"
	teamsKey  = "notify_teams"
	alertsKey = "notify_alerts"
	missedKey = "notify_teams_missed"
)

// batch is how many check-ins one read of the record brings, and
// mostMissed how many people Teams refused are kept at most.
const (
	batch      = 50
	mostMissed = 200
)

// Options is what the service is made of.
type Options struct {
	Store    *store.Store
	Mail     *email.Service
	M365     *m365.Service
	Settings *settings.Live
	Alerts   *web.Alerts
	// Words returns what an alert says, as the banner of the staff pages
	// has it.
	Words  func(code string) string
	Logger *slog.Logger
	Now    func() time.Time
}

// Service tells people. New makes one.
type Service struct {
	store    *store.Store
	mail     *email.Service
	m365     *m365.Service
	settings *settings.Live
	alerts   *web.Alerts
	words    func(code string) string
	logger   *slog.Logger
	now      func() time.Time
	ways     []way

	// One delivery at a time: the minute's and a check-in's never overlap.
	mu   sync.Mutex
	wake chan struct{}
}

// way is one way a person is told.
type way struct {
	// name is the store's word for the way and the log's, place the key its
	// place in the record is kept under, and keys everything that is kept
	// for it, which is forgotten while it is off.
	name, place string
	keys        []string
	// failed is the alert that the way does not work, and fault the log's
	// key for why.
	failed, fault string
	// desk is true where a guest for nobody the way reaches is told to the
	// site's front desk.
	desk bool
	on   func() bool
	// reach returns how the way names a person, and nothing where it has no
	// name for them.
	reach func(store.Person) string
	send  func(ctx context.Context, to string, n notice) error
	// own reports whether an error refuses this one message, or whom it is
	// for, where anything else is the way failing, and said is what the log
	// gets of such a refusal: never words that may name the person.
	own  func(error) bool
	said func(error) string
}

// notice is one thing to tell, in each way's form.
type notice struct {
	kind     string
	letter   email.Letter
	activity m365.Activity
}

// New returns the service.
func New(o Options) (*Service, error) {
	if o.Store == nil || o.Mail == nil || o.M365 == nil || o.Settings == nil || o.Alerts == nil || o.Words == nil || o.Logger == nil || o.Now == nil {
		return nil, errors.New("notify: an option is missing")
	}
	s := &Service{
		store: o.Store, mail: o.Mail, m365: o.M365, settings: o.Settings, alerts: o.Alerts, words: o.Words, logger: o.Logger, now: o.Now,
		wake: make(chan struct{}, 1),
	}
	s.ways = []way{{
		name: store.ByMail, place: placeKey, keys: []string{placeKey}, failed: web.MailFailed, fault: "mail_error", desk: true,
		on:    s.mail.On,
		reach: func(p store.Person) string { return p.Mail },
		send:  func(ctx context.Context, to string, n notice) error { return s.mail.Send(ctx, to, n.letter) },
		own: func(err error) bool {
			failure, known := errors.AsType[*email.Failure](err)
			return known && failure.Recipient
		},
		said: func(err error) string { return err.Error() },
	}, {
		name: store.ByTeams, place: teamsKey, keys: []string{teamsKey, missedKey}, failed: web.TeamsFailed, fault: "teams_error",
		on: s.TeamsOn,
		// Teams knows a person by their object ID, and one whom only Active
		// Directory listed by the name both directories have for them.
		reach: func(p store.Person) string {
			if p.Entra != "" {
				return p.Entra
			}
			return p.UPN
		},
		send: func(ctx context.Context, to string, n notice) error { return s.m365.Notify(ctx, to, n.activity) },
		// The app is not installed for the person, or Teams does not know
		// them.
		own: func(err error) bool {
			refused, known := errors.AsType[*m365.Refused](err)
			return known && (refused.Status == http.StatusForbidden || refused.Status == http.StatusNotFound)
		},
		said: func(err error) string {
			refused, _ := errors.AsType[*m365.Refused](err)
			return strconv.Itoa(refused.Status) + " " + refused.Code
		},
	}}
	return s, nil
}

// TeamsOn reports whether people are told in Teams: it is chosen, and the
// registration and its cloud's Teams are there to tell them through.
func (s *Service) TeamsOn() bool {
	return s.mail.Settings().Teams && s.m365.HasTeams()
}

// CheckedIn wakes the follower and returns at once.
func (s *Service) CheckedIn(context.Context, string, string) {
	s.Wake()
}

// Wake says that something may be owed. It never blocks: a second call
// before the follower looked is the same call.
func (s *Service) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Follow delivers whenever it is woken, until ctx is done. It leaves the
// telling of alerts to the minute, which sees their list whole.
func (s *Service) Follow(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		}
		if err := s.deliver(ctx, s.now(), false); err != nil && ctx.Err() == nil {
			s.logger.ErrorContext(ctx, "telling people failed", slog.String("error", err.Error()))
		}
	}
}

// Deliver brings everybody up to now: the arrivals since the last one
// handled, the expected guests whose message is owed, and the alerts where
// their list changed. It is the scheduler's job, safe to run twice, and it
// runs after the jobs that raise alerts.
func (s *Service) Deliver(ctx context.Context, now time.Time) error {
	return s.deliver(ctx, now, true)
}

// Skip forgets how far each way came, so that it starts anew at the end of
// the record as it is: what a restore or a reset brought is told to nobody.
func (s *Service) Skip(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.forget(ctx, placeKey, teamsKey, alertsKey, missedKey)
}

// forget removes what is kept under some keys, where anything is.
func (s *Service) forget(ctx context.Context, keys ...string) error {
	for _, key := range keys {
		kept, err := s.store.Kept(ctx, key)
		if err != nil {
			return err
		}
		if kept != "" {
			if err := s.store.Keep(ctx, key, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) deliver(ctx context.Context, now time.Time, minute bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.store.ForgetArrivals(ctx, now.Add(-Remembered)); err != nil {
		return err
	}
	// Each way walks by itself, at the same time: one whose server is slow
	// to fail does not keep the other's people waiting.
	leaves, failed := make([]bool, len(s.ways)), make([]error, len(s.ways))
	var walks sync.WaitGroup
	for i, w := range s.ways {
		walks.Go(func() { leaves[i], failed[i] = s.walk(ctx, w, now) })
	}
	walks.Wait()
	if err := errors.Join(failed...); err != nil {
		return err
	}
	// The alerts are told by email. While it is off none is owed, then or
	// later, and while it fails a message of them would fail too.
	switch mail := s.ways[0]; {
	case !mail.on():
		return s.forget(ctx, alertsKey)
	case !leaves[0]:
		return nil
	default:
		return s.tell(ctx, mail, minute, s.mail.Settings().Alerts)
	}
}

// walk tells, one way, of the check-ins since the last one that way handled
// and of the expected guests whose message it owes. It reports whether the
// way works: false where a message could not leave, which holds the line.
func (s *Service) walk(ctx context.Context, w way, now time.Time) (bool, error) {
	// While a way is off nothing is owed, then or later, and nothing is
	// kept: turned on, it starts at the end.
	if !w.on() {
		s.alerts.Set(w.failed, false)
		return false, s.forget(ctx, w.keys...)
	}
	head, err := s.store.Head(ctx)
	if err != nil {
		return false, err
	}
	kept, err := s.store.Kept(ctx, w.place)
	if err != nil {
		return false, err
	}
	// Without a place, and with one beyond the end of the record, which a
	// reset leaves, the way starts at the end.
	place, err := strconv.ParseInt(kept, 10, 64)
	if err != nil || place > head.Seq {
		place = head.Seq
	}
	// at keeps the place where it is not the one kept already.
	at := func(place int64) error {
		now := strconv.FormatInt(place, 10)
		if now == kept {
			return nil
		}
		kept = now
		return s.store.Keep(ctx, w.place, now)
	}

	// The check-ins, in the record's order. One the way fails on holds the
	// line, and everything behind it.
	for more := true; more; {
		arrivals, err := s.store.Arrivals(ctx, place, batch)
		if err != nil {
			return false, err
		}
		for _, a := range arrivals {
			if now.Sub(a.At) <= Fresh && a.Name != "" {
				to, n, err := s.arrival(ctx, w, a)
				if err != nil {
					return false, err
				}
				if to != "" && !s.send(ctx, w, to, n, slog.String("visit", a.VisitID), slog.String("site", a.Site)) {
					return false, at(place)
				}
			}
			place = a.Seq
			if err := at(place); err != nil {
				return false, err
			}
		}
		more = len(arrivals) == batch
	}
	if err := at(max(place, head.Seq)); err != nil {
		return false, err
	}

	// The guests entered ahead, whose person visited is told once.
	owed, err := s.store.Untold(ctx, w.name, now.Add(-Fresh))
	if err != nil {
		return false, err
	}
	for _, e := range owed {
		if !s.send(ctx, w, w.reach(e.Person), s.scheduled(e), slog.String("expected", e.ID), slog.String("site", e.Site)) {
			return false, nil
		}
		if err := s.store.Told(ctx, w.name, e.ID, now); err != nil {
			return false, err
		}
	}
	return true, nil
}

// nothing is the list of alerts that holds none, as it is kept: a list
// that was never kept is empty.
const nothing = "none"

// tell sends the alerts to an address where their list is not the one last
// told, and keeps the list. The first look keeps what stands and tells
// nobody, and so does every look while there is no address: what was raised
// while nobody was told is not news later. After the first look only the
// minute's run tells, which comes after the jobs that raise alerts.
func (s *Service) tell(ctx context.Context, mail way, minute bool, to string) error {
	told, err := s.store.Kept(ctx, alertsKey)
	if err != nil {
		return err
	}
	raised := s.raised()
	now := nothing
	if len(raised) > 0 {
		now = strings.Join(raised, ",")
	}
	if told == now || told != "" && !minute {
		return nil
	}
	if to != "" && told != "" {
		var before []string
		if told != nothing {
			before = strings.Split(told, ",")
		}
		if !s.send(ctx, mail, to, s.alert(before, raised)) {
			return nil
		}
	}
	return s.store.Keep(ctx, alertsKey, now)
}

// raised is the alerts that are told: all but the one that says no message
// leaves, which a message cannot tell.
func (s *Service) raised() []string {
	return slices.DeleteFunc(s.alerts.List(), func(code string) bool { return code == web.MailFailed })
}

// send hands one notice to a way and says whether the line moves on: true
// for one that left and for one that was refused for itself, false while
// the way fails or is off. The log names what the notice was about and the
// way, and never whom it was for.
func (s *Service) send(ctx context.Context, w way, to string, n notice, about ...any) bool {
	about = append([]any{slog.String("message", n.kind), slog.String("by", w.name)}, about...)
	err := w.send(ctx, to, n)
	switch {
	case err == nil:
		s.alerts.Set(w.failed, false)
		s.logger.InfoContext(ctx, "a message was sent", about...)
		s.reached(ctx, w, to, true)
		return true
	case errors.Is(err, email.ErrOff) || errors.Is(err, m365.ErrNotSetUp) || errors.Is(err, m365.ErrNoTeams):
		return false
	case w.own(err):
		s.logger.WarnContext(ctx, "a message was refused, and the next is tried", append(about, slog.String(w.fault, w.said(err)))...)
		s.reached(ctx, w, to, false)
		return true
	}
	s.alerts.Set(w.failed, true)
	s.logger.ErrorContext(ctx, "a message could not be sent, and none leaves until that is put right", append(about, slog.String(w.fault, err.Error()))...)
	return false
}

// missed reads the people Teams refused, each with when it last did. What
// cannot be read is nobody.
func (s *Service) missed(ctx context.Context) (map[string]time.Time, error) {
	kept, err := s.store.Kept(ctx, missedKey)
	if err != nil {
		return nil, err
	}
	people := map[string]time.Time{}
	if kept != "" && json.Unmarshal([]byte(kept), &people) != nil {
		clear(people)
	}
	return people, nil
}

// reached keeps whether Teams took a notification for a person: one it
// refused is counted for a week, and one it took is counted no longer. A
// refusal is no alert, since the app is installed for whom a Teams
// administrator chose, so the count is how an Administrator learns of it.
func (s *Service) reached(ctx context.Context, w way, person string, took bool) {
	if w.name != store.ByTeams {
		return
	}
	person = strings.ToLower(person)
	people, err := s.missed(ctx)
	if _, counted := people[person]; err != nil || took && !counted {
		return
	}
	now := s.now()
	if took {
		delete(people, person)
	} else {
		people[person] = now
	}
	for who, at := range people {
		if now.Sub(at) > Week {
			delete(people, who)
		}
	}
	for len(people) > mostMissed {
		oldest := ""
		for who, at := range people {
			if oldest == "" || at.Before(people[oldest]) {
				oldest = who
			}
		}
		delete(people, oldest)
	}
	text := ""
	if len(people) > 0 {
		list, err := json.Marshal(people)
		if err != nil {
			return
		}
		text = string(list)
	}
	if err := s.store.Keep(ctx, missedKey, text); err != nil {
		s.logger.ErrorContext(ctx, "the people Teams refused could not be kept", slog.String("error", err.Error()))
	}
}

// Missed returns how many people Teams refused a notification for within
// the last week and has not taken one for since.
func (s *Service) Missed(ctx context.Context) int {
	people, err := s.missed(ctx)
	if err != nil {
		return 0
	}
	count, now := 0, s.now()
	for _, at := range people {
		if now.Sub(at) <= Week {
			count++
		}
	}
	return count
}

// The layouts of a day and a time in a message.
const (
	dayLayout  = "Monday, January 2, 2006"
	timeLayout = "Jan 2, 2006, 3:04 PM MST"
	hourLayout = "3:04 PM"
)

// where returns a site's name and its clock. A site that was removed is
// its code, on the installation's clock.
func (s *Service) where(code string) (string, *time.Location) {
	now := s.settings.Get()
	if site, ok := now.Site(code); ok {
		return site.Name, site.Zone
	}
	return code, now.Zone()
}

// of is a guest in a sentence: the name, and the company where there is
// one.
func of(name, company string) string {
	if company == "" {
		return name
	}
	return name + " of " + company
}

// facts are the particulars of a letter, as label and value by turns: each
// that has a value.
func facts(pairs ...string) []email.Fact {
	var list []email.Fact
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			list = append(list, email.Fact{Label: pairs[i], Value: pairs[i+1]})
		}
	}
	return list
}

// arrival returns whom a way tells of a check-in, and the notice. The
// person a Host picked for the guest is told; else the one of the site's
// people who has exactly the name the guest gave; else, by a way that has
// one, the site's front desk. Each only where the way reaches them. Nobody
// is an empty name.
func (s *Service) arrival(ctx context.Context, w way, a store.Arrival) (to string, n notice, err error) {
	site, zone := s.where(a.Site)
	at := a.At.In(zone)
	checked := of(a.Name, a.Company) + " checked in at " + site + " at " + at.Format(hourLayout) + "."
	n = notice{kind: "arrival", letter: email.Letter{
		Subject: a.Name + " has arrived",
		Preview: checked,
		Heading: a.Name + " has arrived",
		Lines:   []string{"Your guest checked in at " + site + " at " + at.Format(hourLayout) + "."},
		Facts:   facts("Guest", a.Name, "Company", a.Company, "Site", site, "Checked in", at.Format(timeLayout), "Registered by", a.EnteredBy),
		Note:    "You are told because you were named as the person this guest is visiting.",
	}, activity: m365.Activity{Kind: m365.GuestArrived, Values: map[string]string{"guest": a.Name}, Topic: site, Preview: checked}}
	if to = w.reach(a.Person); to != "" {
		return to, n, nil
	}
	people, err := s.store.People(ctx, a.Site)
	if err != nil {
		return "", n, err
	}
	named := slices.DeleteFunc(people, func(p store.Person) bool { return !strings.EqualFold(p.Name, a.Host) })
	if len(named) == 1 && w.reach(named[0]) != "" {
		n.letter.Note = "You are told because the guest named you as the person they are visiting."
		return w.reach(named[0]), n, nil
	}
	if !w.desk {
		return "", n, nil
	}
	desk := ""
	if known, ok := s.settings.Get().Site(a.Site); ok {
		desk = known.Desk
	}
	n.letter.Subject = a.Name + " has arrived to visit " + a.Host
	n.letter.Lines = []string{"A guest checked in at " + site + " at " + at.Format(hourLayout) + " to visit " + a.Host + "."}
	n.letter.Facts = facts("Guest", a.Name, "Company", a.Company, "Visiting", a.Host, "Site", site, "Checked in", at.Format(timeLayout), "Registered by", a.EnteredBy)
	n.letter.Note = "The front desk is told because the person visited is nobody this site has an address for."
	return desk, n, nil
}

// scheduled is the notice to the person a Host picked for an expected
// guest.
func (s *Service) scheduled(e store.Expected) notice {
	site, _ := s.where(e.Site)
	day := e.Day
	if at, err := time.Parse(time.DateOnly, e.Day); err == nil {
		day = at.Format(dayLayout)
	}
	registered := e.EnteredBy + " registered " + of(e.Name, e.Company) + " as your guest at " + site + "."
	return notice{kind: "scheduled", letter: email.Letter{
		Subject: e.Name + " is scheduled to visit you on " + day,
		Preview: registered,
		Heading: "A guest is scheduled for you",
		Lines:   []string{of(e.Name, e.Company) + " is expected at " + site + " on " + day + "."},
		Facts:   facts("Guest", e.Name, "Company", e.Company, "Site", site, "Date", day, "Registered by", e.EnteredBy),
		Note:    "You are told because you were named as the person this guest is visiting. You are told again when the guest checks in.",
	}, activity: m365.Activity{Kind: m365.GuestScheduled, Values: map[string]string{"guest": e.Name, "day": day}, Topic: site, Preview: registered}}
}

// alert is the notice of a list of alerts that changed: what was raised
// since the last one, what was cleared, and what still stands.
func (s *Service) alert(before, now []string) notice {
	var raised, cleared, standing []string
	for _, code := range now {
		if slices.Contains(before, code) {
			standing = append(standing, code)
		} else {
			raised = append(raised, code)
		}
	}
	for _, code := range before {
		if !slices.Contains(now, code) {
			cleared = append(cleared, code)
		}
	}
	count := func(n int, what string) string {
		if n == 1 {
			return "An alert was " + what
		}
		return strconv.Itoa(n) + " alerts were " + what
	}
	heading := "The alerts changed"
	switch {
	case len(cleared) == 0:
		heading = count(len(raised), "raised")
	case len(raised) == 0:
		heading = count(len(cleared), "cleared")
	}
	letter := email.Letter{
		Subject: brand.Name + ": " + strings.ToLower(heading[:1]) + heading[1:],
		Preview: heading + " at this installation.",
		Heading: heading,
		Lines:   []string{"The alerts of this installation are not what they were. Each stands on every page of the staff side until it is cleared."},
		Note:    "This address is told because it is the alerts address of the Notifications page.",
	}
	for _, group := range []struct {
		label string
		codes []string
	}{{"Raised", raised}, {"Cleared", cleared}, {"Still raised", standing}} {
		for _, code := range group.codes {
			letter.Facts = append(letter.Facts, email.Fact{Label: group.label, Value: s.words(code)})
		}
	}
	return notice{kind: "alerts", letter: letter}
}
