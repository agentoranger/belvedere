// Package notify tells a host that a guest is scheduled or has arrived, by
// email and in Teams, each when enabled and neither waiting for the other,
// and emails the alerts address when the alerts change.
//
// There is no queue: each enabled channel follows the record from the
// sequence number it last handled, starting at the end. An expected guest's
// entry records whether it was told, and the alerts are compared with the
// list last emailed. A check-in wakes the follower; the per-minute job is the
// retry.
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/sched"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// fresh is the maximum age of an event still notified: a message an outage
// delayed by an hour is no longer useful.
const fresh = time.Hour

// remembered is how long the person selected for a guest is kept with the
// visit.
const remembered = 24 * time.Hour

// week is how long a user that Teams rejected is counted as unreachable.
const week = 7 * 24 * time.Hour

// The settings keys of this package's state: each channel's position and
// alert time, the alert list last emailed, and the users Teams rejected.
const (
	placeKey  = "notify_mail"
	teamsKey  = "notify_teams"
	alertsKey = "notify_alerts"
	missedKey = "notify_teams_missed"
)

// batch is the check-ins read at a time; mostMissed caps the rejected Teams
// users stored.
const (
	batch      = 50
	mostMissed = 200
)

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Mail     *email.Service
	M365     *m365.Service
	Settings *settings.Live
	Alerts   *web.Alerts
	// Words returns an alert's text, as the staff pages' banner shows it.
	Words  func(code string) string
	Logger *slog.Logger
	Now    func() time.Time
}

// Service sends notifications. New creates one.
type Service struct {
	store    *store.Store
	mail     *email.Service
	m365     *m365.Service
	settings *settings.Live
	alerts   *web.Alerts
	words    func(code string) string
	logger   *slog.Logger
	now      func() time.Time
	ways     []*way
	// byMail is the email channel among ways, which also sends the alerts.
	byMail *way

	// One delivery at a time.
	mu   sync.Mutex
	wake chan struct{}
	// counting is held while the list of people Teams rejected changes.
	counting sync.Mutex
}

// way is one notification channel.
type way struct {
	// name names the channel in the store and the log. state holds its
	// position and alert time, keys what else it stores; all is cleared
	// while the channel is off.
	name  string
	state *store.Follower
	keys  []string
	// failed is the channel's alert code, fault the log key of the reason.
	failed, fault string
	// desk sends a guest whose host is unreachable to the front desk.
	desk bool
	on   func() bool
	// unread reports that the channel is off because its stored settings
	// did not load, which raises its alert; unloaded is true while that
	// holds. A save and a delivery may read both at once.
	unread   func() bool
	unloaded atomic.Bool
	// reach returns the channel's address for a person, or "".
	reach func(store.Person) string
	send  func(ctx context.Context, to string, n notice) error
	// own reports whether an error rejects only this message or recipient;
	// any other means the channel is failing.
	own func(error) bool
	// took is told of each message accepted or rejected for its recipient.
	took func(ctx context.Context, to string, ok bool)
	// sure reports whether one such error proves the channel is failing;
	// otherwise it takes a second failing per-minute run.
	sure func(error) bool
	// gate sets each message's deadline and holds the channel while its
	// server asked it to wait.
	gate *pace.Gate

	// Delivery state. misses counts consecutive failing per-minute runs
	// only: a check-in or a save also starts a run, and two can fall within
	// one timeout or throttling answer. missed: failed in this run; held:
	// the gate was closed; unsure: a message of this run was not confirmed,
	// and none follows it; doubt: the alert may stand for messages that were
	// not confirmed, so the next failure is logged; works: what this run's
	// walk reported; last: the message last sent, until it is recorded as
	// sent.
	minute bool
	misses int
	missed bool
	held   bool
	unsure bool
	doubt  bool
	works  bool
	last   notice
}

// recorded passes on the result of recording what was sent. Once that is
// recorded, an equal message is about something else: the same alert raised
// again, or another guest of that name.
func (w *way) recorded(err error) error {
	if err == nil {
		w.last = notice{}
	}
	return err
}

// notice is one notification, in the form for each channel.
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
	s.byMail = &way{
		name: store.ByMail, state: s.store.Follower(placeKey), failed: web.MailFailed, fault: "mail_error", desk: true,
		on: s.mail.On,
		// Until a save replaces settings that did not load.
		unread: func() bool { return s.mail.Fault() != nil },
		reach:  func(p store.Person) string { return p.Mail },
		send:   func(ctx context.Context, to string, n notice) error { return s.mail.Send(ctx, to, n.letter) },
		own: func(err error) bool {
			failure, known := errors.AsType[*email.Failure](err)
			return known && failure.Recipient
		},
		sure: func(error) bool { return true },
		// Email keeps no count of the recipients it rejected.
		took: func(context.Context, string, bool) {},
	}
	s.ways = []*way{s.byMail, {
		name: store.ByTeams, state: s.store.Follower(teamsKey), keys: []string{missedKey}, failed: web.TeamsFailed, fault: "teams_error",
		on: s.TeamsOn,
		// Teams is turned on in the email settings, whose load failure
		// raises only email's alert.
		unread: func() bool { return false },
		reach:  inTeams,
		send:   func(ctx context.Context, to string, n notice) error { return s.m365.Notify(ctx, to, n.activity) },
		// 403: the app is not installed for the user; 404: unknown user.
		own: func(err error) bool {
			refused, known := errors.AsType[*m365.Refused](err)
			return known && !refused.Registration && (refused.Status == http.StatusForbidden || refused.Status == http.StatusNotFound)
		},
		// Only a rejection: one timeout or throttling answer is no outage.
		sure: func(err error) bool {
			_, rejected := errors.AsType[*m365.Refused](err)
			return rejected
		},
		took: s.reached,
	}}
	for _, w := range s.ways {
		w.gate = pace.New(s.now, pace.Deadline)
	}
	return s, nil
}

// TeamsOn reports whether Teams is selected and the registration can reach
// its cloud's Teams.
func (s *Service) TeamsOn() bool {
	return s.mail.Settings().Teams && s.m365.HasTeams()
}

// Arrived wakes the follower after a check-in or a saved expected guest and
// returns at once, so a notification problem never delays the request. A
// channel that waits stays closed: only Wake ends a wait.
func (s *Service) Arrived() {
	s.stir()
}

// Wake wakes the follower after a save of the Notifications page. It settles
// an off channel's alert before the page is shown again and reopens every
// gate.
func (s *Service) Wake() {
	for _, w := range s.ways {
		w.gate.Reset()
		s.off(w)
	}
	s.stir()
}

// stir never blocks: calls before the follower runs coalesce into one.
func (s *Service) stir() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// off reports whether a channel is off and settles its alert: raised only if
// its settings did not load, since a channel turned off does not fail.
func (s *Service) off(w *way) bool {
	if w.on() {
		// The save that turned it on replaced those settings.
		if w.unloaded.CompareAndSwap(true, false) {
			s.alerts.Set(w.failed, false)
		}
		return false
	}
	unread := w.unread()
	w.unloaded.Store(unread)
	s.alerts.Set(w.failed, unread)
	return true
}

// Follow delivers each time it is woken, until ctx is done. Alert emails are
// left to the per-minute job, which sees the complete alert list.
func (s *Service) Follow(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		}
		if err := s.deliver(ctx, s.now(), false); err != nil && ctx.Err() == nil {
			s.logger.ErrorContext(ctx, "sending notifications failed", slog.String("error", err.Error()))
		}
	}
}

// Deliver sends everything due: new arrivals, untold expected guests, and
// the alerts if they changed. The scheduler runs it after the jobs that
// raise alerts; running it twice is safe.
func (s *Service) Deliver(ctx context.Context, now time.Time) error {
	return s.deliver(ctx, now, true)
}

// Skip clears each channel's state and starts those that are on at the end
// of the record: events a restore or reset added are not notified, and a
// restored failure is not taken for a current one.
func (s *Service) Skip(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	errs := []error{s.forget(ctx, alertsKey, missedKey)}
	for _, w := range s.ways {
		// An alert that is raised now is stored again by the next delivery.
		errs = append(errs, w.state.Forget(ctx))
		if w.on() {
			errs = append(errs, w.state.Start(ctx))
		}
	}
	return errors.Join(errs...)
}

// forget clears the value stored under each key that has one.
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
	// The deletion comes last: a full disk refuses it, and what is due goes
	// out all the same.
	return errors.Join(s.sendDue(ctx, now, minute), s.store.ForgetArrivals(ctx, now.Add(-remembered)))
}

func (s *Service) sendDue(ctx context.Context, now time.Time, minute bool) error {
	// Concurrently, so a channel slow to fail does not delay the other.
	failed := make([]error, len(s.ways))
	var walks sync.WaitGroup
	for i, w := range s.ways {
		w.minute, w.missed, w.held, w.unsure, w.works = minute, false, false, false, false
		// The caller's guard does not reach this goroutine, where a panic
		// would end the service, and again at every start.
		walks.Go(func() {
			failed[i] = sched.Guard(func() (err error) {
				w.works, err = s.walk(ctx, w, now)
				return err
			})
		})
	}
	walks.Wait()
	if err := errors.Join(failed...); err != nil {
		return err
	}
	// Alerts go by email: while it is off none is owed, ever; while it is
	// failing, one would fail too.
	var err error
	switch {
	case !s.byMail.on():
		err = s.forget(ctx, alertsKey)
	case s.byMail.works:
		err = s.tell(ctx, s.byMail, minute, s.mail.Settings().Alerts)
	}
	// Stored, so a restart neither clears an alert nor emails it twice.
	errs := []error{err}
	for _, w := range s.ways {
		// A run that did not try neither ends the streak nor adds to it.
		if !w.missed && !w.held {
			w.misses = 0
		}
		if w.on() {
			errs = append(errs, w.state.Fail(ctx, s.alerts.Raised(w.failed), now))
		}
	}
	return errors.Join(errs...)
}

// walk sends one channel's due notifications: new check-ins, then untold
// expected guests. It reports false if a message could not be sent, which
// blocks every later one.
func (s *Service) walk(ctx context.Context, w *way, now time.Time) (bool, error) {
	// Nothing new is owed through an off channel, and it stores nothing:
	// turned on, it starts at the end.
	if s.off(w) {
		w.misses = 0
		return false, errors.Join(w.state.Forget(ctx), s.forget(ctx, w.keys...))
	}
	// An alert raised at the last stop stays raised until a message goes.
	since, err := w.state.Resume(ctx)
	if err != nil {
		return false, err
	}
	if !since.IsZero() {
		s.alerts.Set(w.failed, true)
		// Which of its two reasons raised the email alert is not stored.
		w.doubt = w == s.byMail
	}
	// While the server asks to wait, nothing is sent, even on a check-in,
	// and the channel does not count as working, so no alert email either.
	if !w.gate.Open() {
		w.held = true
		return false, nil
	}
	head, err := s.store.Head(ctx)
	if err != nil {
		return false, err
	}
	place, err := w.state.Place(ctx, head.Seq)
	if err != nil {
		return false, err
	}
	// What was sent is recorded even during a stop; otherwise the message
	// would be sent again after the restart.
	kept := context.WithoutCancel(ctx)

	// Check-ins in record order; a failed one blocks every later one.
	for more := true; more; {
		arrivals, err := s.store.Arrivals(ctx, place.Seq, batch)
		if err != nil {
			return false, err
		}
		for _, a := range arrivals {
			if now.Sub(a.At) <= fresh && a.Name != "" {
				to, n, err := s.arrival(ctx, w, a)
				if err != nil {
					return false, err
				}
				if to != "" && !s.send(ctx, w, to, n, slog.String("visit", a.VisitID), slog.String("site", a.Site)) {
					// Store the position even on a channel just started, so
					// the next run starts here, not at the end.
					return false, place.Keep(ctx, place.Seq)
				}
			}
			if err := w.recorded(place.Keep(kept, a.Seq)); err != nil {
				return false, err
			}
		}
		more = len(arrivals) == batch
	}
	if err := place.Keep(ctx, max(place.Seq, head.Seq)); err != nil {
		return false, err
	}

	// Expected guests: the person they will visit is notified once.
	owed, err := s.store.Untold(ctx, w.name, now.Add(-fresh))
	if err != nil {
		return false, err
	}
	for _, e := range owed {
		if !s.send(ctx, w, w.reach(e.Person), s.scheduled(e), slog.String("expected", e.ID), slog.String("site", e.Site)) {
			return false, nil
		}
		if err := w.recorded(s.store.Told(kept, w.name, e.ID, now)); err != nil {
			return false, err
		}
	}
	return true, nil
}

// nothing stores an empty alert list; an empty value means none was stored.
const nothing = "none"

// tell emails the alerts if they differ from the list last emailed, and
// stores the list. The first check, and any check with no address, only
// stores: alerts raised while nobody was told are not news later. After
// that, only the per-minute job sends, as it runs after the alert jobs.
func (s *Service) tell(ctx context.Context, mail *way, minute bool, to string) error {
	told, err := s.store.Kept(ctx, alertsKey)
	if err != nil {
		return err
	}
	raised := s.raised()
	now := nothing
	if len(raised) > 0 {
		now = strings.Join(raised, ",")
	}
	if told == now {
		// An alert whose email was not recorded may have ended since.
		return mail.recorded(nil)
	}
	if told != "" && !minute {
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
	// As in walk, stored even during a stop.
	return mail.recorded(s.store.Keep(context.WithoutCancel(ctx), alertsKey, now))
}

// unconfirmed reports whether a mail server took a whole message and did not
// confirm it, so that it may have delivered it.
func unconfirmed(err error) bool {
	failed, is := errors.AsType[*email.Failure](err)
	return is && failed.Unconfirmed
}

// raised returns the alerts to email: all but email's own failure.
func (s *Service) raised() []string {
	return slices.DeleteFunc(s.alerts.List(), func(code string) bool { return code == web.MailFailed })
}

// send sends one notice and reports whether to go on: true if sent or
// rejected alone, false while the channel fails or is off. The log never
// names the recipient, and logs a channel's failure once, when its alert is
// raised or, if that stands already, while its reason is in doubt (see way).
func (s *Service) send(ctx context.Context, w *way, to string, n notice, about ...any) bool {
	// Sent already, and not recorded as sent, as on a full disk, where every
	// run would send it again.
	if reflect.DeepEqual(n, w.last) {
		return true
	}
	// The message before this one was taken, and with it came the request to
	// wait with the next. Or it was not confirmed: the next could cost as much
	// time, while the other channel and every other job wait for this run.
	if w.unsure || !w.gate.Open() {
		return false
	}
	about = append([]any{slog.String("message", n.kind), slog.String("by", w.name)}, about...)
	err := w.gate.Deliver(ctx, func(ctx context.Context) error { return w.send(ctx, to, n) })
	switch {
	case err == nil:
		w.last = n
		w.misses = 0
		s.alerts.Set(w.failed, false)
		s.logger.InfoContext(ctx, "a notification was sent", about...)
		w.took(ctx, to, true)
		return true
	case errors.Is(err, email.ErrOff) || !w.on():
		// Turned off meanwhile, which is no failure.
		return false
	case ctx.Err() != nil:
		// Shutdown says nothing about the channel; it is sent after restart,
		// also if the server has it and was given no time to confirm it.
		return false
	case unconfirmed(err):
		// Sent again, it would reach the person once a minute for an hour.
		w.last, w.unsure, w.doubt = n, true, true
		about = append(about, slog.String(w.fault, err.Error()))
		s.logger.WarnContext(ctx, "the mail server did not confirm a notification, which may have been delivered and is not sent again", about...)
		// One may arrive all the same. After a second in a row the server
		// confirms none, and each of them may be lost.
		if s.mail.Unconfirmed() > 1 && !s.alerts.Raised(w.failed) {
			s.alerts.Set(w.failed, true)
			s.logger.ErrorContext(ctx, "the mail server does not confirm notifications, which may not arrive", about...)
		}
		return true
	case w.own(err):
		s.logger.WarnContext(ctx, "a notification was rejected, and the next one is tried", append(about, slog.String(w.fault, err.Error()))...)
		w.took(ctx, to, false)
		return true
	}
	if w.minute && !w.missed {
		w.misses++
	}
	w.missed = true
	if (w.sure(err) || w.misses > 1) && (w.doubt || !s.alerts.Raised(w.failed)) {
		w.doubt = false
		s.alerts.Set(w.failed, true)
		s.logger.ErrorContext(ctx, "a notification could not be sent, and none is sent until the problem is fixed", append(about, slog.String(w.fault, err.Error()))...)
	}
	return false
}

// inTeams names a person as Teams takes it: by object ID, or by UPN for a
// user listed only by Active Directory, as both directories share it.
func inTeams(p store.Person) string {
	if p.Entra != "" {
		return p.Entra
	}
	return p.UPN
}

// missed reads the users Teams rejected in the last week, with the last
// rejection's time. An unreadable value counts as none.
func (s *Service) missed(ctx context.Context) (map[string]time.Time, error) {
	kept, err := s.store.Kept(ctx, missedKey)
	if err != nil {
		return nil, err
	}
	people := map[string]time.Time{}
	if kept != "" && json.Unmarshal([]byte(kept), &people) != nil {
		clear(people)
	}
	now := s.now()
	maps.DeleteFunc(people, func(_ string, at time.Time) bool { return now.Sub(at) > week })
	return people, nil
}

// reached counts a user Teams rejected for a week, until one is accepted. A
// rejection raises no alert, since a Teams administrator chooses whom the
// app is installed for; the count is how an Administrator learns of it.
func (s *Service) reached(ctx context.Context, person string, took bool) {
	s.counting.Lock()
	defer s.counting.Unlock()
	person = strings.ToLower(person)
	people, err := s.missed(ctx)
	if _, counted := people[person]; err != nil || took && !counted {
		return
	}
	if took {
		delete(people, person)
	} else {
		people[person] = s.now()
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
		s.logger.ErrorContext(ctx, "the list of people Teams rejected could not be stored", slog.String("error", err.Error()))
	}
}

// Reached notes that Teams accepted the Notifications page's test for a
// person, who then no longer counts as rejected.
func (s *Service) Reached(ctx context.Context, person string) {
	s.reached(ctx, person, true)
}

// Missed returns the number of users Teams rejected in the last week and has
// not accepted since.
func (s *Service) Missed(ctx context.Context) int {
	people, _ := s.missed(ctx)
	return len(people)
}

// Rejected reports whether the person is one of the users Missed counts.
func (s *Service) Rejected(ctx context.Context, person store.Person) bool {
	people, _ := s.missed(ctx)
	_, is := people[strings.ToLower(inTeams(person))]
	return is
}

const (
	dayLayout  = "Monday, January 2, 2006"
	timeLayout = "Jan 2, 2006, 3:04 PM MST"
	hourLayout = "3:04 PM"
)

// where returns a site's name and time zone, or for a removed site its code
// and the installation's zone.
func (s *Service) where(code string) (string, *time.Location) {
	now := s.settings.Get()
	if site, ok := now.Site(code); ok {
		return site.Name, site.Zone
	}
	return code, now.Zone()
}

func of(name, company string) string {
	if company == "" {
		return name
	}
	return name + " from " + company
}

// facts pairs alternating labels and values, omitting empty values.
func facts(pairs ...string) []email.Fact {
	var list []email.Fact
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			list = append(list, email.Fact{Label: pairs[i], Value: pairs[i+1]})
		}
	}
	return list
}

// arrival returns a check-in's notice and the first recipient the channel
// can reach: the person a Host selected, else the one person at the site
// with the name the guest entered, else the front desk where the channel
// has one. "" means nobody is notified.
func (s *Service) arrival(ctx context.Context, w *way, a store.Arrival) (to string, n notice, err error) {
	site, zone := s.where(a.Site)
	at := a.At.In(zone)
	checked := of(a.Name, a.Company) + " checked in at " + site + " at " + at.Format(hourLayout) + "."
	n = notice{kind: "arrival", letter: email.Letter{
		Subject: a.Name + " has arrived",
		Preview: checked,
		Heading: a.Name + " has arrived",
		Lines:   []string{"Your guest checked in at " + site + " at " + at.Format(hourLayout) + "."},
		Facts:   facts("Guest", a.Name, "Company", a.Company, "Site", site, "Checked in", at.Format(timeLayout), "Registered by", a.EnteredBy),
		Note:    "You received this notification because you are the host for this visit.",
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
		n.letter.Note = "You received this notification because the guest entered your name as their host."
		return w.reach(named[0]), n, nil
	}
	if !w.desk {
		return "", n, nil
	}
	desk := ""
	if known, ok := s.settings.Get().Site(a.Site); ok {
		desk = known.Desk
	}
	n.letter.Subject = a.Name + " has arrived for " + a.Host
	n.letter.Lines = []string{"A guest for " + a.Host + " checked in at " + site + " at " + at.Format(hourLayout) + "."}
	n.letter.Facts = facts("Guest", a.Name, "Company", a.Company, "Host", a.Host, "Site", site, "Checked in", at.Format(timeLayout), "Registered by", a.EnteredBy)
	n.letter.Note = "The front desk received this notification because the host could not be matched to an email address at this site."
	return desk, n, nil
}

// scheduled returns the notice for an expected guest's selected host.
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
		Note:    "You received this notification because you are the host for this visit. You will be notified again when the guest checks in.",
	}, activity: m365.Activity{Kind: m365.GuestScheduled, Values: map[string]string{"guest": e.Name, "day": day}, Topic: site, Preview: registered}}
}

// alert returns the notice of a changed alert list: raised, cleared and
// still active.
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
			return "Alert " + what
		}
		return strconv.Itoa(n) + " alerts " + what
	}
	heading := "Alerts updated"
	switch {
	case len(cleared) == 0:
		heading = count(len(raised), "raised")
	case len(raised) == 0:
		heading = count(len(cleared), "cleared")
	}
	letter := email.Letter{
		Subject: brand.Name + ": " + strings.ToLower(heading[:1]) + heading[1:],
		Preview: heading + " in " + brand.Name + ".",
		Heading: heading,
		Lines:   []string{"The alert status of " + brand.Name + " has changed. Active alerts are displayed to Administrators on every staff page until they are cleared."},
		Note:    "You received this email because this address is the alert email address on the Notifications page.",
	}
	for _, group := range []struct {
		label string
		codes []string
	}{{"Raised", raised}, {"Cleared", cleared}, {"Still active", standing}} {
		for _, code := range group.codes {
			letter.Facts = append(letter.Facts, email.Fact{Label: group.label, Value: s.words(code)})
		}
	}
	return notice{kind: "alerts", letter: letter}
}
