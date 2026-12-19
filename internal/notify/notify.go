// Package notify sends notifications: to the person a guest is scheduled
// to visit, to the person a guest arrived for, and to the address that
// receives the installation's alerts. A person is notified by email and in
// Teams, each when enabled, and neither channel waits for the other.
//
// There is no queue. The record already holds every check-in in order, so
// this package follows it: each channel, while enabled, stores the sequence
// number of the last event it handled and continues from there, starting at
// the end of the record. An expected guest's entry records whether its
// notification was sent, and the current alerts are compared with the list
// last emailed. A check-in wakes the follower immediately, and the
// per-minute job serves as the retry.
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
	"sync/atomic"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// fresh is the maximum age of an event that is still notified. An arrival
// or an entry older than this is skipped: a message delayed by an hour by
// a delivery outage is no longer useful.
const fresh = time.Hour

// remembered is how long the person selected for a guest is kept with the
// visit.
const remembered = 24 * time.Hour

// week is how long a user that Teams rejected is counted as unreachable.
const week = 7 * 24 * time.Hour

// The settings keys this package stores its state under: each channel's
// position in the record and the time its alert was raised, the alert list
// last emailed, and the users Teams rejected.
const (
	placeKey  = "notify_mail"
	teamsKey  = "notify_teams"
	alertsKey = "notify_alerts"
	missedKey = "notify_teams_missed"
)

// batch is the number of check-ins read from the record at a time, and
// mostMissed the maximum number of rejected Teams users that are stored.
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

	// One delivery at a time: the per-minute job and a check-in never
	// overlap.
	mu   sync.Mutex
	wake chan struct{}
}

// way is one notification channel.
type way struct {
	// name is the channel's name in the store and in the log. state is
	// what the channel stores: its position in the record and the time its
	// alert was raised. keys lists what else is stored for it. All of it is
	// cleared while the channel is off.
	name  string
	state *store.Follower
	keys  []string
	// failed is the alert code raised when the channel fails, and fault is
	// the log key for the reason.
	failed, fault string
	// desk is true if a guest whose host the channel cannot reach is
	// notified to the site's front desk instead.
	desk bool
	on   func() bool
	// unread reports whether the channel is off because its stored settings
	// did not load at startup, which raises its alert. unloaded is true
	// while the alert is raised for that reason. A save of the page and a
	// delivery may read both at the same time.
	unread   func() bool
	unloaded atomic.Bool
	// reach returns the channel's address for a person, or "" if it has
	// none.
	reach func(store.Person) string
	send  func(ctx context.Context, to string, n notice) error
	// own reports whether an error rejects only this message or its
	// recipient. Any other error means the channel is failing.
	own func(error) bool
	// took is told of each message the channel accepted or rejected for
	// its recipient.
	took func(ctx context.Context, to string, ok bool)
	// sure reports whether one such error is enough to show that the
	// channel is failing. Otherwise the channel counts as failing only when
	// the next per-minute run that tries fails too.
	sure func(error) bool
	// gate gives each message its deadline and holds the channel back
	// while its server has asked it to wait.
	gate *pace.Gate

	// The fields below change, and only a delivery uses them. minute is
	// true in a run of the per-minute job. misses counts the consecutive
	// per-minute runs in which the channel failed: a check-in or a save of
	// the page starts a run too, and two of those can be seconds apart,
	// within one timeout or one throttling answer. missed is true once the
	// channel failed in the current run, held is true if the run did not
	// try because the gate was closed, and works is what its walk in the
	// current run reported.
	minute bool
	misses int
	missed bool
	held   bool
	works  bool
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
		// The email service reports settings that did not load until a save
		// replaces them.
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
		// Teams is turned on in the email settings. When those do not load,
		// one alert is raised, and it is email's.
		unread: func() bool { return false },
		// Teams identifies a user by object ID. A user listed only by Active
		// Directory is identified by the UPN, which both directories share.
		reach: func(p store.Person) string {
			if p.Entra != "" {
				return p.Entra
			}
			return p.UPN
		},
		send: func(ctx context.Context, to string, n notice) error { return s.m365.Notify(ctx, to, n.activity) },
		// The app is not installed for the user (403), or Teams does not
		// know the user (404).
		own: func(err error) bool {
			refused, known := errors.AsType[*m365.Refused](err)
			return known && (refused.Status == http.StatusForbidden || refused.Status == http.StatusNotFound)
		},
		// Only a rejection by Microsoft is enough. Anything else may be one
		// timeout or one throttling answer, which is not an outage.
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

// TeamsOn reports whether people are notified in Teams: Teams is selected,
// and the registration and its cloud's Teams endpoint are available.
func (s *Service) TeamsOn() bool {
	return s.mail.Settings().Teams && s.m365.HasTeams()
}

// Arrived wakes the follower after a check-in and returns at once: a
// notification problem never delays the guest. The follower reads the
// record for what is due, so the visit is not passed in.
func (s *Service) Arrived() {
	s.stir()
}

// Wake wakes the follower after a save of the Notifications page. The
// alert of a channel that is off is settled here, before the page is shown
// again, and a channel that a server asked to wait tries again at once.
func (s *Service) Wake() {
	for _, w := range s.ways {
		w.gate.Reset()
		s.off(w)
	}
	s.stir()
}

// stir signals that a notification may be due. It never blocks: calls made
// before the follower runs are coalesced into one.
func (s *Service) stir() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// off reports whether a channel is off, and settles its alert. While the
// channel is off, its alert is raised only if its stored settings did not
// load: a channel that an Administrator turned off does not fail.
func (s *Service) off(w *way) bool {
	if w.on() {
		// The save that turned the channel on replaced those settings.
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

// Follow delivers each time it is woken, until ctx is done. It leaves
// alert emails to the per-minute job, which sees the complete alert list.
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

// Deliver sends everything that is due: the arrivals since the last one
// handled, the expected-guest notifications not yet sent, and the alerts
// if their list changed. The scheduler runs it after the jobs that raise
// alerts, and it is safe to run twice.
func (s *Service) Deliver(ctx context.Context, now time.Time) error {
	return s.deliver(ctx, now, true)
}

// Skip clears each channel's stored state, so that it starts again at the
// current end of the record. Events added by a restore or a reset are not
// notified, and a failure stored in a restored database is not taken for a
// current one.
func (s *Service) Skip(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	errs := []error{s.forget(ctx, alertsKey, missedKey)}
	for _, w := range s.ways {
		// An alert that is raised now is stored again by the next delivery.
		errs = append(errs, w.state.Forget(ctx))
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
	if err := s.store.ForgetArrivals(ctx, now.Add(-remembered)); err != nil {
		return err
	}
	// The channels run concurrently, so that a channel whose server is
	// slow to fail does not delay the other channel's notifications.
	failed := make([]error, len(s.ways))
	var walks sync.WaitGroup
	for i, w := range s.ways {
		w.minute, w.missed, w.held = minute, false, false
		walks.Go(func() { w.works, failed[i] = s.walk(ctx, w, now) })
	}
	walks.Wait()
	if err := errors.Join(failed...); err != nil {
		return err
	}
	// Alerts are sent by email. While email is off, no alert email is owed,
	// then or later. While email is failing, an alert email would fail too.
	var err error
	switch {
	case !s.byMail.on():
		err = s.forget(ctx, alertsKey)
	case s.byMail.works:
		err = s.tell(ctx, s.byMail, minute, s.mail.Settings().Alerts)
	}
	// Each channel's alert state is stored when it changes, so that a
	// restart neither clears the alert nor reports it a second time.
	errs := []error{err}
	for _, w := range s.ways {
		// A run without a failure ends the channel's run of failures. A run
		// that did not try neither ends it nor adds to it.
		if !w.missed && !w.held {
			w.misses = 0
		}
		if w.on() {
			errs = append(errs, w.state.Fail(ctx, s.alerts.Raised(w.failed), now))
		}
	}
	return errors.Join(errs...)
}

// walk sends, on one channel, the notifications for the check-ins since
// the last one the channel handled and for the expected guests not yet
// notified. It reports whether the channel works: false if a message could
// not be sent, which blocks every later notification.
func (s *Service) walk(ctx context.Context, w *way, now time.Time) (bool, error) {
	// While a channel is off, nothing is owed, then or later, and no state
	// is stored: when turned on, it starts at the end.
	if s.off(w) {
		w.misses = 0
		return false, errors.Join(w.state.Forget(ctx), s.forget(ctx, w.keys...))
	}
	// A channel whose alert was raised when the service stopped has it
	// raised again, until a message is sent through it.
	since, err := w.state.Resume(ctx)
	if err != nil {
		return false, err
	}
	if !since.IsZero() {
		s.alerts.Set(w.failed, true)
	}
	// While the channel's server has asked it to wait, nothing is sent
	// through it, also when a check-in wakes the follower. The channel does
	// not work meanwhile, so no alert email is sent either.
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
	// What the channel has sent is recorded even if the service began to
	// stop meanwhile: a position or a mark that the stop kept from being
	// stored would send the message a second time after the restart.
	kept := context.WithoutCancel(ctx)

	// The check-ins, in record order. A check-in on which the channel
	// fails blocks itself and every later one.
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
					// Store the position even if the channel has only just
					// started, so that the next run starts at this check-in
					// and not at the end of the record.
					return false, place.Keep(ctx, place.Seq)
				}
			}
			if err := place.Keep(kept, a.Seq); err != nil {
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
		if err := s.store.Told(kept, w.name, e.ID, now); err != nil {
			return false, err
		}
	}
	return true, nil
}

// nothing is the stored value for an empty alert list. An empty stored
// value means no list was ever stored.
const nothing = "none"

// tell emails the alerts to an address if their list differs from the one
// last emailed, and stores the list. The first check stores the current
// list and sends nothing, and so does every check while no address is set:
// alerts raised while nobody was notified are not news later. After the
// first check, only the per-minute job sends, because it runs after the
// jobs that raise alerts.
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
	// As in walk, a list that was sent is stored even if the service began
	// to stop meanwhile.
	return s.store.Keep(context.WithoutCancel(ctx), alertsKey, now)
}

// raised returns the alerts to email: all except the alert that email is
// failing, which an email cannot deliver.
func (s *Service) raised() []string {
	return slices.DeleteFunc(s.alerts.List(), func(code string) bool { return code == web.MailFailed })
}

// send sends one notice on a channel and reports whether processing can
// continue: true if it was sent or was rejected for itself alone, false
// while the channel is failing or off. The log records the notice's kind
// and the channel, and never the recipient. A channel's failure is logged
// once, when its alert is raised. The alert shows that the failure lasts.
func (s *Service) send(ctx context.Context, w *way, to string, n notice, about ...any) bool {
	about = append([]any{slog.String("message", n.kind), slog.String("by", w.name)}, about...)
	err := w.gate.Deliver(ctx, func(ctx context.Context) error { return w.send(ctx, to, n) })
	switch {
	case err == nil:
		w.misses = 0
		s.alerts.Set(w.failed, false)
		s.logger.InfoContext(ctx, "a notification was sent", about...)
		w.took(ctx, to, true)
		return true
	case errors.Is(err, email.ErrOff) || !w.on():
		// The channel was turned off meanwhile: nothing is owed.
		return false
	case ctx.Err() != nil:
		// A send that the service's shutdown interrupted says nothing
		// about the channel. The message is sent after the restart.
		return false
	case w.own(err):
		s.logger.WarnContext(ctx, "a notification was rejected, and the next one is tried", append(about, slog.String(w.fault, err.Error()))...)
		w.took(ctx, to, false)
		return true
	}
	if w.minute && !w.missed {
		w.misses++
	}
	w.missed = true
	if (w.sure(err) || w.misses > 1) && !s.alerts.Raised(w.failed) {
		s.alerts.Set(w.failed, true)
		s.logger.ErrorContext(ctx, "a notification could not be sent, and none is sent until the problem is fixed", append(about, slog.String(w.fault, err.Error()))...)
	}
	return false
}

// missed reads the users Teams rejected, each with the time of the last
// rejection. An unreadable value counts as no users.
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

// reached records whether Teams accepted a notification for a user. A
// rejected user is counted for a week, and an accepted one is no longer
// counted. A rejection raises no alert, because a Teams administrator
// chooses whom the app is installed for, so the count is how an
// Administrator learns of rejections.
func (s *Service) reached(ctx context.Context, person string, took bool) {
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
		if now.Sub(at) > week {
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
		s.logger.ErrorContext(ctx, "the list of people Teams rejected could not be stored", slog.String("error", err.Error()))
	}
}

// Missed returns the number of users for whom Teams rejected a
// notification within the last week and has not accepted one since.
func (s *Service) Missed(ctx context.Context) int {
	people, err := s.missed(ctx)
	if err != nil {
		return 0
	}
	count, now := 0, s.now()
	for _, at := range people {
		if now.Sub(at) <= week {
			count++
		}
	}
	return count
}

// The date and time formats used in messages.
const (
	dayLayout  = "Monday, January 2, 2006"
	timeLayout = "Jan 2, 2006, 3:04 PM MST"
	hourLayout = "3:04 PM"
)

// where returns a site's name and time zone. For a removed site, it
// returns the site code and the installation's time zone.
func (s *Service) where(code string) (string, *time.Location) {
	now := s.settings.Get()
	if site, ok := now.Site(code); ok {
		return site.Name, site.Zone
	}
	return code, now.Zone()
}

// of returns a guest's name for use in a sentence, followed by the company
// if there is one.
func of(name, company string) string {
	if company == "" {
		return name
	}
	return name + " from " + company
}

// facts builds a letter's details from alternating labels and values,
// omitting each pair whose value is empty.
func facts(pairs ...string) []email.Fact {
	var list []email.Fact
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			list = append(list, email.Fact{Label: pairs[i], Value: pairs[i+1]})
		}
	}
	return list
}

// arrival returns the recipient of a check-in notification on a channel,
// and the notice. The recipient is the person a Host selected for the
// guest; otherwise the one person at the site whose name matches the name
// the guest entered; otherwise, on a channel that supports it, the site's
// front desk. Each applies only if the channel can reach that recipient.
// An empty recipient means nobody is notified.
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

// scheduled returns the notice to the person a Host selected for an
// expected guest.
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

// alert returns the notice for a changed alert list: the alerts raised
// since the last notice, those cleared, and those still active.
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
