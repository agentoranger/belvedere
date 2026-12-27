// Package notify tells a host that a guest is scheduled or has arrived, by
// email and in Teams, each when enabled and neither waiting for the other,
// and emails the alerts address when the alerts change.
//
// There is no queue: each enabled channel follows the record from the
// sequence number it last handled, starting at the end, and lists only the
// messages whose recipient's mailbox takes none for now. An expected guest's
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

// week is how long a recipient that a channel rejected counts as missed.
const week = 7 * 24 * time.Hour

// The settings keys of this package's state: each channel's position and
// alert time, and the alert list last emailed. A channel's two lists are
// stored under its key with their endings: the recipients it missed, with the
// time each was last rejected, and the messages that wait for their
// recipient, with the time of the next attempt.
const (
	placeKey  = "notify_mail"
	teamsKey  = "notify_teams"
	alertsKey = "notify_alerts"

	missedList  = "_missed"
	waitingList = "_waiting"
)

// batch is the check-ins read at a time; mostMissed caps the recipients
// stored as missed.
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
	// counting is held while a list of missed recipients changes.
	counting sync.Mutex
}

// way is one notification channel.
type way struct {
	// name names the channel in the store and the log, and key its state
	// there: its position and alert time (state) and its two lists. All is
	// cleared while the channel is off.
	name, key string
	state     *store.Follower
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
	// sure reports whether one such error proves the channel is failing;
	// otherwise it takes a second failing per-minute run.
	sure func(error) bool
	// row counts the messages the server took and did not confirm.
	row *pace.Row
	// gate sets each message's deadline and holds the channel while its
	// server asked it to wait.
	gate *pace.Gate

	// Delivery state. misses counts consecutive failing per-minute runs
	// only: a check-in or a save also starts a run, and two can fall within
	// one timeout or throttling answer. missed: failed in this run; held:
	// the gate was closed; unsure: a message of this run was not confirmed,
	// and none follows it; doubt: the alert may stand for messages that were
	// not confirmed, so the next failure is logged; works: what this run's
	// walk reported; sent: the messages sent and not yet recorded as sent, by
	// name; waiting: the list of that name, as this run read and changed it.
	minute  bool
	misses  int
	missed  bool
	held    bool
	unsure  bool
	doubt   bool
	works   bool
	sent    map[string]notice
	waiting *times
}

// waits reports whether a message still waits for its recipient.
func (w *way) waits(name string) bool {
	_, is := w.waiting.at[name]
	return is
}

// recorded passes on the result of recording a message as sent. Once that is
// recorded, an equal message is about something else: the same alert raised
// again.
func (w *way) recorded(name string, err error) error {
	if err == nil {
		delete(w.sent, name)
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
		name: store.ByMail, key: placeKey, failed: web.MailFailed, fault: "mail_error", desk: true, row: &s.mail.Row,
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
	}
	s.ways = []*way{s.byMail, {
		name: store.ByTeams, key: teamsKey, failed: web.TeamsFailed, fault: "teams_error", row: &s.m365.Row,
		on: s.TeamsOn,
		// Teams is turned on in the email settings, whose load failure
		// raises only email's alert.
		unread: func() bool { return false },
		reach:  inTeams,
		send:   func(ctx context.Context, to string, n notice) error { return s.m365.Notify(ctx, to, n.activity) },
		own:    m365.Unreached,
		// Only a rejection: one timeout or throttling answer is no outage.
		sure: func(err error) bool {
			_, rejected := errors.AsType[*m365.Refused](err)
			return rejected
		},
	}}
	for _, w := range s.ways {
		w.state, w.gate, w.sent = s.store.Follower(w.key), pace.New(s.now, pace.Deadline), map[string]notice{}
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
// gate. The addresses refused so far no longer count: the save may have named
// another mail server, and it is how an Administrator clears their alert.
func (s *Service) Wake(ctx context.Context) {
	for _, w := range s.ways {
		w.gate.Reset()
		s.off(w)
	}
	s.counting.Lock()
	err := s.forget(ctx, s.byMail.key+missedList)
	s.counting.Unlock()
	s.settled(ctx, err)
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
	errs := []error{s.forget(ctx, alertsKey)}
	for _, w := range s.ways {
		// An alert that is raised now is stored again by the next delivery.
		errs = append(errs, w.state.Forget(ctx), s.forget(ctx, w.key+missedList, w.key+waitingList))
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
	errs := []error{s.settle(ctx)}
	// Alerts go by email: while it is off none is owed, ever; while it is
	// failing, one would fail too.
	switch {
	case !s.byMail.on():
		errs = append(errs, s.forget(ctx, alertsKey))
	case s.byMail.works:
		errs = append(errs, s.tell(ctx, s.byMail, minute, s.mail.Settings().Alerts))
	}
	// Stored, so a restart neither clears an alert nor emails it twice.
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
		return false, errors.Join(w.state.Forget(ctx), s.forget(ctx, w.key+missedList, w.key+waitingList))
	}
	// An alert raised at the last stop stays raised until a message goes.
	since, err := w.state.Resume(ctx)
	if err != nil {
		return false, err
	}
	if !since.IsZero() {
		s.alerts.Set(w.failed, true)
		// Which of its two reasons raised the alert is not stored.
		w.doubt = true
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
	if w.waiting, err = s.times(ctx, w.key+waitingList, now.Add(-fresh)); err != nil {
		return false, err
	}
	// What was sent is recorded even during a stop; otherwise the message
	// would be sent again after the restart.
	kept := context.WithoutCancel(ctx)

	// Check-ins in record order; a failed one blocks every later one. The
	// first may be one that waits for its recipient; those after it that do
	// not wait were handled already.
	after := place.Seq
	for name := range w.waiting.at {
		if seq, err := strconv.ParseInt(name, 10, 64); err == nil {
			after = min(after, seq-1)
		}
	}
	for more := true; more; {
		arrivals, err := s.store.Arrivals(ctx, after, batch)
		if err != nil {
			return false, err
		}
		for _, a := range arrivals {
			after = a.Seq
			name := strconv.FormatInt(a.Seq, 10)
			if a.Seq <= place.Seq && !w.waits(name) {
				continue
			}
			var to string
			var n notice
			if now.Sub(a.At) <= fresh && a.Name != "" {
				if to, n, err = s.arrival(ctx, w, a); err != nil {
					return false, err
				}
			}
			if to != "" && !s.send(ctx, w, name, to, n, slog.String("visit", a.VisitID), slog.String("site", a.Site)) {
				// Store the position even on a channel just started, so
				// the next run starts here, not at the end.
				return false, place.Keep(ctx, place.Seq)
			}
			// The list first: a message that waits would be lost if the
			// position passed it and the list were not stored.
			err := w.waiting.keep(kept)
			if err == nil {
				err = place.Keep(kept, max(place.Seq, a.Seq))
			}
			if err := w.recorded(name, err); err != nil {
				return false, err
			}
		}
		more = len(arrivals) == batch
	}
	// The list too: what waited in it for over an hour is gone from it.
	if err := errors.Join(w.waiting.keep(ctx), place.Keep(ctx, max(place.Seq, head.Seq))); err != nil {
		return false, err
	}

	// Expected guests: the person they will visit is notified once.
	owed, err := s.store.Untold(ctx, w.name, now.Add(-fresh))
	if err != nil {
		return false, err
	}
	for _, e := range owed {
		if !s.send(ctx, w, e.ID, w.reach(e.Person), s.scheduled(e), slog.String("expected", e.ID), slog.String("site", e.Site)) {
			return false, nil
		}
		err := w.waiting.keep(kept)
		if err == nil && !w.waits(e.ID) {
			err = s.store.Told(kept, w.name, e.ID, now)
		}
		if err := w.recorded(e.ID, err); err != nil {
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
		return mail.recorded(alertsKey, nil)
	}
	if told != "" && !minute {
		return nil
	}
	// As in walk, stored even during a stop.
	kept := context.WithoutCancel(ctx)
	if to != "" && told != "" {
		var before []string
		if told != nothing {
			before = strings.Split(told, ",")
		}
		if !s.send(ctx, mail, alertsKey, to, s.alert(before, raised)) {
			return nil
		}
		if err := mail.waiting.keep(kept); err != nil || mail.waits(alertsKey) {
			return err
		}
	}
	return mail.recorded(alertsKey, s.store.Keep(kept, alertsKey, now))
}

// unconfirmed reports whether a server took a whole message and did not
// confirm it, so that it may have delivered it.
func unconfirmed(err error) bool {
	failed, _ := errors.AsType[*email.Failure](err)
	_, is := errors.AsType[*m365.Unconfirmed](err)
	return is || failed != nil && failed.Unconfirmed
}

// later reports whether a message was refused for now, as its recipient's
// mailbox is full.
func later(err error) bool {
	failed, is := errors.AsType[*email.Failure](err)
	return is && failed.Later
}

// raised returns the alerts to email: all but email's own failure.
func (s *Service) raised() []string {
	return slices.DeleteFunc(s.alerts.List(), func(code string) bool { return code == web.MailFailed })
}

// send sends one notice and reports whether to go on: true if sent or
// rejected alone, false while the channel fails or is off. The message has
// its name in the list of those that wait, where it is afterwards if its
// recipient takes none for now. The log never names the recipient, and logs a
// channel's failure once, when its alert is raised or, if that stands already,
// while its reason is in doubt (see way).
func (s *Service) send(ctx context.Context, w *way, name, to string, n notice, about ...any) bool {
	due, waited := w.waiting.at[name]
	if waited && s.now().Before(due) {
		return true
	}
	delete(w.waiting.at, name)
	// Sent already, and not recorded as sent, as on a full disk, where every
	// run would send it again.
	if reflect.DeepEqual(n, w.sent[name]) {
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
		w.sent[name] = n
		w.misses = 0
		s.alerts.Set(w.failed, false)
		s.logger.InfoContext(ctx, "a notification was sent", about...)
		s.reached(ctx, w, to, true)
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
		w.sent[name], w.unsure, w.doubt = n, true, true
		about = append(about, slog.String(w.fault, err.Error()))
		s.logger.WarnContext(ctx, "the server did not confirm a notification, which may have been delivered and is not sent again", about...)
		// One may arrive all the same. After a second in a row the server
		// confirms none, and each of them may be lost.
		if w.row.Unconfirmed() > 1 && !s.alerts.Raised(w.failed) {
			s.alerts.Set(w.failed, true)
			s.logger.ErrorContext(ctx, "the server does not confirm notifications, which may not arrive", about...)
		}
		return true
	case later(err):
		w.waiting.at[name] = s.now().Add(pace.Unstated)
		if !waited {
			s.logger.WarnContext(ctx, "a notification waits, because its recipient's mailbox takes none for now, and the next one is tried", append(about, slog.String(w.fault, err.Error()))...)
		}
		s.reached(ctx, w, to, false)
		return true
	case w.own(err):
		s.logger.WarnContext(ctx, "a notification was rejected, and the next one is tried", append(about, slog.String(w.fault, err.Error()))...)
		s.reached(ctx, w, to, false)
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

// times is a stored list of names, each with a time.
type times struct {
	store *store.Store
	key   string
	at    map[string]time.Time
	// kept is the list as it is stored.
	kept string
}

// times reads the list under a key, without the names whose time is before
// since. An unreadable value counts as an empty list.
func (s *Service) times(ctx context.Context, key string, since time.Time) (*times, error) {
	kept, err := s.store.Kept(ctx, key)
	if err != nil {
		return nil, err
	}
	list := &times{store: s.store, key: key, at: map[string]time.Time{}, kept: kept}
	var stored map[string]time.Time
	if kept != "" && json.Unmarshal([]byte(kept), &stored) == nil {
		maps.Copy(list.at, stored)
	}
	maps.DeleteFunc(list.at, func(_ string, at time.Time) bool { return at.Before(since) })
	return list, nil
}

// keep stores the list if it changed.
func (t *times) keep(ctx context.Context) error {
	text := ""
	if len(t.at) > 0 {
		list, err := json.Marshal(t.at)
		if err != nil {
			return err
		}
		text = string(list)
	}
	if text == t.kept {
		return nil
	}
	if err := t.store.Keep(ctx, t.key, text); err != nil {
		return err
	}
	t.kept = text
	return nil
}

// missed reads the recipients a channel rejected in the last week.
func (s *Service) missed(ctx context.Context, w *way) (*times, error) {
	return s.times(ctx, w.key+missedList, s.now().Add(-week))
}

// reached counts a recipient that a channel rejected as missed for a week,
// until it accepts a message for them. As in walk, it is stored even during a
// stop.
func (s *Service) reached(ctx context.Context, w *way, to string, took bool) {
	ctx = context.WithoutCancel(ctx)
	s.counting.Lock()
	defer s.counting.Unlock()
	missed, err := s.missed(ctx, w)
	if err == nil {
		to = strings.ToLower(to)
		if took {
			delete(missed.at, to)
		} else {
			missed.at[to] = s.now()
		}
		for len(missed.at) > mostMissed {
			oldest := ""
			for who, at := range missed.at {
				if oldest == "" || at.Before(missed.at[oldest]) {
					oldest = who
				}
			}
			delete(missed.at, oldest)
		}
		err = missed.keep(ctx)
	}
	if err != nil {
		s.logger.ErrorContext(ctx, "the list of rejected recipients could not be changed", slog.String("by", w.name), slog.String("error", err.Error()))
	}
}

// settle deletes the missed recipients whose week is over, and raises the
// alert of the refused addresses or clears it. Teams has none: a Teams
// administrator chooses whom the app is installed for, and the Notifications
// page counts the others.
func (s *Service) settle(ctx context.Context) error {
	s.counting.Lock()
	defer s.counting.Unlock()
	var errs []error
	for _, w := range s.ways {
		missed, err := s.missed(ctx, w)
		if err == nil {
			if w == s.byMail {
				s.alerts.Set(web.MailRefused, len(missed.at) > 0)
			}
			err = missed.keep(ctx)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// settled settles that alert after a page changed the list, with the change's
// own result. The page's action is done, so a failure is only logged.
func (s *Service) settled(ctx context.Context, err error) {
	if err = errors.Join(err, s.settle(ctx)); err != nil {
		s.logger.ErrorContext(ctx, "the alert of the refused addresses could not be settled", slog.String("error", err.Error()))
	}
}

// way returns the channel of a name.
func (s *Service) way(name string) *way {
	return s.ways[slices.IndexFunc(s.ways, func(w *way) bool { return w.name == name })]
}

// Reached notes that a channel accepted the Notifications page's test for a
// recipient, who then no longer counts as missed.
func (s *Service) Reached(ctx context.Context, way, to string) {
	s.reached(ctx, s.way(way), to, true)
	s.settled(ctx, nil)
}

// Missed returns the recipients a channel rejected in the last week and has
// not accepted since, in lower case.
func (s *Service) Missed(ctx context.Context, way string) []string {
	missed, err := s.missed(ctx, s.way(way))
	if err != nil {
		return nil
	}
	return slices.Sorted(maps.Keys(missed.at))
}

// Rejected reports whether a person is one of those Missed returns.
func (s *Service) Rejected(ctx context.Context, way string, person store.Person) bool {
	return slices.Contains(s.Missed(ctx, way), strings.ToLower(s.way(way).reach(person)))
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
