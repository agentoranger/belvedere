// Package notify tells people what happened: the person a guest is
// scheduled for, the person a guest arrived for, and whoever watches the
// installation's alerts.
//
// Nothing is queued. The record already holds every check-in in order, so
// this package follows it: while email is on it remembers the last event it
// handled and walks on from there, and it starts at the end. An expected
// guest's entry says by itself whether its message is owed, and the alerts
// are compared with the list last told. A check-in wakes the follower at
// once, and the scheduler's minute is the retry.
package notify

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/email"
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

// The keys this package keeps its places under, among the settings.
const (
	placeKey  = "notify_mail"
	alertsKey = "notify_alerts"
)

// batch is how many check-ins one read of the record brings.
const batch = 50

// Options is what the service is made of.
type Options struct {
	Store    *store.Store
	Mail     *email.Service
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
	settings *settings.Live
	alerts   *web.Alerts
	words    func(code string) string
	logger   *slog.Logger
	now      func() time.Time

	// One delivery at a time: the minute's and a check-in's never overlap.
	mu   sync.Mutex
	wake chan struct{}
}

// New returns the service.
func New(o Options) (*Service, error) {
	if o.Store == nil || o.Mail == nil || o.Settings == nil || o.Alerts == nil || o.Words == nil || o.Logger == nil || o.Now == nil {
		return nil, errors.New("notify: an option is missing")
	}
	return &Service{
		store: o.Store, mail: o.Mail, settings: o.Settings, alerts: o.Alerts, words: o.Words, logger: o.Logger, now: o.Now,
		wake: make(chan struct{}, 1),
	}, nil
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

// Skip forgets how far the follower came, so that it starts anew at the
// end of the record as it is: what a restore or a reset brought is told to
// nobody.
func (s *Service) Skip(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.forget(ctx)
}

// forget removes what is kept, where anything is.
func (s *Service) forget(ctx context.Context) error {
	for _, key := range []string{placeKey, alertsKey} {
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
	// While email is off nothing is owed, then or later, and nothing is
	// kept: turned on, the follower starts at the end.
	if !s.mail.On() {
		s.alerts.Set(web.MailFailed, false)
		return s.forget(ctx)
	}
	head, err := s.store.Head(ctx)
	if err != nil {
		return err
	}
	kept, err := s.store.Kept(ctx, placeKey)
	if err != nil {
		return err
	}
	// Without a place, and with one beyond the end of the record, which a
	// reset leaves, the follower starts at the end.
	place, err := strconv.ParseInt(kept, 10, 64)
	if err != nil || place > head.Seq {
		place = head.Seq
	}

	// The check-ins, in the record's order. One the way out fails on holds
	// the line, and everything behind it.
	for more := true; more; {
		arrivals, err := s.store.Arrivals(ctx, place, batch)
		if err != nil {
			return err
		}
		for _, a := range arrivals {
			if now.Sub(a.At) <= Fresh && a.Name != "" {
				to, letter, err := s.arrival(ctx, a)
				if err != nil {
					return err
				}
				if to != "" && !s.send(ctx, to, letter, "arrival", slog.String("visit", a.VisitID), slog.String("site", a.Site)) {
					return s.at(ctx, kept, place)
				}
			}
			place = a.Seq
			if err := s.at(ctx, kept, place); err != nil {
				return err
			}
			kept = strconv.FormatInt(place, 10)
		}
		more = len(arrivals) == batch
	}
	if err := s.at(ctx, kept, max(place, head.Seq)); err != nil {
		return err
	}

	// The guests entered ahead, whose person visited is told once.
	owed, err := s.store.Untold(ctx, now.Add(-Fresh))
	if err != nil {
		return err
	}
	for _, e := range owed {
		if !s.send(ctx, e.Person.Mail, s.scheduled(e), "scheduled", slog.String("expected", e.ID), slog.String("site", e.Site)) {
			return nil
		}
		if err := s.store.Told(ctx, e.ID, now); err != nil {
			return err
		}
	}
	return s.tell(ctx, minute, s.mail.Settings().Alerts)
}

// nothing is the list of alerts that holds none, as it is kept: a list
// that was never kept is empty.
const nothing = "none"

// tell sends the alerts to an address where their list is not the one last
// told, and keeps the list. The first look keeps what stands and tells
// nobody, and so does every look while there is no address: what was raised
// while nobody was told is not news later. After the first look only the
// minute's run tells, which comes after the jobs that raise alerts.
func (s *Service) tell(ctx context.Context, minute bool, to string) error {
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
		if !s.send(ctx, to, s.alert(before, raised), "alerts") {
			return nil
		}
	}
	return s.store.Keep(ctx, alertsKey, now)
}

// at keeps the follower's place where it is not the one kept already.
func (s *Service) at(ctx context.Context, kept string, place int64) error {
	if now := strconv.FormatInt(place, 10); now != kept {
		return s.store.Keep(ctx, placeKey, now)
	}
	return nil
}

// raised is the alerts that are told: all but the one that says no message
// leaves, which a message cannot tell.
func (s *Service) raised() []string {
	return slices.DeleteFunc(s.alerts.List(), func(code string) bool { return code == web.MailFailed })
}

// send hands one letter over and says whether the line moves on: true for
// a message that left and for one that was refused for itself, false while
// the way out fails or is off. The log names what the message was about,
// and never whom it was for.
func (s *Service) send(ctx context.Context, to string, letter email.Letter, what string, about ...any) bool {
	about = append([]any{slog.String("message", what)}, about...)
	err := s.mail.Send(ctx, to, letter)
	failure, known := errors.AsType[*email.Failure](err)
	switch {
	case err == nil:
		s.alerts.Set(web.MailFailed, false)
		s.logger.InfoContext(ctx, "a message was sent", about...)
		return true
	case errors.Is(err, email.ErrOff):
		return false
	case known && failure.Recipient:
		s.logger.WarnContext(ctx, "a message was refused, and the next is tried", append(about, slog.String("mail_error", err.Error()))...)
		return true
	}
	s.alerts.Set(web.MailFailed, true)
	s.logger.ErrorContext(ctx, "a message could not be sent, and none leaves until that is put right", append(about, slog.String("mail_error", err.Error()))...)
	return false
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

// arrival returns whom a check-in is told to, and the letter. The person a
// Host picked for the guest is told; else the one of the site's people who
// has exactly the name the guest gave; else the site's front desk. Nobody
// is an empty address.
func (s *Service) arrival(ctx context.Context, a store.Arrival) (to string, letter email.Letter, err error) {
	site, zone := s.where(a.Site)
	at := a.At.In(zone)
	letter = email.Letter{
		Subject: a.Name + " has arrived",
		Preview: of(a.Name, a.Company) + " checked in at " + site + " at " + at.Format(hourLayout) + ".",
		Heading: a.Name + " has arrived",
		Lines:   []string{"Your guest checked in at " + site + " at " + at.Format(hourLayout) + "."},
		Facts:   facts("Guest", a.Name, "Company", a.Company, "Site", site, "Checked in", at.Format(timeLayout), "Registered by", a.EnteredBy),
		Note:    "You are told because you were named as the person this guest is visiting.",
	}
	if a.Person.Mail != "" {
		return a.Person.Mail, letter, nil
	}
	people, err := s.store.People(ctx, a.Site)
	if err != nil {
		return "", letter, err
	}
	named := slices.DeleteFunc(people, func(p store.Person) bool { return !strings.EqualFold(p.Name, a.Host) })
	if len(named) == 1 && named[0].Mail != "" {
		letter.Note = "You are told because the guest named you as the person they are visiting."
		return named[0].Mail, letter, nil
	}
	desk := ""
	if known, ok := s.settings.Get().Site(a.Site); ok {
		desk = known.Desk
	}
	letter.Subject = a.Name + " has arrived to visit " + a.Host
	letter.Lines = []string{"A guest checked in at " + site + " at " + at.Format(hourLayout) + " to visit " + a.Host + "."}
	letter.Facts = facts("Guest", a.Name, "Company", a.Company, "Visiting", a.Host, "Site", site, "Checked in", at.Format(timeLayout), "Registered by", a.EnteredBy)
	letter.Note = "The front desk is told because the person visited is nobody this site has an address for."
	return desk, letter, nil
}

// scheduled is the letter to the person a Host picked for an expected
// guest.
func (s *Service) scheduled(e store.Expected) email.Letter {
	site, _ := s.where(e.Site)
	day := e.Day
	if at, err := time.Parse(time.DateOnly, e.Day); err == nil {
		day = at.Format(dayLayout)
	}
	return email.Letter{
		Subject: e.Name + " is scheduled to visit you on " + day,
		Preview: e.EnteredBy + " registered " + of(e.Name, e.Company) + " as your guest at " + site + ".",
		Heading: "A guest is scheduled for you",
		Lines:   []string{of(e.Name, e.Company) + " is expected at " + site + " on " + day + "."},
		Facts:   facts("Guest", e.Name, "Company", e.Company, "Site", site, "Date", day, "Registered by", e.EnteredBy),
		Note:    "You are told because you were named as the person this guest is visiting. You are told again when the guest checks in.",
	}
}

// alert is the letter of a list of alerts that changed: what was raised
// since the last one, what was cleared, and what still stands.
func (s *Service) alert(before, now []string) email.Letter {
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
	return letter
}
