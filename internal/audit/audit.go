// Package audit sends this installation's audit trail to systems where the
// installation cannot alter it afterwards. Every line of the service log is
// forwarded to a syslog collector as it is written: the whole log, which
// never contains a visitor's name. Every visit is also written to a
// SharePoint list, which retains it under the tenant's own policies. An
// Administrator configures both destinations on one page.
package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/agentoranger/belvedere/internal/atomicfile"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// The settings files in the data directory. Database snapshots do not
// include them, and a restore or a reset does not change them.
const (
	home         = "audit"
	settingsFile = home + "/settings.json"
)

// The transport protocols for sending lines to the collector.
const (
	// Off forwards nothing.
	Off = ""
	// TLS is syslog over TLS (RFC 5425), with the collector's certificate
	// verified.
	TLS = "tls"
	// TCP and UDP are for a collector that supports nothing else: anyone on
	// the network path can read every line.
	TCP = "tcp"
	UDP = "udp"
)

// usual is the default port of each protocol, used when none is entered.
var usual = map[string]int{TLS: 6514, TCP: 514, UDP: 514}

// Usual returns the default port of a protocol.
func Usual(way string) int {
	return usual[way]
}

// Syslog is the destination the log is forwarded to.
type Syslog struct {
	Way string `json:"way"`
	// Host is the collector's host name, as it appears in its certificate.
	Host string `json:"host"`
	Port int    `json:"port"`
	// CA is the PEM certificate of the authority that signed the
	// collector's certificate, if the system does not trust that authority.
	CA string `json:"ca"`
}

// Settings is what the Auditing page stores.
type Settings struct {
	Syslog     Syslog     `json:"syslog"`
	SharePoint SharePoint `json:"sharepoint"`
}

// Options configures a Service.
type Options struct {
	// Root is the data directory.
	Root *os.Root
	// Forward sends the log lines. The service sets its destination.
	Forward *Forwarder
	// Store holds the record that the visitor log follows. M365 is the
	// registration used to write to SharePoint.
	Store *store.Store
	M365  *m365.Service
	// Alert is called with true while SharePoint does not accept the
	// visitor log, and with false otherwise.
	Alert func(failing bool)
	// Away is called with true while the collector is unreachable, and with
	// false otherwise. If nil, nothing is called.
	Away   func(failing bool)
	Logger *slog.Logger
	// Now is the clock. If nil, time.Now is used.
	Now func() time.Time
}

// Service holds the audit configuration and runs it.
type Service struct {
	root    *os.Root
	forward *Forwarder
	store   *store.Store
	m365    *m365.Service
	alert   func(failing bool)
	away    func(failing bool)
	logger  *slog.Logger
	now     func() time.Time

	// saving serializes saves. following serializes runs of the follower,
	// which brings the visitor log up to date with the record.
	saving    sync.Mutex
	following sync.Mutex
	// listed is the follower's stored state, and raised is true while the
	// follower has the alert raised. The follower's lock guards both.
	listed *store.Follower
	raised bool
	// gate gives each visit written to the list its deadline, and holds
	// the list back while SharePoint has asked it to wait.
	gate *pace.Gate

	// sent is the stored state of log forwarding, and late is true while
	// the collector counts as unreachable. Watch uses them, and Skip, which
	// runs before the first Watch.
	sent *store.Follower
	late bool

	mu       sync.Mutex
	settings Settings
	// fault is what Fault returns. unsent and unlisted report whether the
	// settings that did not load, as far as they could be read, had log
	// forwarding and the visitor log turned on.
	fault            error
	unsent, unlisted bool
	// since is when SharePoint stopped accepting visits, and why is the
	// reason. since is zero while SharePoint accepts them.
	since time.Time
	why   string
}

// Open loads the stored settings, or starts with everything off, and sets
// the forwarder's destination.
func Open(o Options) (*Service, error) {
	if o.Root == nil || o.Forward == nil || o.Store == nil || o.M365 == nil || o.Alert == nil || o.Logger == nil {
		return nil, errors.New("audit: an option is missing")
	}
	s := &Service{root: o.Root, forward: o.Forward, store: o.Store, m365: o.M365, alert: o.Alert, away: o.Away, logger: o.Logger, now: o.Now,
		listed: o.Store.Follower(placeKey), sent: o.Store.Follower(sentKey)}
	if s.away == nil {
		s.away = func(bool) {}
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.gate = pace.New(s.now, pace.Deadline)
	if err := s.root.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	// Without a file, the settings are the zero value: everything off.
	var stored Settings
	_, err := atomicfile.ReadJSON(s.root, settingsFile, &stored)
	parsed := err == nil
	if parsed {
		err = stored.check()
	}
	if err != nil {
		// Settings that do not load do not prevent startup: both
		// destinations stay off until an Administrator saves the page again.
		// Until then the alert of each destination that the file turned on
		// is raised, so that an audit trail that stopped is not silent. A
		// file that cannot be parsed may have turned on both.
		s.fault = fmt.Errorf("audit: %s: %w", settingsFile, err)
		s.unsent, s.unlisted = !parsed || stored.Syslog.Way != Off, !parsed || stored.SharePoint.On
		stored = Settings{}
	}
	s.settings = stored
	s.forward.Set(stored.Syslog)
	return s, nil
}

// Fault returns the error that prevented loading the stored settings at
// startup, until a save replaces them, and otherwise nil.
func (s *Service) Fault() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fault
}

// unread reports, for log forwarding and for the visitor log, whether it is
// off because the stored settings that turned it on did not load.
func (s *Service) unread() (syslog, list bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unsent, s.unlisted
}

// Settings returns the stored settings.
func (s *Service) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// Forwarding returns the status of log forwarding.
func (s *Service) Forwarding() Status {
	return s.forward.Status()
}

// sentKey is the settings key of the stored state of log forwarding: since
// when the collector has been unreachable, while its alert is raised.
const sentKey = "audit_syslog"

// Watch brings the alert for log forwarding up to date: it is raised while
// the collector has been unreachable for Patience, and while the stored
// settings that turned forwarding on did not load. The scheduler runs it,
// one run at a time. The log records the failure once and the recovery
// once: the file has every line, and the collector is told how many it
// missed.
func (s *Service) Watch(ctx context.Context, _ time.Time) error {
	// The first run after a start resumes an outage that had raised the
	// alert when the service stopped: see Forwarder.Resume.
	began, err := s.sent.Resume(ctx)
	if err != nil {
		return err
	}
	if !began.IsZero() {
		s.forward.Resume(began)
		s.late = true
	}
	status, failing := s.forward.Status(), s.forward.Failing()
	unsent, _ := s.unread()
	s.away(failing || unsent)
	switch {
	case failing && !s.late:
		s.logger.ErrorContext(ctx, "the syslog collector is not accepting lines, and lines are queued",
			slog.String("syslog_error", status.Cause), slog.Int("waiting", status.Waiting), slog.Int64("lost", status.Lost))
	case s.late && !failing:
		// Forwarding that was turned off, or given another collector that
		// has accepted nothing yet, has not recovered.
		if status.On && status.Connected {
			s.logger.InfoContext(ctx, "the syslog collector is accepting lines again", slog.Int64("lost", status.Lost))
		}
	}
	s.late = failing
	// The record holds the outage while its alert is raised, because a
	// restart reads the alert from there.
	return s.sent.Fail(ctx, failing, status.Away)
}

// put stores settings that the caller has validated and makes them current.
func (s *Service) put(settings Settings) error {
	if err := atomicfile.WriteJSON(s.root, settingsFile, settings); err != nil {
		return fmt.Errorf("audit: store the settings: %w", err)
	}
	s.mu.Lock()
	s.settings, s.fault, s.unsent, s.unlisted = settings, nil, false, false
	s.mu.Unlock()
	return nil
}

// Save validates and stores the settings. The log goes to the new
// destination from the next line on. When the visitor log is turned on or
// given a different list, Save first looks up the list in Microsoft 365. If
// the list does not exist or lacks a column, nothing is stored. Visits from
// then on are written, and no earlier ones.
func (s *Service) Save(ctx context.Context, settings Settings) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	to, list := settings.Syslog.tidy(), settings.SharePoint
	// The CA certificate is accepted in whatever form a tool exports it,
	// and stored as plain PEM. Only syslog over TLS reads it.
	clean, err := certs.CleanCA(to.CA, to.Way == TLS, s.now())
	if err != nil {
		return web.Problem("Syslog: Invalid CA certificate. " + err.Error())
	}
	to.CA = clean
	list.Site, list.List, list.Found = strings.TrimSpace(list.Site), strings.TrimSpace(list.List), m365.List{}
	if err := errors.Join(to.check(), list.check()); err != nil {
		// The page shows only the first problem.
		problem, _ := errors.AsType[web.Problem](err)
		return problem
	}
	was := s.Settings()
	// The stored list is the one that was looked up. A save that leaves
	// the list unchanged makes no request.
	if now := was.SharePoint; list.On && now.On && now.Site == list.Site && now.List == list.List {
		list.Found = now.Found
	} else if list.On {
		var err error
		if list.Found, err = s.find(ctx, list); err != nil {
			return err
		}
	}
	// No follower run sees the settings half updated.
	s.following.Lock()
	defer s.following.Unlock()
	unsent, unlisted := s.unread()
	if err := s.put(Settings{Syslog: to, SharePoint: list}); err != nil {
		return err
	}
	// If the save replaced settings that did not load, their alerts are
	// cleared now, before the page is shown again.
	if unsent {
		s.away(false)
	}
	if unlisted {
		s.alert(false)
	}
	// A save that does not change the syslog settings leaves the
	// connection as it is.
	if was.Syslog != to {
		s.forward.Set(to)
	}
	return s.started(ctx, was.SharePoint, list)
}

// tidy trims the input and fills in the protocol's default port.
func (to Syslog) tidy() Syslog {
	for _, field := range []*string{&to.Way, &to.Host, &to.CA} {
		*field = strings.TrimSpace(*field)
	}
	if to.Port == 0 {
		to.Port = usual[to.Way]
	}
	return to
}

// check validates stored settings. An enabled visitor log must have a
// list that a save looked up.
func (s Settings) check() error {
	if err := s.Syslog.check(); err != nil {
		return err
	}
	if err := s.SharePoint.check(); err != nil {
		return err
	}
	if s.SharePoint.On && s.SharePoint.Found == (m365.List{}) {
		return web.Problem("SharePoint: The list has not been verified.")
	}
	return nil
}

// check validates the syslog destination. While forwarding is off, the
// fields may be incomplete.
func (to Syslog) check() error {
	switch {
	case len(to.Host) > 253:
		return web.Problem("Syslog: Hostname is too long.")
	case len(to.CA) > certs.MaxCA:
		return web.Problem("Syslog: CA certificate is too large.")
	case to.Way == Off:
		return nil
	}
	_, known := usual[to.Way]
	switch {
	case !known:
		return web.Problem("Syslog: Protocol is required. Select TLS, TCP, or UDP.")
	case !certs.HostName(to.Host):
		return web.Problem("Syslog: A valid hostname is required.")
	case to.Port < 1 || to.Port > 65535:
		return web.Problem("Syslog: Port must be between 1 and 65535.")
	case to.CA != "" && !certs.Readable(to.CA):
		return web.Problem("Syslog: CA certificate must be in PEM format.")
	}
	return nil
}
