// Package audit sends the audit trail where this installation cannot alter
// it: every line of the service log (which never holds a visitor's name) to
// a syslog collector within a second, and every visit to a SharePoint list
// kept under the tenant's own policies.
package audit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/agentoranger/belvedere/internal/atomicfile"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/logfile"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// The files in the data directory. Database snapshots omit them, and a
// restore or reset leaves them unchanged.
const (
	home         = "audit"
	settingsFile = home + "/settings.json"
	// placeFile holds the place in the service log up to which it was
	// forwarded. The database would lose it in a restore, which leaves the
	// log as it is.
	placeFile = home + "/forwarded.json"
	// clientFile holds the certificate presented to the collector, after its
	// private key.
	clientFile = home + "/client.pem"
)

// The transport protocols for sending lines to the collector.
const (
	// Off forwards nothing.
	Off = ""
	// TLS is syslog over TLS (RFC 5425), with the collector's certificate
	// verified.
	TLS = "tls"
	// TCP and UDP are for a collector that supports nothing else; anyone on
	// the path can read every line.
	TCP = "tcp"
	UDP = "udp"
)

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
	// CA is the PEM authority of the collector's certificate, if the system
	// does not trust it.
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
	// Log is the service log, which is forwarded under the name that Host
	// returns. Began is when this start wrote its first line: forwarding
	// begins there if no place in the log is stored.
	Log   logfile.Log
	Host  func() string
	Began time.Time
	// Store holds the record the visitor log follows; M365 writes to
	// SharePoint.
	Store *store.Store
	M365  *m365.Service
	// Alert reports whether SharePoint is refusing the visitor log.
	Alert func(failing bool)
	// Away reports whether the collector is unreachable. It may be nil.
	Away   func(failing bool)
	Logger *slog.Logger
	// Now is the clock. If nil, time.Now is used.
	Now func() time.Time
}

// Service holds the audit configuration and runs it.
type Service struct {
	root    *os.Root
	forward *forwarder
	store   *store.Store
	m365    *m365.Service
	alert   func(failing bool)
	away    func(failing bool)
	logger  *slog.Logger
	now     func() time.Time

	// saving serializes saves; following serializes runs of the follower,
	// which brings the visitor log up to date with the record.
	saving    sync.Mutex
	following sync.Mutex
	// listed is the follower's stored state, raised whether it has the
	// alert raised. following guards both.
	listed *store.Follower
	raised bool
	// gate gives each visit its deadline and holds the list back while
	// SharePoint asks it to wait.
	gate *pace.Gate

	// sent is log forwarding's stored outage, late whether the collector
	// counts as unreachable. Only Watch and Skip (which runs before the
	// first Watch) use them.
	sent *store.Follower
	late bool
	// kept is the stored place in the log. keeping guards it.
	keeping sync.Mutex
	kept    logfile.Place

	mu       sync.Mutex
	settings Settings
	// fault is what Fault returns. unsent and unlisted say whether the
	// settings that did not load, as far as readable, had forwarding and the
	// visitor log on.
	fault            error
	unsent, unlisted bool
	// since is when SharePoint stopped accepting visits (zero while it
	// accepts them), and why is the reason.
	since time.Time
	why   string
}

// Open loads the stored settings, or starts with everything off. Forward then
// sends the log.
func Open(o Options) (*Service, error) {
	if o.Root == nil || o.Log == "" || o.Host == nil || o.Store == nil || o.M365 == nil || o.Alert == nil || o.Logger == nil {
		return nil, errors.New("audit: an option is missing")
	}
	s := &Service{root: o.Root, store: o.Store, m365: o.M365, alert: o.Alert, away: o.Away, logger: o.Logger, now: o.Now,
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
	var stored Settings
	_, err := atomicfile.ReadJSON(s.root, settingsFile, &stored)
	parsed := err == nil
	if parsed {
		err = stored.check()
	}
	if err != nil {
		// Bad settings do not stop startup: both destinations stay off until
		// an Administrator saves, and each one the file turned on (both, if
		// unparsable) keeps its alert raised so a stopped trail is not silent.
		s.fault = fmt.Errorf("audit: %s: %w", settingsFile, err)
		s.unsent, s.unlisted = !parsed || stored.Syslog.Way != Off, !parsed || stored.SharePoint.On
		stored = Settings{}
	}
	s.settings = stored
	if _, err := atomicfile.ReadJSON(s.root, placeFile, &s.kept); err != nil {
		s.logger.Error("the place in the log up to which it was forwarded could not be loaded, and forwarding begins with this start",
			slog.String("error", err.Error()))
		s.kept = logfile.Place{}
	}
	after := s.kept
	if after.At.IsZero() {
		after.At = o.Began
	}
	s.forward = newForwarder(o.Log, stored.Syslog, after)
	s.forward.host, s.forward.certificate, s.forward.now, s.forward.halted = o.Host, s.certificate, s.now, s.unsent
	return s, nil
}

// Forward sends the service log to the collector until ctx ends, then what
// the log holds by then.
func (s *Service) Forward(ctx context.Context) {
	s.forward.run(ctx)
	if err := s.keep(); err != nil {
		s.logger.Error("storing the place in the log up to which it was forwarded", slog.String("error", err.Error()))
	}
}

// keep stores the place in the log from which the next start goes on.
func (s *Service) keep() error {
	s.keeping.Lock()
	defer s.keeping.Unlock()
	place := s.forward.place()
	if place == s.kept {
		return nil
	}
	if err := atomicfile.WriteJSON(s.root, placeFile, place); err != nil {
		return fmt.Errorf("audit: store the place in the log: %w", err)
	}
	s.kept = place
	return nil
}

// certificate reads the client certificate, or returns nil if there is none.
// Each connection reads the file, so nothing else needs to know of a change.
func (s *Service) certificate() (*tls.Certificate, error) {
	text, err := s.root.ReadFile(clientFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err == nil {
		var own tls.Certificate
		if own, err = tls.X509KeyPair(text, text); err == nil {
			return &own, nil
		}
	}
	return nil, err
}

// Client returns the certificate that is presented to a collector that asks
// for one, or nil.
func (s *Service) Client() (*x509.Certificate, error) {
	own, err := s.certificate()
	if own == nil {
		return nil, err
	}
	return own.Leaf, nil
}

// Expiring reports whether the certificate that is presented to the collector
// is within its warning period (certs.Warning). Only TLS presents one. A file
// that cannot be read stops the forwarding, which has an alert of its own.
func (s *Service) Expiring() bool {
	if s.Settings().Syslog.Way != TLS {
		return false
	}
	client, _ := s.Client()
	return client != nil && certs.Due(client, s.now())
}

// SetClient stores a client certificate with its chain and key, or removes
// the stored one if bundle is nil, and connects anew.
func (s *Service) SetClient(bundle *certs.Bundle) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	if bundle == nil {
		if err := s.root.Remove(clientFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("audit: remove the client certificate: %w", err)
		}
	} else {
		chain, key, err := bundle.PEM()
		if err == nil {
			err = atomicfile.Write(s.root, clientFile, append(key, chain...))
		}
		if err != nil {
			return fmt.Errorf("audit: store the client certificate: %w", err)
		}
	}
	s.forward.anew(func() {})
	return nil
}

// Fault returns why the stored settings did not load at startup, until a save
// replaces them, or nil.
func (s *Service) Fault() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fault
}

// unread reports whether forwarding and the visitor log are off because the
// settings that turned them on did not load.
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
	return s.forward.status()
}

// Waiting returns the number of log lines that were not sent yet, and the
// time of the first. Counting them ends with ctx.
func (s *Service) Waiting(ctx context.Context) (lines int, since time.Time, err error) {
	return s.forward.waiting(ctx)
}

// Test sends the collector a message over a connection of its own, with the
// saved settings. The error is a web.Problem while forwarding is off, else why
// the collector did not accept the message, which Why words for the page.
func (s *Service) Test(ctx context.Context, by string) error {
	if s.Settings().Syslog.Way == Off {
		return web.Problem("Failed to send the test message: forwarding is disabled. Select a protocol and save.")
	}
	return s.forward.try(ctx, compose(s.now(), slog.LevelInfo, "test message", slog.String("admin", by)))
}

// sentKey is the settings key of log forwarding's state: since when the
// collector has been unreachable, while its alert is raised.
const sentKey = "audit_syslog"

// Failing reports whether the forwarding alert is due: the collector has been
// unreachable for Patience, or settings that turned forwarding on did not
// load.
func (s *Service) Failing() bool {
	unsent, _ := s.unread()
	return unsent || s.forward.failing()
}

// Watch updates the forwarding alert. It also stores how far the log was
// forwarded, so a power cut makes the next start repeat at most a minute of
// it. The scheduler runs it one at a time. The log records the failure and
// the recovery once each.
func (s *Service) Watch(ctx context.Context, _ time.Time) error {
	// The first run resumes an outage stored at the last stop; see
	// forwarder.resume.
	began, err := s.sent.Resume(ctx)
	if err != nil {
		return err
	}
	if !began.IsZero() {
		s.forward.resume(began)
		s.late = true
	}
	status, failing := s.forward.status(), s.forward.failing()
	s.away(s.Failing())
	switch {
	case failing && !s.late:
		s.logger.ErrorContext(ctx, "the syslog collector is not accepting lines, and they wait in the log",
			slog.String("syslog_error", status.Cause), slog.Time("since", status.Away))
	case s.late && !failing:
		// Forwarding turned off, or moved to a collector that has accepted
		// nothing yet, has not recovered.
		if status.On && status.Connected {
			s.logger.InfoContext(ctx, "the syslog collector is accepting lines again")
		}
	}
	s.late = failing
	// A restart reads the alert from the record.
	return errors.Join(s.keep(), s.sent.Fail(ctx, failing, status.Away))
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

// Save validates and stores the settings. Forwarding that was off begins with
// the next log line; a new destination goes on where the last one stopped, as
// does one saved over settings that could not be read. A newly enabled or
// changed list is first looked up in Microsoft 365, and nothing is stored if
// it is missing or lacks a column. Only visits from then on are written.
func (s *Service) Save(ctx context.Context, settings Settings) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	to, list := settings.Syslog.tidy(), settings.SharePoint
	// The CA is accepted as any tool exports it and stored as plain PEM.
	// Only syslog over TLS reads it.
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
	// An unchanged list is not looked up again.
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
	// Clear the alerts of settings that did not load before the page shows.
	if unsent {
		s.away(false)
	}
	if unlisted {
		s.alert(false)
	}
	// Unchanged syslog settings keep the connection.
	if was.Syslog != to || unsent {
		s.forward.set(to)
	}
	// A browser that disconnects now does not stop the list from starting.
	return errors.Join(s.keep(), s.started(context.WithoutCancel(ctx), was.SharePoint, list))
}

func (to Syslog) tidy() Syslog {
	for _, field := range []*string{&to.Way, &to.Host, &to.CA} {
		*field = strings.TrimSpace(*field)
	}
	if to.Port == 0 {
		to.Port = usual[to.Way]
	}
	return to
}

// check validates stored settings; an enabled visitor log needs a list that a
// save looked up.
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

// check validates the syslog destination; while off it may be incomplete.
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
