// Package audit sends this installation's audit trail to systems where the
// installation cannot alter it afterwards. Every line of the service log is
// forwarded to a syslog collector as it is written. This package does not
// decide what is logged: the whole log is forwarded, and it never contains
// a visitor's name. Every visit is also written to a SharePoint list, which
// retains it under the tenant's own policies. An Administrator configures
// both destinations on one page.
package audit

import (
	"context"
	"encoding/json"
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
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/store"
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

// Problem is a validation error for settings entered by an Administrator,
// worded for display on the page.
type Problem string

func (p Problem) Error() string { return string(p) }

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
	// Alert is called with true while SharePoint rejects the visitor log,
	// and with false otherwise.
	Alert  func(failing bool)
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
	logger  *slog.Logger
	now     func() time.Time

	// fault is the error that prevented loading the stored settings at
	// startup, or nil.
	fault error

	// saving serializes saves. following serializes runs of the follower,
	// which brings the visitor log up to date with the record.
	saving    sync.Mutex
	following sync.Mutex

	mu       sync.Mutex
	settings Settings
	// since is when SharePoint started rejecting visits, and why is the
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
	s := &Service{root: o.Root, forward: o.Forward, store: o.Store, m365: o.M365, alert: o.Alert, logger: o.Logger, now: o.Now}
	if s.now == nil {
		s.now = time.Now
	}
	if err := s.root.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	body, err := s.root.ReadFile(settingsFile)
	var stored Settings
	switch {
	case errors.Is(err, fs.ErrNotExist):
		err = nil
	case err == nil:
		if err = json.Unmarshal(body, &stored); err == nil {
			err = stored.check()
		}
	}
	if err != nil {
		// Unreadable or invalid settings do not prevent startup: nothing is
		// forwarded until an Administrator saves the page again.
		s.fault, stored = fmt.Errorf("audit: %s: %w", settingsFile, err), Settings{}
	}
	s.settings = stored
	s.forward.Set(stored.Syslog)
	return s, nil
}

// Fault returns the error that prevented loading the stored settings at
// startup, or nil.
func (s *Service) Fault() error {
	return s.fault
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

// put writes the complete settings, already validated by the caller, to
// disk and makes them current.
func (s *Service) put(settings Settings) error {
	body, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicfile.Write(s.root, settingsFile, body); err != nil {
		return fmt.Errorf("audit: store the settings: %w", err)
	}
	s.mu.Lock()
	s.settings = settings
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
	// and stored as plain PEM.
	if to.CA != "" {
		clean, _, err := certs.Authorities([]byte(to.CA), s.now())
		if err != nil {
			return Problem("Syslog: Invalid CA certificate. " + err.Error())
		}
		to.CA = strings.TrimSpace(clean)
	}
	list.Site, list.List, list.Found = strings.TrimSpace(list.Site), strings.TrimSpace(list.List), m365.List{}
	if err := errors.Join(to.check(), list.check()); err != nil {
		// The page shows only the first problem.
		problem, _ := errors.AsType[Problem](err)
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
	if err := s.put(Settings{Syslog: to, SharePoint: list}); err != nil {
		return err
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
		return Problem("SharePoint: The list has not been verified.")
	}
	return nil
}

// check validates the syslog destination. While forwarding is off, the
// fields may be incomplete.
func (to Syslog) check() error {
	switch {
	case len(to.Host) > 253:
		return Problem("Syslog: Hostname is too long.")
	case len(to.CA) > 64<<10:
		return Problem("Syslog: CA certificate is too large.")
	case to.Way == Off:
		return nil
	}
	_, known := usual[to.Way]
	switch {
	case !known:
		return Problem("Syslog: Protocol is required. Select TLS, TCP, or UDP.")
	case !certs.HostName(to.Host):
		return Problem("Syslog: A valid hostname is required.")
	case to.Port < 1 || to.Port > 65535:
		return Problem("Syslog: Port must be between 1 and 65535.")
	case to.CA != "" && !certs.Readable(to.CA):
		return Problem("Syslog: CA certificate must be in PEM format.")
	}
	return nil
}
