// Package audit carries this installation's account of itself to where the
// installation cannot rewrite it afterwards. Every line of the service's
// log goes to a syslog collector as it is written: nothing here decides
// what is logged, the log is forwarded whole, and it never held a visitor's
// name. And every visit goes to a list in SharePoint, which keeps it by the
// tenant's own rules. Where to is what an Administrator sets on one page.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/store"
)

// The files of the settings, in the data directory. No snapshot of the
// database carries them, and a restore or a reset leaves them as they are.
const (
	home         = "audit"
	settingsFile = home + "/settings.json"
)

// The ways a line reaches the collector.
const (
	// Off forwards nothing.
	Off = ""
	// TLS is syslog over TLS (RFC 5425), the collector's certificate
	// checked.
	TLS = "tls"
	// TCP and UDP are for a collector that offers nothing else: whoever is
	// on the network between reads every line.
	TCP = "tcp"
	UDP = "udp"
)

// The port each way has where none is entered.
var usual = map[string]int{TLS: 6514, TCP: 514, UDP: 514}

// Usual returns the port a way has by default.
func Usual(way string) int {
	return usual[way]
}

// Syslog is where the log is forwarded to.
type Syslog struct {
	Way string `json:"way"`
	// Host is the collector, by the name its certificate carries.
	Host string `json:"host"`
	Port int    `json:"port"`
	// CA is the authority that signed the collector's certificate, as PEM,
	// where it is none the system trusts.
	CA string `json:"ca"`
}

// Settings is what the Auditing page stores.
type Settings struct {
	Syslog     Syslog     `json:"syslog"`
	SharePoint SharePoint `json:"sharepoint"`
}

// Problem is why a setting an Administrator entered is not stored, in words
// for the page.
type Problem string

func (p Problem) Error() string { return string(p) }

// Options is what the service is made of.
type Options struct {
	// Root is the data directory.
	Root *os.Root
	// Forward is what sends the log's lines, and is told where to.
	Forward *Forwarder
	// Store is the record the visitor log follows, and M365 the registration
	// it is written through.
	Store *store.Store
	M365  *m365.Service
	// Alert is told whether SharePoint does not take the visitor log.
	Alert  func(failing bool)
	Logger *slog.Logger
	// Now is the clock; the computer's when nil.
	Now func() time.Time
}

// Service is auditing as it is set up.
type Service struct {
	root    *os.Root
	forward *Forwarder
	store   *store.Store
	m365    *m365.Service
	alert   func(failing bool)
	logger  *slog.Logger
	now     func() time.Time

	// fault is why the stored settings were not taken at startup, if they
	// were not.
	fault error

	// saving is held by the one save that writes, and following by the one
	// run that brings the visitor log up to the record.
	saving    sync.Mutex
	following sync.Mutex

	mu       sync.Mutex
	settings Settings
	// since is since when SharePoint takes no visit, and why says why.
	since time.Time
	why   string
}

// Open reads the stored settings, or starts with everything off, and tells
// the forwarder where the log goes.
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
		// Settings that cannot be read or are not whole stop no start:
		// nothing is forwarded until an Administrator saves the page again.
		s.fault, stored = fmt.Errorf("audit: %s: %w", settingsFile, err), Settings{}
	}
	s.settings = stored
	s.forward.Set(stored.Syslog)
	return s, nil
}

// Fault is why the stored settings were not taken at startup, or nil.
func (s *Service) Fault() error {
	return s.fault
}

// Settings returns the stored settings.
func (s *Service) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// Forwarding returns how the log's forwarding stands.
func (s *Service) Forwarding() Status {
	return s.forward.Status()
}

// write replaces a file in one step, readable by the service alone.
func (s *Service) write(name string, body []byte) error {
	fresh := name + ".new"
	// On the disk before it has its name: a file a power cut left short
	// would be read at the next start.
	file, err := s.root.OpenFile(fresh, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(body)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	return s.root.Rename(fresh, name)
}

// put stores the settings whole, which the caller has checked, and holds
// them from then on.
func (s *Service) put(settings Settings) error {
	body, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if err := s.write(settingsFile, body); err != nil {
		return fmt.Errorf("audit: store the settings: %w", err)
	}
	s.mu.Lock()
	s.settings = settings
	s.mu.Unlock()
	return nil
}

// Save checks and stores the settings. The log goes where they say from
// the next line on. A visitor log that is turned on, or given another list,
// has its list found at Microsoft 365 first: one that is not there, or lacks
// a column, stores nothing. The visits from then on are written, and none
// from before.
func (s *Service) Save(ctx context.Context, settings Settings) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	to, list := settings.Syslog.tidy(), settings.SharePoint
	// The authority's certificate is taken as it comes out of any tool, and
	// stored as plain PEM.
	if to.CA != "" {
		clean, _, err := certs.Authorities([]byte(to.CA), s.now())
		if err != nil {
			return Problem("Syslog: the authority's certificate was not taken. " + err.Error())
		}
		to.CA = strings.TrimSpace(clean)
	}
	list.Site, list.List, list.Found = strings.TrimSpace(list.Site), strings.TrimSpace(list.List), m365.List{}
	if err := errors.Join(to.check(), list.check()); err != nil {
		// The first of them is the one the page says.
		problem, _ := errors.AsType[Problem](err)
		return problem
	}
	was := s.Settings()
	// The list that is stored is the one that was found: nothing is asked
	// for a save that leaves it as it is.
	if now := was.SharePoint; list.On && now.On && now.Site == list.Site && now.List == list.List {
		list.Found = now.Found
	} else if list.On {
		var err error
		if list.Found, err = s.find(ctx, list); err != nil {
			return err
		}
	}
	// No run of the follower sees the settings between their two halves.
	s.following.Lock()
	defer s.following.Unlock()
	if err := s.put(Settings{Syslog: to, SharePoint: list}); err != nil {
		return err
	}
	// A save that changes nothing of it leaves the connection as it is.
	if was.Syslog != to {
		s.forward.Set(to)
	}
	return s.started(ctx, was.SharePoint, list)
}

// tidy trims what was typed and fills in the port a way has by default.
func (to Syslog) tidy() Syslog {
	for _, field := range []*string{&to.Way, &to.Host, &to.CA} {
		*field = strings.TrimSpace(*field)
	}
	if to.Port == 0 {
		to.Port = usual[to.Way]
	}
	return to
}

var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// check says what is wrong with settings as they are stored. A visitor log
// that is on has its list, which a save found.
func (s Settings) check() error {
	if err := s.Syslog.check(); err != nil {
		return err
	}
	if err := s.SharePoint.check(); err != nil {
		return err
	}
	if s.SharePoint.On && s.SharePoint.Found == (m365.List{}) {
		return Problem("SharePoint: the list was never found.")
	}
	return nil
}

// check says what is wrong with where the log is forwarded to. While
// forwarding is off it may be half filled in.
func (to Syslog) check() error {
	switch {
	case len(to.Host) > 253:
		return Problem("Syslog: the collector's name is too long.")
	case len(to.CA) > 64<<10:
		return Problem("Syslog: the authority certificate is too large.")
	case to.Way == Off:
		return nil
	}
	_, known := usual[to.Way]
	switch {
	case !known:
		return Problem("Syslog: choose TLS, TCP or UDP.")
	case !hostName.MatchString(to.Host):
		return Problem("Syslog: the collector's name is required, as on its certificate.")
	case to.Port < 1 || to.Port > 65535:
		return Problem("Syslog: the port must be between 1 and 65535.")
	case to.CA != "" && !certificates(to.CA):
		return Problem("Syslog: the authority's certificate must be PEM.")
	}
	return nil
}

// certificates reports whether a text holds a certificate that can be read.
// What is saved here is what certs made of a paste, so this guards a
// settings file that was edited by hand.
func certificates(text string) bool {
	_, err := certs.ReadChain([]byte(text))
	return err == nil
}
