package audit

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/syslogtest"
)

// open opens auditing on a data directory, which outlives the service,
// with its own record and a registration that was never entered.
func open(t *testing.T, dir string) (*Service, *Forwarder) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	record := storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open)
	registration, err := m365.Open(m365.Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	forward := NewForwarder("belvedere", nil)
	s, err := Open(Options{Root: root, Forward: forward, Store: record, M365: registration, Alert: func(bool) {}, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return s, forward
}

// The log destination is stored completely or not at all, in a file only
// the service can read, and is loaded again at the next startup.
func TestSyslogSettingsAreValidatedAndStored(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, forward := open(t, dir)
	if s.Fault() != nil || s.Settings() != (Settings{}) || s.Forwarding().On {
		t.Fatalf("a new installation: settings %+v, fault %v; want empty settings, no fault and forwarding off", s.Settings(), s.Fault())
	}
	// Lines are queued until a destination is set. With forwarding off,
	// they are not queued.
	if _, err := forward.Write([]byte("a line\n")); err != nil || forward.Status().Waiting != 0 {
		t.Errorf("a line written while forwarding is off: status %+v, error %v; want no error and no queued line", forward.Status(), err)
	}

	server, err := syslogtest.Start("127.0.0.1:0", syslogtest.TLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	for name, c := range map[string]struct {
		to   Syslog
		want string
	}{
		"an unknown protocol":                  {Syslog{Way: "smoke", Host: "logs.example.com"}, "Syslog: Protocol is required. Select TLS, TCP, or UDP."},
		"no hostname":                          {Syslog{Way: TLS}, "Syslog: A valid hostname is required."},
		"a hostname with a space":              {Syslog{Way: TCP, Host: "logs example"}, "Syslog: A valid hostname is required."},
		"a hostname that starts with a hyphen": {Syslog{Way: TCP, Host: "-logs"}, "Syslog: A valid hostname is required."},
		"a port out of range":                  {Syslog{Way: UDP, Host: "logs.example.com", Port: 70000}, "Syslog: Port must be between 1 and 65535."},
		"a CA that is not a certificate":       {Syslog{Way: TLS, Host: "logs.example.com", CA: "not a certificate"}, "Syslog: Invalid CA certificate."},
	} {
		err := s.Save(t.Context(), Settings{Syslog: c.to})
		if problem, is := errors.AsType[Problem](err); !is || !strings.HasPrefix(string(problem), c.want) {
			t.Errorf("saving syslog settings with %s: error %v, want the page's validation message for it", name, err)
		}
	}
	if s.Settings() != (Settings{}) || s.Forwarding().On {
		t.Errorf("the rejected saves changed the settings or turned forwarding on: %+v", s.Settings())
	}
	if _, err := os.Stat(filepath.Join(dir, "audit", "settings.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the rejected saves created a settings file: stat error %v, want os.ErrNotExist", err)
	}

	// The input is trimmed, the protocol's default port is used when none
	// is given, and the CA certificate is stored as plain PEM.
	pasted := "Bag Attributes\r\n" + strings.ReplaceAll(string(server.CA()), "\n", "\r\n") + "\r\n"
	if err := s.Save(t.Context(), Settings{Syslog: Syslog{Way: " tls ", Host: " logs.example.com ", CA: pasted}}); err != nil {
		t.Fatal(err)
	}
	want := Settings{Syslog: Syslog{Way: TLS, Host: "logs.example.com", Port: 6514, CA: strings.TrimSpace(string(server.CA()))}}
	if got := s.Settings(); got != want || !s.Forwarding().On {
		t.Errorf("stored settings %+v, forwarding status %+v; want trimmed values, port 6514, the CA as plain PEM, and forwarding on", got, s.Forwarding())
	}
	if info, err := os.Stat(filepath.Join(dir, "audit", "settings.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the settings file: info %v, error %v; want permissions 0600", info, err)
	}
	for way, port := range map[string]int{TLS: 6514, TCP: 514, UDP: 514, Off: 0} {
		if Usual(way) != port {
			t.Errorf("the default port of the protocol %q is %d, want 6514 for TLS, 514 for TCP and UDP, and 0 for off", way, Usual(way))
		}
	}

	// The next startup loads them.
	again, _ := open(t, dir)
	if again.Fault() != nil || again.Settings() != want || !again.Forwarding().On {
		t.Errorf("after a restart: settings %+v, fault %v; want the stored settings, no fault and forwarding on", again.Settings(), again.Fault())
	}
	// Turning forwarding off keeps the other fields, for when it is turned
	// on again.
	want.Syslog.Way = Off
	if err := again.Save(t.Context(), want); err != nil || again.Forwarding().On || again.Settings().Syslog.Host != "logs.example.com" {
		t.Errorf("after turning forwarding off: settings %+v, error %v; want forwarding off and the hostname kept", again.Settings(), err)
	}
}

// Invalid stored settings do not prevent startup: nothing is forwarded
// until the page is saved again.
func TestInvalidStoredSettingsDisableForwarding(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"invalid JSON":        "{",
		"an unknown protocol": `{"syslog":{"way":"smoke","host":"logs.example.com","port":514}}`,
		"no hostname":         `{"syslog":{"way":"tls","port":6514}}`,
		"port 0":              `{"syslog":{"way":"tcp","host":"logs.example.com","port":0}}`,
	} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "audit"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "audit", "settings.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		s, forward := open(t, dir)
		if s.Fault() == nil || s.Settings() != (Settings{}) || forward.Status().On {
			t.Errorf("a settings file with %s: loaded as %+v, fault %v; want empty settings, a fault and forwarding off", name, s.Settings(), s.Fault())
		}
	}
	if _, err := Open(Options{}); err == nil {
		t.Error("Open with empty options returned no error")
	}
}

// Open fails if any option but the clock is missing: a service that lacks
// one would fail later, at its first use of it.
func TestOpenRejectsMissingOption(t *testing.T) {
	t.Parallel()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	registration, err := m365.Open(m365.Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	complete := Options{
		Root: root, Forward: NewForwarder("belvedere", nil), Store: storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open),
		M365: registration, Alert: func(bool) {}, Logger: slog.New(slog.DiscardHandler),
	}
	if _, err := Open(complete); err != nil {
		t.Fatalf("Open with every option but the clock: error %v, want none", err)
	}
	for name, drop := range map[string]func(*Options){
		"Root":    func(o *Options) { o.Root = nil },
		"Forward": func(o *Options) { o.Forward = nil },
		"Store":   func(o *Options) { o.Store = nil },
		"M365":    func(o *Options) { o.M365 = nil },
		"Alert":   func(o *Options) { o.Alert = nil },
		"Logger":  func(o *Options) { o.Logger = nil },
	} {
		o := complete
		drop(&o)
		if _, err := Open(o); err == nil {
			t.Errorf("Open without the option %s: error nil, want an error", name)
		}
	}
}
