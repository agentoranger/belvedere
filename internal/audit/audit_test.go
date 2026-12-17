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
func TestWhereTheLogGoesIsStored(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, forward := open(t, dir)
	if s.Fault() != nil || s.Settings() != (Settings{}) || s.Forwarding().On {
		t.Fatalf("a new installation forwards: %+v, %v", s.Settings(), s.Fault())
	}
	// Lines are queued until a destination is set. With forwarding off,
	// they are not queued.
	if _, err := forward.Write([]byte("a line\n")); err != nil || forward.Status().Waiting != 0 {
		t.Errorf("a line written while forwarding is off waits: %+v, %v", forward.Status(), err)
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
		"a way that is none":        {Syslog{Way: "smoke", Host: "logs.example.com"}, "Syslog: Protocol is required. Select TLS, TCP, or UDP."},
		"no collector":              {Syslog{Way: TLS}, "Syslog: A valid hostname is required."},
		"a name that is none":       {Syslog{Way: TCP, Host: "logs example"}, "Syslog: A valid hostname is required."},
		"a name with an option":     {Syslog{Way: TCP, Host: "-logs"}, "Syslog: A valid hostname is required."},
		"a port that is none":       {Syslog{Way: UDP, Host: "logs.example.com", Port: 70000}, "Syslog: Port must be between 1 and 65535."},
		"an authority that is none": {Syslog{Way: TLS, Host: "logs.example.com", CA: "not a certificate"}, "Syslog: Invalid CA certificate."},
	} {
		err := s.Save(t.Context(), Settings{Syslog: c.to})
		if problem, is := errors.AsType[Problem](err); !is || !strings.HasPrefix(string(problem), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if s.Settings() != (Settings{}) || s.Forwarding().On {
		t.Errorf("a refused save changed something: %+v", s.Settings())
	}
	if _, err := os.Stat(filepath.Join(dir, "audit", "settings.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused save left a file: %v", err)
	}

	// The input is trimmed, the protocol's default port is used when none
	// is given, and the CA certificate is stored as plain PEM.
	pasted := "Bag Attributes\r\n" + strings.ReplaceAll(string(server.CA()), "\n", "\r\n") + "\r\n"
	if err := s.Save(t.Context(), Settings{Syslog: Syslog{Way: " tls ", Host: " logs.example.com ", CA: pasted}}); err != nil {
		t.Fatal(err)
	}
	want := Settings{Syslog: Syslog{Way: TLS, Host: "logs.example.com", Port: 6514, CA: strings.TrimSpace(string(server.CA()))}}
	if got := s.Settings(); got != want || !s.Forwarding().On {
		t.Errorf("stored %+v, forwarding %+v", got, s.Forwarding())
	}
	if info, err := os.Stat(filepath.Join(dir, "audit", "settings.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the settings file: %v, %v", info, err)
	}
	for way, port := range map[string]int{TLS: 6514, TCP: 514, UDP: 514, Off: 0} {
		if Usual(way) != port {
			t.Errorf("the usual port of %q is %d", way, Usual(way))
		}
	}

	// The next startup loads them.
	again, _ := open(t, dir)
	if again.Fault() != nil || again.Settings() != want || !again.Forwarding().On {
		t.Errorf("the next start has %+v, %v", again.Settings(), again.Fault())
	}
	// Turning forwarding off keeps the other fields, for when it is turned
	// on again.
	want.Syslog.Way = Off
	if err := again.Save(t.Context(), want); err != nil || again.Forwarding().On || again.Settings().Syslog.Host != "logs.example.com" {
		t.Errorf("turned off: %+v, %v", again.Settings(), err)
	}
}

// Invalid stored settings do not prevent startup: nothing is forwarded
// until the page is saved again.
func TestStoredSettingsThatAreNotWholeForwardNothing(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"not JSON":       "{",
		"a way of none":  `{"syslog":{"way":"smoke","host":"logs.example.com","port":514}}`,
		"no collector":   `{"syslog":{"way":"tls","port":6514}}`,
		"a port of none": `{"syslog":{"way":"tcp","host":"logs.example.com","port":0}}`,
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
			t.Errorf("%s: taken as %+v, fault %v", name, s.Settings(), s.Fault())
		}
	}
	if _, err := Open(Options{}); err == nil {
		t.Error("auditing of nothing was made")
	}
}
