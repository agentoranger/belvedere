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
	"github.com/agentoranger/belvedere/internal/syslogtest"
)

// open is auditing over a data directory, which outlives it, beside a
// record of its own and a registration that was never entered.
func open(t *testing.T, dir string) (*Service, *Forwarder) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	record, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "visitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { record.Close() })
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

// Where the log goes is stored whole or not at all, in a file the service
// alone reads, and is taken again at the next start.
func TestWhereTheLogGoesIsStored(t *testing.T) {
	dir := t.TempDir()
	s, forward := open(t, dir)
	if s.Fault() != nil || s.Settings() != (Settings{}) || s.Forwarding().On {
		t.Fatalf("a new installation forwards: %+v, %v", s.Settings(), s.Fault())
	}
	// Until it is known where lines go they wait, and off they do not.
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
		"a way that is none":        {Syslog{Way: "smoke", Host: "logs.example.com"}, "Syslog: choose TLS, TCP or UDP."},
		"no collector":              {Syslog{Way: TLS}, "Syslog: the collector's name is required, as on its certificate."},
		"a name that is none":       {Syslog{Way: TCP, Host: "logs example"}, "Syslog: the collector's name is required, as on its certificate."},
		"a name with an option":     {Syslog{Way: TCP, Host: "-logs"}, "Syslog: the collector's name is required, as on its certificate."},
		"a port that is none":       {Syslog{Way: UDP, Host: "logs.example.com", Port: 70000}, "Syslog: the port must be between 1 and 65535."},
		"an authority that is none": {Syslog{Way: TLS, Host: "logs.example.com", CA: "not a certificate"}, "Syslog: the authority's certificate was not taken."},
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

	// What was typed is trimmed, the port is the way's own where none is
	// given, and the authority is stored as plain PEM.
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

	// The next start takes them.
	again, _ := open(t, dir)
	if again.Fault() != nil || again.Settings() != want || !again.Forwarding().On {
		t.Errorf("the next start has %+v, %v", again.Settings(), again.Fault())
	}
	// Off keeps what was entered, for the day it is turned on again.
	want.Syslog.Way = Off
	if err := again.Save(t.Context(), want); err != nil || again.Forwarding().On || again.Settings().Syslog.Host != "logs.example.com" {
		t.Errorf("turned off: %+v, %v", again.Settings(), err)
	}
}

// Settings that are not whole stop no start: nothing is forwarded until
// the page is saved again.
func TestStoredSettingsThatAreNotWholeForwardNothing(t *testing.T) {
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
