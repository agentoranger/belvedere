package audit

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/syslogtest"
	"github.com/agentoranger/belvedere/internal/web"
)

// open opens auditing on a data directory that outlives the service, with
// its own record and an empty registration.
func open(t *testing.T, dir string) (*Service, *Forwarder) {
	t.Helper()
	return openAt(t, dir, nil)
}

// openAt is open with a clock of the test's.
func openAt(t *testing.T, dir string, now func() time.Time) (*Service, *Forwarder) {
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
	s, err := Open(Options{Root: root, Forward: forward, Store: record, M365: registration, Alert: func(bool) {}, Logger: slog.New(slog.DiscardHandler), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return s, forward
}

// The page posts the CA with every save, so an expired one must not block
// other settings.
func TestExpiredCARefusesOnlyASaveThatUsesIt(t *testing.T) {
	t.Parallel()
	server, err := syslogtest.Start("127.0.0.1:0", syslogtest.TLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	at := time.Now()
	s, _ := openAt(t, t.TempDir(), func() time.Time { return at })
	secure := Syslog{Way: TLS, Host: "logs.example.com", CA: string(server.CA())}
	if err := s.Save(t.Context(), Settings{Syslog: secure}); err != nil {
		t.Fatal(err)
	}
	stored := s.Settings().Syslog.CA
	// The collector's certificate is valid for one year.
	at = at.AddDate(2, 0, 0)
	for _, way := range []string{Off, TCP, UDP} {
		other := Syslog{Way: way, Host: "other.example.com", CA: secure.CA}
		if err := s.Save(t.Context(), Settings{Syslog: other}); err != nil || s.Settings().Syslog.Way != way || s.Settings().Syslog.Host != other.Host || s.Settings().Syslog.CA != stored {
			t.Errorf("a save of the protocol %q with an expired CA certificate in the form: error %v, stored %+v; want no error, the protocol and the hostname saved and the certificate kept", way, err, s.Settings().Syslog)
		}
	}
	was := s.Settings()
	err = s.Save(t.Context(), Settings{Syslog: secure})
	if problem, is := errors.AsType[web.Problem](err); !is || !strings.HasPrefix(string(problem), "Syslog: Invalid CA certificate. The CA certificate ") || !strings.Contains(string(problem), " expired on ") {
		t.Errorf("a save of syslog over TLS with an expired CA certificate: error %v, want the Problem that names the expired certificate", err)
	}
	if s.Settings() != was {
		t.Errorf("the rejected save changed the settings to %+v, want %+v", s.Settings(), was)
	}
}

// The destination is stored whole or not at all, in a file only the service
// can read.
func TestSyslogSettingsAreValidatedAndStored(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, forward := open(t, dir)
	if s.Fault() != nil || s.Settings() != (Settings{}) || s.Forwarding().On {
		t.Fatalf("a new installation: settings %+v, fault %v; want empty settings, no fault and forwarding off", s.Settings(), s.Fault())
	}
	// Open has set the destination: with forwarding off, no line is queued.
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
		if problem, is := errors.AsType[web.Problem](err); !is || !strings.HasPrefix(string(problem), c.want) {
			t.Errorf("saving syslog settings with %s: error %v, want the page's validation message for it", name, err)
		}
	}
	if s.Settings() != (Settings{}) || s.Forwarding().On {
		t.Errorf("the rejected saves changed the settings or turned forwarding on: %+v", s.Settings())
	}
	if _, err := os.Stat(filepath.Join(dir, "audit", "settings.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the rejected saves created a settings file: stat error %v, want os.ErrNotExist", err)
	}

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

	again, _ := open(t, dir)
	if again.Fault() != nil || again.Settings() != want || !again.Forwarding().On {
		t.Errorf("after a restart: settings %+v, fault %v; want the stored settings, no fault and forwarding on", again.Settings(), again.Fault())
	}
	want.Syslog.Way = Off
	if err := again.Save(t.Context(), want); err != nil || again.Forwarding().On || again.Settings().Syslog.Host != "logs.example.com" {
		t.Errorf("after turning forwarding off: settings %+v, error %v; want forwarding off and the hostname kept", again.Settings(), err)
	}
}

// A value exactly at a limit is valid and is stored. The first one beyond it
// is refused with the message for that limit, not as a malformed value.
func TestSaveAcceptsSettingsUpToTheirLimits(t *testing.T) {
	t.Parallel()
	s, _ := open(t, t.TempDir())
	const port = "Syslog: Port must be between 1 and 65535."
	// A hostname in labels of 63 characters.
	host := func(n int) string {
		return strings.Repeat(strings.Repeat("a", 63)+".", n/64) + strings.Repeat("a", n%64)
	}
	site := func(n int) string { return "https://" + strings.Repeat("s", n-len("https://")) }
	for _, tt := range []struct {
		what, want string
		to         Settings
	}{
		{"a hostname of 253 characters", "", Settings{Syslog: Syslog{Way: TCP, Host: host(253), Port: 514}}},
		{"a hostname of 254 characters", "Syslog: Hostname is too long.", Settings{Syslog: Syslog{Way: TCP, Host: host(254), Port: 514}}},
		{"CA text of exactly the largest size, while forwarding is off", "", Settings{Syslog: Syslog{CA: strings.Repeat("x", certs.MaxCA)}}},
		{"CA text one character over the largest size, while forwarding is off", "Syslog: CA certificate is too large.", Settings{Syslog: Syslog{CA: strings.Repeat("x", certs.MaxCA+1)}}},
		{"port 1", "", Settings{Syslog: Syslog{Way: UDP, Host: "logs.example.com", Port: 1}}},
		{"port 65535", "", Settings{Syslog: Syslog{Way: UDP, Host: "logs.example.com", Port: 65535}}},
		{"port 65536", port, Settings{Syslog: Syslog{Way: UDP, Host: "logs.example.com", Port: 65536}}},
		{"a port below 1", port, Settings{Syslog: Syslog{Way: UDP, Host: "logs.example.com", Port: -1}}},
		{"a site URL of 400 characters, while the visitor log is off", "", Settings{SharePoint: SharePoint{Site: site(400)}}},
		{"a site URL of 401 characters, while the visitor log is off", "SharePoint: Site URL is too long.", Settings{SharePoint: SharePoint{Site: site(401)}}},
		{"a list name of 255 characters, while the visitor log is off", "", Settings{SharePoint: SharePoint{List: strings.Repeat("l", 255)}}},
		{"a list name of 256 characters, while the visitor log is off", "SharePoint: List name is too long.", Settings{SharePoint: SharePoint{List: strings.Repeat("l", 256)}}},
	} {
		was := s.Settings()
		err := s.Save(t.Context(), tt.to)
		problem, _ := errors.AsType[web.Problem](err)
		switch {
		case tt.want == "" && (err != nil || s.Settings() != tt.to):
			t.Errorf("saving %s: error %v, stored as entered %v; want no error and the settings stored", tt.what, err, s.Settings() == tt.to)
		case tt.want != "" && (string(problem) != tt.want || s.Settings() != was):
			t.Errorf("saving %s: error %v, stored settings unchanged %v; want the Problem %q and nothing stored", tt.what, err, s.Settings() == was, tt.want)
		}
	}
}

// Invalid stored settings do not prevent startup.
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

// Only the clock and Away have a default.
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
	bare, err := Open(complete)
	if err != nil {
		t.Fatalf("Open with every option but the clock and Away: error %v, want none", err)
	}
	if err := bare.Watch(t.Context(), time.Now()); err != nil {
		t.Errorf("Watch of a service without Away: error %v, want none", err)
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

// watcher is auditing over a forwarder whose clock and waits the test
// controls. The data directory, record and log outlive a restart.
type watcher struct {
	t      *testing.T
	dir    string
	record *store.Store
	logs   *strings.Builder
	sender *sender
	audit  *Service
	// away and listed are the last values passed to Away and to Alert.
	away, listed bool
}

// watching opens auditing on a new data directory, with body as the stored
// settings file if not empty.
func watching(t *testing.T, body string) *watcher {
	t.Helper()
	return watchingOn(t, body, storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open))
}

// watchingOn is watching over an empty database that the caller opened.
func watchingOn(t *testing.T, body string, db *store.Store) *watcher {
	t.Helper()
	w := &watcher{t: t, dir: t.TempDir(), logs: &strings.Builder{}, record: db}
	if body != "" {
		if err := os.Mkdir(filepath.Join(w.dir, "audit"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(w.dir, "audit", "settings.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w.open()
	return w
}

// open starts the service as a restart does: a new forwarder, no alert
// raised, the clock where it was.
func (w *watcher) open() {
	w.t.Helper()
	was := w.sender
	w.sender = start(w.t)
	if was != nil {
		was.stop()
		w.sender.clock.add(was.clock.Now().Sub(w.sender.clock.Now()))
	}
	root, err := os.OpenRoot(w.dir)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { root.Close() })
	registration, err := m365.Open(m365.Options{Root: root})
	if err != nil {
		w.t.Fatal(err)
	}
	w.away, w.listed = false, false
	w.audit, err = Open(Options{Root: root, Forward: w.sender.forward, Store: w.record, M365: registration,
		Alert: func(failing bool) { w.listed = failing }, Away: func(failing bool) { w.away = failing },
		Logger: slog.New(slog.NewJSONHandler(w.logs, nil)), Now: w.sender.clock.Now})
	if err != nil {
		w.t.Fatal(err)
	}
}

// run runs the scheduler's two jobs of auditing.
func (w *watcher) run() {
	w.t.Helper()
	now := w.sender.clock.Now()
	if err := w.audit.Watch(w.t.Context(), now); err != nil {
		w.t.Fatal(err)
	}
	if err := w.audit.Follow(w.t.Context(), now); err != nil {
		w.t.Fatal(err)
	}
}

func (w *watcher) save(to Syslog) {
	w.t.Helper()
	if err := w.audit.Save(w.t.Context(), Settings{Syslog: to}); err != nil {
		w.t.Fatal(err)
	}
}

// stored returns the outage start the record keeps for the next start.
func (w *watcher) stored() time.Time {
	w.t.Helper()
	since, err := w.record.Follower("audit_syslog").Resume(w.t.Context())
	if err != nil {
		w.t.Fatal(err)
	}
	return since
}

// lines returns the number of lines in the service log.
func (w *watcher) lines() int {
	return strings.Count(w.logs.String(), "\n")
}

// The alert rises after five minutes, logged once. A restart keeps the
// outage's start; it ends when a connection has lasted five seconds.
func TestSyslogAlertIsRaisedOnceAndSurvivesRestart(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	w := watching(t, "")
	w.save(collector.to)
	collector.next().Close()
	w.sender.backoff()
	began := w.sender.clock.Now()
	w.run()
	w.sender.clock.add(Patience - time.Nanosecond)
	w.run()
	if w.away || w.lines() != 0 || !w.stored().IsZero() {
		t.Errorf("just under five minutes into the outage: alert %v, stored outage %v, log %s; want no alert, nothing stored and an empty log", w.away, w.stored(), w.logs)
	}
	w.sender.clock.add(time.Nanosecond)
	w.run()
	w.sender.clock.add(time.Minute)
	w.run()
	if logs := w.logs.String(); !w.away || !w.stored().Equal(began) || w.lines() != 1 || !strings.Contains(logs, `"level":"ERROR"`) ||
		!strings.Contains(logs, "the syslog collector is not accepting lines, and lines are queued") || !strings.Contains(logs, `"syslog_error":"connection closed by the syslog server`) {
		t.Errorf("five minutes into the outage, after two runs: alert %v, stored outage %v, log %s; want the alert, the outage stored with its start, %v, and one ERROR line with the reason as syslog_error", w.away, w.stored(), logs, began)
	}

	// The new process's connection has not lasted five seconds at the
	// first run.
	w.open()
	eventually(t, "the forwarder is connected after the restart", func() bool { return w.audit.Forwarding().Connected })
	w.run()
	if status := w.audit.Forwarding(); !w.away || !status.Away.Equal(began) || status.Fault == "" || w.lines() != 1 || !w.stored().Equal(began) {
		t.Errorf("after a restart during the outage: alert %v, status %+v, stored outage %v, log %s; want the alert raised at the first run, the outage since %v with a reason, and no second log line", w.away, status, w.stored(), w.logs, began)
	}
	w.sender.clock.add(brief)
	w.run()
	if logs := w.logs.String(); w.away || !w.stored().IsZero() || w.lines() != 2 || !strings.Contains(logs, "the syslog collector is accepting lines again") {
		t.Errorf("after a connection lasted five seconds: alert %v, stored outage %v, log %s; want no alert, nothing stored and a second log line, for the recovery", w.away, w.stored(), logs)
	}
	w.open()
	eventually(t, "the forwarder is connected after the second restart", func() bool { return w.audit.Forwarding().Connected })
	w.run()
	if w.away || w.lines() != 2 || !w.audit.Forwarding().Away.IsZero() {
		t.Errorf("after a restart with a working collector: alert %v, status %+v, log %s; want no alert, no outage and no new log line", w.away, w.audit.Forwarding(), w.logs)
	}
}

// Turning forwarding off, or moving it to a collector that has accepted
// nothing, clears the alert without logging a recovery.
func TestSyslogRecoveryIsLoggedOnlyForConnectedCollector(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	w := watching(t, "")
	fail := func() {
		t.Helper()
		w.save(collector.to)
		collector.next().Close()
		w.sender.backoff()
		w.sender.clock.add(Patience)
		w.run()
		if !w.away || w.stored().IsZero() {
			t.Fatalf("five minutes into an outage: alert %v, stored outage %v; want the alert, stored", w.away, w.stored())
		}
	}
	fail()
	w.save(collector.to)
	if !w.away {
		t.Error("the alert was cleared by a save that did not change the syslog settings, during an outage")
	}
	w.save(Syslog{})
	w.run()
	if w.away || !w.stored().IsZero() || w.lines() != 1 {
		t.Errorf("after forwarding was turned off during an outage: alert %v, stored outage %v, log %s; want no alert, nothing stored, and no line but the outage's", w.away, w.stored(), w.logs)
	}

	// Nothing listens at the other collector's address.
	fail()
	other := listen(t)
	other.close()
	w.save(other.to)
	w.sender.backoff()
	w.run()
	if w.away || !w.stored().IsZero() || w.lines() != 2 {
		t.Errorf("after forwarding was given another collector, which is unreachable: alert %v, stored outage %v, log %s; want no alert for the first five minutes, nothing stored, and no line but the two outages'", w.away, w.stored(), w.logs)
	}
	w.sender.clock.add(Patience)
	w.run()
	if !w.away || w.lines() != 3 || !strings.Contains(w.logs.String(), "refused") {
		t.Errorf("five minutes after forwarding was given an unreachable collector: alert %v, log %s; want the alert and a third ERROR line, with the reason that the connection was refused", w.away, w.logs)
	}
}

// From the first run until a save, each destination the file had on alerts.
func TestUnreadSettingsRaiseTheirAlertsUntilSaved(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, body   string
		away, listed bool
	}{
		{"a file that is not JSON", "{", true, true},
		{"syslog on with no hostname", `{"syslog":{"way":"tls","port":6514}}`, true, false},
		{"the visitor log on with no list", `{"sharepoint":{"on":true,"site":"` + desk + `","list":"Visitor Log"}}`, false, true},
		{"both on, and an unknown syslog protocol", `{"syslog":{"way":"smoke","host":"logs.example.com","port":514},"sharepoint":{"on":true,"site":"` + desk + `","list":"Visitor Log"}}`, true, true},
	} {
		name := c.name
		w := watching(t, c.body)
		if w.audit.Fault() == nil || w.audit.Settings() != (Settings{}) {
			t.Errorf("%s: loaded as %+v, fault %v; want empty settings and a fault", name, w.audit.Settings(), w.audit.Fault())
		}
		for range 2 {
			w.run()
			if w.away != c.away || w.listed != c.listed {
				t.Errorf("%s, after the jobs ran: syslog alert %v, visitor log alert %v; want %v and %v", name, w.away, w.listed, c.away, c.listed)
			}
		}
		// The save itself clears the alerts, without a run.
		w.save(Syslog{})
		if w.audit.Fault() != nil || w.away || w.listed {
			t.Errorf("%s, after the page was saved: fault %v, syslog alert %v, visitor log alert %v; want no fault and no alert", name, w.audit.Fault(), w.away, w.listed)
		}
		w.run()
		if w.away || w.listed || w.lines() != 0 {
			t.Errorf("%s, after the save and a run of the jobs: syslog alert %v, visitor log alert %v, log %s; want no alert and an empty log", name, w.away, w.listed, w.logs)
		}
	}
}
