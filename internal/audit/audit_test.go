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
	"github.com/agentoranger/belvedere/internal/web"
)

// open opens auditing on a data directory that outlives the service, with
// its own record and an empty registration.
func open(t *testing.T, dir string) *Service {
	t.Helper()
	return openAt(t, dir, nil)
}

// openAt is open with a clock of the test's.
func openAt(t *testing.T, dir string, now func() time.Time) *Service {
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
	s, err := Open(Options{Root: root, Log: "visitor.log", Host: func() string { return "" }, Store: record, M365: registration, Alert: func(bool) {}, Logger: slog.New(slog.DiscardHandler), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The page posts the CA with every save, so an expired one must not block
// other settings.
func TestExpiredCARefusesOnlyASaveThatUsesIt(t *testing.T) {
	t.Parallel()
	server := collect(t, TLS)
	at := time.Now()
	s := openAt(t, t.TempDir(), func() time.Time { return at })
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
	err := s.Save(t.Context(), Settings{Syslog: secure})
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
	s := open(t, dir)
	if s.Fault() != nil || s.Settings() != (Settings{}) || s.Forwarding().On {
		t.Fatalf("a new installation: settings %+v, fault %v; want empty settings, no fault and forwarding off", s.Settings(), s.Fault())
	}
	server := collect(t, TLS)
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

	again := open(t, dir)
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
	s := open(t, t.TempDir())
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
		s := open(t, dir)
		if s.Fault() == nil || s.Settings() != (Settings{}) || s.Forwarding().On {
			t.Errorf("a settings file with %s: loaded as %+v, fault %v; want empty settings, a fault and forwarding off", name, s.Settings(), s.Fault())
		}
	}
	if _, err := Open(Options{}); err == nil {
		t.Error("Open with empty options returned no error")
	}
}

// Only the clock, Away and Began have a default.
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
		Root: root, Log: "visitor.log", Host: func() string { return "" }, Store: storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open),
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
		"Root":   func(o *Options) { o.Root = nil },
		"Log":    func(o *Options) { o.Log = "" },
		"Host":   func(o *Options) { o.Host = nil },
		"Store":  func(o *Options) { o.Store = nil },
		"M365":   func(o *Options) { o.M365 = nil },
		"Alert":  func(o *Options) { o.Alert = nil },
		"Logger": func(o *Options) { o.Logger = nil },
	} {
		o := complete
		drop(&o)
		if _, err := Open(o); err == nil {
			t.Errorf("Open without the option %s: error nil, want an error", name)
		}
	}
}

// watcher is auditing over a log and a clock that the test controls. The data
// directory, the record and the log outlive a restart. What the service
// itself logs is kept in logs, apart from the log it forwards.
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
	w := &watcher{t: t, dir: t.TempDir(), logs: &strings.Builder{}, record: db, sender: prepare(t)}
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

// open starts the service, after stopping the one before, with no alert
// raised.
func (w *watcher) open() {
	w.t.Helper()
	if w.audit != nil {
		w.sender.stop()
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
	w.audit, err = Open(Options{Root: root, Log: w.sender.log, Host: func() string { return "visitors.example.com" }, Began: w.sender.clock.Now(),
		Store: w.record, M365: registration, Alert: func(failing bool) { w.listed = failing }, Away: func(failing bool) { w.away = failing },
		Logger: slog.New(slog.NewJSONHandler(w.logs, nil)), Now: w.sender.clock.Now})
	if err != nil {
		w.t.Fatal(err)
	}
	w.sender.forward = w.audit.forward
	w.sender.run(w.audit.Forward)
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

// The next start goes on where the last one stopped, by the place that is
// stored at the stop and every minute. After a power cut it sends again what
// was sent since, so nothing is missing.
func TestForwardingGoesOnAfterARestart(t *testing.T) {
	t.Parallel()
	collector := collect(t, TCP)
	w := watching(t, "")
	file := filepath.Join(w.dir, "audit", "forwarded.json")
	last := func(want string, lines int) {
		t.Helper()
		w.sender.sent(collector, lines)
		if got := collector.Lines()[lines-1].Text; !strings.Contains(got, want) {
			t.Errorf("line %d that the collector received: %s, want %q", lines, got, want)
		}
	}
	w.save(to(collector, TCP))
	w.sender.logger.Info("line 1")
	last("line 1", 1)
	w.sender.clock.add(brief)
	w.open()
	w.sender.logger.Info("line 2")
	last("line 2", 2)

	w.sender.settled()
	w.run()
	stored, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	w.sender.logger.Info("line 3")
	last("line 3", 3)
	w.sender.stop()
	if err := os.WriteFile(file, stored, 0o600); err != nil {
		t.Fatal(err)
	}
	w.open()
	last("line 3", 4)

	// Turned off, forwarding keeps no place: turned on again, it begins
	// with the next line.
	w.save(Syslog{})
	w.sender.logger.Info("written while forwarding is off")
	w.open()
	w.save(to(collector, TCP))
	w.sender.logger.Info("line 4")
	last("line 4", 5)

	// Without a readable place, it begins with the start.
	w.sender.stop()
	if err := os.WriteFile(file, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.sender.logger.Info("written before the start")
	w.open()
	w.sender.logger.Info("line 5")
	last("line 5", 6)
	if w.lines() != 1 || !strings.Contains(w.logs.String(), `"level":"ERROR","msg":"the place in the log up to which it was forwarded could not be loaded`) {
		t.Errorf("the service's log after a start that could not read the place: %s, want one ERROR line that says so", w.logs)
	}

	w.sender.settled()
	if err := os.RemoveAll(filepath.Dir(file)); err != nil {
		t.Fatal(err)
	}
	if err := w.audit.Watch(t.Context(), w.sender.clock.Now()); err == nil || !strings.Contains(err.Error(), "store the place in the log") {
		t.Errorf("Watch while the place cannot be stored: error %v, want the one of the failed write", err)
	}
	was := w.audit.Settings()
	if err := w.audit.Save(t.Context(), Settings{}); err == nil || !strings.Contains(err.Error(), "store the settings") || w.audit.Settings() != was {
		t.Errorf("Save while the settings cannot be stored: error %v, settings %+v; want the one of the failed write, and the settings as before", err, w.audit.Settings())
	}
}

// Settings that cannot be read stop the forwarding, but nothing is lost: once
// they are saved again, it goes on where it stopped. Saved as off, it is off.
func TestForwardingGoesOnAfterUnreadSettings(t *testing.T) {
	t.Parallel()
	collector := collect(t, TCP)
	w := watching(t, "")
	w.save(to(collector, TCP))
	halt := func() {
		t.Helper()
		w.sender.settled()
		w.sender.stop()
		if err := os.WriteFile(filepath.Join(w.dir, "audit", "settings.json"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		w.open()
		w.sender.logger.Info("written while the settings cannot be read")
		w.run()
		// The next start finds them so too. A change of the client
		// certificate alone turns nothing on.
		w.open()
		if err := w.audit.SetClient(nil); err != nil {
			t.Fatal(err)
		}
		w.run()
	}
	w.sender.logger.Info("line 1")
	w.sender.sent(collector, 1)
	halt()
	w.save(to(collector, TCP))
	w.sender.sent(collector, 2)
	halt()
	w.save(Syslog{})
	w.run()
	w.save(to(collector, TCP))
	w.sender.logger.Info("line 4")
	w.sender.sent(collector, 3)
	for i, want := range []string{"line 1", "written while the settings cannot be read", "line 4"} {
		if got := collector.Lines()[i].Text; !strings.Contains(got, want) {
			t.Errorf("line %d that the collector received: %s, want %q", i+1, got, want)
		}
	}
}

// The certificate is stored with its key in a file that only the service can
// read, and the next connection presents it.
func TestClientCertificateIsStoredAndPresented(t *testing.T) {
	t.Parallel()
	bundle, err := certs.Credential(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	chain, _, err := bundle.PEM()
	if err != nil {
		t.Fatal(err)
	}
	collector := collect(t, TLS)
	collector.Require(chain)
	w := watching(t, "")
	if leaf, err := w.audit.Client(); leaf != nil || err != nil {
		t.Errorf("the client certificate of a new installation: %v, error %v; want none", leaf, err)
	}
	refused := func(want string) {
		t.Helper()
		w.sender.backoff()
		if fault := w.audit.Forwarding().Fault; !strings.HasPrefix(fault, want) {
			t.Errorf("the fault with a collector that requires a certificate: %q, want %q", fault, want)
		}
	}
	w.save(to(collector, TLS))
	refused("the syslog server refused the TLS connection")
	w.sender.logger.Info("a line")
	if lines, since, err := w.audit.Waiting(t.Context()); lines != 1 || !since.Equal(w.sender.clock.Now()) || err != nil {
		t.Errorf("Waiting after one line was written: %d since %v, error %v; want 1 since %v", lines, since, err, w.sender.clock.Now())
	}
	if err := w.audit.SetClient(bundle); err != nil {
		t.Fatal(err)
	}
	w.sender.sent(collector, 1)
	file := filepath.Join(w.dir, "audit", "client.pem")
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the certificate's file: info %v, error %v; want permissions 0600", info, err)
	}
	if leaf, err := w.audit.Client(); err != nil || !leaf.Equal(bundle.Leaf) {
		t.Errorf("the stored client certificate: %v, error %v; want the one that was set", leaf, err)
	}

	for range 2 {
		if err := w.audit.SetClient(nil); err != nil {
			t.Fatal(err)
		}
	}
	refused("the syslog server refused the TLS connection")
	if err := os.WriteFile(file, []byte("no certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if leaf, err := w.audit.Client(); leaf != nil || err == nil {
		t.Errorf("the client certificate from a damaged file: %v, error %v; want an error", leaf, err)
	}
	w.sender.clock.add(w.sender.backoff())
	eventually(t, "the forwarder has tried again", func() bool {
		return strings.HasPrefix(w.audit.Forwarding().Fault, "the client certificate cannot be read: ")
	})

	// What cannot be stored or removed is reported.
	if err := errors.Join(os.Remove(file), os.MkdirAll(filepath.Join(file, "a folder in its place"), 0o700)); err != nil {
		t.Fatal(err)
	}
	for what, bundle := range map[string]*certs.Bundle{"store": bundle, "remove": nil} {
		if err := w.audit.SetClient(bundle); err == nil || !strings.HasPrefix(err.Error(), "audit: "+what+" the client certificate: ") {
			t.Errorf("SetClient where the file cannot be written: error %v, want one that says that it failed to %s the certificate", err, what)
		}
	}
}

// The client certificate is reported once it is within its warning period,
// and only while a collector is presented with it, which is over TLS.
func TestExpiringFollowsTheClientCertificateInUse(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	at := time.Now()
	s := openAt(t, dir, func() time.Time { return at })
	use := func(way string) {
		t.Helper()
		if err := s.Save(t.Context(), Settings{Syslog: Syslog{Way: way, Host: "logs.example.com"}}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(when string, expiring bool) {
		t.Helper()
		if s.Expiring() != expiring {
			t.Errorf("Expiring %s: %v, want %v", when, !expiring, expiring)
		}
	}
	use(TLS)
	want("without a client certificate", false)
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", at)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetClient(bundle); err != nil {
		t.Fatal(err)
	}
	// Valid for two years, it has the longest warning period.
	at = bundle.Leaf.NotAfter.Add(-certs.Expiring)
	want("30 days before the expiry", false)
	at = at.Add(time.Second)
	want("a second later", true)
	for name, way := range map[string]string{"TCP": TCP, "UDP": UDP, "forwarding off": Off} {
		use(way)
		want("with "+name, false)
	}
	use(TLS)
	at = bundle.Leaf.NotAfter.Add(time.Hour)
	want("after the expiry", true)

	// The alert syslog_failed reports a file that cannot be read.
	if err := os.WriteFile(filepath.Join(dir, "audit", "client.pem"), []byte("no certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	want("with a file that cannot be read", false)
	if err := s.SetClient(nil); err != nil {
		t.Fatal(err)
	}
	want("after the certificate was removed", false)
}

// A test message uses the saved settings, and a failure is worded for the
// page.
func TestTestMessageUsesTheSavedSettings(t *testing.T) {
	t.Parallel()
	collector := collect(t, TCP)
	w := watching(t, "")
	test := func(to Syslog) error {
		t.Helper()
		w.save(to)
		return w.audit.Test(t.Context(), "Grace Hopper")
	}
	if err := test(Syslog{}); err != web.Problem("Failed to send the test message: forwarding is disabled. Select a protocol and save.") {
		t.Errorf("a test message while forwarding is off: error %v, want the problem that it is disabled", err)
	}
	if err := test(nowhere); err == nil || Why(err) != "the syslog server did not respond" {
		t.Errorf("a test message to a collector that is not there: error %v, want one that says that it did not respond", err)
	}
	if err := test(to(collector, TCP)); err != nil {
		t.Errorf("a test message to a collector: error %v", err)
	}
	if line := collector.Await(t, "test message"); !strings.HasSuffix(line.Text, `"level":"INFO","msg":"test message","admin":"Grace Hopper"}`) {
		t.Errorf("the collector received %s, want a line of the log's form with the Administrator's name", line.Text)
	}
}

// The alert rises after five minutes, logged once. A restart keeps the
// outage's start; it ends when a connection has lasted five seconds.
func TestSyslogAlertIsRaisedOnceAndSurvivesRestart(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	w := watching(t, "")
	w.save(collector.to)
	refused := func() {
		t.Helper()
		collector.next().Close()
		w.sender.backoff()
	}
	refused()
	began := w.sender.clock.Now()
	w.run()
	w.sender.clock.add(Patience - time.Nanosecond)
	refused()
	w.run()
	if w.away || w.lines() != 0 || !w.stored().IsZero() {
		t.Errorf("just under five minutes into the outage: alert %v, stored outage %v, log %s; want no alert, nothing stored and an empty log", w.away, w.stored(), w.logs)
	}
	w.sender.clock.add(time.Nanosecond)
	w.run()
	w.sender.clock.add(time.Minute)
	refused()
	w.run()
	if logs := w.logs.String(); !w.away || !w.stored().Equal(began) || w.lines() != 1 || !strings.Contains(logs, `"level":"ERROR"`) ||
		!strings.Contains(logs, "the syslog collector is not accepting lines, and they wait in the log") || !strings.Contains(logs, `"syslog_error":"connection closed by the syslog server`) {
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
		// The next attempt is due, and its connection is young.
		collector.next()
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
	began := w.stored()
	if err := w.audit.SetClient(nil); err != nil {
		t.Fatal(err)
	}
	collector.next()
	if w.run(); !w.away || !w.stored().Equal(began) || w.lines() != 1 {
		t.Errorf("after a change of the client certificate during an outage: alert %v, stored outage %v, log %s; want the alert, the outage since %v and no new line", w.away, w.stored(), w.logs, began)
	}
	w.save(Syslog{})
	w.run()
	if w.away || !w.stored().IsZero() || w.lines() != 1 {
		t.Errorf("after forwarding was turned off during an outage: alert %v, stored outage %v, log %s; want no alert, nothing stored, and no line but the outage's", w.away, w.stored(), w.logs)
	}

	fail()
	w.save(nowhere)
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
