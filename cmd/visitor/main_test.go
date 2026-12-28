package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/admin"
	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/backup"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/logfile"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/sched"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

var seed = map[string]string{
	"VISITOR_BASE_URL":       "https://visitor.example.com",
	"VISITOR_SITES":          "NYC=America/New_York,STL=America/Chicago",
	"VISITOR_RETENTION_DAYS": "365",
}

// wired returns a test service's wiring in dir, with a quick password hash
// and just enough free disk space, whatever the disk under the test has.
func wired(dir string) wiring {
	return wiring{socket: filepath.Join(dir, "visitor.sock"), data: dir, answers: dir, log: logfile.Log(filepath.Join(dir, "visitor.log")),
		passwords: auth.Passwords{Rounds: 1000}, open: store.Open, free: func() (uint64, error) { return web.LeastSpace, nil }}
}

// safeBuilder is a log buffer that the service can write while the test
// reads it.
type safeBuilder struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *safeBuilder) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuilder) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// A word too many or too few, an unknown word, and the service, acme or caddy
// as root are refused.
func TestCommandLine(t *testing.T) {
	t.Parallel()
	refused := "refused"
	for _, test := range []struct {
		line string
		root bool
		want string
	}{
		{"", false, ""}, {"", true, refused},
		{"version", false, "version"}, {"version", true, "version"},
		{"system", false, "system"}, {"system", true, "system"}, {"system watch", true, "system"},
		{"system setup", true, "system"}, {"system setup now", true, refused}, {"setup", true, refused},
		{"acme", false, "acme"}, {"acme", true, refused},
		{"serve", false, refused}, {"system now", true, refused}, {"acme now", false, refused}, {"version extra", false, refused},
		{"watch system", true, refused}, {"system watch again", true, refused},
		{"system verify", true, "system"}, {"system verify /srv/caddy", true, "system"}, {"system verify /srv/caddy again", true, refused},
		{"system module /usr/lib/go", true, "system"}, {"system module", true, refused}, {"system module /usr/lib/go again", true, refused},
		{"caddy release", false, "caddy"}, {"caddy release v2.11.9", false, "caddy"}, {"caddy release v2.11.9 again", false, refused}, {"caddy release", true, refused},
		{"caddy", false, refused}, {"caddy run", false, refused}, {"caddy newest", false, refused}, {"caddy newest v2.11.9", false, "caddy"}, {"caddy own v2.11.9", true, refused},
		{"caddy own v2.11.9", false, "caddy"}, {"caddy unchanged", false, "caddy"}, {"caddy unchanged visitor", false, "caddy"}, {"caddy unchanged visitor again", false, refused}, {"caddy compatible v2.11.9", false, "caddy"}, {"caddy compatible v2.11.9 v2.11.8", false, refused},
	} {
		got, ok := command(strings.Fields(test.line), test.root)
		if !ok {
			got = refused
		}
		if got != test.want {
			t.Errorf("the words %q after the program's name, as root: %v: the command %q, want %q", test.line, test.root, got, test.want)
		}
	}
}

// serving is the whole service, started by a test, on its socket.
type serving struct {
	t      *testing.T
	logs   *safeBuilder
	client *http.Client
	cancel context.CancelFunc
	done   chan error
}

// serve starts the service and returns once it serves.
func serve(t *testing.T, p wiring, values map[string]string) *serving {
	t.Helper()
	s := &serving{t: t, logs: &safeBuilder{}, done: make(chan error, 1)}
	var ctx context.Context
	ctx, s.cancel = context.WithCancel(t.Context())
	go func() { s.done <- run(ctx, slog.New(slog.NewJSONHandler(s.logs, nil)), env(values), "test", p) }()
	s.client = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", p.socket)
		},
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for range 500 {
		if strings.Contains(s.logs.String(), `"msg":"serving"`) {
			return s
		}
		select {
		case err := <-s.done:
			t.Fatalf("run returned before the service logged \"serving\": error %v, log:\n%s", err, s.logs)
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatalf("the service did not log \"serving\" within 10 seconds:\n%s", s.logs)
	return nil
}

// stop shuts the service down and returns what it logged.
func (s *serving) stop() string {
	s.t.Helper()
	s.cancel()
	if err := <-s.done; err != nil {
		s.t.Fatalf("run returned an error at shutdown: %v, log:\n%s", err, s.logs)
	}
	return s.logs.String()
}

func (s *serving) status() web.Status {
	s.t.Helper()
	response, err := s.client.Get("http://visitor/healthz")
	if err != nil {
		s.t.Fatal(err)
	}
	defer response.Body.Close()
	var status web.Status
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		s.t.Fatal(err)
	}
	return status
}

// raised waits until the health route lists all codes, which the jobs'
// first run may still have to raise, and returns the alerts listed then. It
// gives up after 10 seconds, as the next run is a minute later.
func (s *serving) raised(codes ...string) []string {
	s.t.Helper()
	var alerts []string
	for range 500 {
		alerts = s.status().Alerts
		if !slices.ContainsFunc(codes, func(code string) bool { return !slices.Contains(alerts, code) }) {
			return alerts
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.t.Fatalf("the health route lists the alerts %v after 10 seconds, want %v among them", alerts, codes)
	return nil
}

func TestRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := wired(dir)
	p.answers = filepath.Join(dir, "update")
	// A socket left by an unclean shutdown is no obstacle.
	if err := os.WriteFile(p.socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A logo that an earlier run stored is served by this one.
	const picture = `<svg xmlns="http://www.w3.org/2000/svg"/>`
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	library, err := media.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	logo, err := library.Put(media.Logo, strings.NewReader(picture))
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	logs := &safeBuilder{}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, slog.New(slog.NewJSONHandler(logs, nil)), env(seed), "v1.2.3-abc1234", p)
	}()

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", p.socket)
		},
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string) (int, string) {
		t.Helper()
		var last error
		for range 200 {
			response, err := client.Get("http://visitor" + path)
			if err != nil {
				last = err
				select {
				case err := <-done:
					t.Fatalf("run returned before the request succeeded: error %v, log:\n%s", err, logs)
				case <-time.After(20 * time.Millisecond):
				}
				continue
			}
			defer response.Body.Close()
			body, _ := io.ReadAll(response.Body)
			return response.StatusCode, string(body)
		}
		t.Fatalf("GET %s failed in each of 200 attempts, the last with: %v", path, last)
		return 0, ""
	}

	// A fresh install's one account waits for a setup code.
	var status web.Status
	var code int
	for range 100 {
		var body string
		code, body = get("/healthz")
		status = web.Status{}
		if err := json.Unmarshal([]byte(body), &status); err != nil {
			t.Fatal(err)
		}
		if len(status.Alerts) != 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code != 200 || status.Status != "degraded" || status.Version != "v1.2.3-abc1234" || status.NDA != "" || len(status.Alerts) != 1 || status.Alerts[0] != web.DefaultPassword {
		t.Errorf("GET /healthz: status %d, body %+v; want 200, the status \"degraded\", the version v1.2.3-abc1234, no NDA digest and the default password alert as the only alert", code, status)
	}
	setup, file, err := system.NewSetup(time.Now())
	if err == nil {
		err = os.MkdirAll(p.answers, 0o755)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(p.answers, system.SetupFile), file, 0o644)
	}
	if err != nil {
		t.Fatal(err)
	}
	const chosen = "a password of its own"
	for _, step := range []struct {
		path string
		form url.Values
		want int
	}{
		{"/admin/login", url.Values{"name": {auth.DefaultUser}, "password": {"password"}}, http.StatusUnauthorized},
		{"/admin/setup", url.Values{"code": {setup}, "new": {chosen}, "again": {chosen}}, http.StatusSeeOther},
		{"/admin/login", url.Values{"name": {auth.DefaultUser}, "password": {chosen}}, http.StatusSeeOther},
	} {
		answer, err := client.PostForm("http://visitor"+step.path, step.form)
		if err != nil {
			t.Fatal(err)
		}
		answer.Body.Close()
		if answer.StatusCode != step.want || step.want == http.StatusSeeOther && (len(answer.Cookies()) != 1 || answer.Cookies()[0].Name != "__Host-admin") {
			t.Errorf("POST %s with %v: status %d, cookies %v; want %d, and with a 303 the cookie __Host-admin alone", step.path, step.form, answer.StatusCode, answer.Cookies(), step.want)
		}
	}
	if _, body := get("/healthz"); strings.Contains(body, web.DefaultPassword) {
		t.Errorf("GET /healthz once the password is set: %s, want no alert about it", body)
	}
	if code, body := get("/"); code != 200 || !strings.Contains(body, "Enroll this tablet") {
		t.Errorf("GET / from a device that is not enrolled: status %d, body %s; want 200 and the text \"Enroll this tablet\"", code, body)
	}
	if code, _ := get("/static/v1.2.3-abc1234/kiosk.js"); code != 200 {
		t.Errorf("GET /static/v1.2.3-abc1234/kiosk.js: status %d, want 200", code)
	}
	if code, _ := get("/admin/visits"); code != http.StatusSeeOther {
		t.Errorf("GET /admin/visits without a session: status %d, want 303", code)
	}
	if code, body := get("/look/" + status.Look + "/kiosk.css"); code != 200 || !strings.HasPrefix(body, ":root{") {
		t.Errorf("GET /look/%s/kiosk.css: status %d, a body of %d bytes; want 200 and a stylesheet that starts with the theme's rules, \":root{\"", status.Look, code, len(body))
	}
	if code, body := get(logo.URL()); code != 200 || body != picture {
		t.Errorf("GET %s, the stored logo: status %d, body %q; want 200 and the stored file", logo.URL(), code, body)
	}
	if info, err := os.Stat(p.socket); err != nil || info.Mode().Perm() != 0o660 {
		t.Errorf("the socket file: info %v, error %v; want mode 660", info, err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("run returned an error at shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the service did not shut down within 10 seconds")
	}
	for _, want := range []string{`"msg":"serving"`, `"msg":"chain head"`, `"msg":"shutting down"`, `the first account was created`,
		`"level":"ERROR","msg":"an alert was raised","alert":"default_password"`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the log does not contain %s: %s", want, logs)
		}
	}
	// Neither work that found nothing to do nor an unneeded fallback is
	// logged.
	for _, unwanted := range []string{setup, chosen, "the recovery file was removed", "the published NDA texts were added to the chain", "visits closed at midnight", "expected guests removed after their date", "visitor details purged",
		"the stored database tuning could not be loaded", "stored time zone could not be loaded", "a stored logo or background was not loaded"} {
		if strings.Contains(logs.String(), unwanted) {
			t.Errorf("the log of a fresh install contains %q: %s", unwanted, logs)
		}
	}
	if info, err := os.Stat(filepath.Join(dir, "visitor.db-wal")); err == nil && info.Size() != 0 {
		t.Errorf("visitor.db-wal is %d bytes after a clean shutdown, want 0", info.Size())
	}
}

// A second service on the same data directory, as overlapping restarts can
// start, touches neither socket nor database until the first ends.
func TestRunWaitsWhileAnotherInstanceRuns(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := wired(dir)
	type instance struct {
		logs   *safeBuilder
		cancel context.CancelFunc
		done   chan error
	}
	start := func() instance {
		ctx, cancel := context.WithCancel(t.Context())
		i := instance{logs: &safeBuilder{}, cancel: cancel, done: make(chan error, 1)}
		go func() { i.done <- run(ctx, slog.New(slog.NewJSONHandler(i.logs, nil)), env(seed), "test", p) }()
		return i
	}
	until := func(i instance, what, want string) {
		t.Helper()
		for range 500 {
			if strings.Contains(i.logs.String(), want) {
				return
			}
			select {
			case err := <-i.done:
				t.Fatalf("%s: the service returned %v before its log contained %s: %s", what, err, want, i.logs)
			case <-time.After(20 * time.Millisecond):
			}
		}
		t.Fatalf("%s: the log does not contain %s after 10 seconds: %s", what, want, i.logs)
	}
	stop := func(i instance, what string) {
		t.Helper()
		i.cancel()
		select {
		case err := <-i.done:
			if err != nil {
				t.Errorf("%s returned an error when stopped: %v", what, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not end within 10 seconds of its stop", what)
		}
	}
	const waits, serving = "this one waits until it ends", `"msg":"serving"`

	first := start()
	until(first, "the first service", serving)
	socket, err := os.Stat(p.socket)
	if err != nil {
		t.Fatal(err)
	}
	second := start()
	until(second, "the second service", waits)
	third := start()
	until(third, "the third service", waits)
	stop(third, "the third service")
	if now, err := os.Stat(p.socket); err != nil || !os.SameFile(now, socket) {
		t.Errorf("the socket after two more services started on the data directory: error %v, want the first service's socket in place", err)
	}
	for name, i := range map[string]instance{"second": second, "third": third} {
		for _, unwanted := range []string{serving, "the database was replaced", "the first account was created"} {
			if strings.Contains(i.logs.String(), unwanted) {
				t.Errorf("the %s service, started while the first ran, logged %s: %s", name, unwanted, i.logs)
			}
		}
	}

	stop(first, "the first service")
	until(second, "the second service after the first ended", serving)
	if !strings.Contains(second.logs.String(), "the other instance of the service ended, and this one starts") {
		t.Errorf("the second service's log does not say that it starts after the first ended: %s", second.logs)
	}
	stop(second, "the second service")
}

// The settings file only seeds: a rejected value is logged without
// preventing startup, and a saved setting is never overwritten.
func TestRunSeedsSettingsFromFileWithoutOverwriting(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := wired(dir)
	start := func(values map[string]string) string {
		t.Helper()
		logs := &safeBuilder{}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- run(ctx, slog.New(slog.NewJSONHandler(logs, nil)), env(values), "test", p) }()
		for range 500 {
			if strings.Contains(logs.String(), `"msg":"serving"`) {
				break
			}
			select {
			case err := <-done:
				t.Fatalf("run returned before the service logged \"serving\": error %v, log:\n%s", err, logs)
			case <-time.After(20 * time.Millisecond):
			}
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("run returned an error at shutdown: %v", err)
		}
		return logs.String()
	}
	stored := func() (int, map[string]string) {
		t.Helper()
		db, err := store.Open(t.Context(), filepath.Join(dir, "visitor.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		sites, err := db.Sites(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		values, err := db.Settings(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return len(sites), values
	}

	if logs := start(nil); strings.Contains(logs, "settings file") {
		t.Errorf("the log of a startup without a settings file mentions \"settings file\": %s", logs)
	}
	if sites, values := stored(); sites != 0 || !maps.Equal(values, map[string]string{"retention_days": "730", "seeded": "baseline"}) {
		t.Errorf("a startup without a settings file stored %d sites and the settings %v, want only a new installation's retention period", sites, values)
	}

	wrong := map[string]string{}
	maps.Copy(wrong, seed)
	wrong["VISITOR_BASE_URL"] = "http://visitor.example.com"
	logs := start(wrong)
	if !strings.Contains(logs, "VISITOR_BASE_URL") || !strings.Contains(logs, "a value in the settings file was rejected") || !strings.Contains(logs, "settings imported from the settings file") {
		t.Errorf("the log of a startup with an invalid VISITOR_BASE_URL lacks \"VISITOR_BASE_URL\", \"a value in the settings file was rejected\" or \"settings imported from the settings file\": %s", logs)
	}
	if sites, values := stored(); sites != 2 || values["retention_days"] != "365" || values["address"] != "" {
		t.Errorf("imported from a settings file with an invalid VISITOR_BASE_URL: %d sites and the settings %v; want 2 sites, retention_days 365 and no address", sites, values)
	}

	// Another file sets only the address, which was not set.
	start(map[string]string{"VISITOR_BASE_URL": "https://visitor.example.com", "VISITOR_SITES": "LAX=America/Los_Angeles", "VISITOR_RETENTION_DAYS": "30"})
	if sites, values := stored(); sites != 2 || values["retention_days"] != "365" || values["address"] != "https://visitor.example.com" {
		t.Errorf("after a startup with a second settings file: %d sites and the settings %v; want 2 sites, retention_days 365 and the address https://visitor.example.com", sites, values)
	}

	// A cleared retention period does not come back at the next startup
	// (every release causes one); otherwise the purge would run within the
	// minute.
	db, err := store.Open(t.Context(), filepath.Join(dir, "visitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	err = db.PutSettings(t.Context(), map[string]string{"retention_days": ""})
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	if logs := start(seed); strings.Contains(logs, "settings imported from the settings file") {
		t.Errorf("a startup after the retention period was cleared imported settings from the settings file: %s", logs)
	}
	if _, values := stored(); values["retention_days"] != "" {
		t.Errorf("the cleared retention period was set again from the settings file: %v", values)
	}
}

// A staged reset is applied before anything is served, and the log names
// the Administrator and both chain heads.
func TestRunAppliesStagedResetAtStartup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := wired(dir)
	ctx := t.Context()
	db, err := store.Open(ctx, filepath.Join(dir, "visitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.PublishNDA(ctx, "Keep it confidential.", "admin@example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	// The replaced record holds one event: the NDA text's publication.
	old, err := db.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.StageReset(ctx, auth.DefaultUser, "hash", "admin@example.com", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	logs := &safeBuilder{}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, slog.New(slog.NewJSONHandler(logs, nil)), env(seed), "v1.2.3-abc1234", p)
	}()
	for range 500 {
		if strings.Contains(logs.String(), `"msg":"the visit log was verified"`) {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("run returned before the service logged that the visit log was verified: error %v, log:\n%s", err, logs)
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run returned an error at shutdown: %v", err)
	}

	for _, want := range []string{
		`"level":"WARN","msg":"the database was replaced","by":"reset","admin":"admin@example.com","replaced_event":1,"replaced_head":"` + old.Hash + `","event":1,"head":"`,
		`"msg":"serving","version":"v1.2.3-abc1234"`,
		// The service starts on the new record: one event, the reset.
		`"msg":"the visit log was verified","events":1,`,
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the log does not contain %s:\n%s", want, logs)
		}
	}
	// The replaced database is kept, and the backups' two folders are
	// private to the service.
	for name, mode := range map[string]os.FileMode{"before-reset.db": 0, "backup": 0o700, "snapshots": 0o700} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if mode != 0 && info.Mode().Perm() != mode {
			t.Errorf("%s has the wrong mode %o", name, info.Mode().Perm())
		}
	}
	for _, name := range []string{"pending.db", "pending.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s still exists after the staged reset was applied", name)
		}
	}
}

// served starts the service, stops it once it serves, and returns its log.
func served(t *testing.T, p wiring, values map[string]string) string {
	t.Helper()
	return serve(t, p, values).stop()
}

// A start interrupted between moving a staged database into place and
// logging it leaves the report to the next start, and only to that one.
func TestRunReportsReplacementOfInterruptedStart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := wired(dir)
	ctx := t.Context()
	path := filepath.Join(dir, "visitor.db")
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.PublishNDA(ctx, "Keep it confidential.", "admin@example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	old, err := db.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.StageReset(ctx, auth.DefaultUser, "hash", "admin@example.com", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	// The interrupted start replaced the database but neither removed the
	// note nor logged.
	note, err := os.ReadFile(filepath.Join(dir, "pending.json"))
	if err != nil {
		t.Fatal(err)
	}
	replaced, err := store.ApplyPending(ctx, path, time.Now())
	if err != nil || replaced == nil {
		t.Fatalf("ApplyPending: replacement %+v, error %v, want a replacement and no error", replaced, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pending.json"), note, 0o600); err != nil {
		t.Fatal(err)
	}

	logs := served(t, p, nil)
	want := `"level":"WARN","msg":"the database was replaced","by":"reset","admin":"admin@example.com","replaced_event":0,"replaced_head":"` +
		old.Hash + `","event":1,"head":"` + replaced.Head.Hash + `"`
	if !strings.Contains(logs, want) || strings.Contains(logs, "was not applied") {
		t.Errorf("the log of the start after the interrupted one lacks the line %s, or says that the reset was not applied:\n%s", want, logs)
	}
	if _, err := os.Stat(filepath.Join(dir, "pending.json")); !os.IsNotExist(err) {
		t.Errorf("pending.json after the start: os.Stat returned %v, want the note removed", err)
	}
	if logs := served(t, p, nil); strings.Contains(logs, "the database was replaced") {
		t.Errorf("the second start after the interrupted one reports the replacement again:\n%s", logs)
	}
}

// Each unusable stored value falls back (tuning to the defaults, a time
// zone to UTC, a media slot's second file to nothing) with a log line.
func TestRunLogsFallbacksForStoredValuesItCannotUse(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := wired(dir)
	ctx := t.Context()
	db, err := store.Open(ctx, filepath.Join(dir, "visitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	err = db.PutSite(ctx, store.Site{Code: "OLD", Name: "Old", Zone: "Mars/Olympus"})
	if err = errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "media"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"database.json":  `{"synchronous":"OFF","cache_mb":2,"busy_seconds":5,"checkpoint_pages":1000}`,
		"media/logo.gif": "GIF89a",
		"media/logo.svg": `<svg xmlns="http://www.w3.org/2000/svg"/>`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	logs := served(t, p, nil)
	for _, want := range []string{
		`"level":"ERROR","msg":"the stored database tuning could not be loaded, and the defaults are in use","error":"database.json: Synchronous must be`,
		`"level":"ERROR","msg":"a site's stored time zone could not be loaded, and the site's day follows UTC until a time zone is entered again","error":"site OLD: unknown time zone Mars/Olympus"`,
		`"level":"ERROR","msg":"a stored logo or background was not loaded","error":"media/logo.svg: removed, because media/logo.gif is already the logo"`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log does not contain %s:\n%s", want, logs)
		}
	}
}

// A record that cannot be read to the end does not prevent startup.
func TestRunStartsWithUnreadableRecord(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := wired(dir)
	ctx := t.Context()
	db, err := store.Open(ctx, filepath.Join(dir, "visitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", filepath.Join(dir, "visitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, "INSERT INTO event (type, at, prev_hash, row_hash) VALUES ('check_out', 'never', '', '')"); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	running := serve(t, p, seed)
	running.raised(web.ChainBroken)
	if status := running.status(); status.Status != "degraded" {
		t.Errorf("GET /healthz with a record that failed verification: body %+v; want the status \"degraded\"", status)
	}
	logs := running.stop()
	for _, want := range []string{`"msg":"the visit log failed verification at startup"`, "Failed to read the visit log to the end", `"msg":"serving"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log does not contain %s:\n%s", want, logs)
		}
	}
}

// stored writes files, by slash path, into the data directory.
func stored(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A part that cannot start ends the run with its error before anything is
// served, so that the supervisor restarts the service.
func TestRunStopsWhenAPartCannotStart(t *testing.T) {
	t.Parallel()
	broken := errors.New("the disk is gone")
	// taken puts a file where a part keeps its folder; full puts a non-empty
	// folder where the start opens or removes a file.
	taken := func(name string) func(*testing.T, *wiring) {
		return func(t *testing.T, p *wiring) { stored(t, p.data, map[string]string{name: ""}) }
	}
	full := func(name string) func(*testing.T, *wiring) {
		return func(t *testing.T, p *wiring) { stored(t, p.data, map[string]string{name + "/inside": ""}) }
	}
	for _, test := range []struct {
		name    string
		prepare func(*testing.T, *wiring)
		want    string
	}{
		{"no data directory", func(_ *testing.T, p *wiring) { p.data = filepath.Join(p.data, "missing") }, "data directory: "},
		// Without its lock, a service could run beside another on the
		// same database.
		{"lock", full(lockFile), "lock: "},
		{"no database", func(_ *testing.T, p *wiring) {
			p.open = func(context.Context, string) (*store.Store, error) { return nil, broken }
		}, broken.Error()},
		{"media", taken("media"), "media: "},
		{"m365", taken("m365"), "microsoft 365: "},
		{"auth", taken("auth"), "sign-in sources: "},
		{"mail", taken("mail"), "email: "},
		{"audit", taken("audit"), "audit: "},
		{"backup", taken("backup"), "backup: "},
		{"system", taken(system.Folder), system.Folder + ": "},
		{"no socket folder", func(_ *testing.T, p *wiring) { p.socket = filepath.Join(p.data, "missing", "visitor.sock") }, "socket: "},
		{"socket", full("visitor.sock"), "socket: "},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			p := wired(t.TempDir())
			test.prepare(t, &p)
			logs := &safeBuilder{}
			err := run(t.Context(), slog.New(slog.NewJSONHandler(logs, nil)), env(nil), "test", p)
			if err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(logs.String(), `"msg":"serving"`) {
				t.Errorf("run: error %v; want an error that contains %q, and no \"serving\" in the log:\n%s", err, test.want, logs)
			}
		})
	}
}

// Unreadable stored settings leave their part off without preventing the
// start, each logged and alerted. The jobs raise the email, syslog and
// SharePoint alerts; the start raises the backup alert before serving, so a
// slow job cannot hide it.
func TestRunReportsSettingsItCannotRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := wired(dir)
	open, faults := storetest.Faulty(t, store.OpenWith)
	p.open = open
	stored(t, dir, map[string]string{"m365/settings.json": "{", "auth/settings.json": "{", "mail/settings.json": "{", "audit/settings.json": "{", "backup/settings.json": "{"})
	// Hold the first database job until the first request is answered.
	held := make(chan struct{})
	release := sync.OnceFunc(func() { close(held) })
	t.Cleanup(release)
	faults.After("AND must_change = 1", func() { <-held })

	running := serve(t, p, nil)
	if alerts := running.status().Alerts; !slices.Contains(alerts, web.BackupFailed) {
		t.Errorf("GET /healthz before the scheduler ran its jobs: the alerts %v, want %s among them", alerts, web.BackupFailed)
	}
	release()
	running.raised(web.BackupFailed, web.MailFailed, web.SyslogFailed, web.SharePointFailed)
	logs := running.stop()
	for _, want := range []string{
		`"level":"ERROR","msg":"the stored Microsoft 365 registration could not be loaded","error":"microsoft 365: m365/settings.json: `,
		`"level":"ERROR","msg":"the stored sign-in source settings could not be loaded, and both sources are off","error":"sign-in sources: auth/settings.json: `,
		`"level":"ERROR","msg":"the stored email settings could not be loaded, and email is off","error":"email: mail/settings.json: `,
		`"level":"ERROR","msg":"the stored auditing settings could not be loaded: the log is not forwarded and no visit is written to SharePoint","error":"audit: audit/settings.json: `,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log does not contain %s:\n%s", want, logs)
		}
	}
}

// The database keys of email's position in the record and of since when
// the syslog collector has been unreachable.
const mailState, syslogState = "notify_mail", "audit_syslog"

// A destination failing at shutdown is reported again by the next start,
// unless a restore or reset replaced the database that stored the failure.
func TestRunResumesOutagesUnlessReplaced(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := wired(dir)
	ctx := t.Context()
	path := filepath.Join(dir, "visitor.db")
	stored(t, dir, map[string]string{
		"mail/settings.json":  `{"way":"smtp","from":"visitors@example.com","host":"mail.example.com","port":25,"security":"starttls"}`,
		"audit/settings.json": `{"syslog":{"way":"tcp","host":"192.0.2.1","port":514,"ca":""}}`,
	})
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	hourAgo := time.Now().Add(-time.Hour)
	err = errors.Join(db.Follower(mailState).Fail(ctx, true, hourAgo), db.Follower(syslogState).Fail(ctx, true, hourAgo), db.Close())
	if err != nil {
		t.Fatal(err)
	}

	running := serve(t, p, nil)
	running.raised(web.MailFailed, web.SyslogFailed)
	running.stop()

	// The reset carries the settings and the stored outages with them.
	if db, err = store.Open(ctx, path); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(db.StageReset(ctx, auth.DefaultUser, "hash", "admin@example.com", "", time.Now()), db.Close()); err != nil {
		t.Fatal(err)
	}
	if logs := served(t, p, nil); !strings.Contains(logs, `"msg":"the database was replaced"`) {
		t.Fatalf("the start after a staged reset did not log the replacement:\n%s", logs)
	}
	if db, err = store.Open(ctx, path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, key := range []string{mailState, syslogState} {
		if since, err := db.Follower(key).Resume(ctx); err != nil || !since.IsZero() {
			t.Errorf("the stored state %s after the start that applied a reset: failing since %v, error %v; want no failure", key, since, err)
		}
	}
}

// A record whose chain lacks the NDA texts gets a publish event for each at
// one start, and then passes verification.
func TestRunChainsNDATextsOfAnOlderRecord(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := wired(dir)
	path := filepath.Join(dir, "visitor.db")
	db, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	const digest = "efd8757b0a3945e80081c87d0f8fae15a98d725fb85e2998770da41229719425"
	_, err = raw.ExecContext(t.Context(), "INSERT INTO nda_version (body, body_sha256, published_at, published_by) VALUES ('Keep it confidential.', ?, '2026-12-01T00:00:00Z', 'admin@example.com')", digest)
	if err = errors.Join(err, raw.Close()); err != nil {
		t.Fatal(err)
	}

	running := serve(t, p, nil)
	status := running.status()
	logs := running.stop()
	if !strings.Contains(logs, `"msg":"the published NDA texts were added to the chain","texts":1`) || status.NDA != digest || slices.Contains(status.Alerts, web.ChainBroken) {
		t.Errorf("the start with an NDA text that the chain does not cover: NDA %q, the alerts %v; want the text's digest, no alert %s, and the log line that one text was added:\n%s", status.NDA, status.Alerts, web.ChainBroken, logs)
	}
	if logs := served(t, p, nil); strings.Contains(logs, "the published NDA texts were added to the chain") {
		t.Errorf("the second start added the NDA texts to the chain again:\n%s", logs)
	}
}

// A staged replacement that cannot be applied is discarded. A reset over an
// unreadable database is applied, and the log says the new record cannot
// name the old head.
func TestRunReportsFailedReplacements(t *testing.T) {
	t.Parallel()
	t.Run("unused", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		stored(t, dir, map[string]string{"pending.json": `{"kind":"merge","by":"admin@example.com"}`, "pending.db": ""})
		logs := served(t, wired(dir), nil)
		want := `"level":"ERROR","msg":"a staged restore or reset was not applied","error":"pending.json: \"merge\" is neither a restore nor a reset"`
		if !strings.Contains(logs, want) || strings.Contains(logs, "the database was replaced") {
			t.Errorf("the log of a start with a staged note of an unknown kind lacks %s, or reports a replacement:\n%s", want, logs)
		}
		for _, name := range []string{"pending.json", "pending.db"} {
			if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
				t.Errorf("%s after the start: os.Stat returned %v, want it removed", name, err)
			}
		}
	})
	t.Run("unread", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		path := filepath.Join(dir, "visitor.db")
		db, err := store.Open(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(db.StageReset(t.Context(), auth.DefaultUser, "hash", "admin@example.com", "", time.Now()), db.Close()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(strings.Repeat("not a database ", 300)), 0o600); err != nil {
			t.Fatal(err)
		}
		logs := served(t, wired(dir), nil)
		for _, want := range []string{
			`"level":"WARN","msg":"the database was replaced","by":"reset","admin":"admin@example.com","replaced_event":0,"replaced_head":""`,
			`"level":"ERROR","msg":"the replaced database could not be read: the new record does not name its chain head, or the kiosks must enroll again","error":`,
		} {
			if !strings.Contains(logs, want) {
				t.Errorf("the log of a start that reset a database that cannot be read does not contain %s:\n%s", want, logs)
			}
		}
	})
}

func TestFollowStartsAgainAfterAPanic(t *testing.T) {
	t.Parallel()
	logs := &safeBuilder{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		follow(ctx, slog.New(slog.NewJSONHandler(logs, nil)), func(ctx context.Context) {
			calls++
			if calls == 1 {
				panic("a delivery went wrong")
			}
			cancel()
			<-ctx.Done()
		})
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("follow did not return within 10 seconds of its context's end")
	}
	if calls != 2 || strings.Count(logs.String(), `"msg":"sending notifications failed","error":"panic: a delivery went wrong`) != 1 {
		t.Errorf("follow with a delivery that panics once: %d deliveries, log %s; want 2 deliveries and the panic logged once", calls, logs)
	}
}

func TestFirstUserIsCreatedOnceAndThenLeftAlone(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(dir, "visitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	logs := &safeBuilder{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	passwords := auth.Passwords{Rounds: 1000}
	start := func() store.User {
		t.Helper()
		if err := firstUser(ctx, logger, root, db, passwords); err != nil {
			t.Fatal(err)
		}
		user, err := db.UserBySubject(ctx, store.SourceLocal, auth.DefaultUser)
		if err != nil {
			t.Fatal(err)
		}
		return user
	}

	// Nobody knows its password, and the alert says that none is set.
	first := start()
	if given, err := db.GivenPasswords(ctx); err != nil || !given || !first.Administrator() || first.Disabled ||
		passwords.Check(first.Password, "") || passwords.Check(first.Password, "password") || strings.Contains(logs.String(), first.Password) {
		t.Fatalf("the first account after the first startup: %+v, a password given %v, error %v, log %s; want an enabled Administrator whose password is reported as not set, is not a known one and is not in the log", first, given, err, logs)
	}
	own, _ := passwords.Hash("a password of its own")
	if err := db.SetUserPassword(ctx, first.ID, own, false, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetUserTOTP(ctx, first.ID, []byte("a key"), 1, ""); err != nil {
		t.Fatal(err)
	}
	if again := start(); again.Password != own || again.MustChange {
		t.Fatalf("a second startup changed the account: %+v; want the password it set and no required password change", again)
	}
	if strings.Count(logs.String(), "the first account was created") != 1 {
		t.Errorf("the log does not contain \"the first account was created\" exactly once: %s", logs)
	}

	// An operator who still knows the old recovery learns the new one, and
	// the account stays as it is.
	if err := os.WriteFile(filepath.Join(dir, resetFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if again := start(); again.Password != own || again.MustChange || again.TOTPKey == nil {
		t.Errorf("the account after a startup with the recovery file: %+v, want it unchanged", again)
	}
	if _, err := os.Stat(filepath.Join(dir, resetFile)); !os.IsNotExist(err) || strings.Count(logs.String(), "visitor system setup") != 2 {
		t.Errorf("the recovery file after a startup: os.Stat returned %v, log %s; want it deleted, with a line that names the command", err, logs)
	}
	// An account that still has the first password of an earlier release
	// keeps it, with the change that is due.
	known, _ := passwords.Hash("password")
	if err := db.SetUserPassword(ctx, first.ID, known, true, ""); err != nil {
		t.Fatal(err)
	}
	if again := start(); again.Password != known || !again.MustChange {
		t.Errorf("an account with the first password of an earlier release after a startup: %+v, want it unchanged", again)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := firstUser(ctx, logger, root, db, passwords); err == nil {
		t.Error("firstUser returned no error for a database that is closed")
	}
}

// scheduled holds the scheduler's jobs, wired as run wires them, for a test
// to run one at a time at a time of its choosing.
type scheduled struct {
	t       *testing.T
	answers string // the folder of the update run's result
	db      *store.Store
	live    *settings.Live
	alerts  *web.Alerts
	audit   *audit.Service
	backups *backup.Service
	desk    *system.Desk
	logs    *safeBuilder
	jobs    []sched.Job
	// snapshot and directory are the errors the next backup and directory
	// read end with; reads counts the reads, and found is what they report.
	snapshot, directory error
	reads               int
	found               admin.Directory
	// held, if set, is called by each backup before its snapshot.
	held func()
	// free and unmeasured are what the next measurement of the disk returns.
	free       uint64
	unmeasured error
}

func newScheduled(t *testing.T) *scheduled {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	s := &scheduled{t: t, answers: filepath.Join(dir, "update"), alerts: &web.Alerts{}, logs: &safeBuilder{}}
	if err := os.Mkdir(s.answers, 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	s.db = storetest.Open(t, filepath.Join(dir, "visitor.db"), store.Open)
	library, err := media.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if s.live, err = settings.Load(ctx, s.db, "test", library); err != nil {
		t.Fatal(err)
	}
	s.backups, err = backup.New(backup.Options{Root: root, Snapshot: func(ctx context.Context, path string) error {
		if s.held != nil {
			s.held()
		}
		if s.snapshot != nil {
			return s.snapshot
		}
		return s.db.Snapshot(ctx, path)
	}})
	if err != nil {
		t.Fatal(err)
	}
	if s.desk, err = system.Open(root, s.answers, ""); err != nil {
		t.Fatal(err)
	}
	registration, err := m365.Open(m365.Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	read := func(context.Context) (admin.Directory, error) {
		s.reads++
		return s.found, s.directory
	}
	logger := slog.New(slog.NewJSONHandler(s.logs, nil))
	s.audit, err = audit.Open(audit.Options{Root: root, Log: logfile.Log(filepath.Join(dir, "visitor.log")), Host: func() string { return "visitor.example.com" },
		Store: s.db, M365: registration, Alert: func(bool) {}, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	// No test here runs the notify service's job, so it is nil.
	s.jobs = jobs(logger, s.live, s.db, s.backups, s.alerts, s.desk, registration, read, nil, s.audit, func() (uint64, error) { return s.free, s.unmeasured })
	return s
}

// run runs the named job once, as the scheduler would at now.
func (s *scheduled) run(name string, now time.Time) error {
	s.t.Helper()
	for _, job := range s.jobs {
		if job.Name == name {
			return job.Run(s.t.Context(), now)
		}
	}
	s.t.Fatalf("the scheduler has no job named %q", name)
	return nil
}

func (s *scheduled) raised(code string) bool {
	return slices.Contains(s.alerts.List(), code)
}

// The record is verified once after each start. A verification that could not
// be finished is an error, and the next run begins it again.
func TestJobsVerifyTheRecordOnce(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	verify := s.jobs[0]
	ended, end := context.WithCancel(t.Context())
	end()
	if err := verify.Run(ended, time.Now()); !errors.Is(err, context.Canceled) || s.logs.String() != "" {
		t.Errorf("a verification that was cut short: error %v, log %s; want the reason and nothing in the log", err, s.logs)
	}
	for range 2 {
		if err := verify.Run(t.Context(), time.Now()); err != nil {
			t.Errorf("a verification that ran to its end: error %v", err)
		}
	}
	if got := strings.Count(s.logs.String(), `"msg":"the visit log was verified"`); got != 1 {
		t.Errorf("the log of two runs after it records %d verifications, want 1: %s", got, s.logs)
	}
}

// The close, expire and purge jobs log what they did and nothing when idle.
// Without a retention period, nothing is purged.
func TestJobsCloseExpireAndPurgeWhatIsDue(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	ctx := t.Context()
	const closing, expiring, purging = "close the visits still open at midnight", "remove the expected guests whose date has passed", "purge the details past the retention period"
	// Noon in New York. Two days earlier a guest checked in and never
	// checked out, and an expected guest did not come.
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	then := now.Add(-48 * time.Hour)
	if err := s.live.SaveSite(ctx, "NYC", "", "America/New_York", ""); err != nil {
		t.Fatal(err)
	}
	nda, err := s.db.PublishNDA(ctx, "Keep it confidential.", "admin@example.com", then)
	if err != nil {
		t.Fatal(err)
	}
	kiosk, _, err := s.db.CreateKiosk(ctx, "NYC", "Lobby", then)
	if err != nil {
		t.Fatal(err)
	}
	guest := visit.Detail{VisitID: "3f2b8c1e-5d4a-4f6b-9a7c-000000000001", Name: "Jane Doe", Host: "Sam Host", Purpose: "Meeting"}
	if _, err := s.db.CheckIn(ctx, kiosk, guest, nda.SHA256, "", true, then); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Expect(ctx, store.Expected{Site: "NYC", Day: "2026-12-08", Name: "Ada Lovelace", Host: "Sam Host", Purpose: "A demonstration", EnteredBy: "Sam Host"}, then); err != nil {
		t.Fatal(err)
	}
	stored := func() store.Visit {
		t.Helper()
		visits, err := s.db.Visits(ctx, store.Filter{})
		if err != nil || len(visits) != 1 {
			t.Fatalf("the stored visits: %+v, error %v, want one visit", visits, err)
		}
		return visits[0]
	}

	// Each job runs twice; the second run finds nothing to do.
	for _, job := range []string{closing, expiring, purging, closing, expiring, purging} {
		if err := s.run(job, now); err != nil {
			t.Fatalf("the job %q: %v", job, err)
		}
	}
	logs := s.logs.String()
	for _, line := range []string{`"msg":"visits closed at midnight","site":"NYC","visits":1`, `"msg":"expected guests removed after their date","site":"NYC","guests":1`} {
		if strings.Count(logs, line) != 1 || strings.Count(logs, line[:strings.Index(line, ",")]) != 1 {
			t.Errorf("the log after two runs of each job does not contain %s exactly once, as its only line with that message: %s", line, logs)
		}
	}
	if guests, err := s.db.ExpectedGuests(ctx, nil); err != nil || len(guests) != 0 {
		t.Errorf("the expected guests after the job that removes them: %+v, error %v, want none", guests, err)
	}
	if v := stored(); v.State != store.StateClosedBySystem || v.Purged || v.Detail.Name != "Jane Doe" || strings.Contains(logs, "visitor details purged") {
		t.Errorf("the visit after the jobs ran without a retention period: %+v; want it closed by the system, with its details, and no purge in the log: %s", v, logs)
	}

	// With a retention period of one day, the visit of two days ago is due.
	if err := s.live.SaveGeneral(ctx, settings.General{Retention: "1"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.run(purging, now); err != nil {
			t.Fatalf("the job %q: %v", purging, err)
		}
	}
	if v := stored(); !v.Purged || v.Detail.Name != "" {
		t.Errorf("the visit after the purge job ran with a retention period of one day: %+v, want it purged, without its details", v)
	}
	if logs := s.logs.String(); strings.Count(logs, `"msg":"visitor details purged","visits":1`) != 1 || strings.Count(logs, `"msg":"visitor details purged"`) != 1 {
		t.Errorf("the log after two runs of the purge job does not contain \"visitor details purged\" with one visit exactly once, as its only line with that message: %s", logs)
	}
}

// Every site's visits are closed at its own midnight, also on the days on
// which its clock changes, by the first run from then on and with the time of
// that run as their end. By another site's midnight, guests would be closed
// while they are inside, or stay on the list for hours after their day.
func TestJobsCloseEachSiteAtItsOwnMidnight(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	ctx := t.Context()
	at := func(text string) time.Time {
		t.Helper()
		parsed, err := time.Parse(time.RFC3339, text)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	before := at("2026-03-01T12:00:00Z")
	nda, err := s.db.PublishNDA(ctx, "Keep it confidential.", "admin@example.com", before)
	if err != nil {
		t.Fatal(err)
	}
	kiosks := map[string]store.Kiosk{}
	for _, site := range [][2]string{{"NYC", "America/New_York"}, {"LAX", "America/Los_Angeles"}, {"TYO", "Asia/Tokyo"}} {
		if err := s.live.SaveSite(ctx, site[0], "", site[1], ""); err != nil {
			t.Fatal(err)
		}
		kiosk, _, err := s.db.CreateKiosk(ctx, site[0], "Lobby", before)
		if err != nil {
			t.Fatal(err)
		}
		kiosks[site[0]] = kiosk
	}
	guests := 0
	for _, step := range []struct {
		arrives string // the site where a guest checks in at this time
		now     string
		inside  string // the sites with a guest after the run, the newest first
	}{
		// New York's clock is set forward: its 8 March has 23 hours.
		{"NYC", "2026-03-08T14:00:00Z", "NYC"},
		{"", "2026-03-09T03:59:59Z", "NYC"},
		{"", "2026-03-09T04:00:00Z", ""},
		// It is set back: its 1 November has 25 hours, and this guest comes
		// in the first of them.
		{"NYC", "2026-11-01T04:30:00Z", "NYC"},
		{"LAX", "2026-11-01T18:00:00Z", "LAX NYC"},
		{"TYO", "2026-11-02T04:59:59Z", "TYO LAX NYC"},
		{"", "2026-11-02T05:00:20Z", "TYO LAX"},
		{"", "2026-11-02T07:59:59Z", "TYO LAX"},
		{"", "2026-11-02T08:00:00Z", "TYO"},
		{"", "2026-11-02T14:59:59Z", "TYO"},
		{"", "2026-11-02T15:00:00Z", ""},
	} {
		now := at(step.now)
		if step.arrives != "" {
			guests++
			guest := visit.Detail{VisitID: storetest.VisitID(guests), Name: "Jane Doe", Host: "Sam Host", Purpose: "Meeting"}
			if _, err := s.db.CheckIn(ctx, kiosks[step.arrives], guest, nda.SHA256, "", true, now); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.run("close the visits still open at midnight", now); err != nil {
			t.Fatalf("the close at %s: %v", step.now, err)
		}
		open, err := s.db.Visits(ctx, store.Filter{Open: true})
		if err != nil {
			t.Fatal(err)
		}
		var inside []string
		for _, v := range open {
			inside = append(inside, v.Site)
		}
		if got := strings.Join(inside, " "); got != step.inside {
			t.Errorf("after the run at %s the guests on site are at %q, want %q", step.now, got, step.inside)
		}
	}
	visits, err := s.db.Visits(ctx, store.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	var ends []string
	for _, v := range visits {
		ends = append(ends, v.Site+", "+v.State.Words()+", "+v.Ended.UTC().Format(time.RFC3339))
	}
	want := []string{"TYO, Closed by system, 2026-11-02T15:00:00Z", "LAX, Closed by system, 2026-11-02T08:00:00Z",
		"NYC, Closed by system, 2026-11-02T05:00:20Z", "NYC, Closed by system, 2026-03-09T04:00:00Z"}
	if !slices.Equal(ends, want) {
		t.Errorf("the ends of the visits, the newest first: %q, want %q", ends, want)
	}
}

// An expected guest's entry stays until its day is over at its own site. The
// job runs every minute: one day too far, or by the day of another site, it
// would delete the entries of guests who are still to come. They would not
// find their names on the tablet, and a person picked among namesakes would
// not be told of their arrival.
func TestJobKeepsExpectedGuestsUntilTheirSitesDayIsOver(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	ctx := t.Context()
	for _, site := range [][2]string{{"LAX", "America/Los_Angeles"}, {"NYC", "America/New_York"}, {"TYO", "Asia/Tokyo"}} {
		if err := s.live.SaveSite(ctx, site[0], "", site[1], ""); err != nil {
			t.Fatal(err)
		}
		for _, day := range []string{"2026-12-10", "2026-12-11"} {
			guest := store.Expected{Site: site[0], Day: day, Name: "Ada Lovelace", Host: "Sam Host", Purpose: "A demonstration", EnteredBy: "Sam Host"}
			if _, err := s.db.Expect(ctx, guest, time.Date(2026, 12, 9, 17, 0, 0, 0, time.UTC)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, step := range []struct {
		now  string
		left string // the entries after the run: each one's site and day
	}{
		{"2026-12-10T14:59:59Z", "LAX 10, NYC 10, TYO 10, LAX 11, NYC 11, TYO 11"},
		{"2026-12-10T15:00:00Z", "LAX 10, NYC 10, LAX 11, NYC 11, TYO 11"},
		{"2026-12-11T04:59:59Z", "LAX 10, NYC 10, LAX 11, NYC 11, TYO 11"},
		{"2026-12-11T05:00:00Z", "LAX 10, LAX 11, NYC 11, TYO 11"},
		{"2026-12-11T07:59:59Z", "LAX 10, LAX 11, NYC 11, TYO 11"},
		{"2026-12-11T08:00:00Z", "LAX 11, NYC 11, TYO 11"},
	} {
		now, err := time.Parse(time.RFC3339, step.now)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.run("remove the expected guests whose date has passed", now); err != nil {
			t.Fatalf("the job at %s: %v", step.now, err)
		}
		guests, err := s.db.ExpectedGuests(ctx, nil)
		var left []string
		for _, e := range guests {
			left = append(left, e.Site+" "+strings.TrimPrefix(e.Day, "2026-12-"))
		}
		if got := strings.Join(left, ", "); err != nil || got != step.left {
			t.Errorf("the expected guests after the run at %s, by site and day: %q, error %v, want %q", step.now, got, err, step.left)
		}
	}
}

// Each alert follows what its job finds at every run, raised and cleared. A
// job that could not do its work returns the error.
func TestJobsRaiseAndClearAlerts(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

	// No Microsoft 365 certificate is stored, so a stale alert is cleared.
	const expiring = "check whether the Microsoft 365 certificate is about to expire"
	s.alerts.Set(web.M365CertificateExpiring, true)
	if err := s.run(expiring, now); err != nil || s.raised(web.M365CertificateExpiring) {
		t.Errorf("the job %q with nothing to report: error %v, the alert %s raised: %v; want no error and the alert cleared", expiring, err, web.M365CertificateExpiring, s.raised(web.M365CertificateExpiring))
	}

	// A syslog client certificate with 20 days left matters only where it is
	// presented, which is over TLS.
	const presented = "check whether the syslog client certificate is about to expire"
	client, err := certs.SelfSigned([]string{"visitor.example.com"}, time.Now().AddDate(-2, 0, 20))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.audit.SetClient(client); err != nil {
		t.Fatal(err)
	}
	for _, way := range []string{audit.TLS, audit.TCP} {
		if err := s.audit.Save(t.Context(), audit.Settings{Syslog: audit.Syslog{Way: way, Host: "logs.example.com"}}); err != nil {
			t.Fatal(err)
		}
		if err := s.run(presented, now); err != nil || s.raised(web.SyslogCertificateExpiring) != (way == audit.TLS) {
			t.Errorf("the job %q with the protocol %s: error %v, the alerts %v; want no error, and %s raised only with %s", presented, way, err, s.alerts.List(), web.SyslogCertificateExpiring, audit.TLS)
		}
	}

	// A run that failed leaves its alert's code on a line of its own.
	const outcome = "read the outcome of the last update run"
	notes := filepath.Join(s.answers, system.UpdateFile)
	for _, test := range []struct {
		text   string
		failed bool
	}{
		{web.UpdateFailed + "\n", true},
		{"", false},
	} {
		if err := os.WriteFile(notes, []byte(test.text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := s.run(outcome, now); err != nil || s.raised(web.UpdateFailed) != test.failed {
			t.Errorf("the job %q with the update run's notes %q: error %v, the alerts %v; want no error, and %s raised: %v",
				outcome, test.text, err, s.alerts.List(), web.UpdateFailed, test.failed)
		}
	}
	// Unreadable notes (here a folder) count as a failed update.
	if err := errors.Join(os.Remove(notes), os.Mkdir(notes, 0o755)); err != nil {
		t.Fatal(err)
	}
	if err := s.run(outcome, now); err == nil || !s.raised(web.UpdateFailed) {
		t.Errorf("the job %q with notes that cannot be read: error %v, the alerts %v; want an error and the alert %s", outcome, err, s.alerts.List(), web.UpdateFailed)
	}

	// The root job reports a certificate near expiry, a failed check of what
	// the web server serves, and ACME orders failing for a day or whose
	// certificate was not installed.
	const report = "read the system service's report on the web server"
	status := filepath.Join(s.answers, system.StatusFile)
	for _, test := range []struct {
		text                    string
		expiring, failing, acme bool
	}{
		{`{"web": {"expiring": true}}`, true, false, false},
		{`{"web": {"verified": {"checks": 3, "problem": "Port 80 accepts connections, but it is off."}}}`, false, true, false},
		{`{"web": {"verified": {"checks": 12}}}`, false, false, false},
		{`{"acme": {"failing": "2026-12-09T17:00:00Z"}}`, false, false, true},
		{`{"acme": {"failing": "2026-12-09T17:00:01Z"}}`, false, false, false},
		{`{"acme": {"uninstalled": "The certificate does not match the key."}}`, false, false, true},
		{"", false, false, false},
	} {
		if err := os.WriteFile(status, []byte(test.text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := s.run(report, now); err != nil || s.raised(web.CertificateExpiring) != test.expiring || s.raised(web.TLSFailed) != test.failing || s.raised(web.ACMEFailed) != test.acme {
			t.Errorf("the job %q with the status %s: error %v, the alerts %v; want %s raised: %v, %s raised: %v, and %s raised: %v",
				report, test.text, err, s.alerts.List(), web.CertificateExpiring, test.expiring, web.TLSFailed, test.failing, web.ACMEFailed, test.acme)
		}
	}
	// The same job deletes a signing request whose certificate is in force.
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, now)
	if err != nil {
		t.Fatal(err)
	}
	issued, _, _ := bundle.PEM()
	if err := errors.Join(s.desk.SetPending(bundle.Key, []byte("a signing request")), os.WriteFile(filepath.Join(s.answers, system.ServedFile), issued, 0o644)); err != nil {
		t.Fatal(err)
	}
	if err := s.run(report, now); err != nil {
		t.Errorf("the job %q with a signing request whose certificate is served: %v", report, err)
	}
	if _, _, waits := s.desk.Pending(); waits {
		t.Errorf("the job %q left the key of a signing request although its certificate is in force", report)
	}

	// A failed backup is tried again after an hour.
	const backing = "back up the database when it is due"
	if err := s.run(backing, now); err != nil || s.raised(web.BackupFailed) {
		t.Errorf("the job %q without a backup schedule: error %v, the alerts %v; want no error and no alert %s", backing, err, s.alerts.List(), web.BackupFailed)
	}
	if err := s.backups.Save(t.Context(), backup.Settings{Schedule: backup.Daily, Time: "01:00", Destination: backup.Local, SSHPort: 22}, "", false); err != nil {
		t.Fatal(err)
	}
	s.snapshot = errors.New("the disk is full")
	if err := s.run(backing, now); err == nil || !s.raised(web.BackupFailed) {
		t.Errorf("the job %q with a backup that fails: error %v, the alerts %v; want an error and the alert %s", backing, err, s.alerts.List(), web.BackupFailed)
	}
	s.snapshot = nil
	if err := s.run(backing, now.Add(time.Hour)); err != nil || s.raised(web.BackupFailed) || !s.backups.Last().OK {
		t.Errorf("the job %q an hour later, with a backup that works: error %v, the alerts %v, the last backup %+v; want no error, no alert %s and a backup that succeeded", backing, err, s.alerts.List(), s.backups.Last(), web.BackupFailed)
	}
	// A backup due while another runs counts as that one, without error.
	started, release := make(chan struct{}), make(chan struct{})
	s.held = func() {
		close(started)
		<-release
	}
	manual := make(chan error, 1)
	go func() { manual <- s.backups.Run(t.Context(), now.Add(2*time.Hour)) }()
	<-started
	if err := s.run(backing, now.Add(26*time.Hour)); err != nil || s.raised(web.BackupFailed) {
		t.Errorf("the job %q while a backup runs: error %v, the alerts %v; want no error and no alert %s", backing, err, s.alerts.List(), web.BackupFailed)
	}
	close(release)
	if err := <-manual; err != nil {
		t.Errorf("the backup that ran while the job ran: %v", err)
	}
	s.held = nil

	const password = "check whether an Administrator still has a temporary password"
	if err := s.run(password, now); err != nil || s.raised(web.DefaultPassword) {
		t.Errorf("the job %q with no account: error %v, the alerts %v; want no error and no alert %s", password, err, s.alerts.List(), web.DefaultPassword)
	}
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.run(password, now); err == nil {
		t.Errorf("the job %q returned no error for a database that is closed", password)
	}
}

// The directories are read again a day later, or an hour after a failure.
func TestJobsLogChainHeadAndReadDirectoriesOnceADay(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	const head, reading = "log the chain head", "sync the directories"
	for _, step := range []struct {
		after time.Duration
		lines int
	}{{0, 1}, {24*time.Hour - time.Second, 1}, {24 * time.Hour, 2}, {48*time.Hour - time.Second, 2}, {48 * time.Hour, 3}} {
		err := s.run(head, now.Add(step.after))
		if lines := strings.Count(s.logs.String(), `"msg":"chain head"`); err != nil || lines != step.lines {
			t.Errorf("the job %q run %v after its first run: error %v, %d chain head lines in the log so far, want no error and %d lines", head, step.after, err, lines, step.lines)
		}
	}

	unreachable := errors.New("the directory did not answer")
	for _, step := range []struct {
		after time.Duration
		fails error
		reads int
	}{
		{0, nil, 1},
		{24*time.Hour - time.Second, nil, 1},
		{24 * time.Hour, unreachable, 2},
		{25*time.Hour - time.Second, nil, 2},
		{25 * time.Hour, nil, 3},
		{26 * time.Hour, nil, 3},
		{49 * time.Hour, nil, 4},
	} {
		s.directory = step.fails
		if err := s.run(reading, now.Add(step.after)); err != step.fails || s.reads != step.reads {
			t.Errorf("the job %q run %v after its first run: error %v, %d reads of the directories so far; want the error %v and %d reads", reading, step.after, err, s.reads, step.fails, step.reads)
		}
	}
	// Only a sync that linked or unlinked accounts (which lose sessions)
	// logs.
	if strings.Contains(s.logs.String(), `"msg":"directory sync"`) {
		t.Errorf("the log after syncs that linked and unlinked nobody contains a directory sync line: %s", s.logs)
	}
	for at, found := range []admin.Directory{{Joined: 2}, {Unlinked: 3}} {
		s.found = found
		want := fmt.Sprintf(`"msg":"directory sync","joined_users":%d,"unlinked_users":%d`, found.Joined, found.Unlinked)
		if err := s.run(reading, now.Add(time.Duration(73+24*at)*time.Hour)); err != nil || !strings.Contains(s.logs.String(), want) {
			t.Errorf("the sync that reports %+v: error %v, want the log to contain %s: %s", found, err, want, s.logs)
		}
	}

	// An unreadable chain head is an error, retried at the next run.
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.run(head, now.Add(72*time.Hour)); err == nil || strings.Count(s.logs.String(), `"msg":"chain head"`) != 3 {
			t.Errorf("the job %q with a database that is closed: error %v, %d chain head lines in the log; want an error and still 3 lines", head, err, strings.Count(s.logs.String(), `"msg":"chain head"`))
		}
	}
}

// A daily sync due during an Administrator's sync counts as that sync: no
// error, and the next read is a day later, not an hour.
func TestJobsCountASyncInProgressAsTheDailySync(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	const reading = "sync the directories"
	for _, step := range []struct {
		after time.Duration
		finds error
		reads int
	}{
		{0, admin.ErrSyncInProgress, 1},
		{time.Hour, nil, 1},
		{24*time.Hour - time.Second, nil, 1},
		{24 * time.Hour, nil, 2},
	} {
		s.directory = step.finds
		if err := s.run(reading, now.Add(step.after)); err != nil || s.reads != step.reads {
			t.Errorf("the job %q run %v after a sync that found another in progress: error %v, %d reads of the directories so far; want no error and %d reads", reading, step.after, err, s.reads, step.reads)
		}
	}
}
