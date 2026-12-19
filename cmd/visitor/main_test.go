package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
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

// wired returns the wiring of a service that a test starts with all of its
// files in dir: a password hash that is quick to compute, and a forwarder
// that nothing runs, so the log is forwarded nowhere.
func wired(dir string) wiring {
	return wiring{socket: filepath.Join(dir, "visitor.sock"), data: dir, answers: dir, passwords: auth.Passwords{Rounds: 1000}, forward: audit.NewForwarder("test", nil)}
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

// A command line with a word too many is refused: "visitor system" followed
// by anything but the root job's own "watch" must not run the root job, and
// "visitor version" followed by a word is not a question about the build.
func TestCommandLineWithAWordTooManyIsRefused(t *testing.T) {
	t.Parallel()
	for line, want := range map[string]bool{
		"": false, "version": false, "system": false, "system watch": false, "serve": false, "acme": false,
		"system now": true, "acme now": true, "version extra": true, "watch system": true, "system watch again": true,
	} {
		if got := surplus(strings.Fields(line)); got != want {
			t.Errorf("the words %q after the program's name: one too many is %v, want %v", line, got, want)
		}
	}
}

// The whole service, started as main starts it, on a socket in a temporary
// folder: it serves, reports the update's result, and shuts down cleanly.
func TestRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := wired(dir)
	p.answers = filepath.Join(dir, "update")
	// A socket left by a run that did not shut down cleanly is no obstacle.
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

	// A fresh install has one account, and reports that its password is the
	// default until the account sets its own.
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
	if code != 200 || status.Status != "degraded" || status.Version != "v1.2.3-abc1234" || status.NDA != 0 || len(status.Alerts) != 1 || status.Alerts[0] != web.DefaultPassword {
		t.Errorf("GET /healthz: status %d, body %+v; want 200, the status \"degraded\", the version v1.2.3-abc1234, NDA 0 and the default password alert as the only alert", code, status)
	}
	signIn, err := client.PostForm("http://visitor/admin/login", url.Values{"name": {auth.DefaultUser}, "password": {auth.DefaultPassword}})
	if err != nil {
		t.Fatal(err)
	}
	signIn.Body.Close()
	if signIn.StatusCode != http.StatusSeeOther || len(signIn.Cookies()) != 1 || signIn.Cookies()[0].Name != "__Host-admin" {
		t.Errorf("POST /admin/login as the default account: status %d, cookies %v; want 303 and the cookie __Host-admin alone", signIn.StatusCode, signIn.Cookies())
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
	// The stylesheets and the uploaded files have their own routes.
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
	for _, want := range []string{`"msg":"serving"`, `"msg":"chain head"`, `"msg":"shutting down"`, `the first account was created with the default password`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the log does not contain %s: %s", want, logs)
		}
	}
	// Work that found nothing to do is not logged: no NDA text to add to the
	// chain at startup, and nothing for the jobs to close, remove or purge.
	// Neither is a fallback that the start did not need: the tuning, the
	// sites' time zones and the stored logo were all used as they are.
	for _, unwanted := range []string{"the published NDA texts were added to the chain", "visits closed at midnight", "expected guests removed after their date", "visitor details purged",
		"the stored database tuning could not be loaded", "stored time zone could not be loaded", "a stored logo or background was not loaded"} {
		if strings.Contains(logs.String(), unwanted) {
			t.Errorf("the log of a fresh install contains %q: %s", unwanted, logs)
		}
	}
	// A clean shutdown leaves no write-ahead log behind to be replayed.
	if info, err := os.Stat(filepath.Join(dir, "visitor.db-wal")); err == nil && info.Size() != 0 {
		t.Errorf("visitor.db-wal is %d bytes after a clean shutdown, want 0", info.Size())
	}
}

// A second service started on the same data directory, as two overlapping
// restarts can start one, waits while the first runs: it neither takes the
// socket nor opens the database. It starts when the first ends, and one
// that is stopped while it waits ends cleanly without having started.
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
	// One that is stopped while it waits leaves the first undisturbed.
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

// The settings file only seeds the settings: a value in it that cannot be
// accepted is logged and does not prevent startup, and it never overwrites
// a setting saved by an Administrator.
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

	// No settings file at all: the service serves with nothing set.
	if logs := start(nil); strings.Contains(logs, "settings file") {
		t.Errorf("the log of a startup without a settings file mentions \"settings file\": %s", logs)
	}
	if sites, values := stored(); sites != 0 || len(values) != 0 {
		t.Errorf("a startup without a settings file stored %d sites and the settings %v, want none", sites, values)
	}

	// A file with one invalid value: the others are accepted, and the log
	// names the invalid one.
	wrong := map[string]string{}
	for key, value := range seed {
		wrong[key] = value
	}
	wrong["VISITOR_BASE_URL"] = "http://visitor.example.com"
	logs := start(wrong)
	if !strings.Contains(logs, "VISITOR_BASE_URL") || !strings.Contains(logs, "a value in the settings file was rejected") || !strings.Contains(logs, "settings imported from the settings file") {
		t.Errorf("the log of a startup with an invalid VISITOR_BASE_URL lacks \"VISITOR_BASE_URL\", \"a value in the settings file was rejected\" or \"settings imported from the settings file\": %s", logs)
	}
	if sites, values := stored(); sites != 2 || values["retention_days"] != "365" || values["address"] != "" {
		t.Errorf("imported from a settings file with an invalid VISITOR_BASE_URL: %d sites and the settings %v; want 2 sites, retention_days 365 and no address", sites, values)
	}

	// Saved settings stay: another file changes only the address, which was
	// not set.
	start(map[string]string{"VISITOR_BASE_URL": "https://visitor.example.com", "VISITOR_SITES": "LAX=America/Los_Angeles", "VISITOR_RETENTION_DAYS": "30"})
	if sites, values := stored(); sites != 2 || values["retention_days"] != "365" || values["address"] != "https://visitor.example.com" {
		t.Errorf("after a startup with a second settings file: %d sites and the settings %v; want 2 sites, retention_days 365 and the address https://visitor.example.com", sites, values)
	}

	// A retention period that an Administrator cleared does not come back at
	// the next startup, which every release causes: otherwise the purge
	// would run within the minute.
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

// A restore or a reset that an Administrator staged is put in place at the
// next startup, before anything is served, and the log names the
// Administrator and both chain heads.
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
	// The record being replaced holds one event: the NDA text's publication.
	old, err := db.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.StageReset(ctx, "admin@example.com", time.Now()); err != nil {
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

	for _, want := range []string{
		`"level":"WARN","msg":"the database was replaced","by":"reset","admin":"admin@example.com","replaced_event":1,"replaced_head":"` + old.Hash + `","event":1,"head":"`,
		// The service starts on the new record: one event, the reset.
		`"msg":"serving","version":"v1.2.3-abc1234"`, `"events":1`,
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the log does not contain %s:\n%s", want, logs)
		}
	}
	// The replaced database is kept next to the new one, and the backups
	// have their two folders, accessible only to the service.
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

// served starts the whole service with the given wiring, waits until it
// serves, shuts it down, and returns what it logged.
func served(t *testing.T, p wiring, values map[string]string) string {
	t.Helper()
	logs := &safeBuilder{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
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

// A start that stopped after it moved a staged database into place, and
// before its log line, left the replacement unreported. The next start
// reports it, with the Administrator and both chain heads, and the start
// after that does not report it again.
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
	if err := db.StageReset(ctx, "admin@example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	// The interrupted start: it replaced the database, and stopped before it
	// removed the note and before it logged anything.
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

// Three things an installation stored can be unusable at a start, and each
// is replaced by a fallback so that the lobby keeps working: the database
// tuning by the defaults, a site's time zone by UTC, and a second file of a
// media slot by nothing. Each changes what the service does, so each gets a
// log line that says what was replaced and why.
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

// A record that cannot be read to the end does not prevent startup: the
// service serves and reports that the record failed verification.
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

	logs := &safeBuilder{}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, slog.New(slog.NewJSONHandler(logs, nil)), env(seed), "v1.2.3-abc1234", p)
	}()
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
	// The alert is raised before the first request is served.
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", p.socket)
		},
	}}
	response, err := client.Get("http://visitor/healthz")
	if err != nil {
		t.Fatal(err)
	}
	var status web.Status
	err = json.NewDecoder(response.Body).Decode(&status)
	response.Body.Close()
	if err != nil || status.Status != "degraded" || !slices.Contains(status.Alerts, web.ChainBroken) {
		t.Errorf("GET /healthz with a record that failed verification: body %+v, error %v; want the status \"degraded\" and the alert %s among the alerts", status, err, web.ChainBroken)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run returned an error at shutdown: %v", err)
	}
	for _, want := range []string{`"msg":"the visit log failed verification at startup"`, "Failed to read the visit log to the end", `"msg":"serving"`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the log does not contain %s:\n%s", want, logs)
		}
	}
}

// The first account is created once, for a database with no user, and a
// file that root creates in the data directory resets it.
func TestFirstUserCreatesAndResetsDefaultAccount(t *testing.T) {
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

	first := start()
	if !first.Administrator() || !first.MustChange || !passwords.Check(first.Password, auth.DefaultPassword) {
		t.Fatalf("the default account after the first startup: %+v; want an Administrator with the default password who must change it", first)
	}
	// The account sets a password and a second factor; the reset below
	// removes both.
	own, _ := passwords.Hash("a password of its own")
	if err := db.SetUserPassword(ctx, first.ID, own, false, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetUserTOTP(ctx, first.ID, []byte("a key"), 1); err != nil {
		t.Fatal(err)
	}
	if again := start(); again.Password != own || again.MustChange {
		t.Fatalf("a second startup changed the account: %+v; want the password it set and no required password change", again)
	}
	if strings.Count(logs.String(), "the first account was created") != 1 {
		t.Errorf("the log does not contain \"the first account was created\" exactly once: %s", logs)
	}

	if err := os.WriteFile(filepath.Join(dir, resetFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	back := start()
	if back.ID != first.ID || !back.MustChange || back.Disabled || back.TOTPKey != nil || !passwords.Check(back.Password, auth.DefaultPassword) {
		t.Errorf("the account after a startup with the reset file: %+v; want the same ID, the default password, a required password change, not disabled and no TOTP key", back)
	}
	if _, err := os.Stat(filepath.Join(dir, resetFile)); !os.IsNotExist(err) {
		t.Errorf("the reset file was not deleted: os.Stat returned %v", err)
	}
	if !strings.Contains(logs.String(), "reset to its default password") {
		t.Errorf("the log does not contain \"reset to its default password\": %s", logs)
	}
	// The reset happens once, not at every later startup.
	if err := db.SetUserPassword(ctx, first.ID, own, false, ""); err != nil {
		t.Fatal(err)
	}
	if again := start(); again.Password != own {
		t.Error("the account was reset a second time, at a startup without the reset file")
	}
	// A database whose users cannot be read stops the startup.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := firstUser(ctx, logger, root, db, passwords); err == nil {
		t.Error("firstUser returned no error for a database that is closed")
	}
}

// scheduled holds the scheduler's jobs, wired as run wires them, over a
// database in a temporary folder. A test runs one job at a time, at a time
// of its choosing.
type scheduled struct {
	t       *testing.T
	answers string // the folder of the update run's result
	db      *store.Store
	live    *settings.Live
	alerts  *web.Alerts
	backups *backup.Service
	logs    *safeBuilder
	jobs    []sched.Job
	// snapshot and directory are the errors that the next backup and the
	// next read of the directories end with. reads counts those reads, and
	// found is what the next one reports.
	snapshot, directory error
	reads               int
	found               admin.Directory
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
		if s.snapshot != nil {
			return s.snapshot
		}
		return s.db.Snapshot(ctx, path)
	}})
	if err != nil {
		t.Fatal(err)
	}
	desk, err := system.Open(root, s.answers)
	if err != nil {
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
	// The jobs that belong to the notifications, to log forwarding and to
	// the SharePoint visitor log are those services' own methods, and no
	// test here runs them, so the jobs are made without the two services.
	s.jobs = jobs(slog.New(slog.NewJSONHandler(s.logs, nil)), s.live, s.db, s.backups, s.alerts, desk, registration, read, nil, nil)
	return s
}

// run runs the job with the given name once, as the scheduler would at now.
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

// The jobs that close visits at midnight, remove expected guests whose date
// has passed, and purge details past the retention period each log what they
// did, and nothing when there was nothing to do. Without a retention period,
// nothing is purged.
func TestJobsCloseExpireAndPurgeWhatIsDue(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	ctx := t.Context()
	const closing, expiring, purging = "close the visits still open at midnight", "remove the expected guests whose date has passed", "purge the details past the retention period"
	// Noon in New York. Two days earlier a guest checked in and never
	// checked out, and a guest who was expected that day did not come.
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
	if _, err := s.db.CheckIn(ctx, kiosk, guest, nda.ID, "", true, then); err != nil {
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

	// Each job runs twice. Its second run finds nothing to do and logs
	// nothing.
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
	// No retention period is set, so the purge job left the details alone.
	if v := stored(); v.State != store.StateClosedBySystem || v.Purged || v.Detail.Name != "Jane Doe" || strings.Contains(logs, "visitor details purged") {
		t.Errorf("the visit after the jobs ran without a retention period: %+v; want it closed by the system, with its details, and no purge in the log: %s", v, logs)
	}

	// With a retention period of one day, the visit of two days ago is due.
	if err := s.live.SaveGeneral(ctx, "", "", "1"); err != nil {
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

// Each alert follows what its job finds at every run: the job raises it,
// and clears it again when the reason is gone. A job that could not do its
// work returns the error, which the scheduler logs.
func TestJobsRaiseAndClearAlerts(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

	// No Microsoft 365 certificate is stored, so an alert that an earlier
	// state raised is cleared.
	const expiring = "check whether the Microsoft 365 certificate is about to expire"
	s.alerts.Set(web.M365CertificateExpiring, true)
	if err := s.run(expiring, now); err != nil || s.raised(web.M365CertificateExpiring) {
		t.Errorf("the job %q with nothing to report: error %v, the alert %s raised: %v; want no error and the alert cleared", expiring, err, web.M365CertificateExpiring, s.raised(web.M365CertificateExpiring))
	}

	// The update run leaves one alert code per line.
	const outcome = "read the outcome of the last update run"
	notes := filepath.Join(s.answers, system.UpdateFile)
	for _, test := range []struct {
		text   string
		failed bool
	}{
		{web.UpdateFailed + "\n", true},
		// A release before 0.24 wrote this word for the alert the root job
		// raises now.
		{web.CertificateExpiring + "\n", false},
		{web.UpdateFailed + "\n" + web.CertificateExpiring + "\n", true},
		{"", false},
	} {
		if err := os.WriteFile(notes, []byte(test.text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := s.run(outcome, now); err != nil || s.raised(web.UpdateFailed) != test.failed || s.raised(web.CertificateExpiring) {
			t.Errorf("the job %q with the update run's notes %q: error %v, the alerts %v; want no error, %s raised: %v, and no %s",
				outcome, test.text, err, s.alerts.List(), web.UpdateFailed, test.failed, web.CertificateExpiring)
		}
	}
	// Notes that cannot be read mean that the update was not healthy. Here
	// the notes' name belongs to a folder.
	if err := errors.Join(os.Remove(notes), os.Mkdir(notes, 0o755)); err != nil {
		t.Fatal(err)
	}
	if err := s.run(outcome, now); err == nil || !s.raised(web.UpdateFailed) {
		t.Errorf("the job %q with notes that cannot be read: error %v, the alerts %v; want an error and the alert %s", outcome, err, s.alerts.List(), web.UpdateFailed)
	}

	// The root job reports a certificate near its expiry and a failed proof
	// of what the web server serves.
	const report = "read the system service's report on the web server"
	status := filepath.Join(s.answers, system.StatusFile)
	for _, test := range []struct {
		text              string
		expiring, failing bool
	}{
		{`{"web": {"expiring": true}}`, true, false},
		{`{"web": {"verified": {"checks": 3, "problem": "Port 80 accepts connections, but it is off."}}}`, false, true},
		{`{"web": {"verified": {"checks": 12}}}`, false, false},
		{"", false, false},
	} {
		if err := os.WriteFile(status, []byte(test.text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := s.run(report, now); err != nil || s.raised(web.CertificateExpiring) != test.expiring || s.raised(web.TLSFailed) != test.failing {
			t.Errorf("the job %q with the status %s: error %v, the alerts %v; want %s raised: %v, and %s raised: %v",
				report, test.text, err, s.alerts.List(), web.CertificateExpiring, test.expiring, web.TLSFailed, test.failing)
		}
	}

	// The backup alert follows the last backup. A failed backup is tried
	// again after an hour.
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

	// A job that cannot read the database returns the error.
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

// The chain head is logged once a day, and the directories are read once a
// day, or an hour after a read that failed.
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
	// A sync that linked or unlinked accounts says so in the log, because
	// those accounts lost sessions. A sync that changed neither logs
	// nothing.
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
}

// A daily sync that is due while an Administrator's sync is in progress
// counts as that sync: the job reports no error and reads the directories
// again a day later, not an hour later as after a failure.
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
