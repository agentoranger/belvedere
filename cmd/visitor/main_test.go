package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/store"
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

// The whole service, started as main starts it, on a socket in a temporary
// folder: it serves, reports the update's result, and shuts down cleanly.
func TestRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := paths{socket: filepath.Join(dir, "visitor.sock"), data: dir, answers: filepath.Join(dir, "update"), passwords: auth.Passwords{Rounds: 1000}}
	// A socket left by a run that did not shut down cleanly is no obstacle.
	if err := os.WriteFile(p.socket, nil, 0o600); err != nil {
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
	// A clean shutdown leaves no write-ahead log behind to be replayed.
	if info, err := os.Stat(filepath.Join(dir, "visitor.db-wal")); err == nil && info.Size() != 0 {
		t.Errorf("visitor.db-wal is %d bytes after a clean shutdown, want 0", info.Size())
	}
}

// The settings file only seeds the settings: a value in it that cannot be
// accepted is logged and does not prevent startup, and it never overwrites
// a setting saved by an Administrator.
func TestRunSeedsSettingsFromFileWithoutOverwriting(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := paths{socket: filepath.Join(dir, "visitor.sock"), data: dir, answers: dir, passwords: auth.Passwords{Rounds: 1000}}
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
	p := paths{socket: filepath.Join(dir, "visitor.sock"), data: dir, answers: dir, passwords: auth.Passwords{Rounds: 1000}}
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
	// Wait until the service is serving.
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

// A record that cannot be read to the end does not prevent startup: the
// service serves and reports that the record failed verification.
func TestRunStartsWithUnreadableRecord(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := paths{socket: filepath.Join(dir, "visitor.sock"), data: dir, answers: dir, passwords: auth.Passwords{Rounds: 1000}}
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
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run returned an error at shutdown: %v", err)
	}
	for _, want := range []string{`"msg":"the visit log failed verification at startup"`, "Unable to read the visit log to the end", `"msg":"serving"`} {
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
}
