package main

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/web"
)

// A startup that cannot create the first account stops with the error
// rather than serve an installation nobody can sign in to.
func TestFirstUserFailsWhenTheAccountCannotBeStored(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	db, faults := storetest.OpenFaulty(t, filepath.Join(dir, "visitor.db"), store.OpenWith)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	logs := &safeBuilder{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	passwords := auth.Passwords{Rounds: 1000}

	broken := errors.New("disk I/O error")
	faults.Fail("WHERE NOT EXISTS (SELECT 1 FROM user)", 0, broken)
	if err := firstUser(ctx, logger, root, db, passwords); !errors.Is(err, broken) {
		t.Errorf("firstUser while the account cannot be stored: error %v, want the error of the failed statement", err)
	}
	if users, err := db.Users(ctx, "", 0); err != nil || len(users) != 0 {
		t.Errorf("the users after the failed startup: %+v, error %v, want none", users, err)
	}
	if strings.Contains(logs.String(), "the first account was created") {
		t.Errorf("the log of the failed startup says that the first account was created: %s", logs)
	}
	if err := firstUser(ctx, logger, root, db, passwords); err != nil {
		t.Fatalf("firstUser once the database works: %v", err)
	}
	if _, err := db.UserBySubject(ctx, store.SourceLocal, auth.DefaultUser); err != nil {
		t.Errorf("the first account after the second startup: error %v, want the account", err)
	}
}

// A startup that cannot read the users or reset the first account stops
// with the error and changes nothing; the reset file stays for next time.
func TestFirstUserStopsWhenItCannotReadOrReset(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	db, faults := storetest.OpenFaulty(t, filepath.Join(dir, "visitor.db"), store.OpenWith)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	logs := &safeBuilder{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	passwords := auth.Passwords{Rounds: 1000}
	broken := errors.New("disk I/O error")
	written := faults.Count("WHERE NOT EXISTS (SELECT 1 FROM user)")

	faults.Fail("SELECT EXISTS (SELECT 1 FROM user)", 0, broken)
	if err := firstUser(ctx, logger, root, db, passwords); !errors.Is(err, broken) || written() != 0 {
		t.Errorf("firstUser while the users cannot be read: error %v, %d writes of the first account; want the error of the failed read and no write", err, written())
	}
	if err := firstUser(ctx, logger, root, db, passwords); err != nil || written() != 1 {
		t.Fatalf("firstUser once the database works: error %v, %d writes of the first account; want no error and one write", err, written())
	}
	if err := firstUser(ctx, logger, root, db, passwords); err != nil || written() != 1 {
		t.Errorf("firstUser with the first account in place: error %v, %d writes of the first account; want no error and still one write", err, written())
	}

	if err := os.WriteFile(filepath.Join(dir, resetFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	faults.Fail("ON CONFLICT (source, subject) DO UPDATE SET role = 'administrator'", 0, broken)
	if err := firstUser(ctx, logger, root, db, passwords); !errors.Is(err, broken) || !strings.HasPrefix(err.Error(), "reset the first account: ") {
		t.Errorf("firstUser while the first account cannot be reset: error %v, want the error of the failed statement, as a failed reset", err)
	}
	if _, err := os.Stat(filepath.Join(dir, resetFile)); err != nil {
		t.Errorf("the reset file after a reset that failed: os.Stat returned %v, want the file kept", err)
	}
	if strings.Contains(logs.String(), "reset to its default password") {
		t.Errorf("the log of the failed reset says that the account was reset: %s", logs)
	}
}

// A database failing at startup is logged and served through, unless
// serving would show a wrong record, settings or notifications.
func TestRunWithFailingDatabase(t *testing.T) {
	t.Parallel()
	broken := errors.New("disk I/O error")
	faulty := func(t *testing.T) (wiring, *storetest.Faults) {
		p := wired(t.TempDir())
		open, faults := storetest.Faulty(t, store.OpenWith)
		p.open = open
		return p, faults
	}
	replacing := func(t *testing.T, p wiring) {
		db, err := store.Open(t.Context(), filepath.Join(p.data, "visitor.db"))
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(db.StageReset(t.Context(), "admin@example.com"), db.Close()); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("logged", func(t *testing.T) {
		t.Parallel()
		p, faults := faulty(t)
		faults.Fail("SELECT EXISTS (SELECT 1 FROM event WHERE type = 'publish')", 0, broken)
		running := serve(t, p, nil)
		// The first purge ends with a checkpoint, too, which would take this
		// fault. It runs before the job that raises this alert.
		running.raised(web.DefaultPassword)
		faults.Fail("PRAGMA wal_checkpoint(TRUNCATE)", 0, broken)
		logs := running.stop()
		for _, want := range []string{
			`"level":"ERROR","msg":"the published NDA texts were not added to the chain","error":"disk I/O error"`,
			`"level":"ERROR","msg":"closing the database","error":"checkpoint: disk I/O error"`,
		} {
			if !strings.Contains(logs, want) {
				t.Errorf("the log does not contain %s:\n%s", want, logs)
			}
		}
	})
	// The service answers while its record is being verified, which takes
	// longer with every visit, and raises the alert when that ends.
	t.Run("verifying", func(t *testing.T) {
		t.Parallel()
		p, faults := faulty(t)
		db, err := store.Open(t.Context(), filepath.Join(p.data, "visitor.db"))
		if err == nil {
			err = db.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := sql.Open("sqlite", filepath.Join(p.data, "visitor.db"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = raw.ExecContext(t.Context(), "INSERT INTO event (type, at, prev_hash, row_hash) VALUES ('check_out', '2026-12-01T00:00:00Z', '', '')")
		if err = errors.Join(err, raw.Close()); err != nil {
			t.Fatal(err)
		}
		going := make(chan struct{})
		release := sync.OnceFunc(func() { close(going) })
		defer release()
		faults.After("row_hash FROM event ORDER BY seq", func() { <-going })
		running := serve(t, p, nil)
		if status := running.status(); slices.Contains(status.Alerts, web.ChainBroken) || status.Version != "test" {
			t.Errorf("GET /healthz while the record is being verified: body %+v; want the version \"test\", and no alert %s yet", status, web.ChainBroken)
		}
		release()
		running.raised(web.ChainBroken)
		if logs := running.stop(); !strings.Contains(logs, `"level":"ERROR","msg":"the visit log failed verification at startup","problems":`) {
			t.Errorf("the log does not contain the failed verification:\n%s", logs)
		}
	})
	// A stop during the verification waits for nothing and reports nothing.
	t.Run("stopped", func(t *testing.T) {
		t.Parallel()
		p, faults := faulty(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		faults.After("row_hash FROM event ORDER BY seq", cancel)
		logs := &safeBuilder{}
		err := run(ctx, slog.New(slog.NewJSONHandler(logs, nil)), env(nil), "test", p)
		if err != nil || !strings.Contains(logs.String(), `"msg":"serving"`) || strings.Contains(logs.String(), `"msg":"the visit log`) || strings.Contains(logs.String(), "a scheduled job failed") {
			t.Errorf("run, stopped while the record was being verified: error %v; want none, \"serving\" in the log, and no result of the verification:\n%s", err, logs)
		}
	})
	for _, test := range []struct {
		name    string
		prepare func(*testing.T, wiring, *storetest.Faults)
		want    string
	}{
		{"settings", func(_ *testing.T, _ wiring, faults *storetest.Faults) {
			faults.Fail("SELECT code, name, zone, desk_mail FROM site", 0, broken)
		}, "settings: sites: disk I/O error"},
		// After a replacement, the visitor log and the notifications must
		// skip to the new record's end, or they would write and send what
		// the replacement brought.
		{"auditing", func(t *testing.T, p wiring, faults *storetest.Faults) {
			replacing(t, p)
			faults.Fail("SELECT EXISTS (SELECT 1 FROM setting WHERE key IN", 0, broken)
		}, "disk I/O error"},
		{"notifications", func(t *testing.T, p wiring, faults *storetest.Faults) {
			replacing(t, p)
			// The visitor log's two followers come first.
			faults.Fail("SELECT EXISTS (SELECT 1 FROM setting WHERE key IN", 2, broken)
		}, "disk I/O error"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			p, faults := faulty(t)
			test.prepare(t, p, faults)
			logs := &safeBuilder{}
			err := run(t.Context(), slog.New(slog.NewJSONHandler(logs, nil)), env(nil), "test", p)
			if err == nil || !strings.HasPrefix(err.Error(), test.want) || strings.Contains(logs.String(), `"msg":"serving"`) {
				t.Errorf("run: error %v; want an error that starts with %q, and no \"serving\" in the log:\n%s", err, test.want, logs)
			}
		})
	}
}

// A save of the Notifications page wakes delivery at once, not at the next
// run of the jobs a minute later.
func TestRunWakesDeliveryWhenSaved(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	p := wired(dir)
	open, faults := storetest.Faulty(t, store.OpenWith)
	p.open = open
	// Every delivery begins by forgetting old check-ins.
	deliveries := faults.Count("DELETE FROM visit_person WHERE at <")
	// An Administrator with a password of their own, so sign-in succeeds.
	const password = "a password of its own"
	db, err := store.Open(ctx, filepath.Join(dir, "visitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := p.passwords.Hash(password)
	if err == nil {
		_, err = db.EnsureFirstUser(ctx, auth.DefaultUser, hash, time.Now())
	}
	var user store.User
	if err == nil {
		user, err = db.UserBySubject(ctx, store.SourceLocal, auth.DefaultUser)
	}
	if err == nil {
		err = db.SetUserPassword(ctx, user.ID, hash, false, "")
	}
	if err = errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}

	running := serve(t, p, nil)
	defer running.stop()
	waited := func(before int) bool {
		for range 500 {
			if deliveries() > before {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return false
	}
	// The jobs' first run ends with a delivery.
	if !waited(0) {
		t.Fatal("the first run of the jobs did not deliver the notifications within 10 seconds")
	}
	signIn, err := running.client.PostForm("http://visitor/admin/login", url.Values{"name": {auth.DefaultUser}, "password": {password}})
	if err != nil {
		t.Fatal(err)
	}
	signIn.Body.Close()
	if len(signIn.Cookies()) != 1 {
		t.Fatalf("POST /admin/login: status %d, cookies %v; want one session cookie", signIn.StatusCode, signIn.Cookies())
	}
	before := deliveries()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://visitor/admin/notifications", strings.NewReader(url.Values{"way": {""}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(signIn.Cookies()[0])
	saved, err := running.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	saved.Body.Close()
	if saved.StatusCode != http.StatusOK {
		t.Fatalf("POST /admin/notifications: status %d, want 200", saved.StatusCode)
	}
	if !waited(before) {
		t.Errorf("no delivery within 10 seconds of a save of the Notifications page; %d deliveries in all", deliveries())
	}
}
