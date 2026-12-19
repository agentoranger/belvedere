package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
)

// A startup that cannot create the first account stops with the error. It
// must not go on to serve an installation that nobody can sign in to, and
// it must not log that the account was created.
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
	// The next startup, with a database that works, creates the account.
	if err := firstUser(ctx, logger, root, db, passwords); err != nil {
		t.Fatalf("firstUser once the database works: %v", err)
	}
	if _, err := db.UserBySubject(ctx, store.SourceLocal, auth.DefaultUser); err != nil {
		t.Errorf("the first account after the second startup: error %v, want the account", err)
	}
}

// A startup that cannot read whether there are users, or cannot reset the
// first account, stops with the error and changes nothing: no account is
// created, and the reset file stays for the next startup. A startup that
// finds users and no reset file writes nothing.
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

// A database that fails while the service starts: the start logs what it
// could not record and serves, or stops with the error where serving would
// show a record, settings or notifications that are not what they are.
func TestRunWithFailingDatabase(t *testing.T) {
	t.Parallel()
	broken := errors.New("disk I/O error")
	// faulty returns the wiring of a service in its own folder, whose
	// database is opened through a driver that fails what the test chooses.
	faulty := func(t *testing.T) (wiring, *storetest.Faults) {
		p := wired(t.TempDir())
		open, faults := storetest.Faulty(t, store.OpenWith)
		p.open = open
		return p, faults
	}
	// replacing stages a reset, so that the next start applies it.
	replacing := func(t *testing.T, p wiring) {
		db, err := store.Open(t.Context(), filepath.Join(p.data, "visitor.db"))
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(db.StageReset(t.Context(), "admin@example.com", time.Now()), db.Close()); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("logged", func(t *testing.T) {
		t.Parallel()
		p, faults := faulty(t)
		faults.Fail("SELECT EXISTS (SELECT 1 FROM event WHERE type = 'publish')", 0, broken)
		running := serve(t, p, nil)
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
	for _, test := range []struct {
		name    string
		prepare func(*testing.T, wiring, *storetest.Faults, context.CancelFunc)
		want    string
	}{
		// A stop that comes while the record is verified ends the start.
		{"verify", func(_ *testing.T, _ wiring, faults *storetest.Faults, cancel context.CancelFunc) {
			faults.After("row_hash FROM event ORDER BY seq", cancel)
		}, "verify: "},
		{"settings", func(_ *testing.T, _ wiring, faults *storetest.Faults, _ context.CancelFunc) {
			faults.Fail("SELECT code, name, zone, desk_mail FROM site", 0, broken)
		}, "settings: sites: disk I/O error"},
		// After a replacement, the visitor log and the notifications start at
		// the end of the new record. A start that cannot make them would
		// write and send what the replacement brought.
		{"auditing", func(t *testing.T, p wiring, faults *storetest.Faults, _ context.CancelFunc) {
			replacing(t, p)
			faults.Fail("SELECT EXISTS (SELECT 1 FROM setting WHERE key IN", 0, broken)
		}, "disk I/O error"},
		{"notifications", func(t *testing.T, p wiring, faults *storetest.Faults, _ context.CancelFunc) {
			replacing(t, p)
			// The visitor log's two followers come first.
			faults.Fail("SELECT EXISTS (SELECT 1 FROM setting WHERE key IN", 2, broken)
		}, "disk I/O error"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			p, faults := faulty(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			test.prepare(t, p, faults, cancel)
			logs := &safeBuilder{}
			err := run(ctx, slog.New(slog.NewJSONHandler(logs, nil)), env(nil), "test", p)
			if err == nil || !strings.HasPrefix(err.Error(), test.want) || strings.Contains(logs.String(), `"msg":"serving"`) {
				t.Errorf("run: error %v; want an error that starts with %q, and no \"serving\" in the log:\n%s", err, test.want, logs)
			}
		})
	}
}

// A save of the Notifications page wakes the delivery of the notifications
// at once: what it changed is not left to the next run of the jobs, a
// minute later.
func TestRunWakesDeliveryWhenSaved(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	p := wired(dir)
	open, faults := storetest.Faulty(t, store.OpenWith)
	p.open = open
	// Every delivery begins by forgetting old check-ins.
	deliveries := faults.Count("DELETE FROM visit_person WHERE at <")
	// An Administrator who has set a password of their own.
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
	// waited waits until there have been more deliveries than before.
	waited := func(before int) bool {
		for range 500 {
			if deliveries() > before {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return false
	}
	// The scheduler's first run of the jobs ends with a delivery.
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
