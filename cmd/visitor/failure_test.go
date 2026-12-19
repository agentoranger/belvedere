package main

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
