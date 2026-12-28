package store

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"modernc.org/sqlite"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

const admin = "admin@example.com"

func snapshot(t *testing.T, s *Store) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snapshot.db")
	if err := s.Snapshot(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	return path
}

// edit runs statements directly on a database file, as anyone with access
// to it could.
func edit(t *testing.T, path string, statements ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("executing %s: %v", statement, err)
		}
	}
}

// past runs a statement a trigger forbids, recreating the trigger exactly
// so the schema shows no trace.
func past(t *testing.T, path, trigger, statement string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	var made string
	err = db.QueryRow("SELECT sql FROM sqlite_schema WHERE type = 'trigger' AND name = ?", trigger).Scan(&made)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	edit(t, path, "DROP TRIGGER "+trigger, statement, made)
}

// miscount raises the header's free page count by one: every row still
// reads, and only the integrity check finds it, in a single message.
func miscount(t *testing.T, path string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	// The number is stored big-endian in four bytes at offset 36.
	count := make([]byte, 4)
	if _, err := file.ReadAt(count, 36); err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(count, binary.BigEndian.Uint32(count)+1)
	if _, err := file.WriteAt(count, 36); err != nil {
		t.Fatal(err)
	}
}

func stage(t *testing.T, s *Store, path string) error {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	return s.StageRestore(t.Context(), file, admin, "")
}

// restore returns the database after a restore of the snapshot at path.
func restore(t *testing.T, s *Store, path string, at time.Time) *Store {
	t.Helper()
	if err := stage(t, s, path); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if replaced, err := ApplyPending(t.Context(), s.path, at); err != nil || replaced == nil {
		t.Fatalf("ApplyPending: replacement %+v, error %v, want a replacement and no error", replaced, err)
	}
	return reopen(t, s.path)
}

// beside lists the database's folder, except the database's own files.
func beside(t *testing.T, s *Store) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(s.path))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "visitor.db") {
			names = append(names, entry.Name())
		}
	}
	return names
}

func headOf(t *testing.T, s *Store) Head {
	t.Helper()
	head, err := s.Head(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return head
}

// A rejected upload is deleted, and nothing else changes.
func TestStageRestoreRejectsInvalidUploads(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		spoil func(t *testing.T, path string)
		want  string
	}{
		{"file that is not a database", func(t *testing.T, path string) {
			if err := os.WriteFile(path, bytes.Repeat([]byte("not a database "), 1000), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "not an intact SQLite database"},
		{"truncated snapshot", func(t *testing.T, path string) {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(path, info.Size()/2); err != nil {
				t.Fatal(err)
			}
		}, "not an intact SQLite database"},
		// integrity_check answers, not "ok", without an error; every later
		// check would pass this file.
		{"free page count that does not match the free pages", miscount, "not an intact SQLite database"},
		{"database of another program", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			edit(t, path, "CREATE TABLE notes (body TEXT)")
		}, "not a Belvedere database"},
		{"schema version 0", func(t *testing.T, path string) {
			edit(t, path, "PRAGMA user_version = 0")
		}, "the file has no Belvedere schema"},
		{"schema version newer than the installed version", func(t *testing.T, path string) {
			edit(t, path, "PRAGMA user_version = 99")
		}, "version 99 of the file is newer than the installed version"},
		{"trigger missing", func(t *testing.T, path string) {
			edit(t, path, "DROP TRIGGER event_no_delete")
		}, "the trigger event_no_delete is missing"},
		{"trigger changed to allow the write", func(t *testing.T, path string) {
			edit(t, path, "DROP TRIGGER event_no_update",
				"CREATE TRIGGER event_no_update BEFORE UPDATE ON event WHEN 0 BEGIN SELECT RAISE(ABORT, 'event is append-only'); END")
		}, "the trigger event_no_update was changed"},
		{"extra table", func(t *testing.T, path string) {
			edit(t, path, "CREATE TABLE extra (id INTEGER PRIMARY KEY)")
		}, "the table extra is unexpected"},
		// One string, so the pragma and trigger share a connection.
		{"extra trigger with a reserved sqlite_ name", func(t *testing.T, path string) {
			edit(t, path, "PRAGMA writable_schema = ON; CREATE TRIGGER sqlite_extra AFTER INSERT ON event BEGIN SELECT 1; END")
		}, "the trigger sqlite_extra is unexpected"},
		{"event with an unparseable time", func(t *testing.T, path string) {
			past(t, path, "event_no_update", "UPDATE event SET at = 'never' WHERE seq = 1")
		}, "failed verification (Failed to read the visit log to the end"},
		// The same instant as t0, so the event's hash still matches.
		{"event whose time was rewritten with another offset", func(t *testing.T, path string) {
			past(t, path, "event_no_update", "UPDATE event SET at = '2026-12-10T16:00:00+01:00' WHERE seq = 1")
		}, "failed verification (Visit log: event 1: the time is not in the form it was written in"},
		{"event edited", func(t *testing.T, path string) {
			past(t, path, "event_no_update", "UPDATE event SET site = 'STL' WHERE seq = 1")
		}, "failed verification (Visit log: hash chain broken: event 1 was modified after it was written"},
		{"guest details edited", func(t *testing.T, path string) {
			past(t, path, "visitor_detail_no_update", "UPDATE visitor_detail SET name = 'Somebody Else'")
		}, "failed verification (Visit " + storetest.VisitID(1) + ": guest details modified after check-in"},
		{"first event deleted", func(t *testing.T, path string) {
			past(t, path, "event_no_delete", "DELETE FROM event WHERE seq = 1")
		}, "failed verification"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			f.checkIn(t, 1, "Ada Lovelace", t0)
			before := headOf(t, f.Store)
			path := snapshot(t, f.Store)
			tt.spoil(t, path)

			err := stage(t, f.Store, path)
			var refused Refused
			if !errors.As(err, &refused) || !strings.Contains(string(refused), tt.want) {
				t.Errorf("StageRestore: error %v, want a Refused error that contains %q", err, tt.want)
			}
			if left := beside(t, f.Store); len(left) != 0 {
				t.Errorf("files left beside the database after the rejected upload: %v, want none", left)
			}
			if after := headOf(t, f.Store); after != before {
				t.Errorf("the chain head changed after the rejected upload: %+v, was %+v", after, before)
			}
			// Nothing is pending for the next start.
			f.Close()
			if replaced, err := ApplyPending(t.Context(), f.path, t0); replaced != nil || err != nil {
				t.Errorf("ApplyPending after the rejected upload: replacement %+v, error %v, want nil and no error", replaced, err)
			}
		})
	}
}

func lastEvent(t *testing.T, s *Store) visit.Event {
	t.Helper()
	ev, err := scanEvent(s.read.QueryRowContext(t.Context(), `SELECT `+eventColumns+` FROM event ORDER BY seq DESC LIMIT 1`))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func reopen(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestRestore(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	path := snapshot(t, f.Store)
	saved := headOf(t, f.Store)

	// The record continues after the snapshot, and an Administrator signs in.
	f.checkIn(t, 2, "Grace Hopper", t0.Add(time.Hour))
	signedIn, _, err := f.SeeSourceUser(ctx, SourceOIDC, "subject-1", Listed{Name: admin, Role: RoleAdministrator}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.CreateSession(ctx, through(signedIn), t0); err != nil {
		t.Fatal(err)
	}
	old := headOf(t, f.Store)

	if err := stage(t, f.Store, path); err != nil {
		t.Fatal(err)
	}
	// Staging changes nothing, and only one replacement can be pending.
	if head := headOf(t, f.Store); head != old {
		t.Errorf("the chain head changed when the restore was staged: %+v", head)
	}
	if err := stage(t, f.Store, path); !errors.Is(err, ErrPending) {
		t.Errorf("staging a second restore: error %v, want ErrPending", err)
	}
	if err := f.StageReset(ctx, "admin", "hash-new", admin, "", t0); !errors.Is(err, ErrPending) {
		t.Errorf("staging a reset while a restore is pending: error %v, want ErrPending", err)
	}
	f.Close()
	// A log an earlier restore left beside its safety copy is removed.
	if err := os.WriteFile(f.sibling(beforeRestore+"-wal"), []byte("the log of an earlier copy"), 0o600); err != nil {
		t.Fatal(err)
	}

	later := t0.Add(2 * time.Hour)
	replaced, err := ApplyPending(ctx, f.path, later)
	if err != nil {
		t.Fatal(err)
	}
	if replaced == nil || replaced.Kind != visit.Restore || replaced.By != admin || replaced.Replaced != old {
		t.Fatalf("ApplyPending returned %+v, want a restore by %s that replaced the chain head %+v", replaced, admin, old)
	}

	s := reopen(t, f.path)
	// The chain is the snapshot's; its first new event records the head of
	// the chain it replaced.
	ev := lastEvent(t, s)
	if ev.Type != visit.Restore || ev.Seq != saved.Seq+1 || ev.PrevHash != saved.Hash ||
		ev.ReplacedHead != old.Hash || !ev.At.Equal(later) || ev.VisitID != "" {
		t.Errorf("the restore event: %+v, want it appended to the snapshot's chain at the time passed to ApplyPending, with the replaced chain head and no visit id", ev)
	}
	if head := headOf(t, s); head != replaced.Head || head.Seq != ev.Seq {
		t.Errorf("the chain head after the restore: %+v, ApplyPending reported %+v", head, replaced.Head)
	}
	if report, err := s.Verify(ctx, &saved); err != nil || !report.OK() {
		t.Errorf("Verify after the restore, against the snapshot's chain head: %+v, error %v, want no problems", report, err)
	}
	if _, err := s.Record(ctx, storetest.VisitID(2)); !errors.Is(err, ErrNotFound) {
		t.Errorf("Record for the visit that was made after the snapshot: error %v, want ErrNotFound", err)
	}
	if _, err := s.KioskByToken(ctx, f.token); err != nil {
		t.Errorf("KioskByToken for the kiosk that is in the snapshot: %v", err)
	}
	// Everyone must sign in again.
	var sessions int
	if err := s.read.QueryRow("SELECT COUNT(*) FROM admin_session").Scan(&sessions); err != nil || sessions != 0 {
		t.Errorf("sessions after the restore: %d, error %v, want 0 and no error", sessions, err)
	}

	// The replaced database is kept, complete, next to the new one.
	if left := beside(t, s); !slices.Equal(left, []string{beforeRestore}) {
		t.Errorf("files beside the database: %v, want only the safety copy from before the restore", left)
	}
	kept := reopen(t, s.sibling(beforeRestore))
	if head := headOf(t, kept); head != old {
		t.Errorf("chain head of the safety copy: %+v, want %+v", head, old)
	}
	if _, err := kept.Record(ctx, storetest.VisitID(2)); err != nil {
		t.Errorf("the safety copy does not contain the newest visit: %v", err)
	}

	// The next start has nothing left to do.
	s.Close()
	if again, err := ApplyPending(ctx, f.path, later); again != nil || err != nil {
		t.Errorf("second ApplyPending: replacement %+v, error %v, want nil and no error", again, err)
	}
}

// A restore is the remedy for a database that can no longer be read, so it
// does not require a readable database.
func TestRestoreReplacesUnreadableDatabase(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	path := snapshot(t, f.Store)
	saved := headOf(t, f.Store)
	if err := stage(t, f.Store, path); err != nil {
		t.Fatal(err)
	}
	f.Close()
	damaged := []byte("This was a database, and is one no longer.")
	if err := os.WriteFile(f.path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	// A stale -shm beside the damaged file.
	if err := os.WriteFile(f.path+"-shm", []byte("an index"), 0o600); err != nil {
		t.Fatal(err)
	}

	replaced, err := ApplyPending(ctx, f.path, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if replaced == nil || replaced.Unread == nil || replaced.Replaced != (Head{}) {
		t.Fatalf("ApplyPending returned %+v, want a replacement with Unread set and an empty replaced chain head", replaced)
	}
	// SQLite's files beside the replaced file do not stay beside the new.
	if _, err := os.Stat(f.path + "-shm"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the replaced database's index file after ApplyPending: error %v, want it removed", err)
	}
	s := reopen(t, f.path)
	if ev := lastEvent(t, s); ev.Type != visit.Restore || ev.PrevHash != saved.Hash || ev.ReplacedHead != "" {
		t.Errorf("the restore event: %+v, want it appended to the snapshot's chain, with no replaced chain head", ev)
	}
	if report, err := s.Verify(ctx, &saved); err != nil || !report.OK() {
		t.Errorf("Verify after the restore, against the snapshot's chain head: %+v, error %v, want no problems", report, err)
	}
	// The replaced file is kept byte for byte.
	if kept, err := os.ReadFile(s.sibling(beforeRestore)); err != nil || !bytes.Equal(kept, damaged) {
		t.Errorf("the safety copy: %q, error %v, want the bytes of the damaged file", kept, err)
	}
	// Whether the snapshot's tablet was revoked since, nothing can say.
	if _, err := s.KioskByToken(ctx, f.token); !errors.Is(err, ErrNotFound) {
		t.Errorf("KioskByToken for the snapshot's tablet after a restore over an unreadable database: error %v, want ErrNotFound", err)
	}
	if list, err := s.Kiosks(ctx); err != nil || len(list) != 1 || !list[0].RevokedAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("the tablets after it: %+v, error %v; want the snapshot's one, revoked at the restore", list, err)
	}
}

func TestReset(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	before, err := f.Sites(ctx)
	if err != nil || len(before) != 2 {
		t.Fatalf("the sites: %v, error %v, want two", before, err)
	}
	if err := f.PutSettings(ctx, map[string]string{"organization": "Example Aerospace", "retention_days": "90"}); err != nil {
		t.Fatal(err)
	}
	old := headOf(t, f.Store)
	// A head the old chain lacked would fail every Verify of the new one.
	if report, err := f.Verify(ctx, &Head{Seq: old.Seq, Hash: strings.Repeat("ab", 32)}); err != nil || report.OK() {
		t.Fatalf("Verify against a head the chain lacks: %+v, error %v; want a problem", report, err)
	}
	if err := f.StageReset(ctx, "admin", "hash-new", admin, "", t0); err != nil {
		t.Fatal(err)
	}
	if err := stage(t, f.Store, snapshot(t, f.Store)); !errors.Is(err, ErrPending) {
		t.Errorf("staging a restore while a reset is pending: error %v, want ErrPending", err)
	}
	f.Close()

	replaced, err := ApplyPending(ctx, f.path, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if replaced == nil || replaced.Kind != visit.Reset || replaced.By != admin || replaced.Replaced != old {
		t.Fatalf("ApplyPending returned %+v, want a reset by admin@example.com that replaced the previous chain head", replaced)
	}

	s := reopen(t, f.path)
	// The one event, the reset, records the previous record's head.
	ev := lastEvent(t, s)
	if ev.Type != visit.Reset || ev.Seq != 1 || ev.PrevHash != visit.GenesisHash || ev.ReplacedHead != old.Hash {
		t.Errorf("the reset event: %+v, want the first event of a new chain, with the replaced chain head", ev)
	}
	if report, err := s.Verify(ctx, nil); err != nil || !report.OK() || report.Events != 1 {
		t.Errorf("Verify after the reset: %+v, error %v, want no problems and 1 event", report, err)
	}
	if _, err := s.CurrentNDA(ctx); !errors.Is(err, ErrNotFound) {
		t.Errorf("CurrentNDA after the reset: error %v, want ErrNotFound", err)
	}
	if _, err := s.KioskByToken(ctx, f.token); !errors.Is(err, ErrNotFound) {
		t.Errorf("KioskByToken after the reset: error %v, want ErrNotFound", err)
	}
	if list, err := s.Visits(ctx, Filter{}); err != nil || len(list) != 0 {
		t.Errorf("visits after the reset: %v, error %v, want none", list, err)
	}

	if list, err := s.Users(ctx, "", 10); err != nil || len(list) != 1 || list[0].Source != SourceLocal || list[0].Subject != "admin" || !list[0].Administrator() || list[0].MustChange || list[0].Password != "hash-new" {
		t.Errorf("users after the reset: %+v, error %v, want only the first account, an Administrator with the password given", list, err)
	}

	// The installation's configuration is not test data, so it is kept.
	if sites, err := s.Sites(ctx); err != nil || !slices.Equal(sites, before) {
		t.Errorf("sites after the reset: %v, error %v, want them unchanged: %v", sites, err, before)
	}
	if settings, err := s.Settings(ctx); err != nil || len(settings) != 2 || settings["organization"] != "Example Aerospace" || settings["retention_days"] != "90" {
		t.Errorf("settings after the reset: %v, error %v, want the 2 saved settings unchanged", settings, err)
	}

	if left := beside(t, s); !slices.Equal(left, []string{beforeReset}) {
		t.Errorf("files beside the database: %v, want only the safety copy from before the reset", left)
	}
	kept := reopen(t, s.sibling(beforeReset))
	if head := headOf(t, kept); head != old {
		t.Errorf("chain head of the safety copy: %+v, want %+v", head, old)
	}
}

// A setup code works once, also if the database that noted its use is
// replaced within the code's time.
func TestUsedSetupCodeStaysUsedInAReplacingDatabase(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := open(t)
	before := snapshot(t, s)
	use := func(s *Store, code string) error { return s.SetUpFirstUser(ctx, "admin", "hash", code, standing, t0) }
	if err := use(s, "code-1"); err != nil {
		t.Fatal(err)
	}
	s = restore(t, s, before, t0)
	if err := use(s, "code-1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a code that was used before a restore: error %v, want ErrNotFound", err)
	}
	if err := use(s, "code-2"); err != nil {
		t.Errorf("a new code after the restore: %v", err)
	}
	// A reset copies the settings when it is staged; the next start comes
	// after another code was used.
	for _, late := range []string{"", "code-late"} {
		if err := s.StageReset(ctx, "admin", "hash-new", admin, "", t0); err != nil {
			t.Fatal(err)
		}
		used := "code-2"
		if late != "" {
			used = late
			if err := use(s, late); err != nil {
				t.Fatal(err)
			}
		}
		s.Close()
		if _, err := ApplyPending(ctx, s.path, t0); err != nil {
			t.Fatal(err)
		}
		s = reopen(t, s.path)
		if err := use(s, used); !errors.Is(err, ErrNotFound) {
			t.Errorf("the code %s, used before the reset was in place: error %v, want ErrNotFound", used, err)
		}
	}
	// A snapshot's own note stays where the installation has used no code.
	other := open(t)
	if err := use(other, "code-3"); err != nil {
		t.Fatal(err)
	}
	if err := use(restore(t, open(t), snapshot(t, other), t0), "code-3"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a code that the snapshot notes as used: error %v, want ErrNotFound", err)
	}
}

// A start interrupted at any point is completed by the next, with exactly
// one replacement event.
func TestApplyPendingAfterInterruptedStart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("before the staged file was accepted", func(t *testing.T) {
		f := setup(t)
		old := headOf(t, f.Store)
		f.Close()
		if err := os.WriteFile(filepath.Join(filepath.Dir(f.path), pendingFile), []byte("half an upload"), 0o600); err != nil {
			t.Fatal(err)
		}
		if replaced, err := ApplyPending(ctx, f.path, t0); replaced != nil || err != nil {
			t.Fatalf("ApplyPending with an upload that was not accepted: replacement %+v, error %v, want nil and no error", replaced, err)
		}
		s := reopen(t, f.path)
		if left := beside(t, s); len(left) != 0 || headOf(t, s) != old {
			t.Errorf("after ApplyPending: files beside the database %v, chain head %+v, want no files and the chain head unchanged", left, headOf(t, s))
		}
	})

	t.Run("after the replacement event was written, before the rename", func(t *testing.T) {
		f := setup(t)
		f.checkIn(t, 1, "Ada Lovelace", t0)
		old := headOf(t, f.Store)
		if err := f.StageReset(ctx, "admin", "hash-new", admin, "", t0); err != nil {
			t.Fatal(err)
		}
		f.Close()

		// Every step but the rename, as a start stopped there would.
		dir, err := os.OpenRoot(filepath.Dir(f.path))
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		note, err := dir.ReadFile(pendingNote)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := replace(ctx, dir, f.path, note, t0); err != nil {
			t.Fatal(err)
		}

		replaced, err := ApplyPending(ctx, f.path, t0.Add(time.Minute))
		if err != nil || replaced == nil || replaced.Replaced != old {
			t.Fatalf("ApplyPending after the interrupted start: replacement %+v, error %v, want one that replaced the previous chain head", replaced, err)
		}
		s := reopen(t, f.path)
		if report, err := s.Verify(ctx, nil); err != nil || !report.OK() || report.Events != 1 {
			t.Errorf("events after the reset was completed: %d (Verify: %+v, error %v), want 1 reset event and no problems", report.Events, report, err)
		}
		kept := reopen(t, s.sibling(beforeReset))
		if head := headOf(t, kept); head != old {
			t.Errorf("chain head of the safety copy: %+v, want %+v", head, old)
		}
	})

	t.Run("after the rename, before the pending note was removed", func(t *testing.T) {
		f := setup(t)
		old := headOf(t, f.Store)
		if err := f.StageReset(ctx, "admin", "hash-new", admin, "", t0); err != nil {
			t.Fatal(err)
		}
		f.Close()
		dir := filepath.Dir(f.path)
		note, err := os.ReadFile(filepath.Join(dir, pendingNote))
		if err != nil {
			t.Fatal(err)
		}
		first, err := ApplyPending(ctx, f.path, t0)
		if first == nil || err != nil {
			t.Fatalf("first ApplyPending: replacement %+v, error %v, want a replacement and no error", first, err)
		}
		if err := os.WriteFile(filepath.Join(dir, pendingNote), note, 0o600); err != nil {
			t.Fatal(err)
		}

		// The note alone replaces nothing and keeps the safety copy. The
		// start that renamed returned nothing, so this one returns the
		// replacement for the log: who, the new head, the replaced head.
		replaced, err := ApplyPending(ctx, f.path, t0.Add(time.Minute))
		if err != nil || replaced == nil || replaced.Kind != visit.Reset || replaced.By != admin || replaced.Head != first.Head || replaced.Replaced.Hash != old.Hash {
			t.Fatalf("ApplyPending with only the pending note left: replacement %+v, error %v, want the reset by %s with the chain head %+v and the replaced hash %s", replaced, err, admin, first.Head, old.Hash)
		}
		s := reopen(t, f.path)
		if left := beside(t, s); !slices.Equal(left, []string{beforeReset}) {
			t.Errorf("files beside the database: %v, want only the safety copy from before the reset", left)
		}
		if report, err := s.Verify(ctx, nil); err != nil || !report.OK() || report.Events != 1 {
			t.Errorf("Verify after the second ApplyPending: %+v, error %v, want OK with 1 event", report, err)
		}

		// An event after the reset shows a start reported it: a remaining
		// note is only removed.
		if _, err := s.PublishNDA(ctx, "Keep it confidential.", admin, t0.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		s.Close()
		if err := os.WriteFile(filepath.Join(dir, pendingNote), note, 0o600); err != nil {
			t.Fatal(err)
		}
		if replaced, err := ApplyPending(ctx, f.path, t0.Add(3*time.Minute)); replaced != nil || err != nil {
			t.Fatalf("ApplyPending with only the pending note left, after the record continued: replacement %+v, error %v, want nil and no error", replaced, err)
		}
		if _, err := os.Stat(filepath.Join(dir, pendingNote)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the pending note after ApplyPending: error %v, want the note removed", err)
		}
	})

	t.Run("staged file that is not a database is deleted", func(t *testing.T) {
		f := setup(t)
		old := headOf(t, f.Store)
		f.Close()
		dir := filepath.Dir(f.path)
		for name, body := range map[string]string{pendingFile: "no database at all", pendingNote: `{"kind":"restore","by":"x"}`} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if replaced, err := ApplyPending(ctx, f.path, t0); replaced != nil || err == nil {
			t.Fatalf("ApplyPending with a staged file that is not a database: replacement %+v, error %v, want nil and an error", replaced, err)
		}
		s := reopen(t, f.path)
		if head := headOf(t, s); head != old {
			t.Errorf("chain head after the failed restore: %+v, want it unchanged", head)
		}
		// The copy of the database is kept; the staged file is deleted.
		if left := beside(t, s); !slices.Equal(left, []string{beforeRestore}) {
			t.Errorf("files beside the database: %v, want only the safety copy from before the restore", left)
		}
	})

	t.Run("canceled start keeps the staged replacement", func(t *testing.T) {
		f := setup(t)
		f.checkIn(t, 1, "Ada Lovelace", t0)
		old := headOf(t, f.Store)
		if err := f.StageReset(ctx, "admin", "hash-new", admin, "", t0); err != nil {
			t.Fatal(err)
		}
		f.Close()
		stopped, stop := context.WithCancel(ctx)
		stop()
		if replaced, err := ApplyPending(stopped, f.path, t0); replaced != nil || err == nil {
			t.Fatalf("ApplyPending with a canceled context: replacement %+v, error %v, want nil and an error", replaced, err)
		}
		// The canceled start wrote no safety copy; the completing one does.
		if left := beside(t, f.Store); slices.Contains(left, beforeReset) {
			t.Errorf("files beside the database after the canceled start: %v, want no safety copy yet", left)
		}
		replaced, err := ApplyPending(ctx, f.path, t0)
		if err != nil || replaced == nil || replaced.Replaced != old {
			t.Fatalf("ApplyPending at the next start: replacement %+v, error %v, want one that replaced the previous chain head", replaced, err)
		}
	})

	// A restore does not need to read the database it replaces to the end.
	t.Run("restore over a database with a zeroed page", func(t *testing.T) {
		f := setup(t)
		f.checkIn(t, 1, "Ada Lovelace", t0)
		old := headOf(t, f.Store)
		if err := stage(t, f.Store, snapshot(t, f.Store)); err != nil {
			t.Fatal(err)
		}
		var page, size int64
		if err := f.read.QueryRowContext(ctx, "SELECT rootpage FROM sqlite_schema WHERE name = 'visitor_detail'").Scan(&page); err != nil {
			t.Fatal(err)
		}
		if err := f.read.QueryRowContext(ctx, "PRAGMA page_size").Scan(&size); err != nil {
			t.Fatal(err)
		}
		f.Close()
		file, err := os.OpenFile(f.path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = file.WriteAt(make([]byte, size), (page-1)*size)
		if err = errors.Join(err, file.Close()); err != nil {
			t.Fatal(err)
		}

		replaced, err := ApplyPending(ctx, f.path, t0)
		if err != nil || replaced == nil || replaced.Replaced != old {
			t.Fatalf("ApplyPending over the damaged database: replacement %+v, error %v, want one that replaced the previous chain head", replaced, err)
		}
		s := reopen(t, f.path)
		if report, err := s.Verify(ctx, nil); err != nil || !report.OK() || lastEvent(t, s).Type != visit.Restore {
			t.Errorf("Verify of the restored database: %+v, error %v, want no problems and a restore event as the last event", report, err)
		}
		// The copy keeps the lost page as it was.
		kept, err := os.ReadFile(s.sibling(beforeRestore))
		if err != nil || int64(len(kept)) < page*size || !bytes.Equal(kept[(page-1)*size:page*size], make([]byte, size)) {
			t.Errorf("the safety copy does not contain the zeroed page of the damaged database: %d bytes, error %v", len(kept), err)
		}
	})
}

func TestMigrateCopiesDatabaseBeforeMigrating(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	old := headOf(t, f.Store)
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}

	// With nothing to migrate, nothing is copied.
	if err := f.migrate(ctx, list, true); err != nil {
		t.Fatal(err)
	}
	if left := beside(t, f.Store); len(left) != 0 {
		t.Errorf("files beside the database after migrate had nothing to migrate: %v, want none", left)
	}

	next := migration{version: len(list) + 1, name: "next.sql", sql: "CREATE TABLE next (id INTEGER PRIMARY KEY) STRICT;"}
	if err := f.migrate(ctx, append(list, next), true); err != nil {
		t.Fatal(err)
	}
	var version int
	if err := f.write.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != next.version {
		t.Errorf("user_version after the migration: %d, error %v, want the version of the new migration", version, err)
	}
	if left := beside(t, f.Store); !slices.Equal(left, []string{beforeMigration}) {
		t.Fatalf("files beside the database: %v, want only the safety copy from before the migration", left)
	}
	// The copy has the old schema and the same record.
	kept := reopen(t, f.sibling(beforeMigration))
	if err := kept.read.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != len(list) {
		t.Errorf("user_version of the safety copy: %d, error %v, want the version from before the migration", version, err)
	}
	if head := headOf(t, kept); head != old {
		t.Errorf("chain head of the safety copy: %+v, want %+v", head, old)
	}
	// This binary works on the newer schema, as an older build must after a
	// rollback.
	f.checkIn(t, 2, "Grace Hopper", t0.Add(time.Minute))
	if report := f.verify(t, &old); !report.OK() {
		t.Errorf("Verify on the newer schema, against the chain head from before the migration, reported problems: %+v", report)
	}
}

// An unfinished safety copy holds guests' details, and the release that
// needed it may never start again, so a failed copy is removed and nothing
// migrates. A folder under the copy's name blocks the finished copy.
func TestMigrateRemovesCopyItCouldNotFinish(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.sibling(beforeMigration), 0o700); err != nil {
		t.Fatal(err)
	}
	next := migration{version: len(list) + 1, name: "next.sql", sql: "CREATE TABLE next (id INTEGER PRIMARY KEY) STRICT;"}
	if err := f.migrate(t.Context(), append(list, next), true); err == nil {
		t.Fatal("migrate, while the safety copy cannot get its name: no error, want the error of the copy")
	}
	if left := beside(t, f.Store); !slices.Equal(left, []string{beforeMigration}) {
		t.Errorf("files beside the database after the failed copy: %v, want only the folder that was in the copy's way", left)
	}
	var version int
	if err := f.write.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != len(list) {
		t.Errorf("user_version after the failed copy: %d, error %v, want the version from before the migration", version, err)
	}
}

// The same for the copy of a database that a restore replaces: the restore
// is given up, the database stays, and no unfinished copy is left.
func TestRestoreRemovesCopyItCouldNotFinish(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	path := snapshot(t, f.Store)
	f.checkIn(t, 2, "Grace Hopper", t0.Add(time.Hour))
	old := headOf(t, f.Store)
	if err := stage(t, f.Store, path); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := os.Mkdir(f.sibling(beforeRestore), 0o700); err != nil {
		t.Fatal(err)
	}
	if replaced, err := ApplyPending(t.Context(), f.path, t0.Add(2*time.Hour)); replaced != nil || err == nil {
		t.Fatalf("ApplyPending, while the safety copy cannot get its name: replacement %+v, error %v, want none and the error of the copy", replaced, err)
	}
	s := reopen(t, f.path)
	if left := beside(t, s); !slices.Equal(left, []string{beforeRestore}) {
		t.Errorf("files beside the database after the failed copy: %v, want only the folder that was in the copy's way", left)
	}
	if head := headOf(t, s); head != old {
		t.Errorf("the chain head after the restore that was given up: %+v, want %+v", head, old)
	}
}

// A process stopped while writing a safety copy leaves a file that is never
// a copy, so it does not wait seven days.
func TestUnfinishedSafetyCopiesAreRemovedAtOnce(t *testing.T) {
	t.Parallel()
	f := setup(t)
	left := []string{
		unfinished(beforeMigration), unfinished(beforeRestore), unfinished(beforeReset),
		unfinished(beforeRestore) + "-journal", beforeReset,
	}
	for _, name := range left {
		path := f.sibling(name)
		if err := os.WriteFile(path, []byte("a copy"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, t0, t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.ExpireSafetyCopies(t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if left := beside(t, f.Store); !slices.Equal(left, []string{beforeReset}) {
		t.Errorf("files left a minute after they were written: %v, want only the finished safety copy", left)
	}
}

func TestSafetyCopiesAreRemovedAfterSevenDays(t *testing.T) {
	t.Parallel()
	f := setup(t)
	dir := filepath.Dir(f.path)
	made := t0
	for _, name := range []string{beforeMigration, beforeRestore, beforeReset, "someone-elses.db"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("a copy"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, made, made); err != nil {
			t.Fatal(err)
		}
	}
	// One copy is newer than the others.
	newer := made.Add(24 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, beforeReset), newer, newer); err != nil {
		t.Fatal(err)
	}

	if err := f.ExpireSafetyCopies(made.Add(safetyCopyLife)); err != nil {
		t.Fatal(err)
	}
	if left := beside(t, f.Store); len(left) != 4 {
		t.Errorf("files left when the copies are exactly safetyCopyLife old: %v, want all 4", left)
	}
	if err := f.ExpireSafetyCopies(made.Add(safetyCopyLife + time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Only the store's own copies are removed, and only the old ones.
	if left := beside(t, f.Store); !slices.Equal(left, []string{beforeReset, "someone-elses.db"}) {
		t.Errorf("files left one minute after safetyCopyLife: %v, want the newer safety copy and someone-elses.db", left)
	}
}

func TestStageRestoreAcceptsAnalyzedSnapshot(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	path := snapshot(t, f.Store)
	// Optimize leaves sqlite_stat1, which is not in the record's schema.
	edit(t, path, "ANALYZE")
	if err := stage(t, f.Store, path); err != nil {
		t.Errorf("staging a snapshot that contains the table sqlite_stat1: %v", err)
	}
}

// A snapshot of every released schema version can be restored, the first
// included; the start that puts it in place migrates it.
func TestRestoreOfSnapshotWithTheFirstSchemaVersion(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "first.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(list[0].apply(ctx, db), db.Close()); err != nil {
		t.Fatal(err)
	}
	s := open(t)
	if err := stage(t, s, path); err != nil {
		t.Fatalf("staging a snapshot with schema version 1: %v", err)
	}
	s.Close()
	if replaced, err := ApplyPending(ctx, s.path, t0); err != nil || replaced == nil {
		t.Fatalf("ApplyPending: replacement %+v, error %v, want a replacement and no error", replaced, err)
	}
	var version int
	if err := reopen(t, s.path).read.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != len(list) {
		t.Errorf("the schema version of the restored database: %d, error %v, want %d, the installed version", version, err, len(list))
	}
}

// called counts the calls of the function that a spoiled upload names.
var called atomic.Int64

// Every connection of the test program has the function probe, which is not
// marked as safe for a schema to call. It is registered before any test
// runs: the driver reads its functions for each new connection without a
// lock.
func init() {
	sqlite.MustRegisterDeterministicScalarFunction("probe", 1, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
		called.Add(1)
		return int64(1), nil
	})
}

// An upload is anyone's file. Nothing that its schema names is run while it
// is checked: here a function that the entries of an index are made with.
func TestStageRestoreRunsNoFunctionThatTheUploadNames(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	path := snapshot(t, f.Store)
	// The integrity check makes each row's index entry again, to compare it
	// with the one in the index.
	edit(t, path, "CREATE TABLE trap (n INTEGER)", "CREATE INDEX trap_n ON trap (probe(n))", "INSERT INTO trap VALUES (1)")
	before := called.Load()
	if before == 0 {
		t.Fatal("the insert into the table did not call the function of its index")
	}
	err := stage(t, f.Store, path)
	var refused Refused
	if !errors.As(err, &refused) || called.Load() != before {
		t.Errorf("StageRestore of a file with an index that calls a function: error %v, %d calls of the function; want a Refused error and no call", err, called.Load()-before)
	}
}

// A restore changes the record, not which tablets are enrolled: revoked
// stays revoked, enrolled stays enrolled, never-enrolled is not copied, and
// a browser's key stays on its row in this installation.
func TestRestoreKeepsCurrentKioskEnrollment(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := fixture{Store: open(t)}
	key := bytes.Repeat([]byte{7}, 32)
	f.kiosk, f.token = enrolled(t, f.Store, "NYC", "Lobby", key, t0)
	path := snapshot(t, f.Store)
	later := t0.Add(time.Minute)
	if err := f.RevokeKiosk(ctx, f.kiosk.ID, later); err != nil {
		t.Fatal(err)
	}
	// The revoked tablet's browser enrolled again as the second tablet.
	dock, second := enrolled(t, f.Store, "STL", "Dock", key, later)
	if _, _, err := f.CreateKiosk(ctx, "STL", "Spare", later); err != nil {
		t.Fatal(err)
	}
	// One more tablet was enrolled since the snapshot, after the others.
	gate, third := enrolled(t, f.Store, "STL", "Gate", nil, later.Add(time.Second))
	if err := stage(t, f.Store, path); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := ApplyPending(ctx, f.path, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	s := reopen(t, f.path)
	if _, err := s.KioskByToken(ctx, f.token); !errors.Is(err, ErrNotFound) {
		t.Errorf("KioskByToken for the kiosk that was revoked after the snapshot: error %v, want ErrNotFound", err)
	}
	if k, err := s.KioskByToken(ctx, second); err != nil || k.ID != dock.ID || k.Site != "STL" || k.Label != "Dock" || !bytes.Equal(k.Key, key) {
		t.Errorf("KioskByToken for the kiosk that was enrolled after the snapshot: %+v, error %v, want the number %d, the site STL, the label Dock and the browser's key", k, err, dock.ID)
	}
	if k, err := s.KioskByKey(ctx, key); err != nil || k.Label != "Dock" {
		t.Errorf("KioskByKey after the restore: %+v, error %v, want the kiosk with the label Dock", k, err)
	}
	if k, err := s.KioskByToken(ctx, third); err != nil || k.ID != gate.ID || k.Label != "Gate" {
		t.Errorf("KioskByToken for the second kiosk that was enrolled after the snapshot: %+v, error %v, want the kiosk with the number %d and the label Gate", k, err, gate.ID)
	}
	if list, err := s.Kiosks(ctx); err != nil || len(list) != 3 {
		t.Errorf("kiosks after the restore: %+v, error %v, want 3", list, err)
	}
	if report, err := s.Verify(ctx, nil); err != nil || !report.OK() {
		t.Errorf("Verify after the restore: %+v, error %v, want no problems", report, err)
	}
}

// A tablet revoked here stays so, whichever snapshots are restored after
// another, and one in use is one tablet still. The first may not know the
// tablet, or have given its number to another, so that it gets a new one, and
// the second is from before the change. In each the tablet has a twin: a form
// sent twice registers a tablet twice within a second.
func TestLaterRestoreFindsKioskAgain(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{7}, 32)
	const revokedBefore, revokedBetween, newCookie = "revoked before both", "revoked between them", "given a new cookie between them"
	for _, own := range []bool{true, false} {
		for _, change := range []string{revokedBefore, revokedBetween, newCookie} {
			first := "a snapshot of another installation"
			if own {
				first = "an older snapshot"
			}
			t.Run(change+", first "+first, func(t *testing.T) {
				t.Parallel()
				ctx := t.Context()
				s, theirs := open(t), open(t)
				enrolled(t, s, "NYC", "Lobby", nil, t0)
				early := snapshot(t, s)
				if !own {
					for i := range 3 {
						enrolled(t, theirs, "PIT", "Lobby", nil, t0.Add(time.Duration(i)*time.Second))
					}
					early = snapshot(t, theirs)
				}
				later := t0.Add(time.Minute)
				if _, _, err := s.CreateKiosk(ctx, "STL", "Gate", later); err != nil {
					t.Fatal(err)
				}
				gate, token := enrolled(t, s, "STL", "Gate", key, later)
				late := snapshot(t, s)

				revoke := func(id int64) {
					t.Helper()
					if err := s.RevokeKiosk(ctx, id, later.Add(time.Minute)); err != nil {
						t.Fatal(err)
					}
				}
				if change == revokedBefore {
					revoke(gate.ID)
				}
				s = restore(t, s, early, later.Add(time.Hour))
				if change != revokedBefore {
					k, err := s.KioskByToken(ctx, token)
					if err != nil || (k.ID == gate.ID) != own {
						t.Fatalf("the tablet after the first restore: %+v, error %v; want it enrolled, and its number still %d: %v", k, err, gate.ID, own)
					}
					if change == revokedBetween {
						revoke(k.ID)
					} else if token, err = s.Reenroll(ctx, k.ID); err != nil {
						t.Fatal(err)
					}
				}
				s = restore(t, s, late, later.Add(2*time.Hour))

				_, byToken := s.KioskByToken(ctx, token)
				_, byKey := s.KioskByKey(ctx, key)
				if change == newCookie {
					if byToken != nil || byKey != nil {
						t.Errorf("the tablet in use after the second restore: by its token, error %v, by its key, error %v, want no error", byToken, byKey)
					}
				} else if !errors.Is(byToken, ErrNotFound) || !errors.Is(byKey, ErrNotFound) {
					t.Errorf("the revoked tablet after the second restore: by its token, error %v, by its key, error %v, want ErrNotFound for both", byToken, byKey)
				}
				list, err := s.Kiosks(ctx)
				list = slices.DeleteFunc(list, func(k Kiosk) bool { return k.Site != "STL" || k.EnrolledAt.IsZero() })
				if err != nil || len(list) != 1 || list[0].RevokedAt.IsZero() != (change == newCookie) {
					t.Errorf("the tablet's rows after the second restore: %+v, error %v, want one, revoked: %v", list, err, change != newCookie)
				}
			})
		}
	}
}

// Another installation numbers its tablets independently: the local tablet
// gets a new number where the snapshot's has its own, which its events use.
func TestRestoreFromOtherInstallationKeepsBothKiosks(t *testing.T) {
	t.Parallel()
	for name, first := range map[string]struct {
		site string
		at   time.Time
	}{
		"registered at another time": {"NYC", t0.Add(time.Hour)},
		"registered at another site": {"PIT", t0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			elsewhere := setup(t)
			elsewhere.checkIn(t, 1, "Ada Lovelace", t0)
			path := snapshot(t, elsewhere.Store)

			here := open(t)
			lobby, token := enrolled(t, here, first.site, "Lobby", nil, first.at)
			if lobby.ID != elsewhere.kiosk.ID {
				t.Fatalf("the two installations' first kiosks have the numbers %d and %d, want one number", lobby.ID, elsewhere.kiosk.ID)
			}
			dock, second := enrolled(t, here, "NYC", "Dock", nil, t0.Add(time.Hour+time.Minute))
			s := restore(t, here, path, t0.Add(2*time.Hour))
			theirs, err := s.KioskByToken(ctx, elsewhere.token)
			if err != nil || theirs.ID != elsewhere.kiosk.ID {
				t.Errorf("KioskByToken for the snapshot's kiosk: %+v, error %v, want the ID it has in the snapshot", theirs, err)
			}
			ours, err := s.KioskByToken(ctx, token)
			if err != nil || ours.ID == theirs.ID || ours.Label != "Lobby" {
				t.Errorf("KioskByToken for the kiosk that was enrolled in this installation: %+v, error %v, want the label Lobby and an ID other than the ID of the snapshot's kiosk", ours, err)
			}
			if k, err := s.KioskByToken(ctx, second); err != nil || k.ID != dock.ID || k.Label != "Dock" {
				t.Errorf("KioskByToken for the kiosk whose number the snapshot does not have: %+v, error %v, want the label Dock and the ID %d, as before", k, err, dock.ID)
			}
		})
	}
}

// The completing start copies the tablets a second time; one the first
// start renumbered keeps its browser's key, so it can still get a cookie.
func TestRestoreCompletedBySecondStartKeepsKioskKey(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	elsewhere := setup(t)
	path := snapshot(t, elsewhere.Store)

	here := open(t)
	key := bytes.Repeat([]byte{7}, 32)
	_, token := enrolled(t, here, "NYC", "Lobby", key, t0.Add(time.Hour))
	if err := stage(t, here, path); err != nil {
		t.Fatal(err)
	}
	here.Close()

	// The first start does every step except the rename.
	dir, err := os.OpenRoot(filepath.Dir(here.path))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	note, err := dir.ReadFile(pendingNote)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replace(ctx, dir, here.path, note, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if replaced, err := ApplyPending(ctx, here.path, t0.Add(3*time.Hour)); err != nil || replaced == nil {
		t.Fatalf("ApplyPending after the interrupted start: replacement %+v, error %v, want a replacement and no error", replaced, err)
	}

	s := reopen(t, here.path)
	ours, err := s.KioskByToken(ctx, token)
	if err != nil || ours.ID == elsewhere.kiosk.ID || !bytes.Equal(ours.Key, key) {
		t.Errorf("the kiosk that was enrolled in this installation, after the second start: %+v, error %v, want a number other than the snapshot's kiosk has, and the key of its browser", ours, err)
	}
	if k, err := s.KioskByKey(ctx, key); err != nil || k.ID != ours.ID {
		t.Errorf("KioskByKey after the second start: %+v, error %v, want the kiosk that was enrolled in this installation", k, err)
	}
	if list, err := s.Kiosks(ctx); err != nil || len(list) != 2 {
		t.Errorf("kiosks after the second start: %+v, error %v, want 2", list, err)
	}
}

// Every restore leaves its own event, even over an empty database, whose
// chain head every empty database shares.
func TestRestoreOfSnapshotThatEndsWithRestoreEvent(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	first := snapshot(t, f.Store)

	// This snapshot ends with a restore event.
	f.Store = restore(t, f.Store, first, t0.Add(time.Hour))
	second := snapshot(t, f.Store)
	saved := headOf(t, f.Store)
	f.checkIn(t, 2, "Grace Hopper", t0.Add(2*time.Hour))
	old := headOf(t, f.Store)
	s := restore(t, f.Store, second, t0.Add(3*time.Hour))
	if ev := lastEvent(t, s); ev.Type != visit.Restore || ev.Seq != saved.Seq+1 || ev.PrevHash != saved.Hash || ev.ReplacedHead != old.Hash {
		t.Errorf("the last event after the second restore: %+v, want a restore event appended to the snapshot's chain (after event %d) that records the replaced chain head %s", ev, saved.Seq, old.Hash)
	}
	// Only the same replacement of the same record is a repeat, as an
	// interrupted start makes one. A reset of the record that a restore
	// replaced is another replacement, and leaves its own event.
	head := headOf(t, s)
	if repeated, err := s.markReplaced(ctx, visit.Restore, old.Hash, t0.Add(4*time.Hour)); err != nil || repeated != head {
		t.Errorf("the chain head after the same restore was marked again: %+v, error %v, want it unchanged at %+v", repeated, err, head)
	}
	if _, err := s.markReplaced(ctx, visit.Reset, old.Hash, t0.Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ev := lastEvent(t, s); ev.Type != visit.Reset || ev.Seq != head.Seq+1 || ev.ReplacedHead != old.Hash {
		t.Errorf("the last event after a reset that names the head the restore named: %+v, want a reset event after event %d that records the replaced chain head %s", ev, head.Seq, old.Hash)
	}

	// Over empty databases both restores replace the same head.
	once := restore(t, open(t), first, t0.Add(time.Hour))
	again := snapshot(t, once)
	saved = headOf(t, once)
	twice := restore(t, open(t), again, t0.Add(2*time.Hour))
	if ev := lastEvent(t, twice); ev.Type != visit.Restore || ev.Seq != saved.Seq+1 || ev.PrevHash != saved.Hash || ev.ReplacedHead != visit.GenesisHash {
		t.Errorf("the last event after the second restore over an empty database: %+v, want a restore event appended to the snapshot's chain (after event %d) that records the chain head of an empty database", ev, saved.Seq)
	}
	if report, err := twice.Verify(ctx, &saved); err != nil || !report.OK() {
		t.Errorf("Verify after the second restore over an empty database, against the snapshot's chain head: %+v, error %v, want no problems", report, err)
	}

	// So do both over databases that cannot be read: each names no head.
	unreadable := func(path string, at time.Time) *Store {
		t.Helper()
		s := open(t)
		if err := stage(t, s, path); err != nil {
			t.Fatal(err)
		}
		s.Close()
		if err := os.WriteFile(s.path, []byte("This was a database, and is one no longer."), 0o600); err != nil {
			t.Fatal(err)
		}
		if replaced, err := ApplyPending(ctx, s.path, at); err != nil || replaced == nil || replaced.Unread == nil {
			t.Fatalf("ApplyPending over an unreadable database: replacement %+v, error %v, want a replacement with Unread set", replaced, err)
		}
		return reopen(t, s.path)
	}
	once = unreadable(first, t0.Add(time.Hour))
	again = snapshot(t, once)
	saved = headOf(t, once)
	if ev := lastEvent(t, unreadable(again, t0.Add(2*time.Hour))); ev.Type != visit.Restore || ev.Seq != saved.Seq+1 || ev.ReplacedHead != "" {
		t.Errorf("the last event after the second restore over an unreadable database: %+v, want a new restore event after event %d, with no replaced chain head", ev, saved.Seq)
	}
}

// An upload left mid-check holds guests' details; a start that cannot
// delete all of it says so.
func TestApplyPendingReportsUploadItCannotDelete(t *testing.T) {
	t.Parallel()
	s := open(t)
	s.Close()
	// A folder that is not empty stands in for a file that cannot be deleted.
	stuck := s.sibling(uploadFile + "-journal")
	if err := os.Mkdir(stuck, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stuck, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if replaced, err := ApplyPending(t.Context(), s.path, t0); replaced != nil || err == nil {
		t.Errorf("ApplyPending with a part of an upload that cannot be deleted: replacement %+v, error %v, want nil and an error", replaced, err)
	}
}
