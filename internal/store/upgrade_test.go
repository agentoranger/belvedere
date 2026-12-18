package store

import (
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
)

// TestUpgradeAndRollBack is the upgrade test described in the guide.
// Release N-1 writes records, release N migrates the database and writes
// more, and then release N-1 (after a rollback) continues writing. At each
// step the hash chain must verify against the chain head of the previous
// step.
//
// N-1 is this binary. N is this binary with one additional migration of the
// only kind the guide allows: it adds a nullable column to a table that the
// older release writes, and adds a table and an index. It renames, drops and
// retypes nothing.
func TestUpgradeAndRollBack(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	next := migration{version: len(list) + 1, name: "next.sql", sql: `
		ALTER TABLE visitor_detail ADD COLUMN badge TEXT;
		CREATE TABLE host (id INTEGER PRIMARY KEY, name TEXT NOT NULL) STRICT;
		CREATE INDEX host_name ON host (name);`}
	version := func(s *Store) int {
		t.Helper()
		var v int
		if err := s.read.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}

	// Release N-1.
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	if report := f.verify(t, nil); !report.OK() {
		t.Fatalf("Verify on release N-1: report %+v, want OK", report)
	}
	first := headOf(t, f.Store)

	// Release N: at startup it makes a copy of the database and migrates it,
	// then writes to the new table and column.
	if err := f.migrate(ctx, append(list, next), true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.write.ExecContext(ctx, "INSERT INTO host (name) VALUES ('Charles Babbage')"); err != nil {
		t.Fatal(err)
	}
	f.checkIn(t, 2, "Grace Hopper", t0.Add(time.Minute))
	if report := f.verify(t, &first); !report.OK() {
		t.Fatalf("Verify on release N against the chain head of release N-1: report %+v, want OK", report)
	}
	second := headOf(t, f.Store)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// Release N-1 again, as after a rollback. It opens the newer schema
	// without migrating it forward or back, and reads and writes the record
	// as before.
	old := fixture{Store: reopen(t, f.path), nda: f.nda, kiosk: f.kiosk, token: f.token}
	if got := version(old.Store); got != next.version {
		t.Errorf("after the rollback the schema is version %d, want %d", got, next.version)
	}
	old.checkIn(t, 3, "Katherine Johnson", t0.Add(2*time.Minute))
	if err := old.CheckOut(ctx, old.kiosk, storetest.VisitID(2), midnight, t0.Add(3*time.Minute)); err != nil {
		t.Errorf("check-out on release N-1 of a visit that release N checked in: %v", err)
	}
	if report := old.verify(t, &second); !report.OK() {
		t.Fatalf("Verify after the rollback against the chain head of release N: report %+v, want OK", report)
	}
	third := headOf(t, old.Store)
	var hosts int
	if err := old.read.QueryRow("SELECT COUNT(*) FROM host").Scan(&hosts); err != nil || hosts != 1 {
		t.Errorf("rows that release N wrote to the host table, counted after the rollback: %d rows, error %v, want 1", hosts, err)
	}

	// Release N once more, after the rollback: there is nothing left to
	// migrate, and the record includes what the older release wrote in the
	// meantime.
	if err := old.migrate(ctx, append(list, next), true); err != nil {
		t.Fatal(err)
	}
	if report := old.verify(t, &third); !report.OK() || report.Events != third.Seq {
		t.Fatalf("Verify after the second upgrade to release N: report %+v, want OK with every event up to the chain head after the rollback", report)
	}
}
