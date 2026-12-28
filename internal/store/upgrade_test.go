package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// TestUpgradeAndRollBack is the upgrade test of docs/design/README.md: release N-1 writes,
// N migrates and writes, then N-1 (after a rollback) writes again, and each
// step's chain verifies against the previous step's head.
//
// N-1 is this binary; N adds one migration of the only kind the design
// allows: a nullable column on a table the older release writes, plus a
// table and an index. It renames, drops and retypes nothing.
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

	// Release N migrates a copy at startup, then writes to the new table.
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

	// Release N-1 after a rollback opens the newer schema without migrating
	// it and reads and writes as before.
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

	// Release N again: nothing left to migrate, and the record includes what
	// the older release wrote.
	if err := old.migrate(ctx, append(list, next), true); err != nil {
		t.Fatal(err)
	}
	if report := old.verify(t, &third); !report.OK() || report.Events != third.Seq {
		t.Fatalf("Verify after the second upgrade to release N: report %+v, want OK with every event up to the chain head after the rollback", report)
	}
}

// After a rollback the database still has the new columns and the events of
// the newer release, and the older one goes on with both. Its inserts name
// their columns, so that a new one takes its default, and an event of a type
// it does not know changes no visit: a guest on site stays on the check-out
// list, is closed at midnight and is purged in time.
func TestRolledBackReleaseIgnoresNewColumnsAndEventTypes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	s := open(t)
	tables := tableNames(t, s)
	var added strings.Builder
	for _, table := range tables {
		fmt.Fprintf(&added, "ALTER TABLE %[1]s ADD COLUMN newer TEXT; ALTER TABLE %[1]s ADD COLUMN newer_count INTEGER NOT NULL DEFAULT 1;\n", table)
	}
	next := migration{version: len(list) + 1, name: "next.sql", sql: added.String()}
	if err := s.migrate(ctx, append(list, next), false); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// The older release writes a row of every table.
	f := fit(t, reopen(t, s.path))
	host, _, err := f.SeeSourceUser(ctx, SourceLDAP, "guid-hal", Listed{Name: "Hal Host", Role: RoleHost}, t0)
	if err != nil {
		t.Fatal(err)
	}
	_, signedIn := f.CreateSession(ctx, through(host), t0)
	if err := errors.Join(signedIn,
		f.SetUserSites(ctx, host.ID, []string{"NYC"}),
		f.PutSite(ctx, Site{Code: "NYC", Name: "New York", Zone: "America/New_York"}),
		f.PutSettings(ctx, map[string]string{"organization": "Example Aerospace"}),
		f.SetSitePeople(ctx, "NYC", []Person{{Key: "sam@example.com", Name: "Sam Host", Mail: "sam@example.com", UPN: "sam@example.com"}}),
	); err != nil {
		t.Fatal(err)
	}
	var used Expected
	for _, name := range []string{"Katherine Johnson", "Ada Lovelace"} {
		used, err = f.Expect(ctx, Expected{Site: "NYC", Day: "2026-12-10", Name: name, Company: "Acme", Host: "Sam Host",
			Person: Person{Name: "Sam Host", Mail: "sam@example.com"}, Purpose: "Meeting", EnteredBy: "Hal Host"}, t0)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.SHA256, used.ID, true, t0); err != nil {
		t.Fatal(err)
	}
	f.checkIn(t, 2, "Grace Hopper", t0)
	f.checkIn(t, 3, "Stayed Over", midnight.Add(-time.Hour))
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(2), midnight, t0); err != nil {
		t.Fatal(err)
	}

	// The newest event of each of the three visits is the newer release's.
	err = f.tx(ctx, func(tx *sql.Tx) error {
		end := chainEnd{tx: tx}
		for n := 1; n <= 3; n++ {
			if err := end.append(ctx, visit.Event{VisitID: storetest.VisitID(n), Type: "of_a_newer_release", Site: "NYC", At: t0}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	inside, err := f.OpenVisits(ctx, "NYC", midnight)
	if err != nil || len(inside) != 1 || inside[0].ID != storetest.VisitID(1) {
		t.Errorf("the check-out list: %+v, error %v, want visit 1 alone", inside, err)
	}
	today, err := f.Today(ctx, []SiteDay{{Site: "NYC", Since: midnight, Day: "2026-12-10"}})
	if want := []Day{{Visits: 2, Open: 1, Expected: 1}}; err != nil || !slices.Equal(today, want) {
		t.Errorf("the counts of the day: %+v, error %v, want %+v", today, err, want)
	}
	if left, err := f.Visit(ctx, storetest.VisitID(2)); err != nil || left.State != StateCheckedOut {
		t.Errorf("the visit that was checked out: %+v, error %v, want the state %q", left, err, StateCheckedOut)
	}
	if closed, err := f.AutoClose(ctx, "NYC", midnight, t0); err != nil || closed != 1 {
		t.Errorf("AutoClose with a visit of yesterday open: closed %d, error %v, want 1", closed, err)
	}
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(1), midnight, t0); err != nil {
		t.Errorf("check-out of the guest on site: %v", err)
	}
	if purged, err := f.Purge(ctx, midnight, t0); err != nil || purged != 1 {
		t.Errorf("Purge with the details of a visit of yesterday: purged %d, error %v, want 1", purged, err)
	}
	if report := f.verify(t, nil); !report.OK() || report.Events != 11 {
		t.Errorf("Verify: %+v, want no problems in 11 events", report)
	}
	for _, table := range tables {
		// directory_person is no longer written.
		if n := count(t, f.Store, "SELECT COUNT(*) FROM "+table+" WHERE newer IS NULL AND newer_count = 1"); n == 0 && table != "directory_person" {
			t.Errorf("this test writes no row of the table %s: add the operation that does", table)
		}
	}
}
