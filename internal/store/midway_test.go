package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
)

// These tests fail an operation that writes several rows in the middle: a
// statement after the first write fails, or the request is canceled between
// two statements. The operation must report the failure and leave every
// table exactly as it was, so that no event exists without its details or
// the other way round, and no sync is half applied. The same operation then
// succeeds once the database works, with no second event.

// headRead is the text of the statement that reads the chain's head. Inside
// a write it comes before the insert of each event.
const headRead = "SELECT seq, row_hash FROM event ORDER BY seq DESC LIMIT 1"

// everything returns every row of every table, all columns, as text. Two
// calls that return the same text saw the same database, whatever a failed
// operation did in between.
func everything(t *testing.T, s *Store) string {
	t.Helper()
	ctx := t.Context()
	rows, err := s.read.QueryContext(ctx, "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite%' ORDER BY name")
	tables, err := collect(rows, err, scanText)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, table := range tables {
		columns := columnsOf(t, s, table)
		order := make([]string, len(columns))
		for i := range columns {
			order[i] = fmt.Sprint(i + 1)
		}
		rows, err := s.read.QueryContext(ctx, "SELECT * FROM "+table+" ORDER BY "+strings.Join(order, ", "))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s:\n", table)
		for rows.Next() {
			values := make([]any, len(columns))
			into := make([]any, len(columns))
			for i := range values {
				into[i] = &values[i]
			}
			if err := rows.Scan(into...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%v\n", values)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
	}
	return b.String()
}

// cancelAt calls then once the nth query whose text contains fragment has
// been read, counting from 1. storetest follows one query; each one that is
// followed plants the next.
func cancelAt(faults *storetest.Faults, fragment string, n int, then func()) {
	if n <= 1 {
		faults.After(fragment, then)
		return
	}
	faults.After(fragment, func() { cancelAt(faults, fragment, n-1, then) })
}

// count returns the result of a query that counts rows.
func count(t *testing.T, s *Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.read.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// intact fails the test unless the record verifies with no problem and has
// the given number of events.
func intact(t *testing.T, s *Store, events int64, when string) {
	t.Helper()
	report, err := s.Verify(t.Context(), nil)
	if err != nil || !report.OK() || report.Events != events {
		t.Errorf("Verify %s: %d events, problems %q, error %v, want %d events and no problem", when, report.Events, report.Problems, err, events)
	}
}

// midway is one way to break an operation in the middle. plant sets up the
// fault; cancel stops the request's context. A case with canceled set
// expects the context's error, the others errBroken.
type midway struct {
	name     string
	canceled bool
	plant    func(faults *storetest.Faults, cancel func())
}

// broken fails the statement after skip earlier ones with the fragment.
func broken(fragment string, skip int) midway {
	return midway{
		name:  fmt.Sprintf("%q fails after %d", fragment, skip),
		plant: func(faults *storetest.Faults, _ func()) { faults.Fail(fragment, skip, errBroken) },
	}
}

// canceledAfter cancels the request once the nth query with the fragment was
// read, so that the statement after it meets a canceled context.
func canceledAfter(fragment string, n int) midway {
	return midway{
		name:     fmt.Sprintf("canceled after query %d with %q", n, fragment),
		canceled: true,
		plant:    func(faults *storetest.Faults, cancel func()) { cancelAt(faults, fragment, n, cancel) },
	}
}

// operation is a write that several statements make. prepare builds the
// state it starts from and returns what run needs; run is the operation;
// done checks the state after the run that succeeded.
type operation struct {
	name    string
	prepare func(t *testing.T, f fixture) string
	run     func(ctx context.Context, f fixture, arg string) error
	done    func(t *testing.T, f fixture, arg string)
	ways    []midway
}

// checkMidway runs each operation once for each way to break it, each in a
// database of its own: the failed run must change nothing, and a second run
// must do the whole operation once.
func checkMidway(t *testing.T, operations []operation) {
	t.Helper()
	for _, op := range operations {
		for _, way := range op.ways {
			t.Run(op.name+": "+way.name, func(t *testing.T) {
				t.Parallel()
				s, faults := breakable(t)
				f := fit(t, s)
				arg := op.prepare(t, f)
				before, head := everything(t, s), headOf(t, s)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				way.plant(faults, cancel)
				err := op.run(ctx, f, arg)
				switch {
				case way.canceled && !errors.Is(err, context.Canceled):
					t.Errorf("%s, canceled in the middle: error %v, want context.Canceled", op.name, err)
				case !way.canceled && !errors.Is(err, errBroken):
					t.Errorf("%s with a statement that fails: error %v, want %v", op.name, err, errBroken)
				}
				if after := everything(t, s); after != before {
					t.Errorf("the database after the failed %s differs from the database before it:\nbefore:\n%s\nafter:\n%s", op.name, before, after)
				}
				if after := headOf(t, s); after != head {
					t.Errorf("the chain head after the failed %s: %+v, was %+v", op.name, after, head)
				}
				intact(t, s, head.Seq, "after the failed "+op.name)
				if err := op.run(t.Context(), f, arg); err != nil {
					t.Fatalf("%s once the database works: %v", op.name, err)
				}
				op.done(t, f, arg)
			})
		}
	}
}

// A check-in from an expected guest's entry stores the details, the event,
// the person the Host picked, and removes the entry. A failure at any of
// these leaves no trace of the visit and keeps the entry for the retry.
func TestCheckInThatFailsMidwayLeavesNothing(t *testing.T) {
	t.Parallel()
	guest := detail(1, "Ada Lovelace")
	checkIn := func(ctx context.Context, f fixture, entry string) error {
		repeat, err := f.CheckIn(ctx, f.kiosk, guest, f.nda.ID, entry, true, t0)
		if err == nil && repeat {
			return errors.New("the check-in was taken for a repeat")
		}
		return err
	}
	checkMidway(t, []operation{{
		name: "CheckIn",
		prepare: func(t *testing.T, f fixture) string {
			e, err := f.Expect(t.Context(), Expected{Site: "NYC", Day: "2026-12-10", Name: guest.Name, Host: guest.Host,
				Person: Person{Name: guest.Host, Mail: "sam@example.com"}, Purpose: "Meeting", EnteredBy: "Sam Host"}, t0)
			if err != nil {
				t.Fatal(err)
			}
			return e.ID
		},
		run: checkIn,
		done: func(t *testing.T, f fixture, entry string) {
			if v, err := f.Visit(t.Context(), guest.VisitID); err != nil || v.Detail.Name != guest.Name {
				t.Errorf("the visit after the second check-in: %+v, error %v, want the guest's details", v, err)
			}
			if _, err := f.ExpectedGuest(t.Context(), entry); !errors.Is(err, ErrNotFound) {
				t.Errorf("the expected guest after the check-in: error %v, want ErrNotFound", err)
			}
			if n := count(t, f.Store, "SELECT COUNT(*) FROM visit_person WHERE visit_id = ?", guest.VisitID); n != 1 {
				t.Errorf("people picked for the visit: %d, want 1", n)
			}
			intact(t, f.Store, 2, "after the second check-in")
		},
		ways: []midway{
			broken("INSERT INTO visitor_detail", 0),
			broken(headRead, 0),
			broken("INSERT INTO event (", 0),
			broken("INSERT INTO visit_person", 0),
			broken("DELETE FROM expected_guest WHERE id = ? AND site = ?", 0),
			// The details are written, and the event is next.
			canceledAfter(headRead, 1),
		},
	}})
}

// latestRead is the text of the query that reads a visit's newest
// state-changing event inside a check-out or an undo.
const latestRead = "type IN " + stands + " ORDER BY seq DESC LIMIT 1"

// The three operations that close or reopen a visit read the visit and append
// one event. A failure between the read and the append, or of the append,
// changes nothing, and the retry appends the event once.
func TestCheckOutThatFailsMidwayLeavesNothing(t *testing.T) {
	t.Parallel()
	id := storetest.VisitID(1)
	out := t0.Add(time.Hour)
	ways := []midway{
		broken(latestRead, 0),
		broken(headRead, 0),
		broken("INSERT INTO event (", 0),
		canceledAfter(latestRead, 1),
		canceledAfter(headRead, 1),
	}
	open := func(t *testing.T, f fixture) string {
		f.checkIn(t, 1, "Ada Lovelace", t0)
		return ""
	}
	checkedOut := func(t *testing.T, f fixture) string {
		open(t, f)
		if err := f.CheckOut(t.Context(), f.kiosk, id, midnight, out); err != nil {
			t.Fatal(err)
		}
		return ""
	}
	state := func(want State, events int64) func(t *testing.T, f fixture, _ string) {
		return func(t *testing.T, f fixture, _ string) {
			if v, err := f.Visit(t.Context(), id); err != nil || v.State != want {
				t.Errorf("the visit after the retry: %+v, error %v, want state %q", v, err, want)
			}
			intact(t, f.Store, events, "after the retry")
		}
	}
	checkMidway(t, []operation{
		{
			name:    "CheckOut",
			prepare: open,
			run: func(ctx context.Context, f fixture, _ string) error {
				return f.CheckOut(ctx, f.kiosk, id, midnight, out)
			},
			done: state(StateCheckedOut, 3),
			ways: ways,
		},
		{
			name:    "UndoCheckOut",
			prepare: checkedOut,
			run: func(ctx context.Context, f fixture, _ string) error {
				return f.UndoCheckOut(ctx, f.kiosk, id, out.Add(time.Second))
			},
			done: state(StateOpen, 4),
			ways: ways,
		},
		{
			name:    "StaffCheckOut",
			prepare: open,
			run: func(ctx context.Context, f fixture, _ string) error {
				return f.StaffCheckOut(ctx, id, User{Role: RoleAdministrator}, out)
			},
			done: state(StateClosedByStaff, 3),
			ways: ways,
		},
	})
}

// One purge run deletes the details of each visit due and appends its purge
// event, all in one transaction. A failure at the third visit purges none:
// no visit is left with its details deleted and no purge event, or with a
// purge event and its details still stored.
func TestPurgeThatFailsMidwayPurgesNothing(t *testing.T) {
	t.Parallel()
	const due = 5
	before := t0.Add(-24 * time.Hour)
	checkMidway(t, []operation{{
		name: "Purge",
		prepare: func(t *testing.T, f fixture) string {
			for n := range due {
				f.checkIn(t, n+1, fmt.Sprintf("Old Guest %d", n+1), t0.Add(-48*time.Hour))
			}
			f.checkIn(t, due+1, "New Guest", t0)
			return ""
		},
		run: func(ctx context.Context, f fixture, _ string) error {
			purged, err := f.Purge(ctx, before, t0)
			if err != nil && purged != 0 {
				return fmt.Errorf("reported %d visits purged with the error %w", purged, err)
			}
			if err == nil && purged != due {
				return fmt.Errorf("purged %d visits, want %d", purged, due)
			}
			return err
		},
		done: func(t *testing.T, f fixture, _ string) {
			if n := count(t, f.Store, "SELECT COUNT(*) FROM event WHERE type = 'purge'"); n != due {
				t.Errorf("purge events after the retry: %d, want %d", n, due)
			}
			if n := count(t, f.Store, "SELECT COUNT(*) FROM visitor_detail"); n != 1 {
				t.Errorf("visits with details after the retry: %d, want the 1 that was not due", n)
			}
			intact(t, f.Store, 2+due+due, "after the retry")
		},
		ways: []midway{
			broken("DELETE FROM visitor_detail WHERE visit_id = ?", 2),
			broken("INSERT INTO event (", 2),
			// The run reads the chain head once, at its first append.
			broken(headRead, 0),
			// The first visit's details are deleted, and its event is next.
			canceledAfter(headRead, 1),
		},
	}})
}

// A directory sync stores a source's whole list in one transaction: the
// accounts it no longer lists are removed and the new ones added. A failure
// at the third new account leaves the people as they were, also the one the
// list no longer has.
func TestSyncThatFailsMidwayChangesNothing(t *testing.T) {
	t.Parallel()
	listed := func(subjects ...string) map[string]Listed {
		people := map[string]Listed{}
		for _, subject := range subjects {
			people[subject] = Listed{Name: "Person " + subject, Role: RoleHost}
		}
		return people
	}
	subjects := func(t *testing.T, f fixture) string {
		t.Helper()
		rows, err := f.read.QueryContext(t.Context(), "SELECT subject FROM user_identity WHERE source = 'oidc' ORDER BY subject")
		list, err := collect(rows, err, scanText)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(list, " ")
	}
	const insertUser = "INSERT INTO user (source, subject, name, role, created_at)"
	checkMidway(t, []operation{{
		name: "KnowSourceUsers",
		prepare: func(t *testing.T, f fixture) string {
			if _, _, err := f.KnowSourceUsers(t.Context(), SourceOIDC, listed("oid-a", "oid-b"), t0); err != nil {
				t.Fatal(err)
			}
			return ""
		},
		run: func(ctx context.Context, f fixture, _ string) error {
			_, _, err := f.KnowSourceUsers(ctx, SourceOIDC, listed("oid-b", "oid-c", "oid-d", "oid-e", "oid-f"), t0.Add(time.Hour))
			return err
		},
		done: func(t *testing.T, f fixture, _ string) {
			if got, want := subjects(t, f), "oid-b oid-c oid-d oid-e oid-f"; got != want {
				t.Errorf("accounts after the retried sync: %s, want %s", got, want)
			}
			if n := count(t, f.Store, "SELECT COUNT(*) FROM user WHERE source = 'oidc'"); n != 5 {
				t.Errorf("rows of people after the retried sync: %d, want 5", n)
			}
		},
		ways: []midway{
			broken("DELETE FROM user_identity WHERE source = ? AND subject = ?", 0),
			broken(insertUser, 2),
			broken("INSERT INTO user_identity (source, subject, user_id, sign_in", 2),
			canceledAfter(insertUser, 3),
		},
	}})
}

// The people of a site are replaced in one transaction. A failure at the
// third person leaves the site with the people it had.
func TestSitePeopleThatFailMidwayAreNotReplaced(t *testing.T) {
	t.Parallel()
	people := func(names ...string) []Person {
		var list []Person
		for _, name := range names {
			list = append(list, Person{Key: strings.ToLower(name) + "@example.com", Name: name})
		}
		return list
	}
	checkMidway(t, []operation{{
		name: "SetSitePeople",
		prepare: func(t *testing.T, f fixture) string {
			if err := f.SetSitePeople(t.Context(), "NYC", people("Alma", "Bert")); err != nil {
				t.Fatal(err)
			}
			return ""
		},
		run: func(ctx context.Context, f fixture, _ string) error {
			return f.SetSitePeople(ctx, "NYC", people("Cleo", "Dana", "Emil", "Fern"))
		},
		done: func(t *testing.T, f fixture, _ string) {
			rows, err := f.read.QueryContext(t.Context(), "SELECT name FROM site_person WHERE site = 'NYC' ORDER BY name")
			names, err := collect(rows, err, scanText)
			if got, want := strings.Join(names, " "), "Cleo Dana Emil Fern"; err != nil || got != want {
				t.Errorf("the site's people after the retry: %s, error %v, want %s", got, err, want)
			}
		},
		ways: []midway{
			broken("DELETE FROM site_person WHERE site = ?", 0),
			broken("INSERT OR IGNORE INTO site_person", 2),
		},
	}})
}

// A record from before the chain covered the NDA texts gets one publish
// event for each text in one transaction. A failure at the second leaves no
// first event: a record with the events of some texts only would fail
// Verify for the others.
func TestRecordNDAsThatFailsMidwayAppendsNothing(t *testing.T) {
	t.Parallel()
	for _, way := range []midway{broken("INSERT INTO event (", 1), broken(headRead, 0), canceledAfter(headRead, 1)} {
		t.Run(way.name, func(t *testing.T) {
			t.Parallel()
			s, faults := breakable(t)
			edit(t, "file:"+s.path, olderText("Keep it confidential."), olderText("Keep it very confidential."))
			before := everything(t, s)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			way.plant(faults, cancel)
			if n, err := s.RecordNDAs(ctx, t0); err == nil || n != 0 {
				t.Errorf("RecordNDAs that fails at its second event: %d events, error %v, want 0 and an error", n, err)
			}
			if after := everything(t, s); after != before {
				t.Errorf("the database after the failed RecordNDAs differs:\nbefore:\n%s\nafter:\n%s", before, after)
			}
			if n, err := s.RecordNDAs(t.Context(), t0); err != nil || n != 2 {
				t.Errorf("RecordNDAs once the database works: %d events, error %v, want 2", n, err)
			}
			intact(t, s, 2, "after RecordNDAs")
		})
	}
}

// A restore copies this installation's tablets into the restored database in
// one transaction. A failure at the second tablet copies none, so that a
// tablet is never half carried over.
func TestRestoredTabletsThatFailMidwayAreNotCopied(t *testing.T) {
	t.Parallel()
	here := setup(t)
	if _, _, err := here.CreateKiosk(t.Context(), "NYC", "Side door", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := here.Enroll(t.Context(), mustCode(t, here, "PIT", "Front desk"), nil, t0); err != nil {
		t.Fatal(err)
	}
	tablets, err := here.tablets(t.Context())
	if err != nil || len(tablets) != 3 {
		t.Fatalf("the installation's tablets: %d, error %v, want 3", len(tablets), err)
	}
	s, faults := breakable(t)
	restored := fit(t, s)
	before := everything(t, s)
	faults.Fail("UPDATE OR IGNORE kiosk", 1, errBroken)
	if err := restored.keepTablets(t.Context(), tablets); !errors.Is(err, errBroken) {
		t.Errorf("keepTablets while the second tablet cannot be copied: error %v, want %v", err, errBroken)
	}
	if after := everything(t, s); after != before {
		t.Errorf("the restored database after the failed copy of the tablets differs:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if err := restored.keepTablets(t.Context(), tablets); err != nil {
		t.Fatal(err)
	}
	if _, err := restored.KioskByToken(t.Context(), here.token); err != nil {
		t.Errorf("the installation's tablet in the restored database: %v", err)
	}
}

// mustCode creates a kiosk and returns its one-time code.
func mustCode(t *testing.T, s fixture, site, label string) string {
	t.Helper()
	_, code, err := s.CreateKiosk(t.Context(), site, label, t0)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// A migration and the schema version it brings are one transaction. When
// the statement that sets the version fails after the migration's own
// statements ran, or one of those statements fails after the first, none of
// the migration stays: the next start applies it whole. The migrations
// before it stay applied, and the record goes on.
func TestMigrationThatFailsMidwayLeavesNoPartOfIt(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	ctx := t.Context()
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	first := migration{version: len(list) + 1, name: "first.sql", sql: "CREATE TABLE first_added (id INTEGER PRIMARY KEY) STRICT;"}
	second := migration{version: len(list) + 2, name: "second.sql", sql: `CREATE TABLE second_added (id INTEGER PRIMARY KEY) STRICT;
		CREATE INDEX second_added_id ON second_added (id);`}
	halfway := second
	halfway.sql = "CREATE TABLE second_added (id INTEGER PRIMARY KEY) STRICT; INSERT INTO no_such_table VALUES (1);"
	schema := func() (version int, tables string) {
		t.Helper()
		if err := f.write.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
			t.Fatal(err)
		}
		rows, err := f.write.QueryContext(ctx, "SELECT name FROM sqlite_schema WHERE name LIKE '%_added%' ORDER BY name")
		names, err := collect(rows, err, scanText)
		if err != nil {
			t.Fatal(err)
		}
		return version, strings.Join(names, " ")
	}

	faults.Fail(fmt.Sprintf("PRAGMA user_version = %d", second.version), 0, errBroken)
	if err := f.migrate(ctx, append(list, first, second), true); !errors.Is(err, errBroken) {
		t.Errorf("migrate while the second migration's version cannot be set: error %v, want %v", err, errBroken)
	}
	if version, tables := schema(); version != first.version || tables != "first_added" {
		t.Errorf("after the second migration failed at its version: version %d, tables %q, want %d and only first_added", version, tables, first.version)
	}
	if err := f.migrate(ctx, append(list, first, halfway), true); err == nil || !strings.Contains(err.Error(), "no such table") {
		t.Errorf("migrate with a migration whose second statement fails: error %v, want the error of that statement", err)
	}
	if version, tables := schema(); version != first.version || tables != "first_added" {
		t.Errorf("after the second migration failed at its second statement: version %d, tables %q, want %d and only first_added", version, tables, first.version)
	}
	// The safety copy is of the database before the start that failed.
	if _, err := os.Stat(f.sibling(beforeMigration)); err != nil {
		t.Errorf("the safety copy after the failed migration: %v, want it kept", err)
	}
	if err := f.migrate(ctx, append(list, first, second), true); err != nil {
		t.Fatalf("migrate once the database works: %v", err)
	}
	if version, tables := schema(); version != second.version || tables != "first_added second_added second_added_id" {
		t.Errorf("after the migration was applied: version %d, schema %q, want %d with both tables and the index", version, tables, second.version)
	}
	f.checkIn(t, 2, "Grace Hopper", t0.Add(time.Minute))
	intact(t, f.Store, 3, "after the migrations")
}
