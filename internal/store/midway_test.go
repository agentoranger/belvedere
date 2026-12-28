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

// These tests break a multi-row write midway, by a failing statement or a
// canceled request. It must report the failure and leave every table as it
// was; the retry then succeeds with no second event.

// headRead reads the chain's head; inside a write it precedes each event's
// insert.
const headRead = "SELECT seq, row_hash FROM event ORDER BY seq DESC LIMIT 1"

// everything returns every row of every table as text, to compare before
// and after a failed operation.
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

// cancelAt calls then once the nth query (from 1) containing fragment has
// been read. storetest follows one query, so each plants the next.
func cancelAt(faults *storetest.Faults, fragment string, n int, then func()) {
	if n <= 1 {
		faults.After(fragment, then)
		return
	}
	faults.After(fragment, func() { cancelAt(faults, fragment, n-1, then) })
}

func count(t *testing.T, s *Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.read.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func intact(t *testing.T, s *Store, events int64, when string) {
	t.Helper()
	report, err := s.Verify(t.Context(), nil)
	if err != nil || !report.OK() || report.Events != events {
		t.Errorf("Verify %s: %d events, problems %q, error %v, want %d events and no problem", when, report.Events, report.Problems, err, events)
	}
}

// midway is one way to break an operation. A canceled case expects the
// context's error, the others errBroken.
type midway struct {
	name     string
	canceled bool
	plant    func(faults *storetest.Faults, cancel func())
}

func broken(fragment string, skip int) midway {
	return midway{
		name:  fmt.Sprintf("%q fails after %d", fragment, skip),
		plant: func(faults *storetest.Faults, _ func()) { faults.Fail(fragment, skip, errBroken) },
	}
}

// canceledAfter cancels once the nth query with the fragment was read, so
// the next statement meets a canceled context.
func canceledAfter(fragment string, n int) midway {
	return midway{
		name:     fmt.Sprintf("canceled after query %d with %q", n, fragment),
		canceled: true,
		plant:    func(faults *storetest.Faults, cancel func()) { cancelAt(faults, fragment, n, cancel) },
	}
}

// operation is a multi-statement write. prepare builds the start state and
// returns what run needs; done checks the state after the successful run.
type operation struct {
	name    string
	prepare func(t *testing.T, f fixture) string
	run     func(ctx context.Context, f fixture, arg string) error
	done    func(t *testing.T, f fixture, arg string)
	ways    []midway
}

// checkMidway runs each operation once per way to break it, each in its own
// database: the failed run changes nothing, and the retry does it once.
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

// A check-in from an expected guest's entry stores details, event and
// picked person and removes the entry; a failure keeps the entry for the
// retry.
func TestCheckInThatFailsMidwayLeavesNothing(t *testing.T) {
	t.Parallel()
	guest := detail(1, "Ada Lovelace")
	checkIn := func(ctx context.Context, f fixture, entry string) error {
		repeat, err := f.CheckIn(ctx, f.kiosk, guest, f.nda.SHA256, entry, true, t0)
		if repeat {
			return fmt.Errorf("the check-in was taken for a repeat, with the error %v", err)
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
			// The read that tells a repeat from a first request: a guest is
			// told the check-in worked only when the visit is in the record.
			broken("WHERE visit_id = ? AND type = 'check_in')", 0),
			broken("SELECT id, body_sha256 FROM nda_version", 0),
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

// latestRead reads a visit's newest state-changing event inside a check-out
// or an undo.
const latestRead = "type IN " + stands + " ORDER BY seq DESC LIMIT 1"

// The three operations that close or reopen a visit read it and append one
// event; a failure between or at the append changes nothing.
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

// One purge run is one transaction: a failure at the third visit purges
// none, so details and purge events never disagree.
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
			// After the first visit's delete, before its event.
			canceledAfter(headRead, 1),
		},
	}})
}

// The midnight close and the removal of a site close their visits in one
// transaction each, all or none. A close that failed but counted as done
// would leave its guests on site until the service starts again, because no
// later run looks for them. A visit that a removal left open would stay so
// until an Administrator closed it, because no run reads a removed site: here
// also one dated after the removal, as after a clock that was set back.
func TestCloseThatFailsMidwayClosesNothing(t *testing.T) {
	t.Parallel()
	const guests = 3
	arrive := func(t *testing.T, f fixture, last time.Time) {
		t.Helper()
		if err := f.PutSite(t.Context(), Site{Code: "NYC", Name: "New York", Zone: "America/New_York"}); err != nil {
			t.Fatal(err)
		}
		f.checkIn(t, 1, "Ada Lovelace", midnight.Add(-2*time.Hour))
		f.checkIn(t, 2, "Grace Hopper", midnight.Add(-time.Hour))
		f.checkIn(t, 3, "Mary Jackson", last)
	}
	closed := func(t *testing.T, f fixture, _ string) {
		for n := 1; n <= guests; n++ {
			if v, err := f.Visit(t.Context(), storetest.VisitID(n)); err != nil || v.State != StateClosedBySystem || !v.Ended.Equal(t0) {
				t.Errorf("visit %d after the retry: %+v, error %v, want it closed by the system at the time of the retry", n, v, err)
			}
		}
		intact(t, f.Store, 1+2*guests, "after the retry")
	}
	// The start of the statement that finds the visits to close.
	const due = "SELECT c.visit_id FROM event c"
	checkMidway(t, []operation{
		{
			name: "AutoClose",
			prepare: func(t *testing.T, f fixture) string {
				arrive(t, f, midnight.Add(-time.Minute))
				return ""
			},
			run: func(ctx context.Context, f fixture, _ string) error {
				n, err := f.AutoClose(ctx, "NYC", midnight, t0)
				if err != nil && n != 0 {
					return fmt.Errorf("reported %d visits closed with the error %v", n, err)
				}
				if err == nil && n != guests {
					return fmt.Errorf("closed %d visits, want %d", n, guests)
				}
				return err
			},
			done: closed,
			ways: []midway{
				// A scan that cannot read says so, and the scheduler scans again
				// the next minute. Taken for a scan that found no visit due, it
				// would leave a visit open past its midnight with nothing to
				// say why.
				broken("SELECT COALESCE(MAX(seq), 0) FROM event", 0),
				// The first read is outside the transaction, the second in it.
				broken(due, 0),
				broken(due, 1),
				broken(headRead, 0),
				broken("INSERT INTO event (", 2),
				canceledAfter(headRead, 1),
			},
		},
		{
			name: "RemoveSite",
			// Every table that a removal deletes from has a row of the site.
			prepare: func(t *testing.T, f fixture) string {
				arrive(t, f, t0.Add(time.Hour))
				ctx := t.Context()
				host, err := f.CreateLocalUser(ctx, "hal", "Hal Host", RoleHost, "", "hash", t0)
				if err != nil {
					t.Fatal(err)
				}
				_, expected := f.Expect(ctx, Expected{Site: "NYC", Day: "2026-12-11", Name: "Katherine Johnson", Host: "Hal Host", Purpose: "Meeting", EnteredBy: "Hal Host"}, t0)
				// As a release before v0.17.0 did, the last one to use the table.
				_, old := f.write.ExecContext(ctx, "INSERT INTO directory_person (site, name) VALUES ('NYC', 'Hal Host')")
				if err := errors.Join(expected, old,
					f.SetUserSites(ctx, host, []string{"NYC"}),
					f.SetSitePeople(ctx, "NYC", byName("Hal Host")),
					f.RevokeKiosk(ctx, f.kiosk.ID, t0),
				); err != nil {
					t.Fatal(err)
				}
				return ""
			},
			run: func(ctx context.Context, f fixture, _ string) error {
				return f.RemoveSite(ctx, "NYC", t0)
			},
			done: func(t *testing.T, f fixture, arg string) {
				closed(t, f, arg)
				for _, table := range []string{"user_site", "expected_guest", "directory_person", "site_person"} {
					if n := count(t, f.Store, "SELECT COUNT(*) FROM "+table+" WHERE site = 'NYC'"); n != 0 {
						t.Errorf("rows of the removed site in %s: %d, want 0", table, n)
					}
				}
			},
			ways: []midway{
				broken("DELETE FROM site_person WHERE site = ?", 0),
				broken(due, 0),
				broken(headRead, 0),
				broken("INSERT INTO event (", 2),
				canceledAfter(headRead, 1),
			},
		},
	})
}

// A directory sync is one transaction: a failure at the third new account
// leaves the people as they were, including the one the list dropped.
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

// A record from before the chain covered NDA texts gets their publish
// events in one transaction: events for only some texts would fail Verify
// for the others. The read of whether the record holds any such event fails
// the run too: taken for "none", it would give every text a second event.
func TestRecordNDAsThatFailsMidwayAppendsNothing(t *testing.T) {
	t.Parallel()
	for _, way := range []midway{
		broken("SELECT EXISTS (SELECT 1 FROM event WHERE type = 'publish')", 0),
		broken("INSERT INTO event (", 1), broken(headRead, 0), canceledAfter(headRead, 1),
	} {
		t.Run(way.name, func(t *testing.T) {
			t.Parallel()
			s, faults := breakable(t)
			edit(t, "file:"+s.path, olderText("Keep it confidential."), olderText("Keep it very confidential."))
			before := everything(t, s)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			way.plant(faults, cancel)
			want := errBroken
			if way.canceled {
				want = context.Canceled
			}
			if n, err := s.RecordNDAs(ctx, t0); !errors.Is(err, want) || n != 0 {
				t.Errorf("RecordNDAs that fails: %d events, error %v, want 0 and the error %v", n, err, want)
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

func mustCode(t *testing.T, s fixture, site, label string) string {
	t.Helper()
	_, code, err := s.CreateKiosk(t.Context(), site, label, t0)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// A migration and its schema version are one transaction: a failure leaves
// none of it, the next start applies it whole, and earlier migrations stay.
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
