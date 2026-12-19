package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// The tests run against a real database in a temporary file, not a mock.

var t0 = time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

// midnight is the start of the test's day.
var midnight = time.Date(2026, 12, 10, 5, 0, 0, 0, time.UTC)

func open(t testing.TB) *Store {
	t.Helper()
	return storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), Open)
}

// fixture is a store with one NDA published and one kiosk enrolled.
type fixture struct {
	*Store
	nda   NDA
	kiosk Kiosk
	token string
}

func setup(t testing.TB) fixture {
	t.Helper()
	return fit(t, open(t))
}

// fit publishes the NDA and enrolls the kiosk in an empty store.
func fit(t testing.TB, s *Store) fixture {
	t.Helper()
	ctx := t.Context()
	nda, err := s.PublishNDA(ctx, "Keep it confidential.", "admin@example.com", t0)
	if err != nil {
		t.Fatal(err)
	}
	_, code, err := s.CreateKiosk(ctx, "NYC", "Lobby", t0)
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.Enroll(ctx, code, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	kiosk, err := s.KioskByToken(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{Store: s, nda: nda, kiosk: kiosk, token: token}
}

func detail(n int, name string) visit.Detail {
	return visit.Detail{VisitID: storetest.VisitID(n), Name: name, Company: "Acme", Host: "Sam Host", Purpose: "Meeting", USPerson: true}
}

func (f fixture) checkIn(t *testing.T, n int, name string, at time.Time) {
	t.Helper()
	if _, err := f.CheckIn(t.Context(), f.kiosk, detail(n, name), f.nda.ID, "", true, at); err != nil {
		t.Fatal(err)
	}
}

// through returns the user as a sign-in through the row's own source gives
// it to CreateSession: a session stores the source that its sign-in went
// through.
func through(u User) User {
	u.Via = u.Source
	return u
}

// queryPlan returns SQLite's plan for a statement, one step per line.
func queryPlan(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		b.WriteString(detail + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func (f fixture) verify(t *testing.T, recorded *Head) Report {
	t.Helper()
	report, err := f.Verify(t.Context(), recorded)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestOpenTwiceMigratesOnce(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "visitor.db")
	for range 2 {
		s, err := Open(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		var version, application int
		if err := s.read.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
			t.Fatal(err)
		}
		if err := s.read.QueryRow("PRAGMA application_id").Scan(&application); err != nil {
			t.Fatal(err)
		}
		want, _ := loadMigrations()
		if version != len(want) || application != ApplicationID {
			t.Errorf("after Open: user_version %d, application_id %#x, want the number of migrations and ApplicationID", version, application)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		// A database that held nothing before its migrations gets no safety
		// copy: there is no record in it to keep.
		if left := beside(t, s); len(left) != 0 {
			t.Errorf("files beside the database after Open: %v, want none", left)
		}
	}
}

func TestCheckInRetryIsIdempotent(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()

	first, err := f.CheckIn(ctx, f.kiosk, detail(1, "Jane Doe"), f.nda.ID, "", true, t0)
	if err != nil {
		t.Fatal(err)
	}
	if first {
		t.Error("the first check-in was reported as a repeat")
	}

	// A retry with different content, a minute later: the call reports that
	// the visit is already stored, and nothing changes.
	again := detail(1, "Someone Else")
	repeat, err := f.CheckIn(ctx, f.kiosk, again, f.nda.ID, "", true, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !repeat {
		t.Error("the retried check-in was not reported as a repeat")
	}
	record, err := f.Record(ctx, storetest.VisitID(1))
	if err != nil {
		t.Fatal(err)
	}
	if record.Visit.Detail.Name != "Jane Doe" || len(record.Events) != 1 {
		t.Errorf("after the retried check-in: details %+v, %d events, want the name Jane Doe and 1 event", record.Visit.Detail, len(record.Events))
	}
	if report := f.verify(t, nil); !report.OK() || report.Events != 2 {
		t.Errorf("Verify after the retried check-in: %+v, want no problems and 2 events", report)
	}
}

func TestCheckInRejectsStaleNDA(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	if _, err := f.PublishNDA(ctx, "A newer text.", "admin@example.com", t0); err != nil {
		t.Fatal(err)
	}
	_, err := f.CheckIn(ctx, f.kiosk, detail(1, "Jane Doe"), f.nda.ID, "", true, t0)
	if !errors.Is(err, ErrStaleNDA) {
		t.Fatalf("check-in with a replaced NDA version: error %v, want ErrStaleNDA", err)
	}
	if report := f.verify(t, nil); report.Events != 2 {
		t.Errorf("events after the rejected check-in: %d, want 2", report.Events)
	}
}

func TestOpenVisitsListsTodayForOneSite(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	f.checkIn(t, 2, "Raj van der Berg", t0.Add(time.Minute))
	f.checkIn(t, 3, "Yesterday Guest", midnight.Add(-time.Hour))

	list, err := f.OpenVisits(ctx, "NYC", midnight)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].First != "Raj" || list[0].Initial != "B" || list[1].First != "Jane" {
		t.Fatalf("OpenVisits for the site NYC since midnight: %+v, want 2 visits, Raj B first and Jane second", list)
	}
	if other, _ := f.OpenVisits(ctx, "PIT", midnight); len(other) != 0 {
		t.Errorf("OpenVisits for the site PIT: %d visits, want 0", len(other))
	}
}

func TestCheckOutAndUndo(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	out := t0.Add(time.Hour)

	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(1), midnight, out); err != nil {
		t.Fatal(err)
	}
	if list, _ := f.OpenVisits(ctx, "NYC", midnight); len(list) != 0 {
		t.Errorf("open visits after the check-out: %+v, want none", list)
	}
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(1), midnight, out); !errors.Is(err, ErrNotOpen) {
		t.Errorf("second check-out of the same visit: error %v, want ErrNotOpen", err)
	}

	other := f.kiosk
	other.ID = 99
	if err := f.UndoCheckOut(ctx, other, storetest.VisitID(1), out.Add(time.Second)); !errors.Is(err, ErrUndo) {
		t.Errorf("undo from another kiosk: error %v, want ErrUndo", err)
	}
	if err := f.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(1), out.Add(UndoWindow+time.Second)); !errors.Is(err, ErrUndo) {
		t.Errorf("undo after the undo window: error %v, want ErrUndo", err)
	}
	// The undo window includes its last second.
	if err := f.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(1), out.Add(UndoWindow)); err != nil {
		t.Fatalf("undo exactly UndoWindow after the check-out: error %v, want the undo accepted", err)
	}
	if list, _ := f.OpenVisits(ctx, "NYC", midnight); len(list) != 1 {
		t.Errorf("open visits after the undo: %+v, want 1 visit", list)
	}
	if err := f.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(1), out.Add(6*time.Second)); !errors.Is(err, ErrUndo) {
		t.Errorf("undo of a visit that is open: error %v, want ErrUndo", err)
	}
	if report := f.verify(t, nil); !report.OK() || report.Events != 4 {
		t.Errorf("Verify after the check-out and the undo: %+v, want no problems and 4 events", report)
	}
}

func TestCheckOutRejectsVisitsNotListedAtKiosk(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	f.checkIn(t, 2, "Yesterday Guest", midnight.Add(-time.Hour))

	elsewhere := f.kiosk
	elsewhere.Site = "PIT"
	if err := f.CheckOut(ctx, elsewhere, storetest.VisitID(1), midnight, t0); !errors.Is(err, ErrNotOpen) {
		t.Errorf("check-out by a kiosk of another site: error %v, want ErrNotOpen", err)
	}
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(2), midnight, t0); !errors.Is(err, ErrNotOpen) {
		t.Errorf("check-out of a visit from yesterday: error %v, want ErrNotOpen", err)
	}
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(9), midnight, t0); !errors.Is(err, ErrNotOpen) {
		t.Errorf("check-out of an unknown visit: error %v, want ErrNotOpen", err)
	}
}

func TestAutoCloseClosesYesterdaysOpenVisitsOnce(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Open Yesterday", midnight.Add(-2*time.Hour))
	f.checkIn(t, 2, "Left Yesterday", midnight.Add(-2*time.Hour))
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(2), midnight.Add(-24*time.Hour), midnight.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.checkIn(t, 3, "Here Today", t0)

	closed, err := f.AutoClose(ctx, "NYC", midnight, t0)
	if err != nil || closed != 1 {
		t.Fatalf("AutoClose: closed %d visits, error %v, want 1 and no error", closed, err)
	}
	if closed, err = f.AutoClose(ctx, "NYC", midnight, t0); err != nil || closed != 0 {
		t.Fatalf("second AutoClose: closed %d visits, error %v, want 0 and no error", closed, err)
	}
	visits, err := f.Visits(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]State{}
	for _, v := range visits {
		states[v.Detail.Name] = v.State
	}
	want := map[string]State{"Open Yesterday": StateClosedBySystem, "Left Yesterday": StateCheckedOut, "Here Today": StateOpen}
	for name, state := range want {
		if states[name] != state {
			t.Errorf("state of the visit of %s: %s, want %s", name, states[name], state)
		}
	}
}

func TestPurgeErasesDetailsAndKeepsChainValid(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Old Guest", t0.Add(-48*time.Hour))
	f.checkIn(t, 2, "New Guest", t0)

	// files returns the database's bytes on disk, including its write-ahead
	// log.
	files := func() []byte {
		t.Helper()
		database, err := os.ReadFile(f.path)
		if err != nil {
			t.Fatal(err)
		}
		log, err := os.ReadFile(f.path + "-wal")
		if err != nil {
			t.Fatal(err)
		}
		return append(database, log...)
	}
	if !bytes.Contains(files(), []byte("Old Guest")) {
		t.Fatal("the guest's name is not in the database files before the purge, so the check after the purge would prove nothing")
	}

	purged, err := f.Purge(ctx, t0.Add(-24*time.Hour), t0)
	if err != nil || purged != 1 {
		t.Fatalf("Purge: purged %d visits, error %v, want 1 and no error", purged, err)
	}
	if purged, err = f.Purge(ctx, t0.Add(-24*time.Hour), t0); err != nil || purged != 0 {
		t.Fatalf("second Purge: purged %d visits, error %v, want 0 and no error", purged, err)
	}
	record, err := f.Record(ctx, storetest.VisitID(1))
	if err != nil {
		t.Fatal(err)
	}
	if !record.Visit.Purged || record.Visit.Detail.Name != "" || record.Visit.State != StateOpen {
		t.Errorf("the purged visit: %+v, want Purged true, no name and StateOpen", record.Visit)
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("Verify after the purge reported problems: %+v", report.Problems)
	}

	// Nothing that remains can confirm a guess at the visitor's identity. No
	// column holds the name any more, and neither do the files' bytes, where
	// a deleted row could survive in a free page or in the write-ahead log.
	var hits int
	err = f.read.QueryRow(`SELECT (SELECT COUNT(*) FROM visitor_detail WHERE name = 'Old Guest')
		+ (SELECT COUNT(*) FROM event WHERE visit_id = ? AND detail_digest IS NULL AND type = 'check_in')`, storetest.VisitID(1)).Scan(&hits)
	if err != nil || hits != 0 {
		t.Errorf("detail rows with the purged name plus check-in events of the visit without a detail digest: %d, error %v, want 0 and no error", hits, err)
	}
	if left := files(); bytes.Contains(left, []byte("Old Guest")) {
		t.Error("the purged name is still in the database file or its write-ahead log")
	} else if !bytes.Contains(left, []byte("New Guest")) {
		t.Error("the name of the visit that was not due for a purge is no longer in the database files")
	}
}

// One run of the purge takes a limited number of visits, so that the write
// connection is not held for as long as a year of visits takes. The runs
// that follow take the rest, and the record verifies after each run.
func TestPurgeTakesALimitedNumberOfVisitsInOneRun(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	const most, rest = 4, 2
	checkIn := func(n int, name string, at time.Time) {
		t.Helper()
		d := detail(0, name)
		d.VisitID = storetest.VisitID(n)
		if _, err := f.CheckIn(ctx, f.kiosk, d, f.nda.ID, "", true, at); err != nil {
			t.Fatal(err)
		}
	}
	for n := range most + rest {
		checkIn(n, "Old Guest", t0.Add(-48*time.Hour))
	}
	checkIn(most+rest, "New Guest", t0)

	left := func() (n int) {
		t.Helper()
		if err := f.read.QueryRow("SELECT COUNT(*) FROM visitor_detail WHERE name = 'Old Guest'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for run, want := range []int{most, rest, 0} {
		purged, err := f.purge(ctx, t0.Add(-24*time.Hour), t0, most)
		if err != nil || purged != want {
			t.Fatalf("run %d of a purge that takes %d visits at once: purged %d, error %v, want %d and no error", run+1, most, purged, err, want)
		}
		if report := f.verify(t, nil); !report.OK() {
			t.Errorf("Verify after run %d of Purge reported problems: %+v", run+1, report.Problems)
		}
		if n := left(); run == 0 && n != rest {
			t.Errorf("after the first run, %d visits that are due still have details, want %d", n, rest)
		}
	}
	var purges, details int
	err := f.read.QueryRow("SELECT (SELECT COUNT(*) FROM event WHERE type = 'purge'), (SELECT COUNT(*) FROM visitor_detail)").Scan(&purges, &details)
	if err != nil || purges != most+rest || details != 1 {
		t.Errorf("after the runs: %d purge events and %d visits with details, error %v, want %d, 1 and no error", purges, details, err, most+rest)
	}
}

// The checkpoint after a purge waits for readers, so it runs only when one
// is due: once after the store opens, after a purge, and again after a
// checkpoint that a reader blocked.
func TestPurgeCheckpointRunsOnlyWhenDue(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	owed := func() bool {
		f.sweeping.Lock()
		defer f.sweeping.Unlock()
		return f.owed
	}
	if !owed() {
		t.Fatal("a store that was just opened has no checkpoint due, want one due")
	}
	f.checkIn(t, 1, "Old Guest", t0.Add(-48*time.Hour))
	if _, err := f.Purge(ctx, t0.Add(-72*time.Hour), t0); err != nil || owed() {
		t.Fatalf("first Purge, with nothing to purge: checkpoint due %v, error %v, want false and no error", owed(), err)
	}

	// A reader that started before the purge blocks the checkpoint.
	if _, err := f.write.Exec("PRAGMA busy_timeout = 100"); err != nil {
		t.Fatal(err)
	}
	reader, err := f.read.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := reader.QueryRow("SELECT COUNT(*) FROM event").Scan(&n); err != nil {
		t.Fatal(err)
	}
	purged, err := f.Purge(ctx, t0.Add(-24*time.Hour), t0)
	if purged != 1 || err == nil || !strings.Contains(err.Error(), "a reader blocked it") || !owed() {
		t.Fatalf("Purge while a reader holds a transaction open: purged %d, checkpoint due %v, error %v, want 1, true and an error that contains \"a reader blocked it\"", purged, owed(), err)
	}
	// The Checkpoint task of the Database page reports the same reader as
	// holding it up, and so does the Compact task, which then has no sizes
	// to compare.
	for _, task := range []string{Checkpoint, Compact} {
		if did, err := f.Maintain(ctx, task); err != nil || !did.HeldUp || did.Before != 0 || did.After != 0 {
			t.Errorf("Maintain(%s) while a reader holds a transaction open: %+v, error %v; want held up, no sizes and no error", task, did, err)
		}
	}
	if err := reader.Rollback(); err != nil {
		t.Fatal(err)
	}
	// The next call purges nothing and runs the missed checkpoint.
	if purged, err := f.Purge(ctx, t0.Add(-24*time.Hour), t0); purged != 0 || err != nil || owed() {
		t.Fatalf("Purge after the reader finished: purged %d, checkpoint due %v, error %v, want 0, false and no error", purged, owed(), err)
	}
	if log, err := os.Stat(f.path + "-wal"); err != nil || log.Size() != 0 {
		t.Errorf("the write-ahead log file after the checkpoint: %v, error %v, want a size of 0 and no error", log, err)
	}

	// With no checkpoint due and nothing to purge, Purge runs no checkpoint,
	// so a reader that would block one does not make it fail.
	f.checkIn(t, 2, "New Guest", t0)
	if reader, err = f.read.BeginTx(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := reader.QueryRow("SELECT COUNT(*) FROM event").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if purged, err := f.Purge(ctx, t0.Add(-24*time.Hour), t0); purged != 0 || err != nil || owed() {
		t.Errorf("Purge with nothing to purge and no checkpoint due, while a reader holds a transaction open: purged %d, checkpoint due %v, error %v, want 0, false and no error", purged, owed(), err)
	}
	if err := reader.Rollback(); err != nil {
		t.Fatal(err)
	}
}

func TestTriggersRejectChanges(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(t, 1, "Jane Doe", t0)
	statements := []string{
		"UPDATE event SET site = 'PIT'",
		"DELETE FROM event",
		"UPDATE nda_version SET body = 'Nothing is confidential.'",
		"DELETE FROM nda_version",
		"UPDATE visitor_detail SET name = 'Someone Else'",
	}
	for _, statement := range statements {
		_, err := f.write.Exec(statement)
		if err == nil || !(strings.Contains(err.Error(), "append-only") || strings.Contains(err.Error(), "written once")) {
			t.Errorf("%s: error %v, want the trigger's error (\"append-only\" or \"written once\")", statement, err)
		}
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("Verify after the rejected statements reported problems: %+v", report.Problems)
	}
}

func TestVerifyDetectsForcedEdits(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		statements []string
		want       string
	}{
		{
			"event edited",
			[]string{"DROP TRIGGER event_no_update", "UPDATE event SET site = 'PIT' WHERE seq = 1"},
			"event 1 was modified",
		},
		{
			"event deleted",
			[]string{"DROP TRIGGER event_no_delete", "DELETE FROM event WHERE seq = 2"},
			"event 3 is out of sequence after event 1",
		},
		{
			"detail row edited",
			[]string{"DROP TRIGGER visitor_detail_no_update", "UPDATE visitor_detail SET name = 'Someone Else' WHERE visit_id = '" + storetest.VisitID(1) + "'"},
			"guest details modified after check-in",
		},
		{
			"detail row deleted without a purge event",
			[]string{"DELETE FROM visitor_detail WHERE visit_id = '" + storetest.VisitID(1) + "'"},
			"guest details missing without a purge event",
		},
		{
			"detail row inserted without a check-in event",
			[]string{"INSERT INTO visitor_detail (visit_id, salt, name, company, host, purpose, us_person) VALUES ('" + storetest.VisitID(9) + "', '00', 'Nobody', 'Acme', 'Sam Host', 'Meeting', 1)"},
			"Visit " + storetest.VisitID(9) + ": guest details present without a check-in event",
		},
		{
			"event with an unparseable time",
			[]string{"DROP TRIGGER event_no_update", "UPDATE event SET at = 'never' WHERE seq = 2"},
			"Failed to read the visit log to the end",
		},
		{
			"event whose time was rewritten with another offset",
			[]string{"DROP TRIGGER event_no_update", "UPDATE event SET at = '2026-12-10T16:00:00+01:00' WHERE seq = 2"},
			"event 2: the time is not in the form it was written in",
		},
		{
			"event whose time was rewritten with a fraction of a second",
			[]string{"DROP TRIGGER event_no_update", "UPDATE event SET at = '2026-12-10T15:00:00.000Z' WHERE seq = 2"},
			"event 2: the time is not in the form it was written in",
		},
		{
			"detail row with an empty email address in place of none",
			[]string{"DROP TRIGGER visitor_detail_no_update", "UPDATE visitor_detail SET email = '' WHERE visit_id = '" + storetest.VisitID(1) + "'"},
			"Visit " + storetest.VisitID(1) + ": guest details are not stored in the form they were written in",
		},
		{
			"detail row with its salt in capital letters",
			[]string{"DROP TRIGGER visitor_detail_no_update", "UPDATE visitor_detail SET salt = upper(salt) WHERE visit_id = '" + storetest.VisitID(1) + "'"},
			"Visit " + storetest.VisitID(1) + ": guest details are not stored in the form they were written in",
		},
		{
			"detail row with an invalid salt",
			[]string{"DROP TRIGGER visitor_detail_no_update", "UPDATE visitor_detail SET salt = 'salt' WHERE visit_id = '" + storetest.VisitID(1) + "'"},
			"Failed to read the visit log to the end",
		},
		{
			"NDA text edited",
			[]string{"DROP TRIGGER nda_version_no_update", "UPDATE nda_version SET body = 'Tell everyone.' WHERE id = 1"},
			"NDA version 1: text modified after publication",
		},
		{
			"NDA text inserted without a publish event",
			[]string{olderText("Tell everyone.")},
			"NDA version 2: no publish event",
		},
		{
			"NDA text deleted",
			[]string{"DROP TRIGGER nda_version_no_delete", "DELETE FROM nda_version"},
			"NDA version 1: text missing despite a publish event",
		},
	}
	// The service writes NULL where an event has no value, and the hash is the
	// same for an empty text or a zero in its place. Event 1 is the publish
	// event, which has no visit, site or kiosk, and event 5 the check-out,
	// which has no NDA version, digest or replaced head.
	for _, edited := range []string{
		"visit_id = '' WHERE seq = 1", "site = '' WHERE seq = 1", "kiosk_id = 0 WHERE seq = 1",
		"nda_version_id = 0 WHERE seq = 5", "detail_digest = '' WHERE seq = 5", "replaced_head = '' WHERE seq = 5",
	} {
		tests = append(tests, struct {
			name       string
			statements []string
			want       string
		}{
			"event with an empty value in place of none: " + edited,
			[]string{"DROP TRIGGER event_no_update", "UPDATE event SET " + edited},
			"event " + edited[len(edited)-1:] + ": an empty text or a zero is stored where no value was written",
		})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			f.checkIn(t, 1, "Jane Doe", t0)
			f.checkIn(t, 2, "Raj Patel", t0)
			f.checkIn(t, 3, "Ana Silva", t0)
			if err := f.CheckOut(t.Context(), f.kiosk, storetest.VisitID(3), midnight, t0); err != nil {
				t.Fatal(err)
			}
			if report := f.verify(t, nil); !report.OK() {
				t.Fatalf("Verify before the edit reported problems: %+v", report.Problems)
			}
			edit(t, "file:"+f.path, tt.statements...)
			report := f.verify(t, nil)
			if report.OK() || !strings.Contains(strings.Join(report.Problems, "\n"), tt.want) {
				t.Errorf("Verify after the edit: problems %v, want a problem that contains %q", report.Problems, tt.want)
			}
		})
	}
}

// Verify compares a row with the form the service writes it in, so that form
// must be the one every release has written. The rows here are the golden
// vectors of internal/visit, typed out as text and not written through this
// package: their hashes were computed outside the code, and they never
// change. A record of such rows is intact.
func TestVerifyAcceptsRowsAsEveryReleaseWroteThem(t *testing.T) {
	t.Parallel()
	s := open(t)
	const (
		visitID = "3f2b8c1e-5d4a-4f6b-9a7c-0123456789ab"
		digest  = "0807904d887469c0c68ea6c00a0fe676907e56dd33a8b7f37f57770cfbda9a6f"
		first   = "239b62a5f70f3dcd03204c7cf54f4a9457a913d0ae2f348c2471966171198ec5"
		second  = "0cf0296395b3f266a0990c5742dfd837b878510aefab2f606c670ba185d9667c"
		columns = "seq, visit_id, type, site, kiosk_id, at, nda_version_id, detail_digest, replaced_head, prev_hash, row_hash"
	)
	edit(t, "file:"+s.path,
		`INSERT INTO visitor_detail (visit_id, salt, name, company, email, host, purpose, us_person)
			VALUES ('`+visitID+`', '000102030405060708090a0b0c0d0e0f', 'Jane Doe', 'Acme', NULL, 'Sam Host', 'Meeting', 1)`,
		`INSERT INTO event (`+columns+`) VALUES (1, '`+visitID+`', 'check_in', 'NYC', 2, '2026-12-10T15:04:05Z', 3,
			'`+digest+`', NULL, '`+visit.GenesisHash+`', '`+first+`')`,
		`INSERT INTO event (`+columns+`) VALUES (2, NULL, 'reset', NULL, NULL, '2027-01-02T03:04:05Z', NULL,
			NULL, '`+first+`', '`+first+`', '`+second+`')`)
	report, err := s.Verify(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Head{Seq: 2, Hash: second}); !report.OK() || report.Events != 2 || report.Head != want {
		t.Errorf("Verify of the golden rows: problems %v, %d events, head %+v, want no problems, 2 events and head %+v",
			report.Problems, report.Events, report.Head, want)
	}
}

// An attacker with write access to the database file can append an event
// that is correctly linked into the hash chain. A second event for the same
// NDA version's text or the same visit's details does not override the
// first one: Verify uses the first event of each kind.
func TestVerifyUsesFirstEventOfEachKind(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	edit(t, "file:"+f.path,
		"DROP TRIGGER nda_version_no_update", "UPDATE nda_version SET body = 'Tell everyone.' WHERE id = 1",
		"DROP INDEX event_check_in")
	err := f.tx(ctx, func(tx *sql.Tx) error {
		if _, err := appendEvent(ctx, tx, visit.Event{Type: visit.Publish, At: t0, NDAVersion: 1, DetailDigest: hashSecret("Tell everyone.")}); err != nil {
			return err
		}
		_, err := appendEvent(ctx, tx, visit.Event{Type: visit.CheckIn, VisitID: storetest.VisitID(1), Site: "NYC", At: t0, NDAVersion: 1, DetailDigest: hashSecret("other details")})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	said := strings.Join(f.verify(t, nil).Problems, "\n")
	for _, want := range []string{
		"NDA version 1: duplicate publish event",
		"NDA version 1: text modified after publication",
		"Visit " + storetest.VisitID(1) + ": duplicate check-in event",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("Verify reported %q, want a problem that contains %q", said, want)
		}
	}
	if strings.Contains(said, "guest details modified after check-in") {
		t.Errorf("Verify compared the visit's details with the second check-in event, not the first: %q", said)
	}
}

func TestVerifyDetectsTruncationWithRecordedHead(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	f.checkIn(t, 2, "Raj Patel", t0)
	recorded, err := f.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.checkIn(t, 3, "Ana Silva", t0)

	report := f.verify(t, &recorded)
	if !report.OK() || report.Recorded == nil || !*report.Recorded {
		t.Fatalf("Verify of the unmodified chain against the recorded head: %+v, want no problems and Recorded true", report)
	}

	// An attacker with write access to the database file truncates the chain
	// after its first check-in. The remainder is a valid chain, and Verify
	// alone would accept it.
	edit(t, "file:"+f.path, "DROP TRIGGER event_no_delete",
		"DELETE FROM event WHERE seq > 2",
		"DELETE FROM visitor_detail WHERE visit_id <> '"+storetest.VisitID(1)+"'")
	if report := f.verify(t, nil); !report.OK() {
		t.Fatalf("Verify of the truncated chain without a recorded head reported problems: %+v", report.Problems)
	}
	report = f.verify(t, &recorded)
	if report.OK() || *report.Recorded {
		t.Errorf("Verify of the truncated chain against the recorded head: %+v, want a problem and Recorded false", report)
	}
}

// olderText returns the statement that stores an NDA text as a record from
// before the hash chain covered the texts holds it: the row, without an
// event.
func olderText(body string) string {
	return "INSERT INTO nda_version (body, body_sha256, published_at, published_by) VALUES ('" + body + "', '', '2026-12-01T00:00:00Z', 'admin@example.com')"
}

// A record created before the hash chain covered the NDA texts gets one
// publish event for each text, once. From then on Verify checks the texts
// against those events.
func TestRecordNDAs(t *testing.T) {
	t.Parallel()
	f := fixture{Store: open(t)}
	ctx := t.Context()
	edit(t, "file:"+f.path, olderText("Keep it confidential."), olderText("Keep it very confidential."))
	if report := f.verify(t, nil); !report.OK() || report.Events != 0 {
		t.Fatalf("Verify before RecordNDAs: %+v, want no problems and 0 events", report)
	}
	for _, want := range []int{2, 0} {
		if texts, err := f.RecordNDAs(ctx, t0); err != nil || texts != want {
			t.Fatalf("RecordNDAs: recorded %d texts, error %v, want %d and no error", texts, err, want)
		}
	}
	if report := f.verify(t, nil); !report.OK() || report.Events != 2 {
		t.Errorf("Verify after RecordNDAs: %+v, want no problems and 2 events", report)
	}

	// A text added later outside the chain is reported as a problem, and a
	// later start does not turn it into a published text.
	edit(t, "file:"+f.path, olderText("Tell everyone."))
	if texts, err := f.RecordNDAs(ctx, t0); err != nil || texts != 0 {
		t.Errorf("RecordNDAs after an NDA text was inserted without an event: recorded %d texts, error %v, want 0 and no error", texts, err)
	}
	if report := f.verify(t, nil); report.OK() || !strings.Contains(strings.Join(report.Problems, "\n"), "NDA version 3: no publish event") {
		t.Errorf("Verify with an NDA text that has no publish event: %+v, want the problem \"NDA version 3: no publish event\"", report)
	}
}

func TestKioskEnrollment(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()

	_, code, err := s.CreateKiosk(ctx, "NYC", "Lobby", t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != codeLength {
		t.Errorf("the enrollment code %q does not have codeLength characters", code)
	}
	if _, err := s.Enroll(ctx, "WRONGCOD", nil, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("Enroll with a wrong code: error %v, want ErrNotFound", err)
	}
	if _, err := s.Enroll(ctx, code, nil, t0.Add(CodeLifetime+time.Second)); !errors.Is(err, ErrNotFound) {
		t.Errorf("Enroll with an expired code: error %v, want ErrNotFound", err)
	}
	token, err := s.Enroll(ctx, " "+strings.ToLower(code)+" ", nil, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(ctx, code, nil, t0.Add(2*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Errorf("Enroll with a code that was already used: error %v, want ErrNotFound", err)
	}
	k, err := s.KioskByToken(ctx, token)
	if err != nil || k.Site != "NYC" || k.EnrolledAt.IsZero() {
		t.Fatalf("KioskByToken after the enrollment: kiosk %+v, error %v, want the site NYC and an enrollment time", k, err)
	}

	// Only the hash of the token is stored in the database file.
	var stored string
	if err := s.read.QueryRow("SELECT token_hash FROM kiosk WHERE id = ?", k.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == token || stored != hashSecret(token) {
		t.Error("the kiosk's token_hash is not the hash of its token")
	}

	if err := s.RevokeKiosk(ctx, k.ID, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KioskByToken(ctx, token); !errors.Is(err, ErrNotFound) {
		t.Errorf("KioskByToken for a revoked kiosk: error %v, want ErrNotFound", err)
	}
	if _, err := s.KioskByToken(ctx, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("KioskByToken with an empty token: error %v, want ErrNotFound", err)
	}
}

func TestSessionsExpire(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	admin, _, err := s.SeeSourceUser(ctx, SourceOIDC, "subject-1", Listed{Name: "admin@example.com", Role: RoleAdministrator}, t0)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.CreateSession(ctx, through(admin), t0)
	if err != nil {
		t.Fatal(err)
	}
	if user, err := s.Session(ctx, session, t0.Add(20*time.Minute)); err != nil || user.ID != admin.ID || user.Name != "admin@example.com" {
		t.Fatalf("Session 20 minutes after sign-in: user %+v, error %v, want the user admin@example.com", user, err)
	}
	// The session was last used at 20 minutes, so it is still valid at 45;
	// from then on it is idle.
	if _, err := s.Session(ctx, session, t0.Add(45*time.Minute)); err != nil {
		t.Errorf("a session that was used within its idle time expired: %v", err)
	}
	if _, err := s.Session(ctx, session, t0.Add(45*time.Minute+SessionIdle)); !errors.Is(err, ErrNotFound) {
		t.Errorf("session that was idle for SessionIdle: error %v, want ErrNotFound", err)
	}

	// A watching page gets a response, but does not keep the session alive.
	watched, _ := s.CreateSession(ctx, through(admin), t0)
	if user, err := s.Watching(ctx, watched, t0.Add(20*time.Minute)); err != nil || user.ID != admin.ID {
		t.Errorf("Watching 20 minutes after sign-in: user %+v, error %v, want the session's user", user, err)
	}
	if _, err := s.Session(ctx, watched, t0.Add(SessionIdle)); !errors.Is(err, ErrNotFound) {
		t.Errorf("session that only Watching read, SessionIdle after sign-in: error %v, want ErrNotFound", err)
	}

	// A session kept busy still ends after the absolute limit.
	busy, _ := s.CreateSession(ctx, through(admin), t0)
	now := t0
	for now.Sub(t0) < SessionAbsolute-SessionIdle {
		now = now.Add(SessionIdle - time.Minute)
		if _, err := s.Session(ctx, busy, now); err != nil {
			t.Fatalf("session in regular use, %s after sign-in: %v", now.Sub(t0), err)
		}
	}
	if _, err := s.Session(ctx, busy, t0.Add(SessionAbsolute)); !errors.Is(err, ErrNotFound) {
		t.Errorf("session in regular use, SessionAbsolute after sign-in: error %v, want ErrNotFound", err)
	}

	gone, _ := s.CreateSession(ctx, through(admin), t0)
	if err := s.DeleteSession(ctx, gone); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, gone, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("Session for a deleted session: error %v, want ErrNotFound", err)
	}
	if err := s.ExpireSessions(ctx, t0.Add(SessionAbsolute)); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.read.QueryRow("SELECT COUNT(*) FROM admin_session").Scan(&left); err != nil || left != 0 {
		t.Errorf("sessions left after ExpireSessions: %d, error %v, want 0 and no error", left, err)
	}
}

func TestSearchFiltersOpenAndEndedVisits(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	f.checkIn(t, 2, "John Roe", t0)
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(1), midnight, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	sites := []string{f.kiosk.Site}
	for name, test := range map[string]struct {
		filter Filter
		want   string
	}{
		"open":                {Filter{Open: true}, storetest.VisitID(2)},
		"open since midnight": {Filter{Sites: sites, From: midnight, Open: true, Limit: 6}, storetest.VisitID(2)},
		"ended":               {Filter{Sites: sites, Ended: true, Limit: 6}, storetest.VisitID(1)},
	} {
		list, err := f.Visits(ctx, test.filter)
		if err != nil || len(list) != 1 || list[0].ID != test.want {
			t.Errorf("filter %s: visits %+v, error %v, want only the one visit that matches", name, list, err)
		}
	}
}

func TestSearchTreatsQueryAsLiteralText(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	f.checkIn(t, 2, "100% Real", t0)

	for query, want := range map[string]int{"jane": 1, "%": 1, "_": 0, "acme": 2, "nobody": 0} {
		list, err := f.Visits(ctx, Filter{Query: query})
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != want {
			t.Errorf("query %q: %d visits, want %d", query, len(list), want)
		}
	}
	if list, _ := f.Visits(ctx, Filter{From: t0.Add(time.Hour)}); len(list) != 0 {
		t.Errorf("filter with From after every check-in: %d visits, want 0", len(list))
	}
	if list, _ := f.Visits(ctx, Filter{Site: "PIT"}); len(list) != 0 {
		t.Errorf("filter for the site PIT: %d visits, want 0", len(list))
	}
}

// A text matches only a visit that still has its details, so a search by
// text reads no check-in from before the oldest of those, which the purge
// keeps in memory. The oldest visit itself is found, and so is one that was
// checked in with an earlier time afterwards.
func TestSearchByTextStartsAtOldestVisitWithDetails(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	const day = 24 * time.Hour
	find := func(filter Filter, want ...string) {
		t.Helper()
		list, err := f.Visits(ctx, filter)
		var got []string
		for _, v := range list {
			got = append(got, v.Detail.Name)
		}
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("Visits(%+v) while the oldest visit with details is %q: guests %q, error %v, want %q", filter, f.oldestDetail, got, err, want)
		}
	}
	f.checkIn(t, 1, "Purged Guest", t0.Add(-4*day))
	f.checkIn(t, 2, "Oldest Guest", t0.Add(-2*day))
	f.checkIn(t, 3, "Newest Guest", t0)
	find(Filter{Query: "guest"}, "Newest Guest", "Oldest Guest", "Purged Guest")
	// The first run purges, and the second reads which visit is the oldest
	// now.
	for _, want := range []int{1, 0} {
		if purged, err := f.Purge(ctx, t0.Add(-3*day), t0); err != nil || purged != want {
			t.Fatalf("Purge: purged %d, error %v, want %d and no error", purged, err, want)
		}
	}
	if f.oldestDetail != formatTime(t0.Add(-2*day)) {
		t.Fatalf("the stored time of the oldest kept check-in: %q, want the check-in of Oldest Guest", f.oldestDetail)
	}
	find(Filter{Query: "guest", Limit: 501}, "Newest Guest", "Oldest Guest")
	find(Filter{Query: "oldest"}, "Oldest Guest")
	find(Filter{Query: "guest", From: t0.Add(-5 * day)}, "Newest Guest", "Oldest Guest")
	find(Filter{Query: "guest", From: t0.Add(-day)}, "Newest Guest")
	find(Filter{Query: "guest", To: t0.Add(-day)}, "Oldest Guest")
	// A search without a text lists the purged visit too.
	find(Filter{}, "Newest Guest", "Oldest Guest", "")
	f.checkIn(t, 4, "Earlier Guest", t0.Add(-60*time.Hour))
	find(Filter{Query: "guest"}, "Newest Guest", "Oldest Guest", "Earlier Guest")
}

func TestSnapshotOpensAndVerifies(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	path := filepath.Join(t.TempDir(), "snapshot.db")
	if err := f.Snapshot(ctx, path); err != nil {
		t.Fatal(err)
	}
	copied, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer copied.Close()
	report, err := copied.Verify(ctx, nil)
	if err != nil || !report.OK() || report.Events != 2 {
		t.Errorf("Verify of the snapshot: %+v, error %v, want no problems and 2 events", report, err)
	}
}

func TestMigrationsAreNumberedInOrder(t *testing.T) {
	t.Parallel()
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Fatal("loadMigrations returned no migrations")
	}
	for i, m := range list {
		if m.version != i+1 {
			t.Errorf("the migration %s has version %d at position %d", m.name, m.version, i+1)
		}
	}
}

// After the midnight close has scanned a site, later runs for the same
// midnight check only the events written since. A visit that was reopened
// in the meantime is still closed.
func TestAutoCloseClosesVisitReopenedAfterScan(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Left Late", midnight.Add(-2*time.Hour))
	out := midnight.Add(-5 * time.Second)
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(1), midnight.Add(-24*time.Hour), out); err != nil {
		t.Fatal(err)
	}
	if closed, err := f.AutoClose(ctx, "NYC", midnight, midnight); err != nil || closed != 0 {
		t.Fatalf("AutoClose with no open visit: closed %d, error %v, want 0 and no error", closed, err)
	}
	// The guest undoes the check-out, after midnight and after the scan.
	if err := f.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(1), out.Add(8*time.Second)); err != nil {
		t.Fatal(err)
	}
	if closed, err := f.AutoClose(ctx, "NYC", midnight, midnight.Add(time.Minute)); err != nil || closed != 1 {
		t.Fatalf("AutoClose after the undo of the check-out: closed %d, error %v, want 1 and no error", closed, err)
	}
	// A guest arrives after midnight, before the next scan for that midnight.
	f.checkIn(t, 3, "Came Early", midnight.Add(30*time.Minute))
	if closed, err := f.AutoClose(ctx, "NYC", midnight, midnight.Add(2*time.Minute)); err != nil || closed != 0 {
		t.Fatalf("third AutoClose for the same midnight: closed %d, error %v, want 0 and no error", closed, err)
	}
	// For the next midnight the scan reads the check-ins since this one: the
	// visit that the last scan already saw is closed, and so is the one after
	// it.
	f.checkIn(t, 2, "Stayed", midnight.Add(time.Hour))
	next := midnight.Add(24 * time.Hour)
	if closed, err := f.AutoClose(ctx, "NYC", next, next); err != nil || closed != 2 {
		t.Fatalf("AutoClose for the next midnight: closed %d, error %v, want 2 and no error", closed, err)
	}
}

func TestTodayCounts(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Yesterday", midnight.Add(-time.Hour))
	f.checkIn(t, 2, "Here", t0)
	f.checkIn(t, 3, "Left", t0)
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(3), midnight, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	day := t0.Format(time.DateOnly)
	for _, e := range []Expected{{Site: "NYC", Day: day, Name: "Due Today"}, {Site: "NYC", Day: "2099-01-01", Name: "Due Later"}, {Site: "STL", Day: day, Name: "Elsewhere"}} {
		e.Host, e.EnteredBy = "Sam Host", "admin"
		if _, err := f.Expect(ctx, e, t0); err != nil {
			t.Fatal(err)
		}
	}
	// A site is counted from its own midnight and on its own date: STL's
	// day here began an hour before the first check-in and is the next date.
	got, err := f.Today(ctx, []SiteDay{{"NYC", midnight, day}, {"STL", midnight.Add(-2 * time.Hour), "2099-01-01"}, {"LAX", midnight, day}})
	if want := []Day{{Visits: 2, Open: 1, Expected: 1}, {}, {}}; err != nil || !slices.Equal(got, want) {
		t.Errorf("Today for the sites NYC, STL and LAX: %+v, error %v, want %+v and no error", got, err, want)
	}
	if got, err := f.Today(ctx, []SiteDay{{"STL", midnight, day}, {"NYC", midnight.Add(-2 * time.Hour), "2099-01-01"}}); err != nil || !slices.Equal(got, []Day{{Expected: 1}, {Visits: 3, Open: 2, Expected: 1}}) {
		t.Errorf("Today for STL, and for NYC from two hours before its midnight and on a later date: %+v, error %v, want 1 expected at STL, and 3 visits, 2 open and 1 expected at NYC", got, err)
	}
	if got, err := f.Today(ctx, nil); err != nil || len(got) != 0 {
		t.Errorf("Today for no site: %+v, error %v, want nothing and no error", got, err)
	}
	// Each count reads only the site's own rows, through an index.
	plan := queryPlan(t, f.read, todayQuery(2), 0, "NYC", formatTime(midnight), day, 1, "STL", formatTime(midnight), day)
	if strings.Contains(plan, "SCAN c") || strings.Contains(plan, "SCAN expected_guest") || !strings.Contains(plan, "event_check_in_at") {
		t.Errorf("the plan of Today scans a table, or does not use the index of check-ins by site and time:\n%s", plan)
	}
}

// The purge reads the details once, and after that only when the oldest
// check-in it found is due. A check-in older than that one is not missed,
// and neither is a retention period that was shortened.
func TestPurgeTracksOldestKeptCheckIn(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	day := 24 * time.Hour
	purge := func(before time.Time, want int, kept string) {
		t.Helper()
		purged, err := f.Purge(ctx, before, t0)
		if err != nil || purged != want {
			t.Errorf("Purge: purged %d, error %v, want %d and no error", purged, err, want)
		}
		if f.oldestDetail != kept {
			t.Errorf("the stored time of the oldest kept check-in after Purge: %q, want %q", f.oldestDetail, kept)
		}
	}
	purge(t0.Add(-3*day), 0, "")
	f.checkIn(t, 1, "Old Guest", t0.Add(-2*day))
	f.checkIn(t, 2, "New Guest", t0)
	purge(t0.Add(-3*day), 0, formatTime(t0.Add(-2*day)))

	// A check-in older than the remembered value lowers it.
	f.checkIn(t, 3, "Older Guest", t0.Add(-4*day))
	if f.oldestDetail != formatTime(t0.Add(-4*day)) {
		t.Errorf("the stored time of the oldest kept check-in after an older check-in: %q, want the time of that check-in", f.oldestDetail)
	}
	purge(t0.Add(-3*day), 1, formatTime(t0.Add(-4*day)))
	purge(t0.Add(-3*day), 0, formatTime(t0.Add(-2*day)))
	purge(t0.Add(-1*day), 1, formatTime(t0.Add(-2*day)))
	purge(t0.Add(-1*day), 0, formatTime(t0))
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("Verify after the purges reported problems: %+v", report.Problems)
	}
}

// Once the purge has found the oldest kept check-in, it looks for it again
// from the time it cached: it reads the visits purged since, and not every
// detail. The time it caches is the true oldest also where check-ins share
// a time, where the visit ids are in another order than the times, and
// where a check-in was recorded with a time before the cached one. Only a
// store without details reads every detail again.
func TestPurgeReadsOldestKeptFromTheCachedTime(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	ctx := t.Context()
	const day = 24 * time.Hour
	whole := faults.Count("SELECT MIN(c.at) FROM visitor_detail")
	from := faults.Count(oldestFrom)
	// oldest is the reference: the check-in time of the oldest visit that
	// has details, by the plainest query, or empty.
	oldest := func() string {
		t.Helper()
		var at sql.NullString
		if err := f.read.QueryRow(`SELECT MIN(at) FROM event WHERE type = 'check_in'
			AND visit_id IN (SELECT visit_id FROM visitor_detail)`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at.String
	}
	run := func(step string, before time.Time, want int) {
		t.Helper()
		if purged, err := f.Purge(ctx, before, t0); err != nil || purged != want {
			t.Fatalf("%s: purged %d, error %v, want %d and no error", step, purged, err, want)
		}
		if kept := oldest(); kept != "" && f.oldestDetail > kept {
			t.Errorf("%s: the cached oldest kept check-in is %q, later than the true oldest %q", step, f.oldestDetail, kept)
		}
	}
	// The later the visit, the lower its id; two share a time.
	f.checkIn(t, 1, "Today", t0)
	f.checkIn(t, 2, "One Day", t0.Add(-day))
	f.checkIn(t, 3, "Two Days", t0.Add(-2*day))
	f.checkIn(t, 4, "Two Days Too", t0.Add(-2*day))
	f.checkIn(t, 5, "Three Days", t0.Add(-3*day))

	run("the first run", t0.Add(-4*day), 0)
	if whole() != 1 || from() != 0 || f.oldestDetail != oldest() {
		t.Fatalf("the first run read every detail %d times and from the cached time %d times, and cached %q: want 1, 0 and %q", whole(), from(), f.oldestDetail, oldest())
	}
	run("a run that purges", t0.Add(-2*day), 1)
	run("the run after it", t0.Add(-2*day), 0)
	if f.oldestDetail != oldest() {
		t.Errorf("after the run that followed a purge, the cached oldest kept check-in is %q, want %q", f.oldestDetail, oldest())
	}
	// A guest checked in with a time before the cached one, as after the
	// clock was set back, lowers the cached time and is purged.
	f.checkIn(t, 6, "Set Back", t0.Add(-5*day))
	run("a run after a check-in before the cached time", t0.Add(-day), 3)
	run("the run after it", t0.Add(-day), 0)
	if f.oldestDetail != oldest() || f.oldestDetail != formatTime(t0.Add(-day)) {
		t.Errorf("after the purge of the visits before one day ago, the cached oldest kept check-in is %q, want %q", f.oldestDetail, formatTime(t0.Add(-day)))
	}
	if whole() != 1 || from() != 4 {
		t.Errorf("the runs read every detail %d times and from the cached time %d times, want 1 and 4", whole(), from())
	}
	// With no details left, nothing is cached, and the next run reads the
	// details, of which there are none.
	run("a run that purges every visit", t0.Add(time.Hour), 2)
	run("the run after it", t0.Add(time.Hour), 0)
	run("the next run", t0.Add(time.Hour), 0)
	if f.oldestDetail != "" || whole() != 2 || from() != 6 {
		t.Errorf("with no details stored: cached %q, read every detail %d times and from the cached time %d times, want nothing, 2 and 6", f.oldestDetail, whole(), from())
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("Verify after the purges reported problems: %+v", report.Problems)
	}
}

// The query for the oldest kept check-in from the cached time reads the
// check-ins by time through their index and looks up each one's details:
// it neither scans a table nor sorts, in a new database and after ANALYZE.
func TestOldestKeptFromTheCachedTimeReadsTheCheckInsByTime(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	check := func(when string) {
		t.Helper()
		got := queryPlan(t, f.read, oldestFrom, formatTime(t0))
		if !strings.Contains(got, "SEARCH c USING INDEX event_check_in_every_site (at>?)") || !strings.Contains(got, "SEARCH d USING PRIMARY KEY (visit_id=?)") ||
			strings.Contains(got, "SCAN") || strings.Contains(got, "TEMP B-TREE") {
			t.Errorf("the query plan of oldestFrom %s does not read the check-ins from the given time by their index, or scans, or sorts:\n%s", when, got)
		}
	}
	check("in a new database")
	for n := range 50 {
		f.checkIn(t, n+1, "Guest", t0.Add(-time.Duration(n)*time.Hour))
	}
	if _, err := f.write.ExecContext(ctx, "ANALYZE"); err != nil {
		t.Fatal(err)
	}
	check("after ANALYZE")
}

// The two queries the scheduler runs every minute use query plans whose cost
// does not grow with the length of the record.
func TestPerMinuteQueriesDoNotScanWholeRecord(t *testing.T) {
	t.Parallel()
	f := setup(t)
	plan := func(query string, args ...any) string { return queryPlan(t, f.read, query, args...) }
	// The purge starts from the details that still exist, and so does its
	// query for the oldest of them.
	// It takes the first rows of that walk that are due, so it has no sort,
	// which would read every row that is due.
	if got := plan(purgeDue, formatTime(t0), purgeAtOnce); !strings.HasPrefix(got, "SCAN d") || strings.Contains(got, "TEMP B-TREE") {
		t.Errorf("the query plan of purgeDue does not start from the detail rows (want the prefix \"SCAN d\"), or it sorts (want no \"TEMP B-TREE\"):\n%s", got)
	}
	// For a single MIN, SQLite reports the walk through the table as a
	// SEARCH.
	if got := plan(oldestKept); !strings.HasPrefix(got, "SEARCH d USING PRIMARY KEY\n") {
		t.Errorf("the query plan of oldestKept does not start from the detail rows (want the prefix \"SEARCH d USING PRIMARY KEY\"):\n%s", got)
	}
	// Once a site has been scanned, the midnight close starts from the
	// events written since the scan.
	got := plan(openSince, "NYC", formatTime(t0), 0)
	if !strings.Contains(got, "SEARCH n USING INTEGER PRIMARY KEY (rowid>?)") || !strings.Contains(got, "SEARCH c USING INDEX event_check_in (visit_id=?)") {
		t.Errorf("the query plan of openSince does not start from the events written since the last scan:\n%s", got)
	}
	// For another midnight it also reads the site's check-ins since the
	// midnight of the last scan, and not the site's older ones.
	next := plan(openNext, "NYC", formatTime(t0), formatTime(t0.Add(-24*time.Hour)), "NYC", formatTime(t0), 0)
	if !strings.Contains(next, "SEARCH c USING INDEX event_check_in_at (site=? AND at>? AND at<?)") || !strings.Contains(next, "SEARCH n USING INTEGER PRIMARY KEY (rowid>?)") || strings.Contains(next, "SCAN c") || strings.Contains(next, "SCAN n") {
		t.Errorf("the query plan of openNext does not start from the check-ins since the last midnight and from the events written since the last scan:\n%s", next)
	}
	t.Logf("query plan of purgeDue:\n%squery plan of openSince:\n%s", plan(purgeDue, formatTime(t0), purgeAtOnce), got)
	t.Logf("query plan of openNext:\n%s", next)
}

// A search by date reads only the check-ins in its date range, with or
// without a site. The page of the newest visits, which has no date, is read
// from the end of the record and needs no sort.
func TestSearchQueryPlansUseCheckInIndexes(t *testing.T) {
	t.Parallel()
	f := setup(t)
	const day = 24 * time.Hour
	plan := func(filter Filter) string {
		query, args := visitsQuery(filter, "")
		return queryPlan(t, f.read, query, args...)
	}
	for name, c := range map[string]struct {
		filter Filter
		want   string
	}{
		"one site":   {Filter{Site: "NYC", From: t0, To: t0.Add(day), Limit: 51}, "SEARCH c USING COVERING INDEX event_check_in_at (site=? AND at>? AND at<?)"},
		"every site": {Filter{From: t0, To: t0.Add(day), Limit: 51}, "SEARCH c USING INDEX event_check_in_every_site (at>? AND at<?)"},
		"an export":  {Filter{From: t0, To: t0.Add(day)}, "SEARCH c USING INDEX event_check_in_every_site (at>? AND at<?)"},
	} {
		if got := plan(c.filter); !strings.Contains(got, c.want) {
			t.Errorf("%s: the query plan of the search by date does not read only the check-ins in its date range:\n%s", name, got)
		}
	}
	// A search by text with no date reads back to the oldest visit that still
	// has its details, and no further, in index order.
	for name, c := range map[string]struct {
		filter Filter
		want   string
	}{
		"every site": {Filter{Query: "doe", Limit: 501}, "SEARCH c USING INDEX event_check_in_every_site (at>?)"},
		"one site":   {Filter{Query: "doe", Site: "NYC", Limit: 501}, "SEARCH c USING INDEX event_check_in_at (site=? AND at>?)"},
	} {
		query, args := visitsQuery(c.filter, formatTime(t0))
		if got := queryPlan(t, f.read, query, args...); !strings.Contains(got, c.want) || strings.Contains(got, "TEMP B-TREE") {
			t.Errorf("%s: the query plan of the search by text reads check-ins from before the oldest visit with details, or it sorts:\n%s", name, got)
		}
	}
	// A page of the newest visits is read backward from the newest check-in,
	// in index order, with no sort. For a site with few visits, the query
	// does not have to read the record back to its start.
	for name, c := range map[string]struct {
		filter Filter
		want   string
	}{
		"every site":                  {Filter{Limit: 51}, "SCAN c USING INDEX event_check_in_every_site"},
		"one site":                    {Filter{Site: "NYC", Limit: 51}, "SEARCH c USING COVERING INDEX event_check_in_at (site=?)"},
		"Host with one site":          {Filter{Sites: []string{"NYC"}, Limit: 51}, "SEARCH c USING COVERING INDEX event_check_in_at (site=?)"},
		"one site of a Host with two": {Filter{Site: "NYC", Sites: []string{"NYC", "LON"}, Limit: 51}, "SEARCH c USING COVERING INDEX event_check_in_at (site=?)"},
	} {
		if got := plan(c.filter); !strings.Contains(got, c.want) || strings.Contains(got, "TEMP B-TREE") {
			t.Errorf("%s: the query plan for the page of the newest visits does not read in index order, or it sorts:\n%s", name, got)
		}
	}
}

// A follower that keeps a copy of the visits elsewhere reads the changes
// after a position in the record: check-ins, check-outs and their undos,
// closes and purges, in order, and no events that do not belong to a visit.
// A visit is read in its current state.
func TestChangesReturnsVisitEventsInOrder(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	start, err := f.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.checkIn(t, 1, "Old Guest", t0.Add(-48*time.Hour))
	f.checkIn(t, 2, "New Guest", t0)
	out := t0.Add(time.Hour)
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(2), midnight, out); err != nil {
		t.Fatal(err)
	}
	if err := f.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(2), out.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.PublishNDA(ctx, "Keep it more confidential.", "admin@example.com", out); err != nil {
		t.Fatal(err)
	}
	if closed, err := f.AutoClose(ctx, "NYC", t0.Add(24*time.Hour), t0.Add(24*time.Hour)); err != nil || closed != 2 {
		t.Fatalf("AutoClose: closed %d, error %v, want 2 and no error", closed, err)
	}
	if purged, err := f.Purge(ctx, t0.Add(-24*time.Hour), t0.Add(25*time.Hour)); err != nil || purged != 1 {
		t.Fatalf("Purge: purged %d, error %v, want 1 and no error", purged, err)
	}

	changes, err := f.Changes(ctx, start.Seq, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for i, c := range changes {
		if i > 0 && c.Seq <= changes[i-1].Seq {
			t.Errorf("Changes returned events out of sequence order: %+v", changes)
		}
		got = append(got, c.VisitID[len(c.VisitID)-1:])
	}
	// Two check-ins, a check-out and its undo, two closes, and a purge.
	if !slices.Equal(got, []string{"1", "2", "2", "2", "1", "2", "1"}) && !slices.Equal(got, []string{"1", "2", "2", "2", "2", "1", "1"}) {
		t.Errorf("last digits of the visit ids of the changes: %v, want [1 2 2 2 1 2 1] or [1 2 2 2 2 1 1]", got)
	}
	if few, err := f.Changes(ctx, changes[1].Seq, 2); err != nil || len(few) != 2 || few[0] != changes[2] || few[1] != changes[3] {
		t.Errorf("Changes after the second change, with a limit of 2: %+v, error %v, want the third and the fourth change", few, err)
	}
	if none, err := f.Changes(ctx, changes[len(changes)-1].Seq, 100); err != nil || len(none) != 0 {
		t.Errorf("Changes after the last change: %+v, error %v, want none", none, err)
	}

	old, err := f.Visit(ctx, storetest.VisitID(1))
	if err != nil || !old.Purged || old.State != StateClosedBySystem || old.Detail.Name != "" {
		t.Errorf("Visit for the purged visit: %+v, error %v, want Purged true, StateClosedBySystem and no name", old, err)
	}
	fresh, err := f.Visit(ctx, storetest.VisitID(2))
	if err != nil || fresh.Purged || fresh.State != StateClosedBySystem || fresh.Detail.Name != "New Guest" || !fresh.Ended.Equal(t0.Add(24*time.Hour)) || fresh.KioskID != f.kiosk.ID {
		t.Errorf("Visit for the visit that was not purged: %+v, error %v, want StateClosedBySystem, the name New Guest, the time of the close as its end and the kiosk's ID", fresh, err)
	}
	if _, err := f.Visit(ctx, storetest.VisitID(3)); !errors.Is(err, ErrNotFound) {
		t.Errorf("Visit for an unknown visit id: error %v, want ErrNotFound", err)
	}
}

// A report describes its first problems in full and counts the rest.
func TestVerifyCountsProblemsItDoesNotDescribe(t *testing.T) {
	t.Parallel()
	f := setup(t)
	// One more NDA text without a publish event than a report describes.
	edit(t, "file:"+f.path, "BEGIN; "+strings.Repeat(olderText("Tell everyone.")+"; ", maxProblems+1)+"COMMIT")
	report := f.verify(t, nil)
	if report.OK() || len(report.Problems) != maxProblems || report.Total != maxProblems+1 {
		t.Errorf("Verify of a record with %d problems: %d described, Total %d, want %d described and all of them counted", maxProblems+1, len(report.Problems), report.Total, maxProblems)
	}
}

// The write handle has a single connection, whose transactions take the
// write lock when they begin. The read pool cannot write.
func TestWriteHandleAndReadPool(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	if most := f.write.Stats().MaxOpenConnections; most != 1 {
		t.Errorf("connections the write handle may open: %d, want 1", most)
	}

	// A transaction that has not yet run a statement already holds the write
	// lock, so a write from any other connection is refused at once.
	tx, err := f.write.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite", "file:"+f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.ExecContext(ctx, "DELETE FROM setting"); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("write from another connection while a transaction of the write handle is open: error %v, want \"database is locked\"", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	// The pool opened the file read-only. Turning off the pragma that also
	// forbids writes does not let one through.
	reader, err := f.read.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, err := reader.ExecContext(ctx, "PRAGMA query_only = OFF"); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ExecContext(ctx, "DELETE FROM setting"); err == nil {
		t.Error("write through the read pool after query_only was turned off: no error, want the write refused")
	}
}

// The health check reports a database that does not accept a transaction,
// and it leaves the single write connection free for the next write.
func TestWritable(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	stopped, stop := context.WithCancel(ctx)
	stop()
	if err := f.Writable(stopped); err == nil {
		t.Error("Writable with a canceled context: no error, want one")
	}
	if err := f.Writable(ctx); err != nil {
		t.Fatalf("Writable for an open database: %v", err)
	}
	if busy := f.write.Stats().InUse; busy != 0 {
		t.Fatalf("connections of the write handle in use after Writable: %d, want 0", busy)
	}
	f.checkIn(t, 1, "Jane Doe", t0)
}

// A request that was canceled gets an error from the store, not an empty
// result that reads like an answer.
func TestCanceledContextIsReported(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(t, 1, "Jane Doe", t0)
	guest, err := f.Expect(t.Context(), Expected{Site: "NYC", Day: "2026-12-10", Name: "Ada Lovelace", Host: "Sam Host", Purpose: "Meeting", EnteredBy: "admin"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	for _, c := range []struct {
		name string
		call func() error
	}{
		{"Verify", func() error { _, err := f.Verify(stopped, nil); return err }},
		{"Visits", func() error { _, err := f.Visits(stopped, Filter{}); return err }},
		{"Visit", func() error { _, err := f.Visit(stopped, storetest.VisitID(1)); return err }},
		{"ExpectedGuest", func() error { _, err := f.ExpectedGuest(stopped, guest.ID); return err }},
		{"Kept", func() error { _, err := f.Kept(stopped, "notify_mail"); return err }},
		{"Told", func() error { return f.Told(stopped, ByMail, guest.ID, t0) }},
		{"KnowSourceUsers", func() error { _, _, err := f.KnowSourceUsers(stopped, SourceLDAP, nil, t0); return err }},
	} {
		if err := c.call(); err == nil {
			t.Errorf("%s with a canceled context: no error, want one", c.name)
		}
	}
}

// An action is done only when its event is in the record. If the event
// cannot be appended, the action reports the failure and changes nothing.
func TestActionFailsWhenItsEventIsNotAppended(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	f.checkIn(t, 2, "Raj Patel", t0)
	out := t0.Add(time.Hour)
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(2), midnight, out); err != nil {
		t.Fatal(err)
	}
	before := headOf(t, f.Store)
	// The trigger stands in for whatever makes the insert of an event fail.
	if _, err := f.write.ExecContext(ctx, "CREATE TRIGGER event_refused BEFORE INSERT ON event BEGIN SELECT RAISE(ABORT, 'refused'); END"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		act  func() error
	}{
		{"CheckOut", func() error { return f.CheckOut(ctx, f.kiosk, storetest.VisitID(1), midnight, out) }},
		{"UndoCheckOut", func() error { return f.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(2), out.Add(time.Second)) }},
		{"StaffCheckOut", func() error { return f.StaffCheckOut(ctx, storetest.VisitID(1), User{Role: RoleAdministrator}, out) }},
		{"PublishNDA", func() error { _, err := f.PublishNDA(ctx, "A newer text.", admin, out); return err }},
	} {
		if err := c.act(); err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%s while the record accepts no event: error %v, want the error of the refused event", c.name, err)
		}
	}
	if after := headOf(t, f.Store); after != before {
		t.Errorf("the chain head after the failed actions: %+v, was %+v", after, before)
	}
	if current, err := f.CurrentNDA(ctx); err != nil || current.ID != f.nda.ID {
		t.Errorf("the current NDA after the failed publication: version %d, error %v, want version %d as before", current.ID, err, f.nda.ID)
	}
}

// A stored time that cannot be read is reported as an error. It is never
// returned as a zero time in a result that looks complete.
func TestUnreadableTimesAreReported(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	// Three visits: one open, one checked out, and one whose check-out was
	// undone, so that it has an event that is neither its first nor its
	// newest.
	for n, name := range []string{"Jane Doe", "Raj Patel", "Ana Silva"} {
		f.checkIn(t, n+1, name, t0)
	}
	out := t0.Add(time.Hour)
	for _, n := range []int{2, 3} {
		if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(n), midnight, out); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(3), out.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	guest, err := f.Expect(ctx, Expected{Site: "NYC", Day: "2026-12-10", Name: "Ada Lovelace", Host: "Sam Host", Purpose: "Meeting", EnteredBy: "admin"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	said := Listed{Name: "Pat Host", Role: RoleHost}
	pat, _, err := f.SeeSourceUser(ctx, SourceOIDC, "oid-pat", said, t0)
	if err != nil {
		t.Fatal(err)
	}
	session, err := f.CreateSession(ctx, through(pat), t0)
	if err != nil {
		t.Fatal(err)
	}
	// The visits agreed to the first NDA text. Only the second one is made
	// unreadable, so that the record of a visit can still be read up to its
	// events.
	if _, err := f.PublishNDA(ctx, "A newer text.", admin, t0); err != nil {
		t.Fatal(err)
	}

	path := "file:" + f.path
	past(t, path, "event_no_update", "UPDATE event SET at = 'never' WHERE type = 'check_out' OR visit_id = '"+storetest.VisitID(1)+"'")
	past(t, path, "nda_version_no_update", "UPDATE nda_version SET published_at = 'never' WHERE id = 2")
	edit(t, path, "UPDATE expected_guest SET entered_at = 'never'", "UPDATE user SET seen_at = 'never'")

	for _, c := range []struct {
		name string
		read func() error
	}{
		{"OpenVisits, with a check-in at an unreadable time", func() error { _, err := f.OpenVisits(ctx, "NYC", midnight); return err }},
		{"Arrivals, with a check-in at an unreadable time", func() error { _, err := f.Arrivals(ctx, 0, 10); return err }},
		{"Record, with an earlier event at an unreadable time", func() error { _, err := f.Record(ctx, storetest.VisitID(3)); return err }},
		{"CurrentNDA, published at an unreadable time", func() error { _, err := f.CurrentNDA(ctx); return err }},
		{"ExpectedGuest, entered at an unreadable time", func() error { _, err := f.ExpectedGuest(ctx, guest.ID); return err }},
		{"User, last seen at an unreadable time", func() error { _, err := f.User(ctx, pat.ID); return err }},
		{"Session of a user last seen at an unreadable time", func() error { _, err := f.Session(ctx, session, t0); return err }},
		{"SeeSourceUser for a user last seen at an unreadable time", func() error { _, _, err := f.SeeSourceUser(ctx, SourceOIDC, "oid-pat", said, t0); return err }},
		{"UndoCheckOut, with the check-out at an unreadable time", func() error { return f.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(2), out.Add(time.Second)) }},
		{"StaffCheckOut, with the newest event at an unreadable time", func() error { return f.StaffCheckOut(ctx, storetest.VisitID(2), User{Role: RoleAdministrator}, out) }},
	} {
		// ErrUndo and ErrNotOpen are answers about a visit that was read.
		if err := c.read(); err == nil || errors.Is(err, ErrUndo) || errors.Is(err, ErrNotOpen) {
			t.Errorf("%s: error %v, want the error of the time that cannot be read", c.name, err)
		}
	}
}

// The label of a visit's kiosk is an addition to the record of the visit,
// not a condition of it: a visit whose kiosk has no row is shown without a
// label.
func TestRecordOfVisitWhoseKioskHasNoRow(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	gone := Kiosk{ID: f.kiosk.ID + 98, Site: f.kiosk.Site}
	if _, err := f.CheckIn(ctx, gone, detail(1, "Jane Doe"), f.nda.ID, "", true, t0); err != nil {
		t.Fatal(err)
	}
	record, err := f.Record(ctx, storetest.VisitID(1))
	if err != nil || record.Kiosk != "" || record.Visit.KioskID != gone.ID || len(record.Events) != 1 {
		t.Errorf("Record of a visit whose kiosk has no row: kiosk label %q, kiosk id %d, %d events, error %v, want no label, the id %d, 1 event and no error", record.Kiosk, record.Visit.KioskID, len(record.Events), err, gone.ID)
	}
}
