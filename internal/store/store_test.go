package store

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// The tests run against a real database in a temporary file, not a mock.

var t0 = time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

// midnight is the start of the test's day.
var midnight = time.Date(2026, 12, 10, 5, 0, 0, 0, time.UTC)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.Context(), filepath.Join(t.TempDir(), "visitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// fixture is a store with one NDA published and one kiosk enrolled.
type fixture struct {
	*Store
	nda   NDA
	kiosk Kiosk
	token string
}

func setup(t *testing.T) fixture {
	t.Helper()
	s := open(t)
	ctx := t.Context()
	nda, err := s.PublishNDA(ctx, "Keep it confidential.", "admin@example.com", t0)
	if err != nil {
		t.Fatal(err)
	}
	_, code, err := s.CreateKiosk(ctx, "NYC", "Lobby", t0)
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.Enroll(ctx, code, t0)
	if err != nil {
		t.Fatal(err)
	}
	kiosk, err := s.KioskByToken(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{Store: s, nda: nda, kiosk: kiosk, token: token}
}

// ids are valid version 4 UUIDs that differ in their last digit.
func id(n int) string {
	return "3f2b8c1e-5d4a-4f6b-9a7c-00000000000" + string(rune('0'+n))
}

func detail(n int, name string) visit.Detail {
	return visit.Detail{VisitID: id(n), Name: name, Company: "Acme", Host: "Sam Host", Purpose: "Meeting", USPerson: true}
}

func (f fixture) checkIn(t *testing.T, n int, name string, at time.Time) {
	t.Helper()
	if _, err := f.CheckIn(t.Context(), f.kiosk, detail(n, name), f.nda.ID, "", true, at); err != nil {
		t.Fatal(err)
	}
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
			t.Errorf("version %d, application id %#x", version, application)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckInAndRepeat(t *testing.T) {
	f := setup(t)
	ctx := t.Context()

	first, err := f.CheckIn(ctx, f.kiosk, detail(1, "Jane Doe"), f.nda.ID, "", true, t0)
	if err != nil {
		t.Fatal(err)
	}
	if first {
		t.Error("the first check-in was taken for a repeat")
	}

	// A retry with other content, a minute later: it is told that the visit
	// is stored, and nothing changes.
	again := detail(1, "Someone Else")
	repeat, err := f.CheckIn(ctx, f.kiosk, again, f.nda.ID, "", true, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !repeat {
		t.Error("the retry was not taken for a repeat")
	}
	record, err := f.Record(ctx, id(1))
	if err != nil {
		t.Fatal(err)
	}
	if record.Visit.Detail.Name != "Jane Doe" || len(record.Events) != 1 {
		t.Errorf("after the repeat: %+v, %d events", record.Visit.Detail, len(record.Events))
	}
	if report := f.verify(t, nil); !report.OK() || report.Events != 2 {
		t.Errorf("verify: %+v", report)
	}
}

func TestCheckInAgainstAReplacedNDA(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	if _, err := f.PublishNDA(ctx, "A newer text.", "admin@example.com", t0); err != nil {
		t.Fatal(err)
	}
	_, err := f.CheckIn(ctx, f.kiosk, detail(1, "Jane Doe"), f.nda.ID, "", true, t0)
	if !errors.Is(err, ErrStaleNDA) {
		t.Fatalf("got %v, want ErrStaleNDA", err)
	}
	if report := f.verify(t, nil); report.Events != 2 {
		t.Errorf("a refused check-in left %d events", report.Events)
	}
}

func TestOpenVisitsShowOnlyTheList(t *testing.T) {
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
		t.Fatalf("list: %+v", list)
	}
	if other, _ := f.OpenVisits(ctx, "PIT", midnight); len(other) != 0 {
		t.Errorf("another site sees %d visits", len(other))
	}
}

func TestCheckOutAndUndo(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	out := t0.Add(time.Hour)

	if err := f.CheckOut(ctx, f.kiosk, id(1), midnight, out); err != nil {
		t.Fatal(err)
	}
	if list, _ := f.OpenVisits(ctx, "NYC", midnight); len(list) != 0 {
		t.Errorf("still listed after check-out: %+v", list)
	}
	if err := f.CheckOut(ctx, f.kiosk, id(1), midnight, out); !errors.Is(err, ErrNotOpen) {
		t.Errorf("a second check-out: %v", err)
	}

	other := f.kiosk
	other.ID = 99
	if err := f.UndoCheckOut(ctx, other, id(1), out.Add(time.Second)); !errors.Is(err, ErrUndo) {
		t.Errorf("undo from another kiosk: %v", err)
	}
	if err := f.UndoCheckOut(ctx, f.kiosk, id(1), out.Add(UndoWindow+time.Second)); !errors.Is(err, ErrUndo) {
		t.Errorf("a late undo: %v", err)
	}
	if err := f.UndoCheckOut(ctx, f.kiosk, id(1), out.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if list, _ := f.OpenVisits(ctx, "NYC", midnight); len(list) != 1 {
		t.Errorf("not listed after undo: %+v", list)
	}
	if err := f.UndoCheckOut(ctx, f.kiosk, id(1), out.Add(6*time.Second)); !errors.Is(err, ErrUndo) {
		t.Errorf("an undo of an open visit: %v", err)
	}
	if report := f.verify(t, nil); !report.OK() || report.Events != 4 {
		t.Errorf("verify: %+v", report)
	}
}

func TestCheckOutRefusesWhatTheKioskMayNotSee(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	f.checkIn(t, 2, "Yesterday Guest", midnight.Add(-time.Hour))

	elsewhere := f.kiosk
	elsewhere.Site = "PIT"
	if err := f.CheckOut(ctx, elsewhere, id(1), midnight, t0); !errors.Is(err, ErrNotOpen) {
		t.Errorf("another site's kiosk: %v", err)
	}
	if err := f.CheckOut(ctx, f.kiosk, id(2), midnight, t0); !errors.Is(err, ErrNotOpen) {
		t.Errorf("yesterday's visit: %v", err)
	}
	if err := f.CheckOut(ctx, f.kiosk, id(9), midnight, t0); !errors.Is(err, ErrNotOpen) {
		t.Errorf("an unknown visit: %v", err)
	}
}

func TestAutoCloseCatchesUpAndRunsTwice(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Open Yesterday", midnight.Add(-2*time.Hour))
	f.checkIn(t, 2, "Left Yesterday", midnight.Add(-2*time.Hour))
	if err := f.CheckOut(ctx, f.kiosk, id(2), midnight.Add(-24*time.Hour), midnight.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.checkIn(t, 3, "Here Today", t0)

	closed, err := f.AutoClose(ctx, "NYC", midnight, t0)
	if err != nil || closed != 1 {
		t.Fatalf("closed %d, %v", closed, err)
	}
	if closed, err = f.AutoClose(ctx, "NYC", midnight, t0); err != nil || closed != 0 {
		t.Fatalf("a second run closed %d, %v", closed, err)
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
			t.Errorf("%s: %s, want %s", name, states[name], state)
		}
	}
}

func TestPurgeLeavesTheChainWhole(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Old Guest", t0.Add(-48*time.Hour))
	f.checkIn(t, 2, "New Guest", t0)

	// files is the database as it lies on the disk, its write-ahead log
	// included.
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
		t.Fatal("the name is not in the files before the purge, so the test below shows nothing")
	}

	purged, err := f.Purge(ctx, t0.Add(-24*time.Hour), t0)
	if err != nil || purged != 1 {
		t.Fatalf("purged %d, %v", purged, err)
	}
	if purged, err = f.Purge(ctx, t0.Add(-24*time.Hour), t0); err != nil || purged != 0 {
		t.Fatalf("a second run purged %d, %v", purged, err)
	}
	record, err := f.Record(ctx, id(1))
	if err != nil {
		t.Fatal(err)
	}
	if !record.Visit.Purged || record.Visit.Detail.Name != "" || record.Visit.State != StateOpen {
		t.Errorf("the purged visit: %+v", record.Visit)
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("verify after a purge: %+v", report.Problems)
	}

	// Nothing that is left confirms a guess at the visitor: no column holds
	// the name any more, and neither does a byte of the files, where a
	// deleted row could live on in a free page or in the write-ahead log.
	var hits int
	err = f.read.QueryRow(`SELECT (SELECT COUNT(*) FROM visitor_detail WHERE name = 'Old Guest')
		+ (SELECT COUNT(*) FROM event WHERE visit_id = ? AND detail_digest IS NULL AND type = 'check_in')`, id(1)).Scan(&hits)
	if err != nil || hits != 0 {
		t.Errorf("hits %d, %v", hits, err)
	}
	if left := files(); bytes.Contains(left, []byte("Old Guest")) {
		t.Error("the purged name is still in the database's files")
	} else if !bytes.Contains(left, []byte("New Guest")) {
		t.Error("the visit that was not due lost its name")
	}
}

// The checkpoint after a purge waits for readers, so it runs only when one
// is owed: once after the store opens, after a purge, and again after a
// checkpoint that a reader held up.
func TestTheCheckpointRunsOnlyWhenOwed(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	owed := func() bool {
		f.sweeping.Lock()
		defer f.sweeping.Unlock()
		return f.owed
	}
	if !owed() {
		t.Fatal("a store that was just opened owes no checkpoint")
	}
	f.checkIn(t, 1, "Old Guest", t0.Add(-48*time.Hour))
	if _, err := f.Purge(ctx, t0.Add(-72*time.Hour), t0); err != nil || owed() {
		t.Fatalf("the first call, with nothing to purge: owed %v, %v", owed(), err)
	}

	// A reader that began before the purge holds the checkpoint up.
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
	if purged != 1 || err == nil || !strings.Contains(err.Error(), "a reader held it up") || !owed() {
		t.Fatalf("a purge behind a reader: purged %d, owed %v, %v", purged, owed(), err)
	}
	if err := reader.Rollback(); err != nil {
		t.Fatal(err)
	}
	// The next call purges nothing and makes up for the checkpoint.
	if purged, err := f.Purge(ctx, t0.Add(-24*time.Hour), t0); purged != 0 || err != nil || owed() {
		t.Fatalf("the call after the reader left: purged %d, owed %v, %v", purged, owed(), err)
	}
	if log, err := os.Stat(f.path + "-wal"); err != nil || log.Size() != 0 {
		t.Errorf("the write-ahead log after the checkpoint: %v, %v", log, err)
	}
}

func TestTriggersRejectChanges(t *testing.T) {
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
			t.Errorf("%s: got %v, want the trigger's refusal", statement, err)
		}
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("verify: %+v", report.Problems)
	}
}

func TestVerifyDetectsForcedEdits(t *testing.T) {
	tests := []struct {
		name       string
		statements []string
		want       string
	}{
		{
			"an edited event",
			[]string{"DROP TRIGGER event_no_update", "UPDATE event SET site = 'PIT' WHERE seq = 1"},
			"event 1 was modified",
		},
		{
			"a deleted event",
			[]string{"DROP TRIGGER event_no_delete", "DELETE FROM event WHERE seq = 2"},
			"event 3 is out of sequence after event 1",
		},
		{
			"an edited detail row",
			[]string{"DROP TRIGGER visitor_detail_no_update", "UPDATE visitor_detail SET name = 'Someone Else' WHERE visit_id = '" + id(1) + "'"},
			"guest details modified after check-in",
		},
		{
			"a detail row deleted without a purge event",
			[]string{"DELETE FROM visitor_detail WHERE visit_id = '" + id(1) + "'"},
			"guest details missing without a purge event",
		},
		{
			"an event whose time is no time",
			[]string{"DROP TRIGGER event_no_update", "UPDATE event SET at = 'never' WHERE seq = 2"},
			"Unable to read the visit log to the end",
		},
		{
			"a detail row whose salt is no salt",
			[]string{"DROP TRIGGER visitor_detail_no_update", "UPDATE visitor_detail SET salt = 'salt' WHERE visit_id = '" + id(1) + "'"},
			"Unable to read the visit log to the end",
		},
		{
			"an edited NDA text",
			[]string{"DROP TRIGGER nda_version_no_update", "UPDATE nda_version SET body = 'Tell everyone.' WHERE id = 1"},
			"NDA version 1: text modified after publication",
		},
		{
			"an NDA text put in beside the chain",
			[]string{olderText("Tell everyone.")},
			"NDA version 2: no publish event",
		},
		{
			"a deleted NDA text",
			[]string{"DROP TRIGGER nda_version_no_delete", "DELETE FROM nda_version"},
			"NDA version 1: text missing despite a publish event",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			f.checkIn(t, 1, "Jane Doe", t0)
			f.checkIn(t, 2, "Raj Patel", t0)
			f.checkIn(t, 3, "Ana Silva", t0)
			if report := f.verify(t, nil); !report.OK() {
				t.Fatalf("before: %+v", report.Problems)
			}
			edit(t, "file:"+f.path, tt.statements...)
			report := f.verify(t, nil)
			if report.OK() || !strings.Contains(strings.Join(report.Problems, "\n"), tt.want) {
				t.Errorf("got %v, want a problem with %q", report.Problems, tt.want)
			}
		})
	}
}

// Whoever can write the file can append an event that is linked as the
// chain wants it. One that names a version's text or a visit's details a
// second time does not get to say what they are.
func TestVerifyTakesTheFirstEventOfItsKind(t *testing.T) {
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
		_, err := appendEvent(ctx, tx, visit.Event{Type: visit.CheckIn, VisitID: id(1), Site: "NYC", At: t0, NDAVersion: 1, DetailDigest: hashSecret("other details")})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	said := strings.Join(f.verify(t, nil).Problems, "\n")
	for _, want := range []string{
		"NDA version 1: duplicate publish event",
		"NDA version 1: text modified after publication",
		"Visit " + id(1) + ": duplicate check-in event",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("Verify says %q, and not %q", said, want)
		}
	}
	if strings.Contains(said, "guest details modified after check-in") {
		t.Errorf("the second check-in event was taken for the visit's: %q", said)
	}
}

func TestVerifyAgainstARecordedHead(t *testing.T) {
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
		t.Fatalf("the untouched chain: %+v", report)
	}

	// Someone who can write the file cuts the chain back to its first check-in.
	// What is left is a whole chain, and Verify alone would pass it.
	edit(t, "file:"+f.path, "DROP TRIGGER event_no_delete",
		"DELETE FROM event WHERE seq > 2",
		"DELETE FROM visitor_detail WHERE visit_id <> '"+id(1)+"'")
	if report := f.verify(t, nil); !report.OK() {
		t.Fatalf("the shortened chain by itself: %+v", report.Problems)
	}
	report = f.verify(t, &recorded)
	if report.OK() || *report.Recorded {
		t.Errorf("against the recorded head: %+v", report)
	}
}

// olderText is the statement that stores an NDA text as a release from
// before the chain held the texts did: the row, and no event.
func olderText(body string) string {
	return "INSERT INTO nda_version (body, body_sha256, published_at, published_by) VALUES ('" + body + "', '', '2026-12-01T00:00:00Z', 'admin@example.com')"
}

// A record from before the chain held the NDA texts gets a publish event for
// each of them, once, and is held to them from then on.
func TestRecordNDAs(t *testing.T) {
	f := fixture{Store: open(t)}
	ctx := t.Context()
	edit(t, "file:"+f.path, olderText("Keep it confidential."), olderText("Keep it very confidential."))
	if report := f.verify(t, nil); !report.OK() || report.Events != 0 {
		t.Fatalf("the record from before: %+v", report)
	}
	for _, want := range []int{2, 0} {
		if texts, err := f.RecordNDAs(ctx, t0); err != nil || texts != want {
			t.Fatalf("recorded %d texts, %v, want %d", texts, err, want)
		}
	}
	if report := f.verify(t, nil); !report.OK() || report.Events != 2 {
		t.Errorf("the record afterwards: %+v", report)
	}

	// A text that comes in beside the chain later is a problem, and no start
	// makes it a published one.
	edit(t, "file:"+f.path, olderText("Tell everyone."))
	if texts, err := f.RecordNDAs(ctx, t0); err != nil || texts != 0 {
		t.Errorf("recorded %d texts, %v, want none", texts, err)
	}
	if report := f.verify(t, nil); report.OK() || !strings.Contains(strings.Join(report.Problems, "\n"), "NDA version 3: no publish event") {
		t.Errorf("a text beside the chain: %+v", report)
	}
}

func TestKioskEnrollment(t *testing.T) {
	s := open(t)
	ctx := t.Context()

	_, code, err := s.CreateKiosk(ctx, "NYC", "Lobby", t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != codeLength {
		t.Errorf("code %q", code)
	}
	if _, err := s.Enroll(ctx, "WRONGCOD", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("a wrong code: %v", err)
	}
	if _, err := s.Enroll(ctx, code, t0.Add(CodeLifetime+time.Second)); !errors.Is(err, ErrNotFound) {
		t.Errorf("an expired code: %v", err)
	}
	token, err := s.Enroll(ctx, " "+strings.ToLower(code)+" ", t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(ctx, code, t0.Add(2*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Errorf("a code used twice: %v", err)
	}
	k, err := s.KioskByToken(ctx, token)
	if err != nil || k.Site != "NYC" || k.EnrolledAt.IsZero() {
		t.Fatalf("kiosk %+v, %v", k, err)
	}

	// Only the hash of the token is in the file.
	var stored string
	if err := s.read.QueryRow("SELECT token_hash FROM kiosk WHERE id = ?", k.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == token || stored != hashSecret(token) {
		t.Error("the token is stored as it is")
	}

	if err := s.RevokeKiosk(ctx, k.ID, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KioskByToken(ctx, token); !errors.Is(err, ErrNotFound) {
		t.Errorf("a revoked kiosk: %v", err)
	}
	if _, err := s.KioskByToken(ctx, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("an empty token: %v", err)
	}
}

func TestSessionsExpire(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	admin, _, err := s.SeeSourceUser(ctx, SourceOIDC, "subject-1", Listed{Name: "admin@example.com", Role: RoleAdministrator}, t0)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.CreateSession(ctx, admin, t0)
	if err != nil {
		t.Fatal(err)
	}
	if user, err := s.Session(ctx, session, t0.Add(20*time.Minute)); err != nil || user.ID != admin.ID || user.Name != "admin@example.com" {
		t.Fatalf("user %+v, %v", user, err)
	}
	// Seen at 20 minutes, so still alive at 45; idle from there on.
	if _, err := s.Session(ctx, session, t0.Add(45*time.Minute)); err != nil {
		t.Errorf("a session in use expired: %v", err)
	}
	if _, err := s.Session(ctx, session, t0.Add(45*time.Minute+SessionIdle)); !errors.Is(err, ErrNotFound) {
		t.Errorf("an idle session: %v", err)
	}

	// A page that watches is answered, and keeps no session alive.
	watched, _ := s.CreateSession(ctx, admin, t0)
	if user, err := s.Watching(ctx, watched, t0.Add(20*time.Minute)); err != nil || user.ID != admin.ID {
		t.Errorf("a watched session: %+v, %v", user, err)
	}
	if _, err := s.Session(ctx, watched, t0.Add(SessionIdle)); !errors.Is(err, ErrNotFound) {
		t.Errorf("a session that was only watched outlived its idle time: %v", err)
	}

	// A session kept busy still ends after the absolute limit.
	busy, _ := s.CreateSession(ctx, admin, t0)
	now := t0
	for now.Sub(t0) < SessionAbsolute-SessionIdle {
		now = now.Add(SessionIdle - time.Minute)
		if _, err := s.Session(ctx, busy, now); err != nil {
			t.Fatalf("at %s: %v", now.Sub(t0), err)
		}
	}
	if _, err := s.Session(ctx, busy, t0.Add(SessionAbsolute)); !errors.Is(err, ErrNotFound) {
		t.Errorf("a session past the absolute limit: %v", err)
	}

	gone, _ := s.CreateSession(ctx, admin, t0)
	if err := s.DeleteSession(ctx, gone); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, gone, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted session: %v", err)
	}
	if err := s.ExpireSessions(ctx, t0.Add(SessionAbsolute)); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.read.QueryRow("SELECT COUNT(*) FROM admin_session").Scan(&left); err != nil || left != 0 {
		t.Errorf("%d sessions left, %v", left, err)
	}
}

func TestSearchNarrowsToTheVisitsStillOpenOrEnded(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	f.checkIn(t, 2, "John Roe", t0)
	if err := f.CheckOut(ctx, f.kiosk, id(1), midnight, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	sites := []string{f.kiosk.Site}
	for name, test := range map[string]struct {
		filter Filter
		want   string
	}{
		"open":           {Filter{Open: true}, id(2)},
		"open, of today": {Filter{Sites: sites, From: midnight, Open: true, Limit: 6}, id(2)},
		"ended":          {Filter{Sites: sites, Ended: true, Limit: 6}, id(1)},
	} {
		list, err := f.Visits(ctx, test.filter)
		if err != nil || len(list) != 1 || list[0].ID != test.want {
			t.Errorf("%s: %+v, %v", name, list, err)
		}
	}
}

func TestSearchTreatsTheQueryAsText(t *testing.T) {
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
		t.Errorf("a later range: %d visits", len(list))
	}
	if list, _ := f.Visits(ctx, Filter{Site: "PIT"}); len(list) != 0 {
		t.Errorf("another site: %d visits", len(list))
	}
}

func TestSnapshotIsAWholeDatabase(t *testing.T) {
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
		t.Errorf("the snapshot: %+v, %v", report, err)
	}
}

func TestMigrationsAreNumberedInOrder(t *testing.T) {
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Fatal("no migrations")
	}
	for i, m := range list {
		if m.version != i+1 {
			t.Errorf("%s has number %d at place %d", m.name, m.version, i+1)
		}
	}
}

// A site that was looked through for a midnight is looked at again only for
// what was written since, and a visit that opened again is still closed.
func TestAutoCloseSeesWhatOpenedAgain(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Left Late", midnight.Add(-2*time.Hour))
	out := midnight.Add(-5 * time.Second)
	if err := f.CheckOut(ctx, f.kiosk, id(1), midnight.Add(-24*time.Hour), out); err != nil {
		t.Fatal(err)
	}
	if closed, err := f.AutoClose(ctx, "NYC", midnight, midnight); err != nil || closed != 0 {
		t.Fatalf("with nobody on site: closed %d, %v", closed, err)
	}
	// The guest takes the check-out back, after midnight and after the look.
	if err := f.UndoCheckOut(ctx, f.kiosk, id(1), out.Add(8*time.Second)); err != nil {
		t.Fatal(err)
	}
	if closed, err := f.AutoClose(ctx, "NYC", midnight, midnight.Add(time.Minute)); err != nil || closed != 1 {
		t.Fatalf("after the undo: closed %d, %v", closed, err)
	}
	if closed, err := f.AutoClose(ctx, "NYC", midnight, midnight.Add(2*time.Minute)); err != nil || closed != 0 {
		t.Fatalf("a third look: closed %d, %v", closed, err)
	}
	// The next midnight is looked through in full again.
	f.checkIn(t, 2, "Stayed", midnight.Add(time.Hour))
	next := midnight.Add(24 * time.Hour)
	if closed, err := f.AutoClose(ctx, "NYC", next, next); err != nil || closed != 1 {
		t.Fatalf("the next midnight: closed %d, %v", closed, err)
	}
}

func TestTodayCounts(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Yesterday", midnight.Add(-time.Hour))
	f.checkIn(t, 2, "Here", t0)
	f.checkIn(t, 3, "Left", t0)
	if err := f.CheckOut(ctx, f.kiosk, id(3), midnight, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	day := t0.Format(time.DateOnly)
	for _, e := range []Expected{{Site: "NYC", Day: day, Name: "Due Today"}, {Site: "NYC", Day: "2099-01-01", Name: "Due Later"}, {Site: "STL", Day: day, Name: "Elsewhere"}} {
		e.Host, e.EnteredBy = "Sam Host", "admin"
		if _, err := f.Expect(ctx, e, t0); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.Today(ctx, "NYC", midnight, day)
	if want := (Day{Visits: 2, Open: 1, Expected: 1}); err != nil || got != want {
		t.Errorf("today: %+v, %v, want %+v", got, err, want)
	}
}

// The two looks the scheduler makes every minute are held to plans that do
// not grow with the length of the record.
// The purge reads the details once and then only when the oldest it found
// is due. A check-in older than that one is not missed, and neither is a
// retention period that was shortened.
func TestThePurgeRemembersTheOldestKept(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	day := 24 * time.Hour
	purge := func(before time.Time, want int, kept string) {
		t.Helper()
		purged, err := f.Purge(ctx, before, t0)
		if err != nil || purged != want {
			t.Errorf("purged %d, %v, want %d", purged, err, want)
		}
		if f.kept != kept {
			t.Errorf("the oldest kept is remembered as %q, want %q", f.kept, kept)
		}
	}
	purge(t0.Add(-3*day), 0, "")
	f.checkIn(t, 1, "Old Guest", t0.Add(-2*day))
	f.checkIn(t, 2, "New Guest", t0)
	purge(t0.Add(-3*day), 0, formatTime(t0.Add(-2*day)))

	// A check-in older than what is remembered lowers it.
	f.checkIn(t, 3, "Older Guest", t0.Add(-4*day))
	if f.kept != formatTime(t0.Add(-4*day)) {
		t.Errorf("after an older check-in the oldest kept is %q", f.kept)
	}
	purge(t0.Add(-3*day), 1, formatTime(t0.Add(-4*day)))
	purge(t0.Add(-3*day), 0, formatTime(t0.Add(-2*day)))
	purge(t0.Add(-1*day), 1, formatTime(t0.Add(-2*day)))
	purge(t0.Add(-1*day), 0, formatTime(t0))
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("verify after the purges: %+v", report.Problems)
	}
}

func TestTheMinuteLooksStayShort(t *testing.T) {
	f := setup(t)
	plan := func(query string, args ...any) string {
		rows, err := f.read.QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+query, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var b strings.Builder
		for rows.Next() {
			var a, p, n int
			var detail string
			if err := rows.Scan(&a, &p, &n, &detail); err != nil {
				t.Fatal(err)
			}
			b.WriteString(detail + "\n")
		}
		return b.String()
	}
	// The purge starts from the details that are still there, and so does
	// its look for the oldest of them.
	if got := plan(purgeDue, formatTime(t0)); !strings.HasPrefix(got, "SCAN d") {
		t.Errorf("the purge's look does not start from the details:\n%s", got)
	}
	// SQLite calls the walk through a table for a lone MIN a search.
	if got := plan(oldestKept); !strings.HasPrefix(got, "SEARCH d USING PRIMARY KEY\n") {
		t.Errorf("the look for the oldest kept does not start from the details:\n%s", got)
	}
	// The close at midnight, once a site was looked through, starts from the
	// events written since.
	got := plan(openSince, "NYC", formatTime(t0), 0)
	if !strings.Contains(got, "SEARCH n USING INTEGER PRIMARY KEY (rowid>?)") || !strings.Contains(got, "SEARCH c USING INDEX event_check_in (visit_id=?)") {
		t.Errorf("the close at midnight does not start from the events written since:\n%s", got)
	}
	t.Logf("purge:\n%sclose:\n%s", plan(purgeDue, formatTime(t0)), got)
}

// A search by date reads the check-ins of its span and no others, whether it
// names a site or not. The page of the newest visits, which names no date,
// is read from the record's end and has nothing to sort.
func TestASearchByDateReadsItsSpanAlone(t *testing.T) {
	f := setup(t)
	const day = 24 * time.Hour
	plan := func(filter Filter) string {
		query, args := visitsQuery(filter)
		rows, err := f.read.QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+query, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var b strings.Builder
		for rows.Next() {
			var a, p, n int
			var detail string
			if err := rows.Scan(&a, &p, &n, &detail); err != nil {
				t.Fatal(err)
			}
			b.WriteString(detail + "\n")
		}
		return b.String()
	}
	for name, c := range map[string]struct {
		filter Filter
		want   string
	}{
		"one site":   {Filter{Site: "NYC", From: t0, To: t0.Add(day), Limit: 51}, "SEARCH c USING INDEX event_check_in_at (site=? AND at>? AND at<?)"},
		"every site": {Filter{From: t0, To: t0.Add(day), Limit: 51}, "SEARCH c USING INDEX event_check_in_every_site (at>? AND at<?)"},
		"an export":  {Filter{From: t0, To: t0.Add(day)}, "SEARCH c USING INDEX event_check_in_every_site (at>? AND at<?)"},
	} {
		if got := plan(c.filter); !strings.Contains(got, c.want) {
			t.Errorf("%s: the search does not start from the check-ins of its span:\n%s", name, got)
		}
	}
	// A page of the newest visits is read from the newest check-in back, in
	// the order an index has them, and nothing is sorted: a site with few
	// visits does not have the record read to its start for them.
	for name, c := range map[string]struct {
		filter Filter
		want   string
	}{
		"every site":         {Filter{Limit: 51}, "SCAN c USING INDEX event_check_in_every_site"},
		"one site":           {Filter{Site: "NYC", Limit: 51}, "SEARCH c USING INDEX event_check_in_at (site=?)"},
		"a Host of one site": {Filter{Sites: []string{"NYC"}, Limit: 51}, "SEARCH c USING INDEX event_check_in_at (site=?)"},
		"a Host of two":      {Filter{Sites: []string{"NYC", "LON"}, Limit: 51}, "SCAN c USING INDEX event_check_in_every_site"},
		"one of a Host's":    {Filter{Site: "NYC", Sites: []string{"NYC", "LON"}, Limit: 51}, "SEARCH c USING INDEX event_check_in_at (site=?)"},
	} {
		if got := plan(c.filter); !strings.Contains(got, c.want) || strings.Contains(got, "TEMP B-TREE") {
			t.Errorf("%s: the page of the newest visits is not read in the order of an index:\n%s", name, got)
		}
	}
}

// Whoever keeps a copy of the visits elsewhere reads what changed after a
// place in the record: a check-in, a check-out and its undoing, a close and
// a purge, in order, and nothing that is no visit's. A visit is read as it
// stands now.
func TestTheChangesOfVisitsAreReadInOrder(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	start, err := f.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.checkIn(t, 1, "Old Guest", t0.Add(-48*time.Hour))
	f.checkIn(t, 2, "New Guest", t0)
	out := t0.Add(time.Hour)
	if err := f.CheckOut(ctx, f.kiosk, id(2), midnight, out); err != nil {
		t.Fatal(err)
	}
	if err := f.UndoCheckOut(ctx, f.kiosk, id(2), out.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.PublishNDA(ctx, "Keep it more confidential.", "admin@example.com", out); err != nil {
		t.Fatal(err)
	}
	if closed, err := f.AutoClose(ctx, "NYC", t0.Add(24*time.Hour), t0.Add(24*time.Hour)); err != nil || closed != 2 {
		t.Fatalf("closed %d, %v", closed, err)
	}
	if purged, err := f.Purge(ctx, t0.Add(-24*time.Hour), t0.Add(25*time.Hour)); err != nil || purged != 1 {
		t.Fatalf("purged %d, %v", purged, err)
	}

	changes, err := f.Changes(ctx, start.Seq, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for i, c := range changes {
		if i > 0 && c.Seq <= changes[i-1].Seq {
			t.Errorf("the changes are out of order: %+v", changes)
		}
		got = append(got, c.VisitID[len(c.VisitID)-1:])
	}
	// Two check-ins, a check-out and its undoing, two closes, a purge.
	if !slices.Equal(got, []string{"1", "2", "2", "2", "1", "2", "1"}) && !slices.Equal(got, []string{"1", "2", "2", "2", "2", "1", "1"}) {
		t.Errorf("the changes are of the visits %v", got)
	}
	if few, err := f.Changes(ctx, changes[1].Seq, 2); err != nil || len(few) != 2 || few[0] != changes[2] || few[1] != changes[3] {
		t.Errorf("two changes after the second: %+v, %v", few, err)
	}
	if none, err := f.Changes(ctx, changes[len(changes)-1].Seq, 100); err != nil || len(none) != 0 {
		t.Errorf("after the last change: %+v, %v", none, err)
	}

	old, err := f.Visit(ctx, id(1))
	if err != nil || !old.Purged || old.State != StateClosedBySystem || old.Detail.Name != "" {
		t.Errorf("the purged visit: %+v, %v", old, err)
	}
	fresh, err := f.Visit(ctx, id(2))
	if err != nil || fresh.Purged || fresh.State != StateClosedBySystem || fresh.Detail.Name != "New Guest" || !fresh.Ended.Equal(t0.Add(24*time.Hour)) || fresh.KioskID != f.kiosk.ID {
		t.Errorf("the visit that is kept: %+v, %v", fresh, err)
	}
	if _, err := f.Visit(ctx, id(3)); !errors.Is(err, ErrNotFound) {
		t.Errorf("a visit that is not there: %v", err)
	}
}
