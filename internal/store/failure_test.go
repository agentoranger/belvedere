package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// These tests fail one named statement through storetest's driver: the
// error must reach the caller and the operation leave nothing behind.

// errBroken stands for whatever a failing disk makes SQLite return.
var errBroken = errors.New("disk I/O error")

func breakable(t *testing.T) (*Store, *storetest.Faults) {
	t.Helper()
	return storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), OpenWith)
}

// A sync that fails changed nothing, so it reports no account as linked:
// the page and the log would name a link that the next sync makes again.
func TestFailedSyncCountsNothing(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	if _, _, err := s.SeeSourceUser(ctx, SourceOIDC, "sub-pat", Listed{Name: "Pat Host", SignIn: "pat@example.com", Role: RoleHost, UPN: "pat@example.com"}, t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{"guid-pat": {Name: "Pat Host", SignIn: "pat", Role: RoleHost}}, t0); err != nil {
		t.Fatal(err)
	}
	// The first person's rows join; the second person's row cannot be made.
	faults.Fail("INSERT INTO user (source, subject, name, role, created_at)", 0, errBroken)
	joined, unlinked, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-pat": {Name: "Pat Host", SignIn: "pat", Role: RoleHost, UPN: "pat@example.com"},
		"guid-zed": {Name: "Zed New", SignIn: "zed", Role: RoleHost},
	}, t0.Add(time.Hour))
	if !errors.Is(err, errBroken) || joined != 0 || unlinked != 0 {
		t.Errorf("a sync that failed after joining one person: joined %d, unlinked %d, error %v; want 0, 0 and the error", joined, unlinked, err)
	}
	if left := people(t, s); len(left) != 2 {
		t.Errorf("users after the failed sync: %+v, want the two rows it found", left)
	}
}

// A guest is told the check-in worked only when the visit is in the record,
// so a failed read for a repeat fails it and stores nothing.
func TestCheckInFailsWhenTheRecordCannotBeRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	ctx := t.Context()
	before := headOf(t, s)
	faults.Fail("WHERE visit_id = ? AND type = 'check_in')", 0, errBroken)
	repeat, err := f.CheckIn(ctx, f.kiosk, detail(1, "Jane Doe"), f.nda.SHA256, "", true, t0)
	if !errors.Is(err, errBroken) || repeat {
		t.Errorf("CheckIn while the record cannot be read: repeat %v, error %v, want the error of the failed read", repeat, err)
	}
	if _, err := f.Visit(ctx, storetest.VisitID(1)); !errors.Is(err, ErrNotFound) {
		t.Errorf("the visit after the failed check-in: error %v, want ErrNotFound", err)
	}
	if after := headOf(t, s); after != before {
		t.Errorf("the chain head after the failed check-in: %+v, was %+v", after, before)
	}
	if repeat, err := f.CheckIn(ctx, f.kiosk, detail(1, "Jane Doe"), f.nda.SHA256, "", true, t0); err != nil || repeat {
		t.Errorf("the same check-in once the database works: repeat %v, error %v, want it stored as a first request", repeat, err)
	}
}

// An unreadable row taken for a change would copy a visit with no id.
func TestChangesFailsOnARowItCannotRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	f.checkIn(t, 1, "Jane Doe", t0)
	faults.Spoil("SELECT seq, visit_id, type FROM event")
	changes, err := f.Changes(t.Context(), 0, 10)
	if err == nil || len(changes) != 0 {
		t.Errorf("Changes over a row that cannot be read: %+v, error %v, want no change and an error", changes, err)
	}
}

// A second publish event for a text would be a problem Verify reports.
func TestRecordNDAsAppendsNothingWhenTheRecordCannotBeRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	before := headOf(t, s)
	faults.Fail("SELECT EXISTS (SELECT 1 FROM event WHERE type = 'publish')", 0, errBroken)
	count, err := f.RecordNDAs(t.Context(), t0.Add(time.Hour))
	if !errors.Is(err, errBroken) || count != 0 {
		t.Errorf("RecordNDAs while the record cannot be read: %d events, error %v, want 0 and the error of the failed read", count, err)
	}
	if after := headOf(t, s); after != before {
		t.Errorf("the chain head after the failed RecordNDAs: %+v, was %+v", after, before)
	}
}

// The caller must get the error, not an empty kiosk with a one-time code.
func TestCreateKioskFailsWhenTheNewRowCannotBeRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	faults.Fail("FROM kiosk WHERE id = ?", 0, errBroken)
	kiosk, _, err := s.CreateKiosk(t.Context(), "NYC", "Lobby", t0)
	if !errors.Is(err, errBroken) || kiosk.ID != 0 {
		t.Errorf("CreateKiosk while the new row cannot be read: kiosk %+v, error %v, want no kiosk and the error of the failed read", kiosk, err)
	}
}

// A failed read-back leaves no kiosk whose one-time code nobody saw.
func TestCreateKioskLeavesNoKioskWhenItFails(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	faults.Fail("FROM kiosk WHERE id = ?", 0, errBroken)
	if _, _, err := s.CreateKiosk(ctx, "NYC", "Lobby", t0); !errors.Is(err, errBroken) {
		t.Fatalf("CreateKiosk while the new row cannot be read: error %v, want the error of the failed read", err)
	}
	if kiosks, err := s.Kiosks(ctx); err != nil || len(kiosks) != 0 {
		t.Errorf("the kiosks after the failed CreateKiosk: %+v, error %v, want none", kiosks, err)
	}
}

// A replaced database's first event and the end of the file's sessions are
// one transaction, undone if the new head cannot be read.
func TestMarkReplacedWritesNothingWhenTheHeadCannotBeRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	ctx := t.Context()
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash", t0); err != nil {
		t.Fatal(err)
	}
	first, err := s.UserBySubject(ctx, SourceLocal, "admin")
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.CreateSession(ctx, through(first), t0)
	if err != nil {
		t.Fatal(err)
	}
	before := headOf(t, s)
	// The second read of the head is the one markReplaced returns.
	faults.Fail("SELECT seq, row_hash FROM event ORDER BY seq DESC LIMIT 1", 1, errBroken)
	head, err := f.markReplaced(ctx, visit.Restore, before.Hash, t0.Add(time.Hour))
	if !errors.Is(err, errBroken) || head != (Head{}) {
		t.Errorf("markReplaced while the new head cannot be read: head %+v, error %v, want no head and the error of the failed read", head, err)
	}
	if after := headOf(t, s); after != before {
		t.Errorf("the chain head after the failed markReplaced: %+v, was %+v", after, before)
	}
	if _, err := s.Session(ctx, session, t0); err != nil {
		t.Errorf("the session after the failed markReplaced: error %v, want it kept, because the transaction was rolled back", err)
	}
}

// database/sql lets RowsAffected fail; a count of zero would read as
// "nothing was due".
func TestExpireExpectedFailsWhenTheCountCannotBeRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	if _, err := s.Expect(ctx, Expected{Site: "NYC", Day: "2026-12-09", Name: "Ada Lovelace", Host: "Sam Host", Purpose: "Meeting", EnteredBy: "The here"}, t0); err != nil {
		t.Fatal(err)
	}
	faults.FailCount("DELETE FROM expected_guest WHERE site = ? AND day < ?", errBroken)
	if n, err := s.ExpireExpected(ctx, "NYC", "2026-12-10"); !errors.Is(err, errBroken) {
		t.Errorf("ExpireExpected while the count cannot be read: %d, error %v, want the error of the failed count", n, err)
	}
}

// Read as "nothing is due", a failed read would keep details beyond their
// retention period, and no log line or alert would say so.
func TestPurgeFailsWhenTheOldestCheckInCannotBeRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	ctx := t.Context()
	const day = 24 * time.Hour
	f.checkIn(t, 1, "First Guest", t0.Add(-3*day))
	f.checkIn(t, 2, "Second Guest", t0.Add(-day))
	// The first run after a start reads every detail, a later one starts from
	// the time the last one found.
	for _, run := range []struct {
		query  string
		before time.Time
		left   int
	}{
		{oldestKept, t0.Add(-2 * day), 1},
		{oldestFrom, t0, 0},
	} {
		faults.Fail(run.query, 0, errBroken)
		if purged, err := f.Purge(ctx, run.before, t0); !errors.Is(err, errBroken) || purged != 0 {
			t.Errorf("Purge while %q fails: purged %d, error %v, want 0 and the error of the failed read", run.query, purged, err)
		}
		if purged, err := f.Purge(ctx, run.before, t0); err != nil || purged != 1 || len(kept(t, f.Store)) != run.left {
			t.Errorf("the next run once the database works: purged %d, error %v, %d visits with details; want 1, no error and %d", purged, err, len(kept(t, f.Store)), run.left)
		}
	}
}

// A sign-in's rows are one transaction: a row without its identity would be
// a person the next sign-in cannot find.
func TestSignInStoresNothingWhenAStatementFails(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	said := Listed{Name: "Pat Host", SignIn: "pat@example.com", Role: RoleHost, UPN: "pat@example.com", Mail: "pat@example.com"}
	for _, statement := range []string{
		"UPDATE OR IGNORE user SET (source, subject) =",
		"INSERT INTO user_identity (source, subject, user_id, sign_in, upn, mail, sid)",
		"UPDATE user SET name = ?1, role = ?2, mail =",
		"SELECT u.id, u.source, u.subject, u.name, u.role",
	} {
		faults.Fail(statement, 0, errBroken)
		user, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", said, t0)
		if !errors.Is(err, errBroken) || user.ID != 0 {
			t.Errorf("SeeSourceUser while %q fails: user %+v, error %v, want no user and the error of the failed statement", statement, user, err)
		}
		if rows := people(t, s); len(rows) != 0 {
			t.Errorf("users from directories after the sign-in in which %q failed: %+v, want none", statement, rows)
		}
	}
	pat, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", said, t0)
	if err != nil || len(pat.Identities) != 1 || !pat.Is(SourceOIDC, "oid-pat") || pat.Mail != said.Mail || pat.Role != RoleHost {
		t.Errorf("the same sign-in once the database works: user %+v, error %v, want a Host with the identity oid-pat and the address", pat, err)
	}
}

// The identity and the row's creation pair move together, so the next
// sign-in moves both.
func TestSignInUnderANewSubjectMovesNothingWhenTheRowCannotBeChanged(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	said := func(was string) Listed {
		return Listed{Name: "Pat Host", SignIn: "pat@example.com", Role: RoleHost, UPN: "pat@example.com", Was: was}
	}
	old, _, err := s.SeeSourceUser(ctx, SourceOIDC, "sub-pat", said(""), t0)
	if err != nil {
		t.Fatal(err)
	}
	faults.Fail("UPDATE OR IGNORE user SET subject = ?", 0, errBroken)
	if _, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", said("sub-pat"), t0.Add(time.Hour)); !errors.Is(err, errBroken) {
		t.Errorf("SeeSourceUser under a new subject while the row cannot be changed: error %v, want the error of the failed statement", err)
	}
	still, err := s.User(ctx, old.ID)
	if err != nil || len(still.Identities) != 1 || !still.Is(SourceOIDC, "sub-pat") || still.Subject != "sub-pat" {
		t.Errorf("the user after the failed sign-in: %+v, error %v, want the row and its only identity still under sub-pat", still, err)
	}
	if rows := people(t, s); len(rows) != 1 {
		t.Errorf("users from directories after the failed sign-in: %+v, want the one row as before", rows)
	}
}

// A setup that reports success has signed everyone out, and one that fails
// has not used the code up.
func TestSetUpFirstUserChangesNothingWhenTheSessionsCannotBeEnded(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash-1", t0); err != nil {
		t.Fatal(err)
	}
	first, err := s.UserBySubject(ctx, SourceLocal, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserPassword(ctx, first.ID, "hash-own", false, ""); err != nil {
		t.Fatal(err)
	}
	if first, err = s.User(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	session, err := s.CreateSession(ctx, through(first), t0)
	if err != nil {
		t.Fatal(err)
	}
	faults.Fail("(SELECT id FROM user WHERE source = 'local' AND subject = ?)", 0, errBroken)
	if err := s.SetUpFirstUser(ctx, "admin", "hash-new", "code", standing, t0); !errors.Is(err, errBroken) {
		t.Errorf("SetUpFirstUser while the sessions cannot be ended: error %v, want the error of the failed statement", err)
	}
	still, err := s.UserBySubject(ctx, SourceLocal, "admin")
	if err != nil || still.Password != "hash-own" {
		t.Errorf("the first account after the failed setup: %+v, error %v, want its own password", still, err)
	}
	if _, err := s.Session(ctx, session, t0); err != nil {
		t.Errorf("the session after the failed setup: error %v, want it kept", err)
	}
	if err := s.SetUpFirstUser(ctx, "admin", "hash-new", "code", standing, t0); err != nil {
		t.Errorf("SetUpFirstUser with the same code after the failure: %v, want it to work", err)
	}
}

// A new password ends the account's other sessions in the same transaction:
// reported as changed while they could not be ended, it would leave whoever
// signed in with the old password signed in.
func TestSetUserPasswordChangesNothingWhenTheSessionsCannotBeEnded(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash-1", t0); err != nil {
		t.Fatal(err)
	}
	first, err := s.UserBySubject(ctx, SourceLocal, "admin")
	if err != nil {
		t.Fatal(err)
	}
	faults.Fail("DELETE FROM admin_session WHERE user_id = ? AND id_hash <> ?", 0, errBroken)
	if err := s.SetUserPassword(ctx, first.ID, "hash-2", false, ""); !errors.Is(err, errBroken) {
		t.Errorf("SetUserPassword while the other sessions cannot be ended: error %v, want the error of the failed statement", err)
	}
	if still, err := s.UserBySubject(ctx, SourceLocal, "admin"); err != nil || still.Password != "hash-1" {
		t.Errorf("the account after the failed change: %+v, error %v, want the password it had", still, err)
	}
}

// A failed count of enabled local Administrators must not pass for "one is
// left".
func TestUserChangeFailsWhenTheAdministratorsCannotBeCounted(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash", t0); err != nil {
		t.Fatal(err)
	}
	first, err := s.UserBySubject(ctx, SourceLocal, "admin")
	if err != nil {
		t.Fatal(err)
	}
	faults.Fail("SELECT COUNT(*) FROM user WHERE source = 'local' AND role = 'administrator'", 0, errBroken)
	if err := s.SetUserRole(ctx, first.ID, RoleHost); !errors.Is(err, errBroken) {
		t.Errorf("SetUserRole for the only Administrator while the Administrators cannot be counted: error %v, want the error of the failed count", err)
	}
	if still, err := s.User(ctx, first.ID); err != nil || !still.Administrator() {
		t.Errorf("the account after the failed change: %+v, error %v, want it still an Administrator", still, err)
	}
}

// The unlink is one transaction: an account that kept its sessions would act
// for a row no longer its own.
func TestCorrectedLinkChangesNothingWhenAStatementFails(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	pat := linkedAdmin(t, s)
	session := sessionOf(t, s, pat, SourceOIDC)
	synced := adminInEntra
	synced.SID = sidPat
	for _, statement := range []string{
		"SELECT i.source, i.subject, i.mail, u.mail FROM user_identity i",
		"UPDATE OR IGNORE user SET (source, subject) =",
		"DELETE FROM user WHERE source = ? AND subject = ?",
		"UPDATE user SET source = ?, subject = ?, mail = ? WHERE id = ?",
		"INSERT INTO user (source, subject, name, role, disabled, mail, created_at)",
		"UPDATE user_identity SET user_id = ? WHERE source = ? AND subject = ?",
		"DELETE FROM admin_session WHERE user_id = ? AND source = ?",
	} {
		faults.Fail(statement, 0, errBroken)
		if _, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-admin", synced, t0); !errors.Is(err, errBroken) {
			t.Errorf("the sign-in with another security identifier while %q fails: error %v, want the error of the failed statement", statement, err)
		}
		rows := people(t, s)
		if len(rows) != 1 || len(rows[0].Identities) != 2 || rows[0].Source != pat.Source {
			t.Errorf("users after the sign-in in which %q failed: %+v, want the one row as it was", statement, rows)
		}
		if _, err := s.Session(ctx, session, t0); err != nil {
			t.Errorf("the session through Entra ID after the sign-in in which %q failed: error %v, want it kept", statement, err)
		}
	}
	if apart(t, s, pat.ID); len(people(t, s)) != 2 {
		t.Errorf("users after the same sign-in once the database works: %+v, want the two accounts in two rows", people(t, s))
	}
}

func TestSyncRemovesNothingWhenAStatementFails(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	pat := linkedAdmin(t, s)
	without := adminInDirectory
	without.Mail = ""
	for statement, list := range map[string]map[string]Listed{
		"UPDATE OR IGNORE user SET (source, subject) =": nil,
		"UPDATE user SET mail = '' WHERE id = ?1":       {"guid-admin": without},
	} {
		// The first sync drops the Entra ID account the row was created
		// with; the second drops the other account's address.
		source := SourceOIDC
		if list != nil {
			source = SourceLDAP
			if _, err := s.write.ExecContext(ctx, "UPDATE user_identity SET mail = '' WHERE source = 'oidc'"); err != nil {
				t.Fatal(err)
			}
		}
		faults.Fail(statement, 0, errBroken)
		if _, _, err := s.KnowSourceUsers(ctx, source, list, t0); !errors.Is(err, errBroken) {
			t.Errorf("KnowSourceUsers while %q fails: error %v, want the error of the failed statement", statement, err)
		}
		rows := people(t, s)
		if len(rows) != 1 || len(rows[0].Identities) != 2 || rows[0].Source != pat.Source || rows[0].Mail != pat.Mail {
			t.Errorf("users after the sync in which %q failed: %+v, want the one row as it was", statement, rows)
		}
	}
}

// The sync removes the accounts of people who never signed in and are no
// longer listed. A row of theirs that cannot be read fails the sync: taken
// for a row, it would name nobody, and the account would stay.
func TestSyncFailsOnAnAccountItCannotRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{"guid-pat": {Name: "Pat Host", SignIn: "pat", Role: RoleHost}}, t0); err != nil {
		t.Fatal(err)
	}
	faults.Spoil("SELECT i.user_id, i.subject FROM user_identity i JOIN user u")
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, nil, t0.Add(time.Hour)); err == nil {
		t.Error("KnowSourceUsers over an account that cannot be read: no error, want the error of the failed read")
	}
	if left := people(t, s); len(left) != 1 {
		t.Errorf("users after the failed sync: %+v, want the one account it found", left)
	}
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, nil, t0.Add(time.Hour)); err != nil || len(people(t, s)) != 0 {
		t.Errorf("the same sync once the database works: error %v, users %+v; want no error and the unlisted account removed", err, people(t, s))
	}
}

// Only a checkpoint that ran out of its short wait was held up by a reader.
// One that failed is reported with its cause, and stays owed to the next
// run: until it is done, the WAL may hold purged details.
func TestPurgeReportsACheckpointThatFails(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	// The first run after a start owes a checkpoint.
	faults.Fail("PRAGMA wal_checkpoint(TRUNCATE)", 0, errBroken)
	if purged, err := s.Purge(ctx, t0, t0); !errors.Is(err, errBroken) || purged != 0 {
		t.Errorf("Purge while its checkpoint fails: purged %d, error %v, want 0 and the error of the failed statement", purged, err)
	}
	checkpoints := faults.Count("PRAGMA wal_checkpoint(TRUNCATE)")
	if _, err := s.Purge(ctx, t0, t0); err != nil || checkpoints() != 1 {
		t.Errorf("the next Purge: error %v, %d checkpoints, want no error and the 1 checkpoint still owed", err, checkpoints())
	}
}

// A search by text reads nothing before the purge's cached oldest detail.
// A backdated check-in during the purge's read outruns its answer, so that
// answer must not be cached.
func TestPurgeDoesNotCacheAnAnswerThatACheckInOutran(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	ctx := t.Context()
	const day = 24 * time.Hour
	f.checkIn(t, 1, "First Guest", t0)
	faults.After("SELECT MIN(c.at) FROM visitor_detail", func() { f.checkIn(t, 2, "Earlier Guest", t0.Add(-day)) })
	if purged, err := f.Purge(ctx, t0.Add(-2*day), t0); err != nil || purged != 0 {
		t.Fatalf("Purge: purged %d, error %v, want 0 and no error", purged, err)
	}
	if list, err := f.Visits(ctx, Filter{Query: "earlier"}); err != nil || len(list) != 1 {
		t.Errorf("a search for the guest who was checked in while the purge read, with %q cached as the oldest check-in: %d visits, error %v, want 1",
			f.oldestDetail, len(list), err)
	}
	// The next run reads again, and caches what it reads.
	if _, err := f.Purge(ctx, t0.Add(-2*day), t0); err != nil || f.oldestDetail != formatTime(t0.Add(-day)) {
		t.Errorf("the stored time of the oldest kept check-in after the next Purge: %q, error %v, want the earlier guest's", f.oldestDetail, err)
	}
}

// A scan that cannot read says so, and the scheduler logs it and scans again
// the next minute. Taken for a scan that found no visit due, it would leave
// a visit open past its midnight with nothing to say why.
func TestAutoCloseReportsAReadThatFails(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	ctx := t.Context()
	f.checkIn(t, 1, "Stayed Over", midnight.Add(-3*time.Hour))
	for _, read := range []string{"SELECT COALESCE(MAX(seq), 0) FROM event", openBefore} {
		faults.Fail(read, 0, errBroken)
		if closed, err := f.AutoClose(ctx, "NYC", midnight, midnight); !errors.Is(err, errBroken) || closed != 0 {
			t.Errorf("AutoClose while %q fails: closed %d, error %v, want 0 and the error of the failed statement", read, closed, err)
		}
	}
	if closed, err := f.AutoClose(ctx, "NYC", midnight, midnight); err != nil || closed != 1 {
		t.Errorf("the next AutoClose: closed %d, error %v, want the visit closed and no error", closed, err)
	}
}

// The close reads which visits are due before it takes the write lock, and a
// guest can act in between. A check-out made then stands: closed after it,
// the visit would say for good that the guest left without one. A visit
// reopened then is closed by the next run: missed, the guest would be on site
// until the service starts again.
func TestGuestWhoActsWhileTheMidnightCloseReads(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	ctx := t.Context()
	yesterday, evening, left := midnight.Add(-24*time.Hour), midnight.Add(-2*time.Hour), midnight.Add(-time.Second)
	annex, _, err := f.CreateKiosk(ctx, "ANX", "Annex", yesterday)
	if err != nil {
		t.Fatal(err)
	}
	f.checkIn(t, 1, "Leaves Now", evening)
	f.checkIn(t, 2, "Stays Over", evening)
	if _, err := f.CheckIn(ctx, annex, detail(3, "Comes Back"), f.nda.SHA256, "", true, evening); err != nil {
		t.Fatal(err)
	}
	if err := f.CheckOut(ctx, annex, storetest.VisitID(3), yesterday, left); err != nil {
		t.Fatal(err)
	}

	// Two guests are due at NYC, and one checks out once both are read.
	faults.After(openBefore, func() {
		if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(1), yesterday, left); err != nil {
			t.Errorf("a check-out between the close's read and its write: %v", err)
		}
	})
	if closed, err := f.AutoClose(ctx, "NYC", midnight, midnight); err != nil || closed != 1 {
		t.Errorf("AutoClose at NYC, where one of the two guests it read checked out: closed %d, error %v, want 1 and no error", closed, err)
	}
	// Nobody is due at ANX, and a check-out is undone once that is read.
	faults.After(openBefore, func() {
		if err := f.UndoCheckOut(ctx, annex, storetest.VisitID(3), midnight.Add(2*time.Second)); err != nil {
			t.Errorf("an undo while the close reads: %v", err)
		}
	})
	for run, want := range []int{0, 1} {
		if closed, err := f.AutoClose(ctx, "ANX", midnight, midnight.Add(time.Duration(run)*time.Minute)); err != nil || closed != want {
			t.Errorf("run %d of AutoClose at ANX, where a check-out was undone during the first: closed %d, error %v, want %d and no error", run+1, closed, err, want)
		}
	}

	for n, want := range []struct {
		state State
		ended time.Time
	}{{StateCheckedOut, left}, {StateClosedBySystem, midnight}, {StateClosedBySystem, midnight.Add(time.Minute)}} {
		if v, err := f.Visit(ctx, storetest.VisitID(n+1)); err != nil || v.State != want.state || !v.Ended.Equal(want.ended) {
			t.Errorf("visit %d after the runs: state %q, ended %s, error %v, want %q at %s", n+1, v.State, v.Ended, err, want.state, want.ended)
		}
	}
	// The text, three check-ins, two check-outs, an undo and two closes.
	intact(t, s, 9, "after the runs")
}

// The close at a later midnight, or an earlier one after a time zone
// change, still closes a visit reopened after the last scan.
func TestAutoCloseForAnotherMidnightDoesNotReadEveryVisit(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	ctx := t.Context()
	f.checkIn(t, 1, "Left Late", midnight.Add(-2*time.Hour))
	out := midnight.Add(-5 * time.Second)
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(1), midnight.Add(-24*time.Hour), out); err != nil {
		t.Fatal(err)
	}
	f.checkIn(t, 2, "Stayed Over", midnight.Add(-3*time.Hour))
	if closed, err := f.AutoClose(ctx, "NYC", midnight, midnight); err != nil || closed != 1 {
		t.Fatalf("AutoClose for the first midnight: closed %d, error %v, want 1 and no error", closed, err)
	}
	// The guest undoes the check-out after the scan, and no scan for that
	// midnight follows.
	if err := f.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(1), out.Add(8*time.Second)); err != nil {
		t.Fatal(err)
	}
	f.checkIn(t, 3, "Stayed", midnight.Add(time.Hour))
	f.checkIn(t, 4, "Left", midnight.Add(2*time.Hour))
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(4), midnight, midnight.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}

	whole := faults.Count(openBefore)
	next := midnight.Add(24 * time.Hour)
	if closed, err := f.AutoClose(ctx, "NYC", next, next); err != nil || closed != 2 {
		t.Fatalf("AutoClose for the next midnight: closed %d, error %v, want 2 and no error", closed, err)
	}
	states := func() string {
		t.Helper()
		var b strings.Builder
		for n := 1; n <= 6; n++ {
			v, err := f.Visit(ctx, storetest.VisitID(n))
			if errors.Is(err, ErrNotFound) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%d %s; ", n, v.State)
		}
		return b.String()
	}
	if got, want := states(), "1 closed by the system; 2 closed by the system; 3 closed by the system; 4 checked out; "; got != want {
		t.Errorf("the visits after the next midnight: %s, want %s", got, want)
	}

	// A scan for the same midnight reads only visits with an event since the
	// last scan: here the two it closed, then none. It reads them once, as
	// only a scan that found a visit due reads again to write.
	since := faults.Count(openSince)
	if closed, err := f.AutoClose(ctx, "NYC", next, next); err != nil || closed != 0 || since() != 1 {
		t.Fatalf("second AutoClose for the next midnight: closed %d, error %v, %d reads of the visits with an event since, want 0, no error and 1 read", closed, err, since())
	}
	since = faults.Count(stillOpen)
	if closed, err := f.AutoClose(ctx, "NYC", next, next); err != nil || closed != 0 || since() != 0 {
		t.Errorf("third AutoClose for the next midnight: closed %d, error %v, %d reads of the visits, want 0, no error and no read", closed, err, since())
	}

	// The site's midnight is set back by an hour.
	f.checkIn(t, 5, "Before", next.Add(-2*time.Hour))
	f.checkIn(t, 6, "After", next.Add(-30*time.Minute))
	earlier := next.Add(-time.Hour)
	if closed, err := f.AutoClose(ctx, "NYC", earlier, next.Add(time.Minute)); err != nil || closed != 1 {
		t.Fatalf("AutoClose for an earlier midnight: closed %d, error %v, want 1 and no error", closed, err)
	}
	if got, want := states(), "1 closed by the system; 2 closed by the system; 3 closed by the system; 4 checked out; 5 closed by the system; 6 open; "; got != want {
		t.Errorf("the visits after the earlier midnight: %s, want %s", got, want)
	}
	var closes int
	if err := f.read.QueryRow("SELECT COUNT(*) FROM event WHERE type = 'auto_close'").Scan(&closes); err != nil || closes != 4 {
		t.Errorf("auto-close events: %d, error %v, want 4 and no error: no visit is closed twice", closes, err)
	}
	if n := whole(); n != 0 {
		t.Errorf("the scans for the two later midnights read all of the site's visits %d times, want 0", n)
	}
}

func TestSettingsFailWhenARowCannotBeRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	if err := s.PutSettings(t.Context(), map[string]string{"organization": "Example Aerospace"}); err != nil {
		t.Fatal(err)
	}
	faults.Spoil("SELECT key, value FROM setting")
	if all, err := s.Settings(t.Context()); err == nil {
		t.Errorf("Settings with a row that cannot be read: %v and no error, want the error", all)
	}
}

// Taken for "none published", it would make every idle tablet load itself
// again at each poll.
func TestCurrentNDADigestFailsWhenItCannotBeRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	fit(t, s)
	faults.Fail("SELECT body_sha256 FROM nda_version", 0, errBroken)
	if digest, err := s.CurrentNDADigest(t.Context()); !errors.Is(err, errBroken) {
		t.Errorf("CurrentNDADigest while the database cannot be read: %q, error %v, want the error of the failed read", digest, err)
	}
}

func TestVerifyReportsDetailsItCannotRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	f.checkIn(t, 1, "Jane Doe", t0)
	faults.Spoil("SELECT visit_id, salt, name, company, email, host, purpose, us_person")
	report, err := f.Verify(t.Context(), nil)
	if err != nil || len(report.Problems) != 1 || !strings.HasPrefix(report.Problems[0], "Failed to read the visit log to the end") {
		t.Errorf("Verify over details that cannot be read: problems %q, error %v, want the one problem that the visit log could not be read to the end", report.Problems, err)
	}
}

// A kept head that cannot be read or stored is a head no later Verify
// checks, which only a reported problem tells an Administrator.
func TestVerifyReportsAKeptHeadItCannotReadOrStore(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		statement string
		given     bool
		want      string
	}{
		"read":   {"SELECT value FROM setting WHERE key = ?", false, "Failed to read the recorded chain head"},
		"stored": {"DELETE FROM setting WHERE key = ?", true, "Failed to keep the recorded chain head"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, faults := breakable(t)
			f := fit(t, s)
			f.checkIn(t, 1, "Jane Doe", t0)
			var recorded *Head
			if test.given {
				head := headOf(t, s)
				recorded = &head
			}
			faults.Fail(test.statement, 0, errBroken)
			report, err := f.Verify(t.Context(), recorded)
			if err != nil || len(report.Problems) != 1 || !strings.HasPrefix(report.Problems[0], test.want) {
				t.Errorf("Verify when the kept head's statement fails: problems %q, error %v, want the one problem %q", report.Problems, err, test.want)
			}
		})
	}
}

// The browser leaves when the chain is verified and the head it entered is
// not stored yet. That is no problem of the record, and a head the chain
// lacks is kept all the same: only later checks can reveal it again.
func TestVerifyKeepsTheHeadWhenTheBrowserLeaves(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		hash     string
		problems int
	}{
		"a head of the chain":    {"", 0},
		"a head the chain lacks": {strings.Repeat("f", 64), 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, faults := breakable(t)
			f := fit(t, s)
			f.checkIn(t, 1, "Jane Doe", t0)
			head := headOf(t, s)
			if test.hash != "" {
				head.Hash = test.hash
			}
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			// The walk's last read, before the head is stored.
			faults.After("FROM nda_version", leave)
			report, err := f.Verify(ctx, &head)
			if err != nil || len(report.Problems) != test.problems {
				t.Errorf("Verify whose caller left at its end: problems %q, error %v, want %d problems and no error", report.Problems, err, test.problems)
			}
			if later, err := f.Verify(t.Context(), nil); err != nil || len(later.Problems) != test.problems {
				t.Errorf("the next Verify, without a head of its own: problems %q, error %v, want %d problems", later.Problems, err, test.problems)
			}
		})
	}
}

// A session that cannot be looked up has not ended: the page must not tell a
// user whose session is alive to sign in again.
func TestSessionThatCannotBeLookedUpHasNotEnded(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	id, err := s.CreateLocalUser(ctx, "pat", "Pat Host", RoleHost, "", "hash", t0)
	if err != nil {
		t.Fatal(err)
	}
	faults.Fail("SELECT EXISTS (SELECT 1 FROM admin_session", 0, errBroken)
	if err := s.SetUserPassword(ctx, id, "hash-new", false, "a session"); !errors.Is(err, errBroken) || errors.Is(err, ErrEnded) {
		t.Errorf("SetUserPassword whose session cannot be looked up: error %v, want that error and not ErrEnded", err)
	}
}

// database/sql lets RowsAffected fail. No operation may take that for "no
// row changed" and report a wrong code or nothing found.
func TestNoOperationTakesACountThatCannotBeReadForZero(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		statement string
		run       func(ctx context.Context, f fixture, pat User, code string) error
	}{
		"EnsureFirstUser": {"WHERE NOT EXISTS (SELECT 1 FROM user)", func(ctx context.Context, f fixture, pat User, code string) error {
			made, err := f.EnsureFirstUser(ctx, "root", "hash", t0)
			if made {
				return errors.New("reported that it created the account")
			}
			return err
		}},
		"SetUserRole": {"UPDATE user SET role = ?", func(ctx context.Context, f fixture, pat User, code string) error {
			return f.SetUserRole(ctx, pat.ID, RoleAdministrator)
		}},
		"SetUserMail": {"UPDATE user SET mail = ?", func(ctx context.Context, f fixture, pat User, code string) error {
			return f.SetUserMail(ctx, pat.ID, "pat@example.com")
		}},
		"SetUserDisabled": {"UPDATE user SET disabled = ?", func(ctx context.Context, f fixture, pat User, code string) error {
			return f.SetUserDisabled(ctx, pat.ID, true)
		}},
		"SetUserPassword": {"UPDATE user SET password = ?", func(ctx context.Context, f fixture, pat User, code string) error {
			return f.SetUserPassword(ctx, pat.ID, "hash", true, "")
		}},
		"SetUserTOTP": {"UPDATE user SET totp_key = ?", func(ctx context.Context, f fixture, pat User, code string) error {
			return f.SetUserTOTP(ctx, pat.ID, []byte("key"), 1, "")
		}},
		"UseTOTPStep": {"UPDATE user SET totp_step = ? WHERE id = ? AND totp_step < ?", func(ctx context.Context, f fixture, pat User, code string) error {
			valid, err := f.UseTOTPStep(ctx, pat.ID, 7)
			if valid {
				return errors.New("reported the code as valid")
			}
			return err
		}},
		"RemoveSite": {"DELETE FROM site WHERE code = ?", func(ctx context.Context, f fixture, pat User, code string) error {
			return f.RemoveSite(ctx, "BOS", t0)
		}},
		"Enroll": {"SET token_hash = ?, enrolled_at = ?", func(ctx context.Context, f fixture, pat User, code string) error {
			_, err := f.Enroll(ctx, code, nil, t0)
			return err
		}},
		"RevokeKiosk": {"SET revoked_at = ?, token_hash = NULL", func(ctx context.Context, f fixture, pat User, code string) error {
			return f.RevokeKiosk(ctx, f.kiosk.ID, t0)
		}},
		"Reenroll": {"UPDATE kiosk SET token_hash = ?", func(ctx context.Context, f fixture, pat User, code string) error {
			_, err := f.Reenroll(ctx, f.kiosk.ID)
			return err
		}},
		"RemoveExpected": {"DELETE FROM expected_guest WHERE id = ?", func(ctx context.Context, f fixture, pat User, code string) error {
			e, err := f.Expect(ctx, Expected{Site: "NYC", Day: "2026-12-11", Name: "Ada Lovelace", Host: "Sam Host", Purpose: "Meeting", EnteredBy: "Sam Host"}, t0)
			if err != nil {
				return err
			}
			return f.RemoveExpected(ctx, e.ID, User{Role: RoleAdministrator})
		}},
	} {
		for _, fails := range []string{"the count cannot be read", "the statement fails"} {
			t.Run(name+" while "+fails, func(t *testing.T) {
				t.Parallel()
				s, faults := breakable(t)
				f := fit(t, s)
				ctx := t.Context()
				var pat User
				var err error
				if name != "EnsureFirstUser" {
					if pat.ID, err = f.CreateLocalUser(ctx, "pat", "Pat Host", RoleHost, "", "hash", t0); err != nil {
						t.Fatal(err)
					}
				}
				if err = f.PutSite(ctx, Site{Code: "BOS", Name: "Boston", Zone: "America/New_York"}); err != nil {
					t.Fatal(err)
				}
				_, code, err := f.CreateKiosk(ctx, "NYC", "Side door", t0)
				if err != nil {
					t.Fatal(err)
				}
				if fails == "the statement fails" {
					faults.Fail(test.statement, 0, errBroken)
				} else {
					faults.FailCount(test.statement, errBroken)
				}
				err = test.run(ctx, f, pat, code)
				if !errors.Is(err, errBroken) || errors.Is(err, ErrNotFound) {
					t.Errorf("%s while %s: error %v, want that error and not ErrNotFound", name, fails, err)
				}
			})
		}
	}
}

// silent records failures and cleanups without acting on them, to test what
// storetest reports when a test ends.
type silent struct {
	testing.TB
	cleanups []func()
	errors   []string
}

func (r *silent) Errorf(format string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func (r *silent) Cleanup(f func()) {
	r.cleanups = append(r.cleanups, f)
}

// A count fault acts only on Exec and a rows fault only on Query; one that
// meets only the other kind stays planted and fails its test.
func TestFaultStaysPlantedForAStatementOfTheWrongKind(t *testing.T) {
	t.Parallel()
	r := &silent{TB: t}
	s, faults := storetest.OpenFaulty(r, filepath.Join(t.TempDir(), "visitor.db"), OpenWith)
	ctx := t.Context()
	const executed, queried = "DELETE FROM expected_guest WHERE site = ? AND day < ?", "SELECT seq, visit_id, type = 'purge' FROM event"
	faults.Spoil(executed)
	faults.After(executed, func() { t.Error("the statement that is executed was followed like a query") })
	faults.FailCount(queried, errBroken)
	if _, err := s.ExpireExpected(ctx, "NYC", "2026-12-10"); err != nil {
		t.Errorf("ExpireExpected with faults planted for a query's rows: error %v, want none", err)
	}
	if _, err := s.Changes(ctx, 0, 10); err != nil {
		t.Errorf("Changes with a fault planted for a count of changed rows: error %v, want none", err)
	}
	for _, cleanup := range slices.Backward(r.cleanups) {
		cleanup()
	}
	const unreached = "storetest: no statement reached the fault planted for %q"
	want := []string{fmt.Sprintf(unreached, executed), fmt.Sprintf(unreached, executed), fmt.Sprintf(unreached, queried)}
	if !slices.Equal(r.errors, want) {
		t.Errorf("the test with the three faults ended with\n%s\nwant\n%s", strings.Join(r.errors, "\n"), strings.Join(want, "\n"))
	}
}

// A local account and its address are one statement: a failure is not
// "name taken", and the retry creates the account whole.
func TestCreateLocalUserThatFailsLeavesNoAccount(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	create := func() (int64, error) {
		return s.CreateLocalUser(ctx, "lee", "Lee Host", RoleHost, "lee@example.com", "hash", t0)
	}
	faults.Fail("INSERT INTO user", 0, errBroken)
	if _, err := create(); !errors.Is(err, errBroken) || errors.Is(err, ErrTaken) {
		t.Errorf("CreateLocalUser while the statement fails: error %v, want that error and not ErrTaken", err)
	}
	if _, err := s.UserBySubject(ctx, SourceLocal, "lee"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the account after the failed statement: error %v, want ErrNotFound", err)
	}
	id, err := create()
	if err != nil {
		t.Fatalf("CreateLocalUser after the failed statement: %v", err)
	}
	if lee, err := s.User(ctx, id); err != nil || lee.Subject != "lee" || lee.Mail != "lee@example.com" {
		t.Errorf("the account of the second try: %+v, error %v, want lee with the address", lee, err)
	}
	if _, err := create(); !errors.Is(err, ErrTaken) {
		t.Errorf("CreateLocalUser with a name that is taken: error %v, want ErrTaken", err)
	}
}

func TestMaintainReportsAStatementThatFails(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		action, statement string
		after             int
	}{
		{Check, "PRAGMA integrity_check", 0},
		{Checkpoint, "PRAGMA wal_checkpoint", 0},
		{Optimize, "PRAGMA optimize", 0},
		{Compact, "PRAGMA page_count", 0},
		{Compact, "VACUUM", 0},
		{Compact, "PRAGMA wal_checkpoint", 0},
		// The size of the file after the compaction.
		{Compact, "PRAGMA page_count", 1},
	} {
		s, faults := breakable(t)
		faults.Fail(c.statement, c.after, errBroken)
		if did, err := s.Maintain(t.Context(), c.action); !errors.Is(err, errBroken) {
			t.Errorf("Maintain(%s) with %q failing after %d: %+v, error %v, want %v", c.action, c.statement, c.after, did, err, errBroken)
		}
	}
}
