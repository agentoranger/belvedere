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

// These tests show what the store does when the database fails in the
// middle of an operation: the error reaches the caller, and the operation
// leaves nothing behind. The database runs through storetest's driver,
// which fails the one statement a test names.

// errBroken stands for whatever a failing disk makes SQLite return.
var errBroken = errors.New("disk I/O error")

// breakable is open with a database whose statements the test can make fail.
func breakable(t *testing.T) (*Store, *storetest.Faults) {
	t.Helper()
	return storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), OpenWith)
}

// A guest is told that the check-in worked only when the visit is in the
// record. If the record cannot be read to see whether the request is a
// repeat, the check-in fails and stores nothing.
func TestCheckInFailsWhenTheRecordCannotBeRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	ctx := t.Context()
	before := headOf(t, s)
	faults.Fail("WHERE visit_id = ? AND type = 'check_in')", 0, errBroken)
	repeat, err := f.CheckIn(ctx, f.kiosk, detail(1, "Jane Doe"), f.nda.ID, "", true, t0)
	if !errors.Is(err, errBroken) || repeat {
		t.Errorf("CheckIn while the record cannot be read: repeat %v, error %v, want the error of the failed read", repeat, err)
	}
	if _, err := f.Visit(ctx, storetest.VisitID(1)); !errors.Is(err, ErrNotFound) {
		t.Errorf("the visit after the failed check-in: error %v, want ErrNotFound", err)
	}
	if after := headOf(t, s); after != before {
		t.Errorf("the chain head after the failed check-in: %+v, was %+v", after, before)
	}
	// The kiosk sends the same request again, and it is stored.
	if repeat, err := f.CheckIn(ctx, f.kiosk, detail(1, "Jane Doe"), f.nda.ID, "", true, t0); err != nil || repeat {
		t.Errorf("the same check-in once the database works: repeat %v, error %v, want it stored as a first request", repeat, err)
	}
}

// The follower of the record must never take a row it could not read for a
// change: it would copy a visit that has no id.
func TestChangesFailsOnARowItCannotRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	f.checkIn(t, 1, "Jane Doe", t0)
	faults.Spoil("SELECT seq, visit_id FROM event")
	changes, err := f.Changes(t.Context(), 0, 10)
	if err == nil || len(changes) != 0 {
		t.Errorf("Changes over a row that cannot be read: %+v, error %v, want no change and an error", changes, err)
	}
}

// RecordNDAs appends publish events only to a record that has none. If it
// cannot read whether the record has one, it appends nothing: a second
// publish event for a text would be a problem that Verify reports.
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

// The one-time code is shown with the kiosk that CreateKiosk returns. If
// the new row cannot be read back, the caller gets the error, not an empty
// kiosk with a code.
func TestCreateKioskFailsWhenTheNewRowCannotBeRead(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	faults.Fail("FROM kiosk WHERE id = ?", 0, errBroken)
	kiosk, _, err := s.CreateKiosk(t.Context(), "NYC", "Lobby", t0)
	if !errors.Is(err, errBroken) || kiosk.ID != 0 {
		t.Errorf("CreateKiosk while the new row cannot be read: kiosk %+v, error %v, want no kiosk and the error of the failed read", kiosk, err)
	}
}

// An action that reports a failure has changed nothing. CreateKiosk inserts
// the row and reads it back in one transaction, so a failed read leaves no
// kiosk whose one-time code nobody saw.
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

// A database that replaced another gets its first event, and loses the
// sessions that came with the file, in one transaction. If the new head
// cannot be read at its end, none of it happened, and the caller learns so.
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
	// The first read of the head is the one that appends the event, and the
	// second is the one whose result markReplaced returns.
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

// The count of the rows a statement deleted can fail by the contract of
// database/sql. ExpireExpected then reports the error and not a count of
// zero, which would read as "nothing was due".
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

// A sign-in through a directory stores the person's row, the identity, the
// address, the name and the role in one transaction. If any of these
// statements fails, the sign-in fails and none of it is stored: a row
// without its identity would be a person whom the next sign-in cannot find.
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
	// Once the database works, the same sign-in stores the whole person.
	pat, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", said, t0)
	if err != nil || len(pat.Identities) != 1 || !pat.Is(SourceOIDC, "oid-pat") || pat.Mail != said.Mail || pat.Role != RoleHost {
		t.Errorf("the same sign-in once the database works: user %+v, error %v, want a Host with the identity oid-pat and the address", pat, err)
	}
}

// A sign-in under a new subject moves the identity and the row's creation
// pair to that subject. If the row cannot be changed, the identity stays
// where it was, so that the next sign-in moves both.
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

// The operator's recovery resets the first account and ends its sessions
// together. If the sessions cannot be ended, the account is not reset
// either: a reset that reports success has signed everyone out.
func TestResetFirstUserResetsNothingWhenTheSessionsCannotBeEnded(t *testing.T) {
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
	session, err := s.CreateSession(ctx, through(first), t0)
	if err != nil {
		t.Fatal(err)
	}
	faults.Fail("(SELECT id FROM user WHERE source = 'local' AND subject = ?)", 0, errBroken)
	if err := s.ResetFirstUser(ctx, "admin", "hash-default", t0); !errors.Is(err, errBroken) {
		t.Errorf("ResetFirstUser while the sessions cannot be ended: error %v, want the error of the failed statement", err)
	}
	still, err := s.UserBySubject(ctx, SourceLocal, "admin")
	if err != nil || still.Password != "hash-own" || still.MustChange {
		t.Errorf("the first account after the failed reset: %+v, error %v, want its own password, which it need not change", still, err)
	}
	if _, err := s.Session(ctx, session, t0); err != nil {
		t.Errorf("the session after the failed reset: error %v, want it kept", err)
	}
}

// A change to an account is refused when it would leave no enabled local
// Administrator. If the Administrators cannot be counted, the change is
// refused as well: a count that failed must not pass for "one is left".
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

// A security identifier that separates two accounts changes several rows in
// one transaction. If any statement fails, the person is as before: an
// account that kept its sessions would act for a row that is no longer its
// own.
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

// A directory sync removes the accounts that the directory no longer
// lists, and the addresses that it no longer has, in the transaction that
// stores the list. If a statement of either fails, the sync fails and the
// people are as before.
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
		// The row was created with the Entra ID account, which the first
		// sync no longer lists. The second removes the other account's
		// address.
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

// The purge caches the check-in time of the oldest visit that has details,
// and a search by text reads no check-in from before it. A guest who is
// checked in while the purge reads, with a time before every other because
// the clock was set back, is not in the purge's answer. That answer is not
// cached, and the guest is found.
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

// At a site's next midnight the close does not read all of the site's
// visits again. It closes the visits of the day between, and a visit from
// before the last midnight that was reopened after the last scan. The same
// holds for an earlier midnight, which a change of the site's time zone
// gives.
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

	// A scan for the same midnight reads the visits that have had an event
	// since the last one, here the two that it closed. With no event since,
	// the next scan reads nothing.
	if closed, err := f.AutoClose(ctx, "NYC", next, next); err != nil || closed != 0 {
		t.Fatalf("second AutoClose for the next midnight: closed %d, error %v, want 0 and no error", closed, err)
	}
	since := faults.Count(openSince)
	if closed, err := f.AutoClose(ctx, "NYC", next, next); err != nil || closed != 0 || since() != 0 {
		t.Errorf("third AutoClose for the next midnight: closed %d, error %v, %d reads of the visits, want 0, no error and no read", closed, err, since())
	}

	// The site's midnight is set back by an hour. A guest whose check-in is
	// recorded with a time before it is closed, and one after it is not.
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

// Verify never passes a record whose guest details it could not read, and
// says that it could not read them.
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

// The count of the rows a statement changed can fail by the contract of
// database/sql. A count that could not be read says nothing about the rows,
// so no operation takes it for "no row changed": none reports that a code
// is wrong or used, or that nothing was found. Each reports the error of
// the count, as it reports the error of a statement that failed.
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
			return f.SetUserTOTP(ctx, pat.ID, []byte("key"), 1)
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

// silent is a test whose failures and cleanups are kept and not acted on,
// for a test of what storetest reports when a test ends.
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

// A fault acts on one kind of statement: the count of changed rows belongs to
// a statement that is executed, and rows belong to a query. A fault that
// meets only statements of the other kind does nothing to them. It stays
// planted and fails its test, like a fault that no statement reached.
func TestFaultStaysPlantedForAStatementOfTheWrongKind(t *testing.T) {
	t.Parallel()
	r := &silent{TB: t}
	s, faults := storetest.OpenFaulty(r, filepath.Join(t.TempDir(), "visitor.db"), OpenWith)
	ctx := t.Context()
	const executed, queried = "DELETE FROM expected_guest WHERE site = ? AND day < ?", "SELECT seq, visit_id FROM event"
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

// A local account is one statement, with its address. When the statement
// fails, the error is not that the name is taken, no account exists, and a
// second try creates the account whole.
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

// A maintenance task whose statement fails reports the failure, so the page
// never says that a check, a checkpoint or a compaction succeeded when it did
// not.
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
