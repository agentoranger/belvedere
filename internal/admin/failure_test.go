package admin

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
)

// These tests cover staff pages whose dependencies fail or hold odd data.

// failing is setup over a database whose statements a test can make fail.
func failing(t *testing.T) (*fixture, *storetest.Faults) {
	t.Helper()
	var faults *storetest.Faults
	f := installOn(t, true, func(path string) *store.Store {
		var s *store.Store
		s, faults = storetest.OpenFaulty(t, path, store.OpenWith)
		return s
	})
	return f, faults
}

// The directory accepts, but storing the person fails: the error page, no
// session, and the log names the database failure, not a later symptom.
func TestDirectorySignInFailsWhenTheUserCannotBeStored(t *testing.T) {
	t.Parallel()
	f, faults := failing(t)
	f.directory()
	broken := errors.New("disk I/O error")
	faults.Fail("UPDATE user SET name = ?1, role = ?2, mail =", 0, broken)
	earlier := f.logs.Len()
	w := f.post("ann", dirPass, "")
	if w.Code != http.StatusInternalServerError || cookie(w, "__Host-admin") != nil || !strings.Contains(w.Body.String(), "The request could not be completed.") {
		t.Errorf("Ann's sign-in while her account cannot be stored: status %d, session cookie %v, body %s; want 500, no session and the error page", w.Code, cookie(w, "__Host-admin"), w.Body)
	}
	if logs := f.logs.String()[earlier:]; !strings.Contains(logs, `"error":"see user: disk I/O error"`) || strings.Contains(logs, `"signed_in"`) {
		t.Errorf("the log of the failed sign-in lacks the database's error or records a sign-in: %s", logs)
	}
	// The next attempt, with a database that works, signs her in.
	if w := f.post("ann", dirPass, ""); w.Code != http.StatusSeeOther || cookie(w, "__Host-admin") == nil {
		t.Errorf("Ann's sign-in once the database works: status %d, body %s; want 303 and a session", w.Code, w.Body)
	}
}

// A sync whose people cannot be stored says so, and does not blame the
// directory, which answered.
func TestSyncReportsWhatItCouldNotSave(t *testing.T) {
	t.Parallel()
	f, faults := failing(t)
	_, session := f.directory()
	for statement, want := range map[string]string{
		"SELECT i.user_id, i.subject": "Failed to save the accounts from Entra ID. See the service log for details.",
		"FROM site_person WHERE site": "Failed to save the host suggestions for NYC. See the service log for details.",
	} {
		faults.Fail(statement, 0, errors.New("disk I/O error"))
		w := f.request("POST", "/admin/users", session, url.Values{"action": {"sync"}})
		if body := w.Body.String(); w.Code != http.StatusBadGateway || !strings.Contains(body, want) || strings.Contains(body, "Failed to connect") {
			t.Errorf("a sync while %q fails: status %d, body %s, want 502 and %q", statement, w.Code, body, want)
		}
	}
}

// The key's QR code holds the sign-in name and has limited room. If it
// cannot be drawn the Account page fails whole, since a key with an empty
// code would look complete.
func TestAccountPageFailsWhenTheQRCodeCannotBeDrawn(t *testing.T) {
	t.Parallel()
	f := setup(t)
	// The largest QR code holds 2,331 bytes at this error correction. No
	// form accepts so long a name, so the store makes the account.
	user := f.local(strings.Repeat("a", 3000), store.RoleHost)
	user.Via = store.SourceLocal
	session, err := f.store.CreateSession(t.Context(), user, f.now)
	if err != nil {
		t.Fatal(err)
	}
	w := f.request("GET", "/admin/account", map[string]string{"__Host-admin": session}, nil)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "The request could not be completed.") {
		t.Errorf("GET /admin/account for a sign-in name that fits no QR code: status %d, want 500 and the error page", w.Code)
	}
}

// A short Dashboard list is filled with the latest ended visits. If they
// cannot be read the page fails whole: a list without them looks like a
// quiet day, and the database failure would go unseen.
func TestDashboardFailsWhenTheEndedVisitsCannotBeRead(t *testing.T) {
	t.Parallel()
	f, faults := failing(t)
	session := f.signIn()
	faults.Fail("AND NOT (l.type IN", 0, errors.New("disk I/O error"))
	earlier := f.logs.Len()
	w := f.request("GET", "/admin/", session, nil)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "The request could not be completed.") {
		t.Errorf("GET /admin/ while the ended visits cannot be read: status %d, body %s; want 500 and the error page", w.Code, w.Body)
	}
	if logs := f.logs.String()[earlier:]; !strings.Contains(logs, "disk I/O error") {
		t.Errorf("the log of the failed Dashboard lacks the database's error: %s", logs)
	}
	// The fault is used up, and the next load shows the page.
	if w := f.request("GET", "/admin/", session, nil); w.Code != http.StatusOK {
		t.Errorf("GET /admin/ once the database works: status %d, body %s; want 200", w.Code, w.Body)
	}
}

func TestVisitRecordNamesAnEventOfANewerRelease(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", start)
	// This release writes no such event, so edit the file.
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), `INSERT INTO event (seq, visit_id, type, site, at, prev_hash, row_hash)
		SELECT seq + 1, visit_id, 'of_a_newer_release', site, at, row_hash, 'its hash' FROM event ORDER BY seq DESC LIMIT 1`); err != nil {
		t.Fatal(err)
	}
	w := f.request("GET", "/admin/visits/"+storetest.VisitID(1), session, nil)
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, "<td>of_a_newer_release</td>") {
		t.Errorf("the record of a visit with an event of a newer release: status %d, body %s; want 200 and the event by its type's name", w.Code, body)
	}
}

// An alert or a sign-in source that only a newer release has words for, met
// after a rollback, is named by its code. With no text, the email that such an
// alert has cleared would not say which one.
func TestAlertOrSourceOfANewerReleaseIsNamedByItsCode(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	if said := f.admin.AlertSays("of_a_newer_release"); said != "of_a_newer_release" {
		t.Errorf("the text for an alert of a newer release: %q, want its code", said)
	}
	want := map[int64]string{}
	// This release writes no such source, so edit the file.
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for subject, row := range map[string]struct{ edit, source string }{
		"lee": {"INSERT INTO user_identity (source, subject, user_id) VALUES ('newer', 'lee', ?)", "Active Directory, newer"},
		"kim": {"UPDATE user SET source = 'newer' WHERE id = ?1; DELETE FROM user_identity WHERE user_id = ?1", "newer"},
	} {
		u, _, err := f.store.SeeSourceUser(ctx, store.SourceLDAP, subject, store.Listed{Name: "Person " + subject, SignIn: subject + "@lab.test", Role: store.RoleHost}, f.now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, row.edit, u.ID); err != nil {
			t.Fatal(err)
		}
		want[u.ID] = row.source
	}
	page, err := f.admin.usersData(httptest.NewRequest("GET", origin+"/admin/users", nil), store.User{})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range page.Rows {
		if source, ok := want[row.ID]; ok && row.Source != source {
			t.Errorf("the source of %s on the Users page: %q, want %q", row.Name, row.Source, source)
		}
		delete(want, row.ID)
	}
	if len(want) != 0 {
		t.Errorf("accounts missing from the Users page: %v", want)
	}
}

// The Users page takes sources from identities. A directory account whose
// identities are gone, as after a hand edit, still shows its creating
// source, not an empty cell.
func TestUsersPageNamesTheSourceOfAnAccountWithoutAnIdentity(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	lee, _, err := f.store.SeeSourceUser(ctx, store.SourceLDAP, "lee", store.Listed{Name: "Lee Left", SignIn: "lee@lab.test", Role: store.RoleHost}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	// No store operation leaves such a row, so edit the file.
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "DELETE FROM user_identity WHERE user_id = ?", lee.ID); err != nil {
		t.Fatal(err)
	}
	page, err := f.admin.usersData(httptest.NewRequest("GET", origin+"/admin/users", nil), store.User{})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range page.Rows {
		if row.ID == lee.ID {
			if row.Source != "Active Directory" || row.SignIn != "" {
				t.Errorf("the row of an account without an identity: source %q, sign-in names %q; want Active Directory and no sign-in name", row.Source, row.SignIn)
			}
			return
		}
	}
	t.Errorf("the Users page has no row for the account without an identity: %+v", page.Rows)
}
