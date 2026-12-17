package admin

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
)

// These tests show what the staff pages do when something they depend on
// fails or is not as the store normally leaves it.

// failing is setup over a database whose statements the test can make
// fail.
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

// A directory accepted the name and the password, and the database fails
// while the person is stored. The sign-in ends with the error page, no
// session begins, and the log names the failure of the database, not a
// later error that follows from it.
func TestDirectorySignInFailsWhenTheUserCannotBeStored(t *testing.T) {
	t.Parallel()
	f, faults := failing(t)
	f.directory()
	broken := errors.New("disk I/O error")
	faults.Fail("UPDATE user SET name = ?, role = ? WHERE id = ?", 0, broken)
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

// The second factor's key is shown as a QR code. A code holds a limited
// amount of text, and the key's address contains the sign-in name. If the
// code cannot be drawn, the Account page fails as a whole: a page with the
// key and an empty code would look complete.
func TestAccountPageFailsWhenTheQRCodeCannotBeDrawn(t *testing.T) {
	t.Parallel()
	f := setup(t)
	// The largest QR code holds 2,331 bytes at this level of error
	// correction. No form accepts a name this long, so the account and its
	// session are made in the store.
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

// The store gives every account from a directory at least one identity,
// and the Users page takes the account's sources from its identities. An
// account whose identities are gone, as in a database that was edited by
// hand, still shows the source it was created from, not an empty cell.
func TestUsersPageNamesTheSourceOfAnAccountWithoutAnIdentity(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	lee, _, err := f.store.SeeSourceUser(ctx, store.SourceLDAP, "lee", store.Listed{Name: "Lee Left", SignIn: "lee@lab.test", Role: store.RoleHost}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	// The store has no operation that leaves such a row, so the identity is
	// deleted in the file.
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
