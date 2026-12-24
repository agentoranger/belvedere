package store

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// One administrator's two accounts: the address links them, and the Entra
// ID account, not synchronized, has no security identifier.
var (
	adminInDirectory = Listed{Name: "Pat Admin", SignIn: "pat_admin", Role: RoleAdministrator,
		UPN: "pat_admin@corp.example.com", Mail: "Pat_Admin@example.com", SID: sidAdmin}
	adminInEntra = Listed{Name: "Pat Admin (cloud)", SignIn: "pat_admin@example.com", Role: RoleHost,
		UPN: "pat_admin@example.com", Mail: "pat_admin@example.com"}
)

func linkedAdmin(t *testing.T, s *Store) User {
	t.Helper()
	syncAdmin(t, s, SourceOIDC, SourceLDAP)
	rows := people(t, s)
	if len(rows) != 1 || !slices.Equal(sources(rows[0]), []string{SourceLDAP, SourceOIDC}) {
		t.Fatalf("users after both directories listed the administrator: %+v, want one row with both accounts", rows)
	}
	return rows[0]
}

func syncAdmin(t *testing.T, s *Store, directories ...string) (joined, unlinked int) {
	t.Helper()
	for _, source := range directories {
		list := map[string]Listed{"guid-admin": adminInDirectory}
		if source == SourceOIDC {
			list = map[string]Listed{"oid-admin": adminInEntra}
		}
		j, u, err := s.KnowSourceUsers(t.Context(), source, list, t0)
		if err != nil {
			t.Fatal(err)
		}
		joined, unlinked = joined+j, unlinked+u
	}
	return joined, unlinked
}

func sessionOf(t *testing.T, s *Store, user User, via string) string {
	t.Helper()
	user.Via = via
	session, err := s.CreateSession(t.Context(), user, t0)
	if err != nil {
		t.Fatal(err)
	}
	return session
}

// apart signs the Entra ID account in with another account's security
// identifier, which splits the row, and returns the account's new row.
func apart(t *testing.T, s *Store, row int64) User {
	t.Helper()
	synced := adminInEntra
	synced.SID = sidPat
	left, moved, err := s.SeeSourceUser(t.Context(), SourceOIDC, "oid-admin", synced, t0)
	if err != nil || moved != (Moved{Unlinked: row}) || left.ID == row {
		t.Fatalf("the sign-in with another security identifier: row %d, moved %+v, error %v, want a row of its own and the account unlinked from row %d", left.ID, moved, err, row)
	}
	return left
}

// Differing security identifiers show a name linked two people. The Active
// Directory account keeps the row with its sites and second factor.
func TestCorrectedLinkGivesEntraAccountItsOwnRow(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	// The row is created with the Entra ID account, and the directory's
	// account has no security identifier yet, as in an older row.
	early, synced := adminInDirectory, adminInEntra
	early.SID, synced.SID = "", sidPat
	syncList(t, s, SourceOIDC, map[string]Listed{"oid-admin": adminInEntra})
	syncList(t, s, SourceLDAP, map[string]Listed{"guid-admin": early})
	pat, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-admin", synced, t0)
	if err != nil || pat.Source != SourceOIDC || !slices.Equal(sources(pat), []string{SourceLDAP, SourceOIDC}) {
		t.Fatalf("the sign-in while the directory's account has no security identifier: %+v, error %v, want one row with both accounts, created with the Entra ID account", pat, err)
	}
	if err := errors.Join(s.SetUserSites(ctx, pat.ID, []string{"NYC"}), s.SetUserTOTP(ctx, pat.ID, []byte("key"), 7)); err != nil {
		t.Fatal(err)
	}
	withPassword, withEntra := sessionOf(t, s, pat, SourceLDAP), sessionOf(t, s, pat, SourceOIDC)

	if joined, unlinked := syncAdmin(t, s, SourceLDAP); joined != 0 || unlinked != 1 {
		t.Fatalf("the sync that provides the identifier: joined %d, unlinked %d, want one account unlinked", joined, unlinked)
	}
	stays, err := s.User(ctx, pat.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stays.Is(SourceLDAP, "guid-admin") || len(stays.Identities) != 1 || stays.Source != SourceLDAP || stays.Subject != "guid-admin" ||
		!slices.Equal(stays.Sites, []string{"NYC"}) || len(stays.TOTPKey) == 0 || stays.TOTPStep != 7 ||
		stays.Mail != "Pat_Admin@example.com" || stays.Role != RoleAdministrator || stays.SeenAt.IsZero() {
		t.Errorf("the row after that sync: %+v, want only the Active Directory account, created with it, with the site, the second factor, the address as the directory wrote it, the role that the directory lists and its last sign-in", stays)
	}
	left, err := s.UserBySubject(ctx, SourceOIDC, "oid-admin")
	if err != nil {
		t.Fatal(err)
	}
	if left.ID == pat.ID || !left.Is(SourceOIDC, "oid-admin") || len(left.Identities) != 1 ||
		len(left.Sites) != 0 || len(left.TOTPKey) != 0 || left.TOTPStep != 0 || left.Mail != "pat_admin@example.com" ||
		left.Name != "Pat Admin (cloud)" || left.Role != RoleHost || left.Disabled || !left.SeenAt.IsZero() {
		t.Errorf("the new row: %+v, want only the Entra ID account, created with it, with the name and the role that the old row had, its own address, no site, no second factor and no sign-in", left)
	}
	if user, err := s.Session(ctx, withPassword, t0); err != nil || user.ID != pat.ID {
		t.Errorf("the session through Active Directory after that sync: user %d, error %v, want it to continue for row %d", user.ID, err, pat.ID)
	}
	if _, err := s.Session(ctx, withEntra, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("the session through Entra ID after that sync: error %v, want ErrNotFound", err)
	}

	// The address still matches, but no sync or sign-in links them again.
	for _, order := range [][]string{{SourceOIDC, SourceLDAP}, {SourceLDAP, SourceOIDC}} {
		if joined, unlinked := syncAdmin(t, s, order...); joined != 0 || unlinked != 0 || len(people(t, s)) != 2 {
			t.Errorf("a sync of %v after the correction: joined %d, unlinked %d, users %+v, want two rows and no change", order, joined, unlinked, people(t, s))
		}
	}
	if seen, moved, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-admin", synced, t0); err != nil || moved != (Moved{}) || seen.ID != left.ID {
		t.Errorf("a sign-in through Entra ID after the correction: row %d, moved %+v, error %v, want row %d and no other row changed", seen.ID, moved, err, left.ID)
	}
	if _, _, err := s.SeeSourceUser(ctx, SourceLDAP, "guid-admin", adminInDirectory, t0); err != nil || len(people(t, s)) != 2 {
		t.Errorf("a sign-in through Active Directory after the correction: error %v, users %+v, want two rows", err, people(t, s))
	}
}

// A sync learns no Entra ID security identifier, so a name can link the
// wrong Active Directory account until a sign-in brings one that differs.
func TestSecurityIdentifierCorrectsLinkByName(t *testing.T) {
	t.Parallel()
	// Pat's everyday Entra ID account syncs from sidPat; only the
	// administrative account is listed, with the everyday UPN as address.
	everyday := Listed{Name: "Pat Host", SignIn: "pat@example.com", Role: RoleHost, UPN: "pat@example.com", Mail: "pat.host@example.com"}
	admin := Listed{Name: "Pat Admin", SignIn: "pat_admin", Role: RoleAdministrator,
		UPN: "pat_admin@corp.example.com", Mail: "pat@example.com", SID: sidAdmin}
	wrong := func(t *testing.T, s *Store) User {
		t.Helper()
		if _, _, err := s.KnowSourceUsers(t.Context(), SourceOIDC, map[string]Listed{"oid-pat": everyday}, t0); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.KnowSourceUsers(t.Context(), SourceLDAP, map[string]Listed{"guid-admin": admin}, t0); err != nil {
			t.Fatal(err)
		}
		rows := people(t, s)
		if len(rows) != 1 || len(rows[0].Identities) != 2 {
			t.Fatalf("users after the two syncs: %+v, want the two accounts linked by the address", rows)
		}
		if err := s.SetUserSites(t.Context(), rows[0].ID, []string{"NYC"}); err != nil {
			t.Fatal(err)
		}
		return rows[0]
	}
	signedIn := everyday
	signedIn.SID = sidPat

	t.Run("at a sign-in", func(t *testing.T) {
		t.Parallel()
		s := open(t)
		ctx := t.Context()
		row := wrong(t, s)
		withPassword, withEntra := sessionOf(t, s, row, SourceLDAP), sessionOf(t, s, row, SourceOIDC)
		pat, moved, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", signedIn, t0.Add(time.Hour))
		if err != nil || moved != (Moved{Unlinked: row.ID}) || pat.ID == row.ID {
			t.Fatalf("the sign-in with another security identifier: user %+v, moved %+v, error %v, want a row of its own, and the account reported as unlinked from row %d", pat, moved, err, row.ID)
		}
		if !slices.Equal(sources(pat), []string{SourceOIDC}) || len(pat.Sites) != 0 || pat.Name != "Pat Host" || pat.Role != RoleHost ||
			pat.Mail != "pat.host@example.com" {
			t.Errorf("the account's own row: %+v, want only the Entra ID account, with the name and the role of the sign-in, its own address and no site", pat)
		}
		stays, err := s.User(ctx, row.ID)
		if err != nil || !slices.Equal(sources(stays), []string{SourceLDAP}) || !slices.Equal(stays.Sites, []string{"NYC"}) || stays.Mail != "pat@example.com" {
			t.Errorf("the row it left: %+v, error %v, want only the Active Directory account, with the site and its own address", stays, err)
		}
		if _, err := s.Session(ctx, withEntra, t0); !errors.Is(err, ErrNotFound) {
			t.Errorf("the earlier session through Entra ID: error %v, want ErrNotFound", err)
		}
		if user, err := s.Session(ctx, withPassword, t0); err != nil || user.ID != row.ID {
			t.Errorf("the session through Active Directory: user %d, error %v, want it to continue for row %d", user.ID, err, row.ID)
		}
		// No later sync or sign-in links them again.
		for _, source := range []string{SourceOIDC, SourceLDAP, SourceOIDC} {
			list := map[string]Listed{"guid-admin": admin}
			if source == SourceOIDC {
				list = map[string]Listed{"oid-pat": everyday}
			}
			if joined, unlinked, err := s.KnowSourceUsers(ctx, source, list, t0); err != nil || joined != 0 || unlinked != 0 || len(people(t, s)) != 2 {
				t.Errorf("a sync of %s after the correction: joined %d, unlinked %d, error %v, users %+v, want two rows and no change", source, joined, unlinked, err, people(t, s))
			}
		}
		if again, moved, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", signedIn, t0); err != nil || moved != (Moved{}) || again.ID != pat.ID {
			t.Errorf("the next sign-in: row %d, moved %+v, error %v, want row %d and no other row changed", again.ID, moved, err, pat.ID)
		}
	})

	t.Run("to the account with that identifier", func(t *testing.T) {
		t.Parallel()
		s := open(t)
		ctx := t.Context()
		row := wrong(t, s)
		// The everyday account has no name that links it.
		list := map[string]Listed{
			"guid-admin": admin,
			"guid-pat":   {Name: "Pat Host", SignIn: "pat", Role: RoleHost, UPN: "pat@corp.example.com", SID: sidPat},
		}
		if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, list, t0); err != nil {
			t.Fatal(err)
		}
		own, err := s.UserBySubject(ctx, SourceLDAP, "guid-pat")
		if err != nil {
			t.Fatal(err)
		}
		pat, moved, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", signedIn, t0.Add(time.Hour))
		if err != nil || moved != (Moved{Unlinked: row.ID}) || pat.ID != own.ID || !slices.Equal(sources(pat), []string{SourceLDAP, SourceOIDC}) {
			t.Fatalf("the sign-in: user %+v, moved %+v, error %v, want row %d with both of Pat's everyday accounts, the account reported as unlinked from row %d, and no row reported as removed", pat, moved, err, own.ID, row.ID)
		}
		if rows := people(t, s); len(rows) != 2 {
			t.Errorf("users after the sign-in: %+v, want the administrative account and the everyday person", rows)
		}
	})

	t.Run("at a sync", func(t *testing.T) {
		t.Parallel()
		s := open(t)
		ctx := t.Context()
		// An older row's directory account has no security identifier
		// until the next sync provides it.
		early := admin
		early.SID = ""
		if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{"guid-admin": early}, t0); err != nil {
			t.Fatal(err)
		}
		pat, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", signedIn, t0)
		if err != nil || len(pat.Identities) != 2 {
			t.Fatalf("the sign-in while the directory's account has no security identifier: %+v, error %v, want the two accounts linked", pat, err)
		}
		joined, unlinked, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{"guid-admin": admin}, t0.Add(time.Hour))
		if err != nil || joined != 0 || unlinked != 1 {
			t.Fatalf("the sync that provides the identifier: joined %d, unlinked %d, error %v, want one account unlinked", joined, unlinked, err)
		}
		stays, err := s.User(ctx, pat.ID)
		if err != nil || !slices.Equal(sources(stays), []string{SourceLDAP}) || stays.Source != SourceLDAP || stays.Subject != "guid-admin" {
			t.Errorf("the row after that sync: %+v, error %v, want only the Active Directory account, and the row created with it", stays, err)
		}
		left, err := s.UserBySubject(ctx, SourceOIDC, "oid-pat")
		if err != nil || left.ID == pat.ID || !slices.Equal(sources(left), []string{SourceOIDC}) {
			t.Errorf("the Entra ID account after that sync: %+v, error %v, want a row of its own", left, err)
		}
	})

	t.Run("not when an account's identifier changes", func(t *testing.T) {
		t.Parallel()
		s := open(t)
		ctx := t.Context()
		// A move to another domain of the forest gives a new security
		// identifier, which each directory learns at its own time.
		inDirectory := Listed{Name: "Pat Host", SignIn: "pat", Role: RoleHost, UPN: "pat@example.com", SID: sidPat}
		inEntra := Listed{Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com", SID: sidPat}
		if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{"guid-pat": inDirectory}, t0); err != nil {
			t.Fatal(err)
		}
		pat, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", inEntra, t0)
		if err != nil || len(pat.Identities) != 2 {
			t.Fatalf("the sign-in before the move: %+v, error %v, want the two accounts linked", pat, err)
		}
		inDirectory.SID, inEntra.SID = sidLee, ""
		for _, source := range []string{SourceLDAP, SourceOIDC} {
			list := map[string]Listed{"guid-pat": inDirectory}
			if source == SourceOIDC {
				list = map[string]Listed{"oid-pat": inEntra}
			}
			if joined, unlinked, err := s.KnowSourceUsers(ctx, source, list, t0); err != nil || joined != 0 || unlinked != 0 || len(people(t, s)) != 1 {
				t.Errorf("a sync of %s after the directory's account has a new identifier: joined %d, unlinked %d, error %v, users %+v, want one row and no change", source, joined, unlinked, err, people(t, s))
			}
		}
		inEntra.SID = sidLee
		if again, moved, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", inEntra, t0); err != nil || moved != (Moved{}) || again.ID != pat.ID || len(again.Identities) != 2 {
			t.Errorf("the sign-in that provides the new identifier: user %+v, moved %+v, error %v, want the linked row unchanged", again, moved, err)
		}
	})

	t.Run("not without an identifier on each side", func(t *testing.T) {
		t.Parallel()
		s := open(t)
		row := wrong(t, s)
		for _, sid := range []string{"", sidAdmin} {
			said := everyday
			said.SID = sid
			pat, moved, err := s.SeeSourceUser(t.Context(), SourceOIDC, "oid-pat", said, t0)
			if err != nil || moved != (Moved{}) || pat.ID != row.ID || len(pat.Identities) != 2 {
				t.Errorf("a sign-in with the security identifier %q: user %+v, moved %+v, error %v, want the linked row unchanged", sid, pat, moved, err)
			}
		}
	})
}

// unlink must not answer ErrNotFound for a one-account row: every caller
// takes that for a missing row.
func TestUnlinkRefusesRowWithOneAccount(t *testing.T) {
	t.Parallel()
	s := open(t)
	syncAdmin(t, s, SourceLDAP)
	before := people(t, s)
	err := s.tx(t.Context(), func(tx *sql.Tx) error {
		_, err := unlink(t.Context(), &compiled{Tx: tx}, before[0].ID, t0)
		return err
	})
	if err == nil || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "accounts in the row: 1, want 2") {
		t.Errorf("unlink of a row with one account: error %v, want one that states the number of accounts and is not ErrNotFound", err)
	}
	if after := people(t, s); len(after) != 1 || !slices.Equal(sources(after[0]), []string{SourceLDAP}) {
		t.Errorf("users after that: %+v, want the one row with its one account", after)
	}
}
