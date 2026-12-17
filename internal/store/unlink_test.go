package store

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// The two accounts of one administrator, as two directories list them: the
// Active Directory account has a user principal name in the forest's own
// domain and the address of the Entra ID account, which is not synchronized
// and therefore has no security identifier.
var (
	adminInDirectory = Listed{Name: "Pat Admin", SignIn: "pat_admin", Role: RoleAdministrator,
		UPN: "pat_admin@corp.example.com", Mail: "Pat_Admin@example.com", SID: sidAdmin}
	adminInEntra = Listed{Name: "Pat Admin (cloud)", SignIn: "pat_admin@example.com", Role: RoleHost,
		UPN: "pat_admin@example.com", Mail: "pat_admin@example.com"}
)

// linkedAdmin syncs both accounts, which the address links, and returns
// the person's one row.
func linkedAdmin(t *testing.T, s *Store) User {
	t.Helper()
	syncAdmin(t, s, SourceOIDC, SourceLDAP)
	rows := people(t, s)
	if len(rows) != 1 || !slices.Equal(sources(rows[0]), []string{SourceLDAP, SourceOIDC}) {
		t.Fatalf("users after both directories listed the administrator: %+v, want one row with both accounts", rows)
	}
	return rows[0]
}

// syncAdmin runs a directory sync that lists the administrator's account,
// for each of the given directories in turn.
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

// sessionOf signs the user in through a source and returns the session.
func sessionOf(t *testing.T, s *Store, user User, via string) string {
	t.Helper()
	user.Via = via
	session, err := s.CreateSession(t.Context(), user, t0)
	if err != nil {
		t.Fatal(err)
	}
	return session
}

// An Administrator unlinks the Entra ID account of a person in both
// directories. The Active Directory account keeps the row and what belongs
// to this application, the Entra ID account starts again without it, and
// no name links the two until an Administrator relinks them.
func TestUnlinkGivesEntraAccountItsOwnRow(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	pat := linkedAdmin(t, s)
	if !pat.Linked() || pat.Unlinked() {
		t.Fatalf("the linked person: Linked %t, Unlinked %t, want an Unlink and no Relink", pat.Linked(), pat.Unlinked())
	}
	if err := errors.Join(s.SetUserSites(ctx, pat.ID, []string{"NYC"}), s.SetUserTOTP(ctx, pat.ID, []byte("key"), 7)); err != nil {
		t.Fatal(err)
	}
	withPassword, withEntra := sessionOf(t, s, pat, SourceLDAP), sessionOf(t, s, pat, SourceOIDC)

	made, err := s.UnlinkUser(ctx, pat.ID, t0.Add(time.Hour))
	if err != nil || made == 0 || made == pat.ID {
		t.Fatalf("UnlinkUser: row %d, error %v, want a new row", made, err)
	}
	stays, err := s.User(ctx, pat.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stays.Is(SourceLDAP, "guid-admin") || len(stays.Identities) != 1 || stays.Source != SourceLDAP || stays.Subject != "guid-admin" ||
		!slices.Equal(stays.Sites, []string{"NYC"}) || len(stays.TOTPKey) == 0 || stays.TOTPStep != 7 ||
		stays.Mail != "Pat_Admin@example.com" || stays.Linked() || stays.Unlinked() || stays.SeenAt.IsZero() {
		t.Errorf("the row after the unlink: %+v, want only the Active Directory account, created with it, with the site, the second factor, the address as the directory wrote it and its last sign-in", stays)
	}
	left, err := s.User(ctx, made)
	if err != nil {
		t.Fatal(err)
	}
	if !left.Is(SourceOIDC, "oid-admin") || len(left.Identities) != 1 || left.Source != SourceOIDC || left.Subject != "oid-admin" ||
		len(left.Sites) != 0 || len(left.TOTPKey) != 0 || left.TOTPStep != 0 || left.Mail != "Pat_Admin@example.com" ||
		left.Name != stays.Name || left.Role != stays.Role || left.Disabled || !left.Unlinked() || left.Linked() || !left.SeenAt.IsZero() {
		t.Errorf("the new row: %+v, want only the Entra ID account, marked as unlinked, with the name and the role of the old row, the address that is also its own as the row had it, no site, no second factor and no sign-in", left)
	}
	if found, err := s.UserBySubject(ctx, SourceOIDC, "oid-admin"); err != nil || found.ID != made {
		t.Errorf("the row created with the Entra ID account: %d, error %v, want %d", found.ID, err, made)
	}
	if user, err := s.Session(ctx, withPassword, t0); err != nil || user.ID != pat.ID {
		t.Errorf("the session through Active Directory after the unlink: user %d, error %v, want it to continue for row %d", user.ID, err, pat.ID)
	}
	if _, err := s.Session(ctx, withEntra, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("the session through Entra ID after the unlink: error %v, want ErrNotFound", err)
	}

	// Neither directory's sync links the two again, in either order, and
	// neither does a sign-in. The mark outlasts a sync that no longer
	// lists the account, as a disabled flag does.
	for _, order := range [][]string{{SourceOIDC, SourceLDAP}, {SourceLDAP, SourceOIDC}} {
		if joined, unlinked := syncAdmin(t, s, order...); joined != 0 || unlinked != 0 || len(people(t, s)) != 2 {
			t.Errorf("a sync of %v after the unlink: joined %d, unlinked %d, users %+v, want two rows and no change", order, joined, unlinked, people(t, s))
		}
	}
	if seen, moved, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-admin", adminInEntra, t0); err != nil || moved != (Moved{}) || seen.ID != made {
		t.Errorf("a sign-in through Entra ID after the unlink: row %d, moved %+v, error %v, want row %d and no other row changed", seen.ID, moved, err, made)
	}
	if _, _, err := s.SeeSourceUser(ctx, SourceLDAP, "guid-admin", adminInDirectory, t0); err != nil || len(people(t, s)) != 2 {
		t.Errorf("a sign-in through Active Directory after the unlink: error %v, users %+v, want two rows", err, people(t, s))
	}

	// Relink removes the mark and links the two at once.
	row, linked, err := s.RelinkUser(ctx, made)
	if err != nil || !linked || row != pat.ID {
		t.Fatalf("RelinkUser: row %d, linked %t, error %v, want the accounts linked in row %d", row, linked, err, pat.ID)
	}
	again := people(t, s)
	if len(again) != 1 || !slices.Equal(sources(again[0]), []string{SourceLDAP, SourceOIDC}) || again[0].Unlinked() || !again[0].Linked() ||
		!slices.Equal(again[0].Sites, []string{"NYC"}) || len(again[0].TOTPKey) == 0 {
		t.Errorf("users after the relink: %+v, want one row with both accounts, no mark, the site and the second factor", again)
	}
	if joined, unlinked := syncAdmin(t, s, SourceOIDC, SourceLDAP); joined != 0 || unlinked != 0 || len(people(t, s)) != 1 {
		t.Errorf("a sync after the relink: joined %d, unlinked %d, users %+v, want one row and no change", joined, unlinked, people(t, s))
	}
}

// The mark of an unlinked account is an Administrator's decision. A sync
// that no longer lists the account keeps it, and only a security
// identifier links the account in spite of it.
func TestUnlinkedAccountKeepsItsMark(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	pat := linkedAdmin(t, s)
	made, err := s.UnlinkUser(ctx, pat.ID, t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{SourceOIDC, SourceLDAP} {
		if _, _, err := s.KnowSourceUsers(ctx, source, nil, t0); err != nil {
			t.Fatal(err)
		}
	}
	rows := people(t, s)
	if len(rows) != 1 || rows[0].ID != made || !rows[0].Unlinked() {
		t.Fatalf("users after neither directory lists the administrator: %+v, want only the unlinked Entra ID account", rows)
	}
	// A sign-in of the account brings a security identifier meanwhile.
	// The directory's account that has it is found by it when it is listed
	// again, mark or no mark.
	synced := adminInEntra
	synced.SID = sidAdmin
	if _, moved, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-admin", synced, t0); err != nil || moved != (Moved{}) {
		t.Fatalf("a sign-in of the unlinked account: moved %+v, error %v, want no other row changed", moved, err)
	}
	if syncAdmin(t, s, SourceLDAP); len(people(t, s)) != 1 || people(t, s)[0].Unlinked() || people(t, s)[0].Linked() {
		t.Errorf("users after the directory lists the account with that identifier: %+v, want one row with both accounts, no mark and no Unlink", people(t, s))
	}
	if _, err := s.UnlinkUser(ctx, people(t, s)[0].ID, t0); !errors.Is(err, ErrNotLinked) {
		t.Errorf("UnlinkUser for accounts with the same security identifier: error %v, want ErrNotLinked", err)
	}
}

// A relink that matches nobody removes only the mark, so that a later sync
// links the account.
func TestRelinkWithoutMatchRemovesOnlyTheMark(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	pat := linkedAdmin(t, s)
	made, err := s.UnlinkUser(ctx, pat.ID, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, nil, t0); err != nil {
		t.Fatal(err)
	}
	row, linked, err := s.RelinkUser(ctx, made)
	if err != nil || linked || row != made {
		t.Errorf("RelinkUser with no account to match: row %d, linked %t, error %v, want row %d, not linked", row, linked, err, made)
	}
	if left, err := s.User(ctx, made); err != nil || left.Unlinked() {
		t.Errorf("the account after that relink: %+v, error %v, want no mark", left, err)
	}
	if _, _, err := s.RelinkUser(ctx, made); !errors.Is(err, ErrNotLinked) {
		t.Errorf("RelinkUser for an account without the mark: error %v, want ErrNotLinked", err)
	}
	syncAdmin(t, s, SourceLDAP, SourceOIDC)
	if rows := people(t, s); len(rows) != 1 || len(rows[0].Identities) != 2 {
		t.Errorf("users after the next sync of both directories: %+v, want the two accounts linked in one row", rows)
	}
}

// Only a link that a name made can be unlinked. Two accounts with the same
// security identifier are one Active Directory account, and an unlinked
// account whose sign-in brings the identifier of the other is linked again:
// the identifier is exact, and a name is not.
func TestSecurityIdentifierOutranksUnlink(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	pat := linkedAdmin(t, s)
	made, err := s.UnlinkUser(ctx, pat.ID, t0)
	if err != nil {
		t.Fatal(err)
	}
	synced := adminInEntra
	synced.SID = sidAdmin
	seen, moved, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-admin", synced, t0)
	if err != nil || moved.Joined != made || moved.Unlinked != 0 || seen.ID != pat.ID || seen.Unlinked() || seen.Linked() {
		t.Fatalf("a sign-in of the unlinked account with the other account's security identifier: user %+v, moved %+v, error %v, want row %d with both accounts, row %d removed, no mark and no Unlink", seen, moved, err, pat.ID, made)
	}
	if _, err := s.UnlinkUser(ctx, pat.ID, t0); !errors.Is(err, ErrNotLinked) || len(people(t, s)) != 1 {
		t.Errorf("UnlinkUser for accounts with the same security identifier: error %v, users %+v, want ErrNotLinked and one row", err, people(t, s))
	}

	// A person in one directory, and a local account, have nothing to
	// unlink.
	lee, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee", Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	local, err := s.CreateLocalUser(ctx, "admin", "Administrator", RoleAdministrator, "hash", t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{lee.ID, local.ID, 999} {
		if _, err := s.UnlinkUser(ctx, id, t0); !errors.Is(err, ErrNotLinked) {
			t.Errorf("UnlinkUser for row %d, which has no two accounts: error %v, want ErrNotLinked", id, err)
		}
	}
	if lee.Linked() || local.Linked() {
		t.Errorf("Linked for a person in one directory and for a local account: %t and %t, want neither", lee.Linked(), local.Linked())
	}
}

// A name can link an Entra ID account to the wrong Active Directory
// account while Entra ID has provided no security identifier for it: a
// directory sync learns none. The first sign-in through Entra ID brings
// the identifier of the account that Entra ID synchronizes from, and an
// identifier that differs from the linked account's corrects the link.
func TestSecurityIdentifierCorrectsLinkByName(t *testing.T) {
	t.Parallel()
	// The Entra ID account of Pat's everyday work is synchronized from the
	// Active Directory account with sidPat. Only Pat's administrative
	// account is in a group of the directory, and its address is the
	// everyday account's user principal name.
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
			pat.Mail != "pat.host@example.com" || pat.Unlinked() {
			t.Errorf("the account's own row: %+v, want only the Entra ID account, with the name and the role of the sign-in, its own address, no site and no mark", pat)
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
		// The names still match, and the identifiers still differ: no sync
		// and no sign-in links the two again.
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
		// The everyday Active Directory account is listed later, with a
		// user principal name of the forest and no address, so that no name
		// links it.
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
		// A row of an earlier release has an Active Directory account
		// without a security identifier, to which the sign-in through Entra
		// ID was linked by the address. The next sync of the directory
		// provides the identifier.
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
		if err != nil || left.ID == pat.ID || !slices.Equal(sources(left), []string{SourceOIDC}) || left.Unlinked() {
			t.Errorf("the Entra ID account after that sync: %+v, error %v, want a row of its own without a mark", left, err)
		}
	})

	t.Run("not when an account's identifier changes", func(t *testing.T) {
		t.Parallel()
		s := open(t)
		ctx := t.Context()
		// An account that moves to another domain of the forest keeps its
		// permanent identifier and is given a new security identifier. Each
		// directory provides the new one at its own time, and until both
		// have, the two stored identifiers differ.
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
		// Until then no security identifier links the two, so an
		// Administrator can unlink them.
		if between := people(t, s); len(between) != 1 || !between[0].Linked() {
			t.Errorf("the person while the two stored identifiers differ: %+v, want Linked", between)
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
		// A sign-in that brings no identifier, or the identifier of the
		// linked account, states nothing against the link.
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
