package store

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// creationPair sets the source and subject of a row, as a database of an
// earlier release holds them on a row whose first account a sync removed.
func creationPair(t *testing.T, s *Store, row int64, source, subject string) {
	t.Helper()
	if _, err := s.write.ExecContext(t.Context(), "UPDATE user SET source = ?, subject = ? WHERE id = ?", source, subject, row); err != nil {
		t.Fatal(err)
	}
}

// A row is created with the source and subject of its first account. An
// account that a sync removed and that returns is matched by what its
// directory says now. It does not return to a row only because the row was
// created with it: the other account in that row may be another person's.
func TestReturningAccountIsMatchedAgain(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	// Entra ID lists Lee, and Active Directory an administrative account
	// that has Lee's address. The address links the two.
	lee := Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com"}
	admin := Listed{Name: "Lee Host (Admin)", Role: RoleAdministrator, UPN: "lee_admin@corp.example.com", SID: sidAdmin, Mail: "lee@example.com"}
	syncList(t, s, SourceOIDC, map[string]Listed{"oid-lee": lee})
	syncList(t, s, SourceLDAP, map[string]Listed{"guid-admin": admin})
	linked := people(t, s)
	if len(linked) != 1 || linked[0].Source != SourceOIDC || len(linked[0].Identities) != 2 {
		t.Fatalf("users after both directories listed the accounts: %+v, want one row, created with the Entra ID account, with both", linked)
	}
	// Entra ID no longer lists Lee. The row remains for the administrative
	// account, and is that account's row now.
	syncList(t, s, SourceOIDC, nil)
	if left := people(t, s); len(left) != 1 || left[0].ID != linked[0].ID || left[0].Source != SourceLDAP || left[0].Subject != "guid-admin" {
		t.Fatalf("users after Entra ID stopped listing Lee: %+v, want the same row with the source and subject of the Active Directory account", left)
	}
	// Lee signs in through Entra ID with the security identifier of an
	// everyday account, which is not the administrative account's.
	lee.SID = sidLee
	seen, moved, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee", lee, t0)
	if err != nil || seen.ID == linked[0].ID || moved != (Moved{}) || len(seen.Identities) != 1 {
		t.Errorf("Lee's sign-in after the account returned: row %d with %d accounts, moved %+v, error %v, want a row of its own and no other row changed",
			seen.ID, len(seen.Identities), moved, err)
	}
	if got := rows(t, s); got != "guid-admin oid-lee" {
		t.Errorf("rows: %s, want guid-admin oid-lee", got)
	}
}

// A database of an earlier release can have a row that still has the
// source and subject of an account that a sync removed from it. The account
// gets a row of its own all the same, and the first row takes the source
// and subject of the account that it has.
func TestRowGivesUpAccountItNoLongerHas(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	admin, _, err := s.SeeSourceUser(ctx, SourceLDAP, "guid-admin", adminInDirectory, t0)
	if err != nil {
		t.Fatal(err)
	}
	creationPair(t, s, admin.ID, SourceOIDC, "oid-lee")
	lee, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee", Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com", SID: sidLee}, t0)
	if err != nil || lee.ID == admin.ID || lee.Source != SourceOIDC || lee.Subject != "oid-lee" {
		t.Errorf("the sign-in of an account that another row was created with: row %d of %s %s, error %v, want a new row of its own", lee.ID, lee.Source, lee.Subject, err)
	}
	if admin, err = s.User(ctx, admin.ID); err != nil || admin.Source != SourceLDAP || admin.Subject != "guid-admin" || len(admin.Identities) != 1 {
		t.Errorf("the first row afterwards: %+v, error %v, want the source and subject of its Active Directory account, and only that account", admin, err)
	}

	// A row without any account comes from a database that stored no
	// identities. It was created for exactly this account, which takes it.
	result, err := s.write.ExecContext(ctx, `INSERT INTO user (source, subject, name, role, created_at)
		VALUES ('oidc', 'oid-kim', 'Kim Host', 'host', ?)`, formatTime(t0))
	if err != nil {
		t.Fatal(err)
	}
	old, _ := result.LastInsertId()
	kim, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-kim", Listed{Name: "Kim Host", Role: RoleHost, UPN: "kim@example.com"}, t0)
	if err != nil || kim.ID != old || !kim.Is(SourceOIDC, "oid-kim") {
		t.Errorf("the sign-in of an account whose row has no identity: row %d, accounts %+v, error %v, want row %d with the account", kim.ID, kim.Identities, err, old)
	}
}

// Unlink gives each of the two accounts a row with that account's source
// and subject. A third row of an earlier release that still has either of
// them gives it up.
func TestUnlinkWhenAnotherRowHasAnAccountsSourceAndSubject(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		order         []string
		other, taken  string
		source, taker string
	}{
		"the source and subject of the account that stays":  {[]string{SourceOIDC, SourceLDAP}, "guid-other", "guid-admin", SourceLDAP, "an Active Directory account"},
		"the source and subject of the account that leaves": {[]string{SourceLDAP, SourceOIDC}, "oid-other", "oid-admin", SourceOIDC, "an Entra ID account"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := open(t)
			ctx := t.Context()
			syncAdmin(t, s, test.order...)
			pat := people(t, s)[0]
			if pat.Source != test.order[0] || len(pat.Identities) != 2 {
				t.Fatalf("the linked person: %+v, want one row with both accounts, created with the %s account", pat, test.order[0])
			}
			other, _, err := s.SeeSourceUser(ctx, test.source, test.other, Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com"}, t0)
			if err != nil {
				t.Fatal(err)
			}
			creationPair(t, s, other.ID, test.source, test.taken)

			made, err := s.UnlinkUser(ctx, pat.ID, t0)
			if err != nil {
				t.Fatalf("UnlinkUser while the row of %s has %s: error %v, want none", test.taker, test.taken, err)
			}
			stays, _ := s.User(ctx, pat.ID)
			left, _ := s.User(ctx, made)
			other, _ = s.User(ctx, other.ID)
			if stays.Subject != "guid-admin" || left.Subject != "oid-admin" || other.Source != test.source || other.Subject != test.other {
				t.Errorf("the three rows after the unlink are those of %q, %q and %q, want guid-admin, oid-admin and %s",
					stays.Subject, left.Subject, other.Subject, test.other)
			}
		})
	}
}

// After a rollback, an older release creates a row for an account that the
// newer release had linked into a person's row. That row remains without
// any account, and with the account's source and subject, which an unlink
// needs for the account's own row. Nobody can sign in to such a row, and the
// unlink removes it: the unlink that an Administrator asks for, and the one
// that two differing security identifiers cause at a sign-in.
func TestUnlinkWhenARowWithoutAccountsHasAnAccountsSourceAndSubject(t *testing.T) {
	t.Parallel()
	everyday := Listed{Name: "Pat Host", SignIn: "pat@example.com", Role: RoleHost, UPN: "pat@example.com", Mail: "pat.host@example.com"}
	admin := Listed{Name: "Pat Admin", SignIn: "pat_admin", Role: RoleAdministrator,
		UPN: "pat_admin@corp.example.com", Mail: "pat@example.com", SID: sidAdmin}
	lists := map[string]map[string]Listed{SourceOIDC: {"oid-pat": everyday}, SourceLDAP: {"guid-admin": admin}}
	for name, test := range map[string]struct {
		order          []string
		source, taken  string
		atSignIn       bool
		created, taker string
	}{
		"the account that stays, unlinked by an Administrator":  {[]string{SourceOIDC, SourceLDAP}, SourceLDAP, "guid-admin", false, SourceOIDC, "stays"},
		"the account that leaves, unlinked by an Administrator": {[]string{SourceLDAP, SourceOIDC}, SourceOIDC, "oid-pat", false, SourceLDAP, "leaves"},
		"the account that stays, unlinked by a sign-in":         {[]string{SourceOIDC, SourceLDAP}, SourceLDAP, "guid-admin", true, SourceOIDC, "stays"},
		"the account that leaves, unlinked by a sign-in":        {[]string{SourceLDAP, SourceOIDC}, SourceOIDC, "oid-pat", true, SourceLDAP, "leaves"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := open(t)
			ctx := t.Context()
			for _, source := range test.order {
				syncList(t, s, source, lists[source])
			}
			linked := people(t, s)
			if len(linked) != 1 || len(linked[0].Identities) != 2 || linked[0].Source != test.created {
				t.Fatalf("users after the two syncs: %+v, want one row with both accounts, created with the %s account", linked, test.created)
			}
			row := linked[0].ID
			result, err := s.write.ExecContext(ctx, `INSERT INTO user (source, subject, name, role, created_at)
				VALUES (?, ?, 'Pat', 'host', ?)`, test.source, test.taken, formatTime(t0))
			if err != nil {
				t.Fatal(err)
			}
			stale, _ := result.LastInsertId()
			if err := s.SetUserSites(ctx, stale, []string{"NYC"}); err != nil {
				t.Fatal(err)
			}

			var made int64
			if test.atSignIn {
				signedIn := everyday
				signedIn.SID = sidPat
				pat, moved, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", signedIn, t0)
				if err != nil || moved != (Moved{Unlinked: row}) {
					t.Fatalf("the sign-in with another security identifier, while a row without accounts has the source and subject of the account that %s: moved %+v, error %v, want the account unlinked from row %d",
						test.taker, moved, err, row)
				}
				made = pat.ID
			} else if made, err = s.UnlinkUser(ctx, row, t0); err != nil {
				t.Fatalf("UnlinkUser while a row without accounts has the source and subject of the account that %s: error %v, want none", test.taker, err)
			}
			// The new row may have the number of the row that was removed, so
			// the rows are counted, and the new row must not have its site.
			if all := people(t, s); len(all) != 2 {
				t.Errorf("users after the unlink: %+v, want the two rows of the two accounts and no row without accounts", all)
			}
			stays, _ := s.User(ctx, row)
			left, _ := s.User(ctx, made)
			if got := rows(t, s); got != "guid-admin oid-pat" || stays.Source != SourceLDAP || stays.Subject != "guid-admin" ||
				left.Source != SourceOIDC || left.Subject != "oid-pat" || len(left.Sites) != 0 {
				t.Errorf("after the unlink: rows %s, the row that stays is that of %s %s, the new row that of %s %s with sites %v, want guid-admin oid-pat, ldap guid-admin, and oidc oid-pat with no site",
					got, stays.Source, stays.Subject, left.Source, left.Subject, left.Sites)
			}
		})
	}
}

// An account that an Administrator unlinked still has its names. A name
// that it shares with a second account of its directory identifies neither
// of them, and does not link the second account in its place.
func TestNameOfUnlinkedAccountLinksNobodyElse(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	pat := linkedAdmin(t, s)
	if _, err := s.UnlinkUser(ctx, pat.ID, t0); err != nil {
		t.Fatal(err)
	}
	// Entra ID also lists a shared mailbox's account with the same address.
	entra := map[string]Listed{
		"oid-admin": adminInEntra,
		"oid-desk":  {Name: "Front Desk", Role: RoleHost, UPN: "desk@example.com", Mail: "pat_admin@example.com"},
	}
	for range 2 {
		syncList(t, s, SourceOIDC, entra)
		if joined, _ := syncAdmin(t, s, SourceLDAP); joined != 0 {
			t.Errorf("a sync of Active Directory after the unlink joined %d rows, want none", joined)
		}
		if got := rows(t, s); got != "guid-admin oid-admin oid-desk" {
			t.Errorf("rows: %s, want guid-admin oid-admin oid-desk", got)
		}
	}
}

// A session through a directory acts for a row only while the row has an
// account in that directory. A sign-in through Entra ID that was on its
// way while an Administrator unlinked the account gets no session for the
// row of the Active Directory account.
func TestSessionNeedsAnAccountInItsDirectory(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	pat := linkedAdmin(t, s)
	if _, err := s.UnlinkUser(ctx, pat.ID, t0); err != nil {
		t.Fatal(err)
	}
	// The sign-in read the row before the unlink, and creates its session
	// after it.
	late := sessionOf(t, s, pat, SourceOIDC)
	if user, err := s.Session(ctx, late, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("a session through Entra ID for the row that its account left: user %d, error %v, want ErrNotFound", user.ID, err)
	}
	if user, err := s.Session(ctx, sessionOf(t, s, pat, SourceLDAP), t0); err != nil || user.ID != pat.ID {
		t.Errorf("a session through Active Directory for the same row: user %d, error %v, want row %d", user.ID, err, pat.ID)
	}
}

// A directory's list states every account's address. An address that the
// directory removed from an account no longer links that account, and is
// no longer the person's, unless their other account has one.
func TestAddressThatADirectoryRemovedNoLongerLinks(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	syncAdmin(t, s, SourceLDAP)
	without := adminInDirectory
	without.Mail = ""
	syncList(t, s, SourceLDAP, map[string]Listed{"guid-admin": without})
	if admin := people(t, s)[0]; admin.Mail != "" {
		t.Errorf("the address of the person after the directory removed it: %q, want none", admin.Mail)
	}
	if joined, _ := syncAdmin(t, s, SourceOIDC); joined != 0 || len(people(t, s)) != 2 {
		t.Errorf("a sync of Entra ID after the directory removed the address: joined %d, users %+v, want two rows", joined, people(t, s))
	}

	// A sign-in states nothing about an address that it does not provide.
	// The directory lists the address again, a sign-in without it follows,
	// and the address still links.
	syncAdmin(t, s, SourceLDAP)
	if rows := people(t, s); len(rows) != 1 {
		t.Fatalf("users after the directory listed the address again: %+v, want one row", rows)
	}
	if _, _, err := s.SeeSourceUser(ctx, SourceLDAP, "guid-admin", without, t0); err != nil {
		t.Fatal(err)
	}
	// The person's two accounts stay linked when one address is removed,
	// and the person keeps the address of the other account.
	syncList(t, s, SourceLDAP, map[string]Listed{"guid-admin": without})
	if rows := people(t, s); len(rows) != 1 || !strings.EqualFold(rows[0].Mail, "pat_admin@example.com") {
		t.Errorf("users after the directory removed the address of a linked account: %+v, want one row with the address of the Entra ID account", rows)
	}
}

// An account of an earlier release has no stored address until the first
// sync after the update. An unlink before that sync leaves the address with
// the row, unless the address is known to be the leaving account's.
func TestUnlinkBeforeAccountsHaveStoredAddresses(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ blank, want string }{
		"neither account has a stored address":         {"", "Pat_Admin@example.com"},
		"the address is known to be the leaving one's": {" WHERE source = 'ldap'", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := open(t)
			ctx := t.Context()
			pat := linkedAdmin(t, s)
			if _, err := s.write.ExecContext(ctx, "UPDATE user_identity SET mail = ''"+test.blank); err != nil {
				t.Fatal(err)
			}
			if _, err := s.UnlinkUser(ctx, pat.ID, t0); err != nil {
				t.Fatal(err)
			}
			if stays, err := s.User(ctx, pat.ID); err != nil || stays.Mail != test.want || !slices.Equal(sources(stays), []string{SourceLDAP}) {
				t.Errorf("the row after the unlink: address %q, accounts %v, error %v, want the address %q and the Active Directory account", stays.Mail, sources(stays), err, test.want)
			}
		})
	}
}
