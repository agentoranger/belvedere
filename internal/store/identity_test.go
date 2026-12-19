package store

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// people returns the users that are not local accounts.
func people(t *testing.T, s *Store) []User {
	t.Helper()
	all, err := s.Users(t.Context(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(all, func(u User) bool { return u.Source == SourceLocal })
}

// sources lists the sources of a person's identities, in the order the
// store returns them.
func sources(u User) []string {
	var list []string
	for _, id := range u.Identities {
		list = append(list, id.Source)
	}
	return list
}

func syncList(t *testing.T, s *Store, source string, list map[string]Listed) {
	t.Helper()
	if _, _, err := s.KnowSourceUsers(t.Context(), source, list, t0); err != nil {
		t.Fatal(err)
	}
}

// rows returns each row's identities as one text, sorted.
func rows(t *testing.T, s *Store) string {
	t.Helper()
	var list []string
	for _, u := range people(t, s) {
		var subjects []string
		for _, id := range u.Identities {
			subjects = append(subjects, id.Subject)
		}
		list = append(list, strings.Join(subjects, "+"))
	}
	slices.Sort(list)
	return strings.Join(list, " ")
}

const (
	sidPat = "S-1-5-21-1004336348-1177238915-682003330-1104"
	sidLee = "S-1-5-21-1004336348-1177238915-682003330-1105"
)

func TestSameUPNInTwoSourcesIsOneUser(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	// The directory sync lists Pat before anyone has signed in, and an
	// Administrator assigns the row a site.
	joined, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-pat": {Name: "Pat Host", SignIn: "pat", Role: RoleHost, UPN: "Pat@Example.com", SID: sidPat},
	}, t0)
	if err != nil || joined != 0 {
		t.Fatalf("directory sync: joined %d rows, error %v, want 0 and no error", joined, err)
	}
	listed := people(t, s)
	if len(listed) != 1 {
		t.Fatalf("users after the directory sync: %+v, want 1", listed)
	}
	if err := s.SetUserSites(ctx, listed[0].ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}

	// Pat signs in through Entra ID, which has the same user principal name
	// in a different case and provides no security identifier. The sign-in
	// uses the same row, with the role from this sign-in and the sites the
	// row already had.
	pat, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", Listed{Name: "Pat Host", SignIn: "pat@example.com", Role: RoleAdministrator, UPN: "pat@example.com"}, t0.Add(time.Hour))
	if err != nil || went.Joined != 0 || pat.ID != listed[0].ID {
		t.Fatalf("sign-in through Entra ID: user %+v, removed row %d, error %v, want the row of the directory sync and no row removed", pat, went.Joined, err)
	}
	if !slices.Equal(sources(pat), []string{SourceLDAP, SourceOIDC}) || pat.SignIn != "pat" || !pat.Administrator() || !slices.Equal(pat.Sites, []string{"NYC"}) {
		t.Errorf("the user after the sign-in: %+v, want both identities, the sign-in name pat, the Administrator role and the site NYC", pat)
	}
	// Each identity keeps the user principal name its own source provided.
	for _, id := range pat.Identities {
		if !strings.EqualFold(id.UPN, "pat@example.com") {
			t.Errorf("the identity from the source %s has the user principal name %q, want pat@example.com in any case", id.Source, id.UPN)
		}
	}
	if !pat.Is(SourceLDAP, "guid-pat") || !pat.Is(SourceOIDC, "oid-pat") || pat.Is(SourceLDAP, "oid-pat") {
		t.Errorf("identities of the user: %+v, want guid-pat from the directory and oid-pat from Entra ID, each only under its own source", pat.Identities)
	}
	// From then on each identity finds the row, even after the names change.
	again, _, err := s.SeeSourceUser(ctx, SourceLDAP, "guid-pat", Listed{Name: "Pat Host-Smith", SignIn: "pat.smith", Role: RoleHost, UPN: "pat.smith@example.com", SID: sidPat}, t0.Add(2*time.Hour))
	if err != nil || again.ID != pat.ID || again.Name != "Pat Host-Smith" || again.Administrator() {
		t.Errorf("directory sign-in after a rename: user %+v, error %v, want the same row with the name Pat Host-Smith and without the Administrator role", again, err)
	}
	// A source that reports the current subject as the earlier one as well
	// has nothing to move. The identity stays in its row, also when the
	// sign-in provides no value that could find the row again.
	same, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", Listed{Name: "Pat Host-Smith", Role: RoleHost, Was: "oid-pat"}, t0.Add(3*time.Hour))
	if err != nil || went.Joined != 0 || same.ID != pat.ID || !slices.Equal(sources(same), []string{SourceLDAP, SourceOIDC}) {
		t.Errorf("sign-in whose earlier subject is the current one: user %+v, removed row %d, error %v, want the same row with both identities and no row removed", same, went.Joined, err)
	}
	if len(people(t, s)) != 1 {
		t.Errorf("users from directories: %+v, want 1", people(t, s))
	}
}

func TestSameSIDJoinsTwoUserRows(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	// A local Administrator is needed: without one, no user could be
	// disabled.
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash", t0); err != nil {
		t.Fatal(err)
	}
	// The directory lists Lee under a principal name that differs from the
	// one Entra ID has, so a sync of each source creates a separate row.
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-lee": {Name: "Lee Host", SignIn: "lee", Role: RoleHost, UPN: "lee@corp.example.com", SID: sidLee},
	}, t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.KnowSourceUsers(ctx, SourceOIDC, map[string]Listed{
		"oid-lee": {Name: "Lee Host", SignIn: "lee@example.com", Role: RoleHost, UPN: "lee@example.com"},
	}, t0); err != nil {
		t.Fatal(err)
	}
	two := people(t, s)
	if len(two) != 2 {
		t.Fatalf("users after the sync of each source: %+v, want 2", two)
	}
	fromDirectory, fromEntra := two[0], two[1]
	if fromDirectory.Source != SourceLDAP {
		fromDirectory, fromEntra = fromEntra, fromDirectory
	}
	// Each row has a site. The directory's row has a session and a second
	// factor, and the Entra ID row was disabled by an Administrator.
	if err := errors.Join(s.SetUserSites(ctx, fromDirectory.ID, []string{"NYC"}), s.SetUserSites(ctx, fromEntra.ID, []string{"SFO"}),
		s.SetUserTOTP(ctx, fromDirectory.ID, []byte("a key"), 7)); err != nil {
		t.Fatal(err)
	}
	session, err := s.CreateSession(ctx, through(fromDirectory), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, fromEntra.ID, true); err != nil {
		t.Fatal(err)
	}

	// Lee's sign-in through Entra ID provides the security identifier of the
	// directory account, which shows that the two rows are one person. The
	// row that signed in remains, with both identities, both sites, the
	// second factor and the disabled flag.
	lee, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee", Listed{Name: "Lee Host", SignIn: "lee@example.com", Role: RoleHost, UPN: "lee@example.com", SID: sidLee}, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if lee.ID != fromDirectory.ID || went.Joined != fromEntra.ID {
		t.Errorf("the sign-in kept row %d and removed row %d, want it to keep row %d and remove row %d", lee.ID, went.Joined, fromDirectory.ID, fromEntra.ID)
	}
	if !slices.Equal(sources(lee), []string{SourceLDAP, SourceOIDC}) || !slices.Equal(lee.Sites, []string{"NYC", "SFO"}) ||
		!lee.Disabled || string(lee.TOTPKey) != "a key" || lee.TOTPStep != 7 || lee.SeenAt.IsZero() {
		t.Errorf("the joined user: %+v, want both identities, the sites NYC and SFO, the disabled flag, the second factor and a time in SeenAt", lee)
	}
	if len(people(t, s)) != 1 {
		t.Errorf("users from directories after the join: %+v, want 1", people(t, s))
	}
	// The disabled flag carried over in the join, so the row's existing
	// session is no longer valid.
	if _, err := s.Session(ctx, session, t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Errorf("Session for the user that the join disabled: error %v, want ErrNotFound", err)
	}
}

func TestDirectorySyncJoinsLegacyRowsByUPN(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	// A database of an earlier release holds one row per source. Only the
	// Entra ID row has a principal name, because the user signed in with it.
	entra, _, err := s.SeeSourceUser(ctx, SourceOIDC, "sub-pat", Listed{Name: "Pat Host", SignIn: "pat@example.com", Role: RoleHost, UPN: "pat@example.com"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{"guid-pat": {Name: "Pat Host", SignIn: "pat", Role: RoleHost}}, t0); err != nil {
		t.Fatal(err)
	}
	if len(people(t, s)) != 2 {
		t.Fatalf("users before the sync that supplies the principal name: %+v, want 2", people(t, s))
	}
	// The next directory sync supplies the principal name, and the two rows
	// are joined into one.
	joined, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-pat": {Name: "Pat Host", SignIn: "pat", Role: RoleHost, UPN: "pat@example.com", SID: sidPat},
	}, t0.Add(time.Hour))
	if err != nil || joined != 1 {
		t.Fatalf("directory sync: joined %d rows, error %v, want 1 and no error", joined, err)
	}
	left := people(t, s)
	if len(left) != 1 || left[0].ID != entra.ID || !slices.Equal(sources(left[0]), []string{SourceLDAP, SourceOIDC}) {
		t.Errorf("users after the directory sync: %+v, want only the Entra ID row, with both identities", left)
	}
}

// A database of an earlier release identifies an Entra ID user by the
// subject of their token, which is specific to one app registration. A
// sign-in provides the account's permanent ID and that earlier subject, and
// the identity moves to the permanent ID.
func TestSignInMigratesIdentityToCurrentSubject(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	said := func(name, upn, was string) Listed {
		return Listed{Name: name, SignIn: upn, Role: RoleHost, UPN: upn, Was: was}
	}
	old, _, err := s.SeeSourceUser(ctx, SourceOIDC, "sub-pat", said("Pat Host", "pat@example.com", ""), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserSites(ctx, old.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	// The same row, now under the current subject and no longer under the
	// old one.
	pat, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", said("Pat Host", "pat@example.com", "sub-pat"), t0.Add(time.Hour))
	if err != nil || went.Joined != 0 || pat.ID != old.ID || !slices.Equal(pat.Sites, []string{"NYC"}) {
		t.Fatalf("sign-in with the current subject and the earlier subject: user %+v, removed row %d, error %v, want the existing row with the site NYC and no row removed", pat, went.Joined, err)
	}
	if len(pat.Identities) != 1 || !pat.Is(SourceOIDC, "oid-pat") || pat.Is(SourceOIDC, "sub-pat") {
		t.Errorf("identities of the user: %+v, want only oid-pat from Entra ID", pat.Identities)
	}
	if found, err := s.UserBySubject(ctx, SourceOIDC, "oid-pat"); err != nil || found.ID != old.ID {
		t.Errorf("UserBySubject for the current subject: %+v, error %v, want the existing row", found, err)
	}
	// Every later sign-in provides the same values and has nothing left to
	// migrate.
	if again, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", said("Pat Host", "pat@example.com", "sub-pat"), t0.Add(2*time.Hour)); err != nil || went.Joined != 0 || again.ID != old.ID {
		t.Errorf("the next sign-in: user %+v, removed row %d, error %v, want the same row and no row removed", again, went.Joined, err)
	}

	// Lee also signed in under the old subject. Before Lee signs in again, a
	// sync lists the account under its permanent ID. This creates a separate
	// row, because a name alone never joins two identities of the same
	// source. An Administrator assigns that row a site. Lee's next sign-in
	// shows that the two are one account: one row remains (the row that
	// signed in), with both sites.
	lee, _, err := s.SeeSourceUser(ctx, SourceOIDC, "sub-lee", said("Lee Host", "lee@example.com", ""), t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSession(ctx, through(lee), t0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserSites(ctx, lee.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	if joined, _, err := s.KnowSourceUsers(ctx, SourceOIDC, map[string]Listed{
		"oid-pat": said("Pat Host", "pat@example.com", ""), "oid-lee": said("Lee Host", "lee@example.com", ""),
	}, t0.Add(3*time.Hour)); err != nil || joined != 0 {
		t.Fatalf("sync of Entra ID: joined %d rows, error %v, want 0 and no error", joined, err)
	}
	rows := people(t, s)
	if len(rows) != 3 {
		t.Fatalf("users after the sync and before Lee's sign-in: %+v, want 3", rows)
	}
	listed, err := s.UserBySubject(ctx, SourceOIDC, "oid-lee")
	if err != nil || listed.ID == lee.ID {
		t.Fatalf("UserBySubject for oid-lee after the sync: %+v, error %v, want a row other than the row Lee signed in with", listed, err)
	}
	if err := s.SetUserSites(ctx, listed.ID, []string{"STL"}); err != nil {
		t.Fatal(err)
	}
	one, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee", said("Lee Host", "lee@example.com", "sub-lee"), t0.Add(4*time.Hour))
	if err != nil || went.Joined != listed.ID || one.ID != lee.ID || !slices.Equal(one.Sites, []string{"NYC", "STL"}) {
		t.Errorf("Lee's sign-in after the sync: user %+v, removed row %d, error %v, want the row Lee signed in with before, with the sites NYC and STL, and the row from the sync removed", one, went.Joined, err)
	}
	if len(one.Identities) != 1 || !one.Is(SourceOIDC, "oid-lee") || len(people(t, s)) != 2 {
		t.Errorf("Lee's identities: %+v, users from directories: %+v, want only oid-lee and 2 users", one.Identities, people(t, s))
	}
	// An earlier subject that matches no row is ignored.
	kim, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-kim", said("Kim Host", "kim@example.com", "sub-kim"), t0.Add(5*time.Hour))
	if err != nil || went.Joined != 0 || len(kim.Identities) != 1 {
		t.Errorf("first sign-in with an earlier subject that matches no row: user %+v, removed row %d, error %v, want 1 identity and no row removed", kim, went.Joined, err)
	}
	// One row can hold the identity under the earlier subject and the one
	// under the current subject. The sign-in then removes the earlier
	// identity and keeps the row: there is no second row to join.
	if _, err := s.write.ExecContext(ctx, "INSERT INTO user_identity (source, subject, user_id) VALUES (?, 'sub-kim', ?)", SourceOIDC, kim.ID); err != nil {
		t.Fatal(err)
	}
	still, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-kim", said("Kim Host", "kim@example.com", "sub-kim"), t0.Add(6*time.Hour))
	if err != nil || went.Joined != 0 || still.ID != kim.ID || len(still.Identities) != 1 || !still.Is(SourceOIDC, "oid-kim") {
		t.Errorf("sign-in of a row that holds the earlier subject and the current one: user %+v, removed row %d, error %v, want the same row with only oid-kim and no row removed", still, went.Joined, err)
	}
}

func TestSignInDoesNotJoinUnrelatedAccounts(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	// A local account whose sign-in name equals someone's principal name.
	if _, err := s.CreateLocalUser(ctx, "pat@example.com", "Pat Local", RoleAdministrator, "", "hash", t0); err != nil {
		t.Fatal(err)
	}
	// Two people in one directory with the same principal name. A directory
	// does not allow this, but a substitute for one can report it.
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-1": {Name: "Sam One", SignIn: "sam1", Role: RoleHost, UPN: "sam@example.com"},
		"guid-2": {Name: "Sam Two", SignIn: "sam2", Role: RoleHost, UPN: "sam@example.com"},
		"guid-3": {Name: "Lee Host", SignIn: "lee", Role: RoleHost, UPN: "lee@example.com", SID: sidLee},
	}, t0); err != nil {
		t.Fatal(err)
	}
	for subject, said := range map[string]Listed{
		// The local account's name: a separate row.
		"oid-pat": {Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com"},
		// A name that two rows share matches neither row.
		"oid-sam": {Name: "Sam", Role: RoleHost, UPN: "sam@example.com"},
		// The same name with another account's identifier is a different
		// account.
		"oid-lee": {Name: "Lee", Role: RoleHost, UPN: "lee@example.com", SID: sidPat},
		// No principal name and no identifier: nothing to match on.
		"oid-who": {Name: "Lee Host", Role: RoleHost},
	} {
		user, went, err := s.SeeSourceUser(ctx, SourceOIDC, subject, said, t0)
		if err != nil || went.Joined != 0 || !slices.Equal(sources(user), []string{SourceOIDC}) {
			t.Errorf("sign-in with the subject %s: user %+v, removed row %d, error %v, want a row with only the Entra ID identity and no row removed", subject, user, went.Joined, err)
		}
	}
	if all := people(t, s); len(all) != 7 {
		t.Errorf("users from directories: %+v, want 7 (3 from the directory and 4 from Entra ID)", all)
	}
	local, err := s.UserBySubject(ctx, SourceLocal, "pat@example.com")
	if err != nil || len(local.Identities) != 0 || local.Name != "Pat Local" {
		t.Errorf("the local account: %+v, error %v, want no identities and the name Pat Local", local, err)
	}
	// Lee's own Entra ID account matches the directory's row by its security
	// identifier. A second Entra ID account under that name is then a second
	// person: two identities of the same source are never joined into one
	// row.
	lee, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee-1", Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com", SID: sidLee}, t0)
	if err != nil || !slices.Equal(sources(lee), []string{SourceLDAP, SourceOIDC}) {
		t.Fatalf("sign-in with the security identifier of the directory's row: user %+v, error %v, want a row with the directory identity and the Entra ID identity", lee, err)
	}
	second, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee-2", Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com"}, t0)
	if err != nil || went.Joined != 0 || second.ID == lee.ID || !slices.Equal(sources(second), []string{SourceOIDC}) {
		t.Errorf("sign-in of a second Entra ID account with the same principal name: user %+v, removed row %d, error %v, want a separate row with only the Entra ID identity and no row removed", second, went.Joined, err)
	}
}

const sidAdmin = "S-1-5-21-1004336348-1177238915-682003330-1190"

// An administrative account often exists separately in each directory. The
// Entra ID account is not synchronized from Active Directory, so it has no
// security identifier, and the Active Directory account's user principal
// name is in the forest's own domain. What the two have in common is the
// address: the email address of the Active Directory account is the user
// principal name of the Entra ID account. They become one row whichever
// directory is read first, at a sync or at a sign-in, and also where each
// already has a row of its own.
func TestEmailAddressLinksAccountsWithoutCommonPrincipalName(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	lists := map[string]map[string]Listed{
		SourceLDAP: {"guid-admin": {Name: "Pat Host (Admin)", SignIn: "pat_admin", Role: RoleAdministrator,
			UPN: "pat_admin@corp.example.com", SID: sidAdmin, Mail: "Pat_Admin@example.com"}},
		SourceOIDC: {"oid-admin": {Name: "Pat Host (Admin)", SignIn: "pat_admin@example.com", Role: RoleAdministrator, UPN: "pat_admin@example.com"}},
	}
	one := func(t *testing.T, s *Store, when string) {
		t.Helper()
		if all := people(t, s); len(all) != 1 || !slices.Equal(sources(all[0]), []string{SourceLDAP, SourceOIDC}) {
			t.Errorf("users %s: %+v, want one row with both identities", when, all)
		}
	}
	for name, order := range map[string][]string{"Entra ID first": {SourceOIDC, SourceLDAP}, "Active Directory first": {SourceLDAP, SourceOIDC}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := open(t)
			for _, source := range order {
				if _, _, err := s.KnowSourceUsers(ctx, source, lists[source], t0); err != nil {
					t.Fatal(err)
				}
			}
			one(t, s, "after a sync of both directories")
		})
	}
	t.Run("at a sign-in", func(t *testing.T) {
		t.Parallel()
		s := open(t)
		if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, lists[SourceLDAP], t0); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-admin", lists[SourceOIDC]["oid-admin"], t0); err != nil {
			t.Fatal(err)
		}
		one(t, s, "after the Entra ID sign-in of an account that only Active Directory had listed")
	})
	t.Run("two rows of an earlier release", func(t *testing.T) {
		t.Parallel()
		s := open(t)
		// The identities have no stored address, as in a database of an
		// earlier release, and both accounts have signed in.
		before := lists[SourceLDAP]["guid-admin"]
		before.Mail = ""
		for source, said := range map[string]Listed{SourceLDAP: before, SourceOIDC: lists[SourceOIDC]["oid-admin"]} {
			subject := "guid-admin"
			if source == SourceOIDC {
				subject = "oid-admin"
			}
			if _, _, err := s.SeeSourceUser(ctx, source, subject, said, t0); err != nil {
				t.Fatal(err)
			}
		}
		if all := people(t, s); len(all) != 2 {
			t.Fatalf("users before the sync: %+v, want two rows", all)
		}
		joined := 0
		for _, source := range []string{SourceOIDC, SourceLDAP} {
			n, _, err := s.KnowSourceUsers(ctx, source, lists[source], t0)
			if err != nil {
				t.Fatal(err)
			}
			joined += n
		}
		if joined != 1 {
			t.Errorf("rows joined by the first sync of both directories: %d, want 1", joined)
		}
		one(t, s, "after that sync")
	})
	// The same address in both directories links too, where neither user
	// principal name is the other's.
	t.Run("address equals address", func(t *testing.T) {
		t.Parallel()
		s := open(t)
		if _, _, err := s.KnowSourceUsers(ctx, SourceOIDC, map[string]Listed{
			"oid-lee": {Name: "Lee Host", Role: RoleHost, UPN: "lee@tenant.example.com", Mail: "Lee.Host@example.com"},
		}, t0); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
			"guid-lee": {Name: "Lee Host", Role: RoleHost, UPN: "lee@corp.example.com", SID: sidLee, Mail: "lee.host@example.com"},
		}, t0); err != nil {
			t.Fatal(err)
		}
		one(t, s, "after a sync of two accounts with one address")
	})
}

// An address links two accounts only if it is one account's in each
// directory. An address that a directory gives to two of its accounts links
// neither, and an address that is another account's user principal name is
// that account's: an administrative account whose address is the mailbox
// of the person's everyday account is not taken for the everyday account.
// A user principal name is a better anchor than an address, and two
// different security identifiers are two accounts whatever their names.
func TestEmailAddressLinksOnlyOneAccountOnEachSide(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	everyday := Listed{Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com", SID: sidPat, Mail: "pat@example.com"}
	admin := Listed{Name: "Pat Host (Admin)", Role: RoleAdministrator, UPN: "pat_admin@corp.example.com", SID: sidAdmin, Mail: "pat@example.com"}
	entra := map[string]Listed{"oid-pat": {Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com"}}
	for name, test := range map[string]struct {
		directory map[string]Listed
		want      string
	}{
		"two accounts of the directory have the address": {
			map[string]Listed{"guid-admin": admin, "guid-other": {Name: "Lee Host (Admin)", Role: RoleAdministrator, UPN: "lee_admin@corp.example.com", SID: sidLee, Mail: "pat@example.com"}},
			"guid-admin guid-other oid-pat"},
		"the address is the everyday account's, which has it too": {
			map[string]Listed{"guid-admin": admin, "guid-pat": everyday},
			"guid-admin guid-pat+oid-pat"},
		"the address is the everyday account's user principal name": {
			map[string]Listed{"guid-admin": admin, "guid-pat": {Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com", SID: sidPat}},
			"guid-admin guid-pat+oid-pat"},
	} {
		for _, order := range [][]string{{SourceOIDC, SourceLDAP}, {SourceLDAP, SourceOIDC}} {
			t.Run(name+", "+order[0]+" first", func(t *testing.T) {
				t.Parallel()
				s := open(t)
				// Two syncs: the second finds every account stored.
				for range 2 {
					for _, source := range order {
						if source == SourceLDAP {
							syncList(t, s, source, test.directory)
						} else {
							syncList(t, s, source, entra)
						}
					}
				}
				if got := rows(t, s); got != test.want {
					t.Errorf("rows after two syncs: %s, want %s", got, test.want)
				}
			})
		}
	}

	t.Run("a sign-in counts the accounts that are stored", func(t *testing.T) {
		t.Parallel()
		s := open(t)
		// A sign-in brings one account and no list. The second account of
		// the directory that has the same address is the one a sync stored.
		other := Listed{Name: "Lee Host (Admin)", Role: RoleAdministrator, UPN: "lee_admin@corp.example.com", SID: sidLee, Mail: "pat@example.com"}
		syncList(t, s, SourceOIDC, entra)
		syncList(t, s, SourceLDAP, map[string]Listed{"guid-admin": admin, "guid-other": other})
		for subject, said := range map[string]Listed{"guid-admin": admin, "guid-other": other} {
			if _, moved, err := s.SeeSourceUser(ctx, SourceLDAP, subject, said, t0); err != nil || moved != (Moved{}) {
				t.Errorf("the sign-in of %s: moved %+v, error %v, want no other row changed", subject, moved, err)
			}
		}
		if got := rows(t, s); got != "guid-admin guid-other oid-pat" {
			t.Errorf("rows after both accounts signed in: %s, want guid-admin guid-other oid-pat", got)
		}
	})

	// The everyday account's user principal name is also its address, and
	// the administrative account of the same directory has that address too.
	// The account in the other directory has the address and another user
	// principal name. A sign-in brings no list, so nothing marks the address
	// as shared: the everyday account still matches, because its user
	// principal name is compared with the other accounts' user principal
	// names only, and the administrative account does not.
	for _, order := range [][]string{{"guid-pat", "guid-admin"}, {"guid-admin", "guid-pat"}} {
		t.Run("a sign-in of the account whose user principal name is the address, "+order[0]+" first", func(t *testing.T) {
			t.Parallel()
			s := open(t)
			syncList(t, s, SourceLDAP, map[string]Listed{"guid-admin": admin, "guid-pat": everyday})
			// The sync of the other directory finds two stored accounts
			// that have the address, and links neither.
			syncList(t, s, SourceOIDC, map[string]Listed{"oid-pat": {Name: "Pat Host", Role: RoleHost, UPN: "pat.host@tenant.example.com", Mail: "pat@example.com"}})
			if got := rows(t, s); got != "guid-admin guid-pat oid-pat" {
				t.Fatalf("rows before the sign-ins: %s, want guid-admin guid-pat oid-pat", got)
			}
			// A sync marks the entries of its list, so each sign-in is given
			// its account as the directory states it.
			signIn := map[string]Listed{"guid-admin": admin, "guid-pat": everyday}
			for _, subject := range order {
				_, moved, err := s.SeeSourceUser(ctx, SourceLDAP, subject, signIn[subject], t0)
				if linked := moved.Joined != 0; err != nil || linked != (subject == "guid-pat") {
					t.Errorf("the sign-in of %s: moved %+v, error %v, want a row joined only for guid-pat", subject, moved, err)
				}
			}
			if got := rows(t, s); got != "guid-admin guid-pat+oid-pat" {
				t.Errorf("rows after both accounts signed in: %s, want guid-admin guid-pat+oid-pat", got)
			}
		})
	}

	t.Run("the user principal name decides before the address", func(t *testing.T) {
		t.Parallel()
		s := open(t)
		syncList(t, s, SourceOIDC, map[string]Listed{
			"oid-kim":    {Name: "Kim Host", Role: RoleHost, UPN: "kim@example.com"},
			"oid-shared": {Name: "Front Desk", Role: RoleHost, UPN: "desk@tenant.example.com", Mail: "kim@example.com"},
		})
		syncList(t, s, SourceLDAP, map[string]Listed{"guid-kim": {Name: "Kim Host", Role: RoleHost, UPN: "kim@example.com", SID: sidPat, Mail: "kim@example.com"}})
		if got := rows(t, s); got != "guid-kim+oid-kim oid-shared" {
			t.Errorf("rows: %s, want guid-kim+oid-kim oid-shared", got)
		}
	})

	t.Run("two security identifiers are two accounts", func(t *testing.T) {
		t.Parallel()
		s := open(t)
		// Lee's Entra ID account was synchronized from an Active Directory
		// account that the app does not list, and a sign-in stored its
		// security identifier. The administrative account in Active
		// Directory has Lee's address and another security identifier.
		if _, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee", Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com", SID: sidLee}, t0); err != nil {
			t.Fatal(err)
		}
		directory := map[string]Listed{"guid-admin": {Name: "Lee Host (Admin)", Role: RoleAdministrator, UPN: "lee_admin@corp.example.com", SID: sidAdmin, Mail: "lee@example.com"}}
		syncList(t, s, SourceLDAP, directory)
		// A sync of Entra ID provides no security identifier, and the one
		// that the sign-in stored still counts.
		syncList(t, s, SourceOIDC, map[string]Listed{"oid-lee": {Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com"}})
		syncList(t, s, SourceLDAP, directory)
		if got := rows(t, s); got != "guid-admin oid-lee" {
			t.Errorf("rows: %s, want guid-admin oid-lee", got)
		}
	})
}

func TestDirectorySyncRemovesIdentityThenUser(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	pat := Listed{Name: "Pat Host", SignIn: "pat", Role: RoleHost, UPN: "pat@example.com"}
	for _, source := range []string{SourceLDAP, SourceOIDC} {
		if _, _, err := s.KnowSourceUsers(ctx, source, map[string]Listed{"pat-of-" + source: pat}, t0); err != nil {
			t.Fatal(err)
		}
	}
	one := people(t, s)
	if len(one) != 1 || len(one[0].Identities) != 2 {
		t.Fatalf("users after the sync of both sources: %+v, want 1 with 2 identities", one)
	}
	// The directory no longer lists Pat: the row remains, with only the
	// Entra ID identity.
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, nil, t0); err != nil {
		t.Fatal(err)
	}
	if left := people(t, s); len(left) != 1 || left[0].ID != one[0].ID || !slices.Equal(sources(left[0]), []string{SourceOIDC}) {
		t.Fatalf("users after the directory stopped listing Pat: %+v, want the same row with only the Entra ID identity", left)
	}
	// The row was created with the directory's account. It now has the
	// source and subject of the account that it still has.
	if left := people(t, s)[0]; left.Source != SourceOIDC || left.Subject != "pat-of-"+SourceOIDC {
		t.Errorf("the row after the directory stopped listing Pat is the row of %s %s, want that of its Entra ID account", left.Source, left.Subject)
	}
	// The directory lists Pat again under another principal name, which
	// matches no row. The entry is matched as an unknown account is, and
	// does not return to the row because the row was created with it.
	renamed := pat
	renamed.UPN = "pat@corp.example.com"
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{"pat-of-" + SourceLDAP: renamed}, t0); err != nil {
		t.Fatal(err)
	}
	if back := people(t, s); len(back) != 2 || len(back[0].Identities) != 1 || len(back[1].Identities) != 1 {
		t.Fatalf("users after the directory listed Pat again under a name that matches nobody: %+v, want two rows with one account each", back)
	}
	// Under the name that Entra ID has, the entry is Pat's again.
	if joined, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{"pat-of-" + SourceLDAP: pat}, t0); err != nil || joined != 1 {
		t.Fatalf("sync that lists Pat under the earlier name again: joined %d, error %v, want 1 and no error", joined, err)
	}
	if back := people(t, s); len(back) != 1 || back[0].ID != one[0].ID || len(back[0].Identities) != 2 {
		t.Fatalf("users after the directory listed Pat under the earlier name: %+v, want the first row with 2 identities", back)
	}
	// Neither source lists Pat, so the row is removed.
	for _, source := range []string{SourceLDAP, SourceOIDC} {
		if _, _, err := s.KnowSourceUsers(ctx, source, nil, t0); err != nil {
			t.Fatal(err)
		}
	}
	if left := people(t, s); len(left) != 0 {
		t.Errorf("users after both sources stopped listing Pat: %+v, want none", left)
	}
}

func TestSessionKeepsSignInSource(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	said := Listed{Name: "Pat Host", SignIn: "pat", Role: RoleHost, UPN: "pat@example.com"}
	if _, _, err := s.SeeSourceUser(ctx, SourceLDAP, "guid-pat", said, t0); err != nil {
		t.Fatal(err)
	}
	pat, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", said, t0)
	if err != nil {
		t.Fatal(err)
	}
	for via, password := range map[string]bool{SourceLDAP: true, SourceOIDC: false} {
		pat.Via = via
		session, err := s.CreateSession(ctx, pat, t0)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.Session(ctx, session, t0)
		if err != nil || got.SignsInWithAPassword() != password || got.Via != via {
			t.Errorf("session created with Via %q: Via %q, SignsInWithAPassword %t, error %v", via, got.Via, got.SignsInWithAPassword(), err)
		}
	}
}

// A session has the role that its own sign-in was given. A person in both
// directories can be a Host in one and an Administrator in the other, and
// a sign-in through one changes nothing for a session of the other. The
// session of a local account follows the account, whose role an
// Administrator changes with immediate effect.
func TestSessionKeepsRoleOfItsSignIn(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	signIn := func(source, subject, role string) (User, string) {
		t.Helper()
		user, _, err := s.SeeSourceUser(ctx, source, subject, Listed{Name: "Pat Host", Role: role, UPN: "pat@example.com"}, t0)
		if err != nil {
			t.Fatal(err)
		}
		user.Via = source
		session, err := s.CreateSession(ctx, user, t0)
		if err != nil {
			t.Fatal(err)
		}
		return user, session
	}
	role := func(session string) string {
		t.Helper()
		user, err := s.Session(ctx, session, t0)
		if err != nil {
			t.Fatal(err)
		}
		return user.Role
	}
	pat, asHost := signIn(SourceLDAP, "guid-pat", RoleHost)
	same, asAdministrator := signIn(SourceOIDC, "oid-pat", RoleAdministrator)
	if same.ID != pat.ID {
		t.Fatalf("the two sign-ins of one person: rows %d and %d, want one row", pat.ID, same.ID)
	}
	if role(asHost) != RoleHost || role(asAdministrator) != RoleAdministrator {
		t.Errorf("after a sign-in as Host and one as Administrator: the sessions have the roles %q and %q, want each its own",
			role(asHost), role(asAdministrator))
	}
	signIn(SourceLDAP, "guid-pat", RoleHost)
	if role(asAdministrator) != RoleAdministrator {
		t.Errorf("the Administrator session after a later sign-in as Host: role %q, want it unchanged", role(asAdministrator))
	}
	// The row itself shows the role of the last sign-in.
	if row, err := s.User(ctx, pat.ID); err != nil || row.Role != RoleHost {
		t.Errorf("the row after the last sign-in, as Host: %+v, error %v, want the Host role", row, err)
	}
	// A sync states the role as well, also of a person who has signed in.
	// The row shows what the directory read last lists, and each open
	// session still has the role of its own sign-in.
	for _, list := range []struct{ source, subject, role string }{
		{SourceOIDC, "oid-pat", RoleAdministrator},
		{SourceLDAP, "guid-pat", RoleHost},
	} {
		syncList(t, s, list.source, map[string]Listed{list.subject: {Name: "Pat Host", Role: list.role, UPN: "pat@example.com"}})
		if row, err := s.User(ctx, pat.ID); err != nil || row.Role != list.role || role(asHost) != RoleHost || role(asAdministrator) != RoleAdministrator {
			t.Errorf("after a sync of %s that lists the person as %s: row %+v, error %v, sessions with the roles %q and %q, want the row with the listed role and each session with its own",
				list.source, list.role, row, err, role(asHost), role(asAdministrator))
		}
	}

	// Two local Administrators, so that one of them can be demoted.
	for _, name := range []string{"admin", "other"} {
		if _, err := s.CreateLocalUser(ctx, name, name, RoleAdministrator, "", "hash", t0); err != nil {
			t.Fatal(err)
		}
	}
	local, err := s.UserBySubject(ctx, SourceLocal, "other")
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.CreateSession(ctx, through(local), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserRole(ctx, local.ID, RoleHost); err != nil {
		t.Fatal(err)
	}
	if got := role(session); got != RoleHost {
		t.Errorf("the session of a local Administrator who was made a Host: role %q, want host at once", got)
	}
}

// A person's email address comes from a directory. A sync or a sign-in
// that provides no address keeps the existing one. When two rows are joined
// as one person, the row that remains takes the other row's address if it
// has none of its own.
func TestUserMailFollowsDirectory(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	mail := func(id int64) string {
		t.Helper()
		u, err := s.User(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return u.Mail
	}
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-pat": {Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com", Mail: "pat.host@example.com"},
	}, t0); err != nil {
		t.Fatal(err)
	}
	pat := people(t, s)[0]
	if pat.Mail != "pat.host@example.com" {
		t.Fatalf("mail address after the directory sync: %q, want pat.host@example.com", pat.Mail)
	}
	// A sign-in through Entra ID provides no address.
	seen, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", Listed{Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com"}, t0)
	if err != nil || seen.ID != pat.ID || seen.Mail != "pat.host@example.com" {
		t.Fatalf("sign-in that provides no mail address: user %+v, error %v, want the same row with pat.host@example.com", seen, err)
	}
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-pat": {Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com", Mail: "pat@example.com"},
	}, t0); err != nil {
		t.Fatal(err)
	}
	if got := mail(pat.ID); got != "pat@example.com" {
		t.Errorf("mail address after the directory changed it: %q, want pat@example.com", got)
	}

	// Lee has two rows until a sign-in provides the security identifier that
	// shows they are one person: the two directories have no name for Lee in
	// common. The row that signed in has no address, and takes the other
	// row's.
	if _, _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-pat": {Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com"},
		"guid-lee": {Name: "Lee Host", Role: RoleHost, UPN: "lee@corp.example", SID: sidLee, Mail: "lee.host@example.com"},
	}, t0); err != nil {
		t.Fatal(err)
	}
	lee, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee", Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com"}, t0)
	if err != nil || lee.Mail != "" {
		t.Fatalf("Lee's sign-in through Entra ID: user %+v, error %v, want a row without a mail address", lee, err)
	}
	if _, err := s.CreateSession(ctx, through(lee), t0); err != nil {
		t.Fatal(err)
	}
	lee, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee", Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com", SID: sidLee}, t0)
	if err != nil || went.Joined == 0 || lee.Mail != "lee.host@example.com" {
		t.Errorf("Lee's sign-in with the security identifier: user %+v, removed row %d, error %v, want a row removed and the mail address lee.host@example.com", lee, went.Joined, err)
	}
}

// The directory sync looks every listed person up in the other directory,
// by security identifier and by user principal name, inside one write
// transaction. Each lookup reads its index and nothing else. A lookup that
// reads every identity makes the sync of two full directories take seconds,
// and no guest can check in while that transaction is open.
func TestSamePersonLookupsReadOnlyTheirIndex(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	check := func(when string) {
		t.Helper()
		for _, lookup := range []struct {
			column    string
			unlessSID bool
		}{{"sid", true}, {"upn", false}, {"upn", true}, {"mail", false}, {"mail", true}} {
			args := []any{"value", SourceOIDC, 1, SourceOIDC}
			if lookup.unlessSID {
				args = append(args, sidPat)
			}
			got := queryPlan(t, s.write, samePersonQuery(lookup.column, lookup.unlessSID), args...)
			want := "SEARCH i USING INDEX user_identity_" + lookup.column + " (" + lookup.column + "=?)\n"
			if !strings.HasPrefix(got, want) || strings.Contains(got, "SCAN") || strings.Contains(got, "LIST SUBQUERY") {
				t.Errorf("%s, the query plan of the lookup by %s (with another security identifier excluded: %v) does not start with %q, or it reads a whole table or a whole directory:\n%s",
					when, lookup.column, lookup.unlessSID, want, got)
			}
		}
		for _, column := range []string{"upn", "mail"} {
			got := queryPlan(t, s.write, secondAccountQuery(column), "value", SourceOIDC, "subject")
			want := "SEARCH o USING COVERING INDEX user_identity_" + column + " (" + column + "=?"
			if !strings.Contains(got, want) || strings.Contains(got, "SCAN o") {
				t.Errorf("%s, the query plan of the lookup of a second account by %s lacks %q, or it reads the whole table:\n%s", when, column, want, got)
			}
		}
	}
	check("in a new database")

	// SQLite chooses a plan by its statistics once it has them, which the
	// Database page's Optimize collects.
	for _, source := range []string{SourceLDAP, SourceOIDC} {
		listed := map[string]Listed{}
		for n := range 50 {
			number := strconv.Itoa(n)
			listed[source+"-"+number] = Listed{Name: "Person " + number, Role: RoleHost, UPN: "person" + number + "@example.com",
				Mail: "person" + number + "@example.com", SID: "S-1-5-21-1-2-3-" + number}
		}
		if _, _, err := s.KnowSourceUsers(ctx, source, listed, t0); err != nil {
			t.Fatal(err)
		}
	}
	if listed := people(t, s); len(listed) != 50 {
		t.Fatalf("users after two directories listed the same 50 people: %d, want 50", len(listed))
	}
	if _, err := s.write.ExecContext(ctx, "ANALYZE"); err != nil {
		t.Fatal(err)
	}
	check("after SQLite analyzed two directories of 50 people")
}

// A sync makes a lookup only where it can find someone. A person who is
// already in both directories has no second row to be found, and whether a
// directory gives a name to a second account matters only for a name that
// found someone. Each lookup that is left out is a statement less in the
// sync's one write transaction, for every person a directory lists.
func TestSyncMakesOnlyTheLookupsItNeeds(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	// Three people, each with an address that is not their user principal
	// name, so that every kind of lookup has a value to look for.
	listed := func(source, prefix string) map[string]Listed {
		list := map[string]Listed{}
		for n := range 3 {
			name := prefix + strconv.Itoa(n)
			list[source+"-"+name] = Listed{Name: name, Role: RoleHost, UPN: name + "@example.com", Mail: name + ".mail@example.com"}
		}
		return list
	}
	sync := func(source, prefix string) {
		t.Helper()
		if _, _, err := s.KnowSourceUsers(ctx, source, listed(source, prefix), t0); err != nil {
			t.Fatal(err)
		}
	}
	sync(SourceLDAP, "both")
	sync(SourceOIDC, "both")
	if rows := people(t, s); len(rows) != 3 {
		t.Fatalf("users after two directories listed the same three people: %d, want 3", len(rows))
	}
	lookups := faults.Count("SELECT i.user_id FROM user_identity i")
	seconds := faults.Count("SELECT EXISTS (SELECT 1 FROM user_identity o")
	writes := faults.Count("UPDATE user SET")
	sync(SourceLDAP, "both")
	sync(SourceOIDC, "both")
	if lookups() != 0 || seconds() != 0 {
		t.Errorf("a sync of each directory for people who are in both: %d lookups of a person and %d of a second account, want none", lookups(), seconds())
	}
	// What a directory says about a person is written to the row once.
	if writes() != 6 {
		t.Errorf("a sync of each directory for three people who are in both: %d statements that write a person's row, want 6: one for each person a list names", writes())
	}

	// People whom only one directory lists are looked for in the other,
	// and find nobody. Each list replaces the people of the one before.
	sync(SourceLDAP, "alone")
	if lookups() == 0 || seconds() != 0 {
		t.Errorf("a sync for people who are in one directory: %d lookups of a person and %d of a second account, want some of the first and none of the second", lookups(), seconds())
	}
	// A name that finds someone is checked for a second account.
	sync(SourceOIDC, "alone")
	if rows := people(t, s); seconds() == 0 || len(rows) != 3 || len(rows[0].Identities) != 2 {
		t.Errorf("a sync that links three people by name: %d lookups of a second account, users %+v, want some lookups and three users with two accounts each", seconds(), rows)
	}
	// A lookup of a second account that fails fails the sync. It does not
	// count as "no second account", which would link the two.
	sync(SourceLDAP, "late")
	faults.Fail("SELECT EXISTS (SELECT 1 FROM user_identity o", 0, errBroken)
	if _, _, err := s.KnowSourceUsers(ctx, SourceOIDC, listed(SourceOIDC, "late"), t0); !errors.Is(err, errBroken) {
		t.Errorf("a sync in which the lookup of a second account fails: error %v, want the error of the failed statement", err)
	}
}
