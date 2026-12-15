package store

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// people counts the rows that are no local account.
func people(t *testing.T, s *Store) []User {
	t.Helper()
	all, err := s.Users(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(all, func(u User) bool { return u.Source == SourceLocal })
}

// sources names a person's directories in the order the store returns them.
func sources(u User) []string {
	var list []string
	for _, id := range u.Identities {
		list = append(list, id.Source)
	}
	return list
}

const (
	sidPat = "S-1-5-21-1004336348-1177238915-682003330-1104"
	sidLee = "S-1-5-21-1004336348-1177238915-682003330-1105"
)

func TestAPersonOfTwoDirectoriesIsOneRow(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	// The directory's read lists Pat before anyone signed in, and an
	// Administrator gives the row its site.
	joined, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-pat": {Name: "Pat Host", SignIn: "pat", Role: RoleHost, UPN: "Pat@Example.com", SID: sidPat},
	}, t0)
	if err != nil || joined != 0 {
		t.Fatalf("the read: %d, %v", joined, err)
	}
	listed := people(t, s)
	if len(listed) != 1 {
		t.Fatalf("after the read: %+v", listed)
	}
	if err := s.SetUserSites(ctx, listed[0].ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}

	// Pat signs in through Entra ID, which knows the same user principal name
	// in other letters and says nothing of an identifier: the same row, with
	// the role this sign-in gave and the sites it had.
	pat, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", Listed{Name: "Pat Host", SignIn: "pat@example.com", Role: RoleAdministrator, UPN: "pat@example.com"}, t0.Add(time.Hour))
	if err != nil || went != 0 || pat.ID != listed[0].ID {
		t.Fatalf("the sign-in: %+v, %d, %v", pat, went, err)
	}
	if !slices.Equal(sources(pat), []string{SourceLDAP, SourceOIDC}) || pat.SignIn != "pat" || !pat.Administrator() || !slices.Equal(pat.Sites, []string{"NYC"}) {
		t.Errorf("the one row: %+v", pat)
	}
	if !pat.Is(SourceLDAP, "guid-pat") || !pat.Is(SourceOIDC, "oid-pat") || pat.Is(SourceLDAP, "oid-pat") {
		t.Errorf("who the row is: %+v", pat.Identities)
	}
	// Each identity finds the row from then on, whatever the names become.
	again, _, err := s.SeeSourceUser(ctx, SourceLDAP, "guid-pat", Listed{Name: "Pat Host-Smith", SignIn: "pat.smith", Role: RoleHost, UPN: "pat.smith@example.com", SID: sidPat}, t0.Add(2*time.Hour))
	if err != nil || again.ID != pat.ID || again.Name != "Pat Host-Smith" || again.Administrator() {
		t.Errorf("a sign-in after a rename: %+v, %v", again, err)
	}
	if len(people(t, s)) != 1 {
		t.Errorf("more than one row: %+v", people(t, s))
	}
}

func TestTheIdentifierJoinsTwoRowsOfOnePerson(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	// A local Administrator, without whom nobody could be disabled.
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash", t0); err != nil {
		t.Fatal(err)
	}
	// The directory names Lee by a principal name that is not the address
	// Entra ID knows, so a read of each makes a row of its own.
	if _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-lee": {Name: "Lee Host", SignIn: "lee", Role: RoleHost, UPN: "lee@corp.example.com", SID: sidLee},
	}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KnowSourceUsers(ctx, SourceOIDC, map[string]Listed{
		"oid-lee": {Name: "Lee Host", SignIn: "lee@example.com", Role: RoleHost, UPN: "lee@example.com"},
	}, t0); err != nil {
		t.Fatal(err)
	}
	two := people(t, s)
	if len(two) != 2 {
		t.Fatalf("two rows were expected: %+v", two)
	}
	fromDirectory, fromEntra := two[0], two[1]
	if fromDirectory.Source != SourceLDAP {
		fromDirectory, fromEntra = fromEntra, fromDirectory
	}
	// Each has a site, and the directory's row was disabled by an
	// Administrator and has a session and a second factor.
	if err := errors.Join(s.SetUserSites(ctx, fromDirectory.ID, []string{"NYC"}), s.SetUserSites(ctx, fromEntra.ID, []string{"SFO"}),
		s.SetUserTOTP(ctx, fromDirectory.ID, []byte("a key"), 7)); err != nil {
		t.Fatal(err)
	}
	session, err := s.CreateSession(ctx, fromDirectory, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, fromEntra.ID, true); err != nil {
		t.Fatal(err)
	}

	// Lee's sign-in through Entra ID brings the identifier of the account in
	// the directory: the two rows are one person. The row that signed in
	// stays, with both identities, both sites, the factor, and the flag.
	lee, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee", Listed{Name: "Lee Host", SignIn: "lee@example.com", Role: RoleHost, UPN: "lee@example.com", SID: sidLee}, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if lee.ID != fromDirectory.ID || went != fromEntra.ID {
		t.Errorf("the row that stayed is %d and the one that went %d, of %d and %d", lee.ID, went, fromDirectory.ID, fromEntra.ID)
	}
	if !slices.Equal(sources(lee), []string{SourceLDAP, SourceOIDC}) || !slices.Equal(lee.Sites, []string{"NYC", "SFO"}) ||
		!lee.Disabled || string(lee.TOTPKey) != "a key" || lee.TOTPStep != 7 || lee.SeenAt.IsZero() {
		t.Errorf("the joined row: %+v", lee)
	}
	if len(people(t, s)) != 1 {
		t.Errorf("rows after the join: %+v", people(t, s))
	}
	// The flag came with the join, so the session it had is nobody's.
	if _, err := s.Session(ctx, session, t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Errorf("the session of a row that is disabled now: %v", err)
	}
}

func TestAReadJoinsTheRowsFromBeforeThereWereIdentities(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	// As a release before this one left them: a row for each source, of which
	// only Entra ID's knows a principal name, since it signed in with it.
	entra, _, err := s.SeeSourceUser(ctx, SourceOIDC, "sub-pat", Listed{Name: "Pat Host", SignIn: "pat@example.com", Role: RoleHost, UPN: "pat@example.com"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{"guid-pat": {Name: "Pat Host", SignIn: "pat", Role: RoleHost}}, t0); err != nil {
		t.Fatal(err)
	}
	if len(people(t, s)) != 2 {
		t.Fatalf("two rows were expected: %+v", people(t, s))
	}
	// The next read learns the principal name, and the rows are one.
	joined, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-pat": {Name: "Pat Host", SignIn: "pat", Role: RoleHost, UPN: "pat@example.com", SID: sidPat},
	}, t0.Add(time.Hour))
	if err != nil || joined != 1 {
		t.Fatalf("the read: %d, %v", joined, err)
	}
	left := people(t, s)
	if len(left) != 1 || left[0].ID != entra.ID || !slices.Equal(sources(left[0]), []string{SourceLDAP, SourceOIDC}) {
		t.Errorf("after the read: %+v", left)
	}
}

func TestWhoIsNeverJoined(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	// A local account whose sign-in name is somebody's principal name.
	if _, err := s.CreateLocalUser(ctx, "pat@example.com", "Pat Local", RoleAdministrator, "hash", t0); err != nil {
		t.Fatal(err)
	}
	// Two people of one directory under one principal name, which a directory
	// does not allow and a stand-in for one can say.
	if _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-1": {Name: "Sam One", SignIn: "sam1", Role: RoleHost, UPN: "sam@example.com"},
		"guid-2": {Name: "Sam Two", SignIn: "sam2", Role: RoleHost, UPN: "sam@example.com"},
		"guid-3": {Name: "Lee Host", SignIn: "lee", Role: RoleHost, UPN: "lee@example.com", SID: sidLee},
	}, t0); err != nil {
		t.Fatal(err)
	}
	for subject, said := range map[string]Listed{
		// The local account's name: a row of its own.
		"oid-pat": {Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com"},
		// A name two rows have names nobody.
		"oid-sam": {Name: "Sam", Role: RoleHost, UPN: "sam@example.com"},
		// The same name with another account's identifier is another account.
		"oid-lee": {Name: "Lee", Role: RoleHost, UPN: "lee@example.com", SID: sidPat},
		// No principal name and no identifier: nothing to go by.
		"oid-who": {Name: "Lee Host", Role: RoleHost},
	} {
		user, went, err := s.SeeSourceUser(ctx, SourceOIDC, subject, said, t0)
		if err != nil || went != 0 || !slices.Equal(sources(user), []string{SourceOIDC}) {
			t.Errorf("%s: %+v, %d, %v", subject, user, went, err)
		}
	}
	if all := people(t, s); len(all) != 7 {
		t.Errorf("three of the directory and four of Entra ID were expected: %+v", all)
	}
	local, err := s.UserBySubject(ctx, SourceLocal, "pat@example.com")
	if err != nil || len(local.Identities) != 0 || local.Name != "Pat Local" {
		t.Errorf("the local account: %+v, %v", local, err)
	}
	// Lee's own account of Entra ID is the directory's row by its identifier.
	// A second account of Entra ID under that name is then a second person:
	// two identities of one source are never one row.
	lee, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee-1", Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com", SID: sidLee}, t0)
	if err != nil || !slices.Equal(sources(lee), []string{SourceLDAP, SourceOIDC}) {
		t.Fatalf("the account with the directory's identifier: %+v, %v", lee, err)
	}
	second, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee-2", Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com"}, t0)
	if err != nil || went != 0 || second.ID == lee.ID || !slices.Equal(sources(second), []string{SourceOIDC}) {
		t.Errorf("a second account of one source: %+v, %d, %v", second, went, err)
	}
}

func TestAListForgetsAnIdentityAndThenThePerson(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	pat := Listed{Name: "Pat Host", SignIn: "pat", Role: RoleHost, UPN: "pat@example.com"}
	for _, source := range []string{SourceLDAP, SourceOIDC} {
		if _, err := s.KnowSourceUsers(ctx, source, map[string]Listed{"pat-of-" + source: pat}, t0); err != nil {
			t.Fatal(err)
		}
	}
	one := people(t, s)
	if len(one) != 1 || len(one[0].Identities) != 2 {
		t.Fatalf("one row of two identities was expected: %+v", one)
	}
	// The directory lists Pat no longer: the row stays as Entra ID's.
	if _, err := s.KnowSourceUsers(ctx, SourceLDAP, nil, t0); err != nil {
		t.Fatal(err)
	}
	if left := people(t, s); len(left) != 1 || left[0].ID != one[0].ID || !slices.Equal(sources(left[0]), []string{SourceOIDC}) {
		t.Fatalf("after the directory forgot: %+v", left)
	}
	// The directory lists Pat again under another principal name, which ties
	// the entry to nobody: it is the row that was made with it all the same.
	renamed := pat
	renamed.UPN = "pat@corp.example.com"
	if _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{"pat-of-" + SourceLDAP: renamed}, t0); err != nil {
		t.Fatal(err)
	}
	if back := people(t, s); len(back) != 1 || back[0].ID != one[0].ID || len(back[0].Identities) != 2 {
		t.Fatalf("after the directory listed the entry again: %+v", back)
	}
	// Neither lists Pat: nobody is left to keep a row for.
	for _, source := range []string{SourceLDAP, SourceOIDC} {
		if _, err := s.KnowSourceUsers(ctx, source, nil, t0); err != nil {
			t.Fatal(err)
		}
	}
	if left := people(t, s); len(left) != 0 {
		t.Errorf("after both forgot: %+v", left)
	}
}

func TestASessionKeepsTheSourceItCameThrough(t *testing.T) {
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
	for via, password := range map[string]bool{SourceLDAP: true, SourceOIDC: false, "": true} {
		pat.Via = via
		session, err := s.CreateSession(ctx, pat, t0)
		if err != nil {
			t.Fatal(err)
		}
		// A session from before the source was kept is its user's own.
		got, err := s.Session(ctx, session, t0)
		if err != nil || got.SignsInWithAPassword() != password || via != "" && got.Via != via {
			t.Errorf("a session through %q: via %q, a password %t, %v", via, got.Via, got.SignsInWithAPassword(), err)
		}
	}
}
