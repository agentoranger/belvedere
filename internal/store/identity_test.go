package store

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// people returns the users that are not local accounts.
func people(t *testing.T, s *Store) []User {
	t.Helper()
	all, err := s.Users(t.Context())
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

const (
	sidPat = "S-1-5-21-1004336348-1177238915-682003330-1104"
	sidLee = "S-1-5-21-1004336348-1177238915-682003330-1105"
)

func TestAPersonOfTwoDirectoriesIsOneRow(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	// The directory sync lists Pat before anyone has signed in, and an
	// Administrator assigns the row a site.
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

	// Pat signs in through Entra ID, which has the same user principal name
	// in a different case and provides no security identifier. The sign-in
	// uses the same row, with the role from this sign-in and the sites the
	// row already had.
	pat, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", Listed{Name: "Pat Host", SignIn: "pat@example.com", Role: RoleAdministrator, UPN: "pat@example.com"}, t0.Add(time.Hour))
	if err != nil || went != 0 || pat.ID != listed[0].ID {
		t.Fatalf("the sign-in: %+v, %d, %v", pat, went, err)
	}
	if !slices.Equal(sources(pat), []string{SourceLDAP, SourceOIDC}) || pat.SignIn != "pat" || !pat.Administrator() || !slices.Equal(pat.Sites, []string{"NYC"}) {
		t.Errorf("the one row: %+v", pat)
	}
	// Each identity keeps the user principal name its own source provided.
	for _, id := range pat.Identities {
		if !strings.EqualFold(id.UPN, "pat@example.com") {
			t.Errorf("the identity at %s has the user principal name %q", id.Source, id.UPN)
		}
	}
	if !pat.Is(SourceLDAP, "guid-pat") || !pat.Is(SourceOIDC, "oid-pat") || pat.Is(SourceLDAP, "oid-pat") {
		t.Errorf("who the row is: %+v", pat.Identities)
	}
	// From then on each identity finds the row, even after the names change.
	again, _, err := s.SeeSourceUser(ctx, SourceLDAP, "guid-pat", Listed{Name: "Pat Host-Smith", SignIn: "pat.smith", Role: RoleHost, UPN: "pat.smith@example.com", SID: sidPat}, t0.Add(2*time.Hour))
	if err != nil || again.ID != pat.ID || again.Name != "Pat Host-Smith" || again.Administrator() {
		t.Errorf("a sign-in after a rename: %+v, %v", again, err)
	}
	if len(people(t, s)) != 1 {
		t.Errorf("more than one row: %+v", people(t, s))
	}
}

func TestTheIdentifierJoinsTwoRowsOfOnePerson(t *testing.T) {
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
	// Each row has a site. The directory's row has a session and a second
	// factor, and the Entra ID row was disabled by an Administrator.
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

	// Lee's sign-in through Entra ID provides the security identifier of the
	// directory account, which shows that the two rows are one person. The
	// row that signed in remains, with both identities, both sites, the
	// second factor and the disabled flag.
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
	// The disabled flag carried over in the join, so the row's existing
	// session is no longer valid.
	if _, err := s.Session(ctx, session, t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Errorf("the session of a row that is disabled now: %v", err)
	}
}

func TestAReadJoinsTheRowsFromBeforeThereWereIdentities(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	// The state an earlier release left: one row per source. Only the Entra
	// ID row has a principal name, because the user signed in with it.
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
	// The next directory sync supplies the principal name, and the two rows
	// are joined into one.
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

// An earlier version identified an Entra ID user by the subject of their
// token, which is specific to one app registration. A sign-in now provides
// the account's permanent ID, and also the subject the user was known by
// before.
func TestAnIdentityIsKeptUnderTheSubjectOfNow(t *testing.T) {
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
	if err != nil || went != 0 || pat.ID != old.ID || !slices.Equal(pat.Sites, []string{"NYC"}) {
		t.Fatalf("the sign-in that names both subjects: %+v, %d, %v", pat, went, err)
	}
	if len(pat.Identities) != 1 || !pat.Is(SourceOIDC, "oid-pat") || pat.Is(SourceOIDC, "sub-pat") {
		t.Errorf("who the row is: %+v", pat.Identities)
	}
	if found, err := s.UserBySubject(ctx, SourceOIDC, "oid-pat"); err != nil || found.ID != old.ID {
		t.Errorf("the row by its subject of now: %+v, %v", found, err)
	}
	// Every later sign-in provides the same values and has nothing left to
	// migrate.
	if again, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", said("Pat Host", "pat@example.com", "sub-pat"), t0.Add(2*time.Hour)); err != nil || went != 0 || again.ID != old.ID {
		t.Errorf("the sign-in after: %+v, %d, %v", again, went, err)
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
	if _, err := s.CreateSession(ctx, lee, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserSites(ctx, lee.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	if joined, err := s.KnowSourceUsers(ctx, SourceOIDC, map[string]Listed{
		"oid-pat": said("Pat Host", "pat@example.com", ""), "oid-lee": said("Lee Host", "lee@example.com", ""),
	}, t0.Add(3*time.Hour)); err != nil || joined != 0 {
		t.Fatalf("the read: %d, %v", joined, err)
	}
	rows := people(t, s)
	if len(rows) != 3 {
		t.Fatalf("after the read, before Lee's sign-in: %+v", rows)
	}
	listed, err := s.UserBySubject(ctx, SourceOIDC, "oid-lee")
	if err != nil || listed.ID == lee.ID {
		t.Fatalf("the row the read made: %+v, %v", listed, err)
	}
	if err := s.SetUserSites(ctx, listed.ID, []string{"STL"}); err != nil {
		t.Fatal(err)
	}
	one, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee", said("Lee Host", "lee@example.com", "sub-lee"), t0.Add(4*time.Hour))
	if err != nil || went != listed.ID || one.ID != lee.ID || !slices.Equal(one.Sites, []string{"NYC", "STL"}) {
		t.Errorf("Lee's sign-in after the read: %+v, %d, %v", one, went, err)
	}
	if len(one.Identities) != 1 || !one.Is(SourceOIDC, "oid-lee") || len(people(t, s)) != 2 {
		t.Errorf("Lee is %+v, among %+v", one.Identities, people(t, s))
	}
	// An earlier subject that matches no row is ignored.
	if kim, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-kim", said("Kim Host", "kim@example.com", "sub-kim"), t0.Add(5*time.Hour)); err != nil || went != 0 || len(kim.Identities) != 1 {
		t.Errorf("a first sign-in that names an earlier subject: %+v, %d, %v", kim, went, err)
	}
}

func TestWhoIsNeverJoined(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	// A local account whose sign-in name equals someone's principal name.
	if _, err := s.CreateLocalUser(ctx, "pat@example.com", "Pat Local", RoleAdministrator, "hash", t0); err != nil {
		t.Fatal(err)
	}
	// Two people in one directory with the same principal name. A directory
	// does not allow this, but a substitute for one can report it.
	if _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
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
	// Lee's own Entra ID account matches the directory's row by its security
	// identifier. A second Entra ID account under that name is then a second
	// person: two identities of the same source are never joined into one
	// row.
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
	t.Parallel()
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
	// The directory no longer lists Pat: the row remains, with only the
	// Entra ID identity.
	if _, err := s.KnowSourceUsers(ctx, SourceLDAP, nil, t0); err != nil {
		t.Fatal(err)
	}
	if left := people(t, s); len(left) != 1 || left[0].ID != one[0].ID || !slices.Equal(sources(left[0]), []string{SourceOIDC}) {
		t.Fatalf("after the directory forgot: %+v", left)
	}
	// The directory lists Pat again under another principal name, which
	// matches no row. The entry still returns to the row it was created
	// with.
	renamed := pat
	renamed.UPN = "pat@corp.example.com"
	if _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{"pat-of-" + SourceLDAP: renamed}, t0); err != nil {
		t.Fatal(err)
	}
	if back := people(t, s); len(back) != 1 || back[0].ID != one[0].ID || len(back[0].Identities) != 2 {
		t.Fatalf("after the directory listed the entry again: %+v", back)
	}
	// Neither source lists Pat, so the row is removed.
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
	for via, password := range map[string]bool{SourceLDAP: true, SourceOIDC: false, "": true} {
		pat.Via = via
		session, err := s.CreateSession(ctx, pat, t0)
		if err != nil {
			t.Fatal(err)
		}
		// A session created before sessions stored their source counts as
		// one through the user's own source.
		got, err := s.Session(ctx, session, t0)
		if err != nil || got.SignsInWithAPassword() != password || via != "" && got.Via != via {
			t.Errorf("a session through %q: via %q, a password %t, %v", via, got.Via, got.SignsInWithAPassword(), err)
		}
	}
}

// A person's email address comes from a directory. A sync or a sign-in
// that provides no address keeps the existing one. When two rows are joined
// as one person, the row that remains takes the other row's address if it
// has none of its own.
func TestAPersonsAddressFollowsTheDirectory(t *testing.T) {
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
	if _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-pat": {Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com", Mail: "pat.host@example.com"},
	}, t0); err != nil {
		t.Fatal(err)
	}
	pat := people(t, s)[0]
	if pat.Mail != "pat.host@example.com" {
		t.Fatalf("after the read: %q", pat.Mail)
	}
	// A sign-in through Entra ID provides no address.
	seen, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-pat", Listed{Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com"}, t0)
	if err != nil || seen.ID != pat.ID || seen.Mail != "pat.host@example.com" {
		t.Fatalf("after a sign-in that says none: %+v, %v", seen, err)
	}
	if _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-pat": {Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com", Mail: "pat@example.com"},
	}, t0); err != nil {
		t.Fatal(err)
	}
	if got := mail(pat.ID); got != "pat@example.com" {
		t.Errorf("after the directory changed it: %q", got)
	}

	// Lee has two rows until a sign-in provides the security identifier that
	// shows they are one person. The row that signed in has no address, and
	// takes the other row's.
	if _, err := s.KnowSourceUsers(ctx, SourceLDAP, map[string]Listed{
		"guid-pat": {Name: "Pat Host", Role: RoleHost, UPN: "pat@example.com"},
		"guid-lee": {Name: "Lee Host", Role: RoleHost, UPN: "lee@corp.example", SID: sidLee, Mail: "lee@example.com"},
	}, t0); err != nil {
		t.Fatal(err)
	}
	lee, _, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee", Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com"}, t0)
	if err != nil || lee.Mail != "" {
		t.Fatalf("Lee through Entra ID: %+v, %v", lee, err)
	}
	if _, err := s.CreateSession(ctx, lee, t0); err != nil {
		t.Fatal(err)
	}
	lee, went, err := s.SeeSourceUser(ctx, SourceOIDC, "oid-lee", Listed{Name: "Lee Host", Role: RoleHost, UPN: "lee@example.com", SID: sidLee}, t0)
	if err != nil || went == 0 || lee.Mail != "lee@example.com" {
		t.Errorf("Lee as one row: %+v, %d, %v", lee, went, err)
	}
}
