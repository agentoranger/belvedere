package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Teams takes a person by the object ID, and by the UPN only for one whom no
// source gave an object ID. An email address alone names nobody there.
func TestPersonIsNamedInTeamsByObjectIDBeforeUPN(t *testing.T) {
	t.Parallel()
	for person, want := range map[Person]string{
		{Entra: "0b1f", UPN: "pat@example.com", Mail: "pat.smith@example.com"}: "0b1f",
		{Entra: "0b1f"}:                 "0b1f",
		{UPN: "pat@example.com"}:        "pat@example.com",
		{Mail: "pat.smith@example.com"}: "",
		{}:                              "",
	} {
		if got := person.InTeams(); got != want {
			t.Errorf("%+v is named %q in Teams, want %q", person, got, want)
		}
	}
}

// byName returns people for whom a directory sync provided only a name.
func byName(names ...string) []Person {
	list := make([]Person, len(names))
	for i, name := range names {
		list[i] = Person{Key: "name:" + name, Name: name}
	}
	return list
}

func TestSuggestionsListSitePeopleAndHosts(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	suggested := func(site string) []string {
		t.Helper()
		names, err := f.Suggestions(ctx, site)
		if err != nil {
			t.Fatal(err)
		}
		return names
	}
	host := func(name string, disabled bool, sites ...string) {
		t.Helper()
		id, err := f.CreateLocalUser(ctx, name, "Host "+name, RoleHost, "", "hash", t0)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.SetUserSites(ctx, id, sites); err != nil {
			t.Fatal(err)
		}
		if err := f.SetUserDisabled(ctx, id, disabled); err != nil {
			t.Fatal(err)
		}
	}
	if got := suggested("NYC"); len(got) != 0 {
		t.Errorf("suggestions for NYC before any people or Hosts exist: %v, want none", got)
	}

	// A site suggests its directory people and enabled Hosts, each name once,
	// sorted case-insensitively; not Administrators, other sites' Hosts or
	// disabled Hosts.
	if err := f.SetSitePeople(ctx, "NYC", byName("Grace Hopper", "alan Turing", "Grace Hopper", "", "Host here")); err != nil {
		t.Fatal(err)
	}
	if err := f.SetSitePeople(ctx, "STL", byName("Katherine Johnson")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CreateLocalUser(ctx, "boss", "The boss", RoleAdministrator, "", "hash", t0); err != nil {
		t.Fatal(err)
	}
	host("here", false, "NYC")
	host("both", false, "NYC", "STL")
	host("there", false, "STL")
	host("gone", true, "NYC")
	if got, want := suggested("NYC"), []string{"alan Turing", "Grace Hopper", "Host both", "Host here"}; !slices.Equal(got, want) {
		t.Errorf("suggestions for NYC: %v, want %v", got, want)
	}
	if got, want := suggested("STL"), []string{"Host both", "Host there", "Katherine Johnson"}; !slices.Equal(got, want) {
		t.Errorf("suggestions for STL: %v, want %v", got, want)
	}

	// A sync replaces the previous one's result, for that site only.
	if err := f.SetSitePeople(ctx, "NYC", byName("Ada Lovelace")); err != nil {
		t.Fatal(err)
	}
	if got, want := suggested("NYC"), []string{"Ada Lovelace", "Host both", "Host here"}; !slices.Equal(got, want) {
		t.Errorf("suggestions for NYC after a second directory sync: %v, want %v", got, want)
	}
	if err := f.SetSitePeople(ctx, "NYC", nil); err != nil {
		t.Fatal(err)
	}
	if got, want := suggested("NYC"), []string{"Host both", "Host here"}; !slices.Equal(got, want) {
		t.Errorf("suggestions for NYC after a directory sync that returned no people: %v, want %v", got, want)
	}
	if got := suggested("STL"); len(got) != 3 {
		t.Errorf("suggestions for STL after the directory syncs of NYC: %v, want 3 names", got)
	}

	var many []string
	for i := range MaxSuggested + 5 {
		many = append(many, fmt.Sprintf("Person %04d", i))
	}
	if err := f.SetSitePeople(ctx, "NYC", byName(many...)); err != nil {
		t.Fatal(err)
	}
	if got := suggested("NYC"); len(got) != MaxSuggested {
		t.Errorf("suggestions for a site with more people than MaxSuggested: %d names, want MaxSuggested", len(got))
	}
}

// A site's people are its directory group members and its Hosts, each once,
// with both sources' details combined.
func TestPeopleMergesDirectoryAndHosts(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	people := func(site string) []Person {
		t.Helper()
		list, err := f.People(ctx, site)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	if got := people("NYC"); len(got) != 0 {
		t.Errorf("people of NYC before any directory sync: %+v, want none", got)
	}

	// Two people with one name stay two. Of two rows with one key the first
	// is kept; a row without a name or a key is dropped.
	grace := Person{Key: "grace@example.com", Name: "Grace Hopper", Mail: "grace.hopper@example.com", UPN: "Grace@example.com", Entra: "oid-grace"}
	alan := Person{Key: "alan@example.com", Name: "Alan Turing", UPN: "alan@example.com"}
	other := Person{Key: "ldap:guid-alan", Name: "Alan Turing"}
	err := f.SetSitePeople(ctx, "NYC", []Person{grace, alan, other, {Key: "grace@example.com", Name: "Somebody Else"}, {Key: "x"}, {Name: "No Key"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := people("NYC"), []Person{alan, other, grace}; !slices.Equal(got, want) {
		t.Errorf("people of NYC after the directory sync: %+v, want %+v", got, want)
	}
	if got, err := f.Suggestions(ctx, "NYC"); err != nil || !slices.Equal(got, []string{"Alan Turing", "Grace Hopper"}) {
		t.Errorf("suggestions for NYC: %v, error %v, want [Alan Turing Grace Hopper]", got, err)
	}
	if grace.Hint() != "Grace@example.com" || other.Hint() != "" || (Person{Mail: "a@example.com"}).Hint() != "a@example.com" {
		t.Error("Hint did not return the user principal name, or the email address when there is no user principal name, or an empty string when there is neither")
	}

	// A local Host appears with the address an Administrator entered; a
	// directory Host under their user principal name, with any Entra ID
	// object ID.
	if _, err := f.CreateLocalUser(ctx, "boss", "The boss", RoleAdministrator, "", "hash", t0); err != nil {
		t.Fatal(err)
	}
	local, err := f.CreateLocalUser(ctx, "hedy", "Hedy Host", RoleHost, "hedy@example.com", "hash", t0)
	if err != nil {
		t.Fatal(err)
	}
	pat, _, err := f.SeeSourceUser(ctx, SourceOIDC, "oid-pat", Listed{Name: "Pat Host", Role: RoleHost, UPN: "Pat@Example.com", Mail: "pat.host@example.com"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{local, pat.ID} {
		if err := f.SetUserSites(ctx, id, []string{"STL"}); err != nil {
			t.Fatal(err)
		}
	}
	want := []Person{
		{Key: "user:" + strconv.FormatInt(local, 10), Name: "Hedy Host", Mail: "hedy@example.com"},
		{Key: "pat@example.com", Name: "Pat Host", Mail: "pat.host@example.com", UPN: "pat@example.com", Entra: "oid-pat"},
	}
	if got := people("STL"); !slices.Equal(got, want) {
		t.Errorf("people of STL with two Hosts assigned: %+v, want %+v", got, want)
	}

	// A Host also in the site's group is one person: the name from the sync,
	// the missing details from the account.
	if err := f.SetSitePeople(ctx, "STL", []Person{{Key: "pat@example.com", Name: "Patricia Host", UPN: "pat@example.com"}}); err != nil {
		t.Fatal(err)
	}
	want[1].Name = "Patricia Host"
	if got := people("STL"); !slices.Equal(got, []Person{want[0], want[1]}) {
		t.Errorf("people of STL with a Host who is also in the site's group: %+v, want Hedy Host and one Patricia Host with the account's details", got)
	}

	// A person nothing links to the Host's account is not merged with the
	// Host of another site.
	elsewhere := Person{Key: "pat@example.com", Name: "Pat Elsewhere"}
	if err := f.SetSitePeople(ctx, "NYC", []Person{grace, elsewhere}); err != nil {
		t.Fatal(err)
	}
	if got := people("NYC"); !slices.Equal(got, []Person{grace, elsewhere}) {
		t.Errorf("people of NYC: %+v, want Grace Hopper and Pat Elsewhere without the details of the Host at STL", got)
	}
	if got := people("STL"); !slices.Equal(got, want) {
		t.Errorf("people of STL after the sync of NYC: %+v, want %+v", got, want)
	}
	if got := people("LAX"); len(got) != 0 {
		t.Errorf("people of a site without people: %+v, want none", got)
	}

	// A disabled Host is not listed. A directory user's address comes from
	// the directory, so one entered for them is rejected.
	if err := f.SetUserDisabled(ctx, local, true); err != nil {
		t.Fatal(err)
	}
	if got := people("STL"); len(got) != 1 || got[0].Name != "Patricia Host" {
		t.Errorf("people of STL after a Host was disabled: %+v, want only Patricia Host", got)
	}
	if err := f.SetUserMail(ctx, pat.ID, "other@example.com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetUserMail for a directory user: error %v, want ErrNotFound", err)
	}
	if err := f.SetUserMail(ctx, local, ""); err != nil {
		t.Fatal(err)
	}
	if u, err := f.User(ctx, local); err != nil || u.Mail != "" {
		t.Errorf("email address of the local user after it was cleared: %q, error %v, want empty", u.Mail, err)
	}
}

// A database from before migration 13 stores only names; the site suggests
// them until a directory sync replaces them.
func TestSiteKeepsLegacyNamesUntilFirstSync(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "visitor.db")
	earlier, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list {
		if m.version >= 13 {
			break
		}
		if err := m.apply(ctx, earlier); err != nil {
			t.Fatal(err)
		}
	}
	_, err = earlier.ExecContext(ctx, `INSERT INTO directory_person (site, name) VALUES ('NYC', 'Grace Hopper'), ('NYC', 'Alan Turing'), ('STL', 'Katherine Johnson')`)
	if err != nil {
		t.Fatal(err)
	}
	if err := earlier.Close(); err != nil {
		t.Fatal(err)
	}

	s := reopen(t, path)
	if err := s.PutSite(ctx, Site{Code: "NYC", Name: "New York", Zone: "America/New_York"}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.People(ctx, "NYC"); err != nil || !slices.Equal(got, byName("Alan Turing", "Grace Hopper")) {
		t.Errorf("people of NYC after the migration of a database that stored only names: %+v, error %v, want Alan Turing and Grace Hopper with a name only", got, err)
	}
	if got, err := s.Suggestions(ctx, "STL"); err != nil || !slices.Equal(got, []string{"Katherine Johnson"}) {
		t.Errorf("suggestions for STL after the migration: %v, error %v, want [Katherine Johnson]", got, err)
	}
	grace := Person{Key: "grace@example.com", Name: "Grace Hopper", Mail: "grace@example.com", UPN: "grace@example.com"}
	if err := s.SetSitePeople(ctx, "NYC", []Person{grace}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.People(ctx, "NYC"); err != nil || !slices.Equal(got, []Person{grace}) {
		t.Errorf("people of NYC after the first directory sync: %+v, error %v, want only Grace Hopper with her details", got, err)
	}
}

// A search matches name, user principal name, address or the form's listed
// text in any case, within one site, sorted by name, up to the limit.
func TestFindPeopleSearchesOneSite(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	emile := Person{Key: "emile@example.com", Name: "Émile Borel", UPN: "emile@example.com"}
	grace := Person{Key: "ldap:guid-grace", Name: "Grace Hopper", Mail: "grace@example.net"}
	alan := Person{Key: "alan@example.com", Name: "Alan Turing", UPN: "alan@example.com", Mail: "turing@example.net"}
	if err := f.SetSitePeople(ctx, "NYC", []Person{emile, grace, alan}); err != nil {
		t.Fatal(err)
	}
	if err := f.SetSitePeople(ctx, "STL", byName("Grace Elsewhere")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		find string
		most int
		want []Person
	}{
		{"", 0, []Person{alan, grace, emile}},
		{"", 2, []Person{alan, grace}},
		{"ÉMILE", 0, []Person{emile}},
		{"grace", 0, []Person{grace}},
		{"EXAMPLE.NET", 0, []Person{alan, grace}},
		{"turing@example.net", 0, []Person{alan}},
		{"grace hopper (GRACE@example.net)", 0, []Person{grace}},
		{"Alan Turing (alan@example.com)", 0, []Person{alan}},
		{"nobody", 0, nil},
	} {
		if got, err := f.FindPeople(ctx, "NYC", c.find, c.most); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("FindPeople(NYC, %q, %d): %+v, error %v, want %+v", c.find, c.most, got, err, c.want)
		}
	}
	for _, p := range []Person{emile, grace, alan, {Name: "No Hint"}} {
		var listed string
		if err := f.read.QueryRowContext(ctx, "SELECT "+listedText+" FROM (SELECT ? AS name, ? AS mail, ? AS upn)", p.Name, p.Mail, p.UPN).Scan(&listed); err != nil || listed != p.Listed() {
			t.Errorf("the listed text in SQL of %+v: %q, error %v, want %q as Listed gives it", p, listed, err, p.Listed())
		}
	}
}

// Two directory accounts linked by email address into one user, with
// different user principal names, are one person, even when both directories
// list them and they are a Host of the site. The first entry keeps its key
// and name; the other fills in what it lacks.
func TestLinkedAccountsAreOnePerson(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	know := func(source, subject string, l Listed) {
		t.Helper()
		if _, _, err := f.KnowSourceUsers(ctx, source, map[string]Listed{subject: l}, t0); err != nil {
			t.Fatal(err)
		}
	}
	know(SourceLDAP, "guid-pat", Listed{Name: "Pat Admin", SignIn: "pat_admin", Role: RoleHost, UPN: "pat_admin@corp.example.com", Mail: "pat.admin@example.com"})
	know(SourceOIDC, "oid-pat", Listed{Name: "Pat Admin", SignIn: "pat.admin@example.com", Role: RoleHost, UPN: "pat.admin@example.com"})
	users, err := f.Users(ctx, "pat", 0)
	if err != nil || len(users) != 1 || len(users[0].Identities) != 2 {
		t.Fatalf("the accounts of Pat Admin: %+v, error %v, want one user with both identities", users, err)
	}
	entra := Person{Key: "pat.admin@example.com", Name: "Pat Admin", UPN: "pat.admin@example.com", Entra: "oid-pat"}
	ad := Person{Key: "pat_admin@corp.example.com", Name: "Pat A. Admin", UPN: "pat_admin@corp.example.com", Mail: "pat.admin@example.com"}
	if err := f.SetSitePeople(ctx, "NYC", []Person{entra, ad, {Key: "ldap:guid-other", Name: "Other Person"}}); err != nil {
		t.Fatal(err)
	}
	// The one row of the account holds what each entry gave, before any Host
	// is assigned to the site: the first entry's key and name, and the
	// address that only the second has.
	var mail, upn, object string
	if err := f.read.QueryRowContext(ctx, "SELECT mail, upn, entra FROM site_person WHERE site = 'NYC' AND person = ?", entra.Key).Scan(&mail, &upn, &object); err != nil ||
		mail != ad.Mail || upn != entra.UPN || object != entra.Entra {
		t.Errorf("the stored row of Pat Admin: mail %q, UPN %q, object ID %q, error %v; want the address of the second entry beside the first entry's UPN and object ID",
			mail, upn, object, err)
	}
	if err := f.SetUserSites(ctx, users[0].ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	pat := entra
	pat.Mail = ad.Mail
	if got, err := f.People(ctx, "NYC"); err != nil || !slices.Equal(got, []Person{{Key: "ldap:guid-other", Name: "Other Person"}, pat}) {
		t.Errorf("people of NYC: %+v, error %v, want Other Person and Pat Admin once, with the address of the second entry", got, err)
	}
	if got, err := f.Suggestions(ctx, "NYC"); err != nil || !slices.Equal(got, []string{"Other Person", "Pat Admin"}) {
		t.Errorf("suggestions for NYC: %v, error %v, want [Other Person Pat Admin]", got, err)
	}
	if got, err := f.FindPeople(ctx, "NYC", "corp.example.com", 0); err != nil || len(got) != 0 {
		t.Errorf("a search for the user principal name of the entry that was merged: %+v, error %v, want nobody", got, err)
	}
}

// A site's person keeps their account when two rows of one person are
// joined, and moves with an Entra ID account that is unlinked from an
// Active Directory account of another person.
func TestSitePersonFollowsTheAccount(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	// Sam Host's two accounts are linked by user principal name (Entra ID
	// gives no security identifier). Kim Host's are two unlinked rows.
	listed := map[string]map[string]Listed{
		SourceLDAP: {
			"guid-sam": {Name: "Sam Host", SignIn: "sam", Role: RoleHost, UPN: "sam@example.com", SID: "S-1-5-21-1-2-3-1001"},
			"guid-kim": {Name: "Kim Host", SignIn: "kim", Role: RoleHost, UPN: "kim@corp.example.com", SID: "S-1-5-21-1-2-3-3003"},
		},
		SourceOIDC: {
			"oid-sam": {Name: "Sam Host", SignIn: "sam@example.com", Role: RoleHost, UPN: "sam@example.com"},
			"oid-kim": {Name: "Kim Host", SignIn: "kim@example.net", Role: RoleHost, UPN: "kim@example.net"},
		},
	}
	for _, source := range []string{SourceLDAP, SourceOIDC} {
		if _, _, err := f.KnowSourceUsers(ctx, source, listed[source], t0); err != nil {
			t.Fatal(err)
		}
	}
	accounts := func(find string) []User {
		t.Helper()
		users, err := f.Users(ctx, find, 0)
		if err != nil {
			t.Fatal(err)
		}
		return users
	}
	if sams, kims := accounts("sam"), accounts("kim"); len(sams) != 1 || len(kims) != 2 {
		t.Fatalf("accounts of Sam Host and Kim Host: %d and %d, want 1 and 2", len(sams), len(kims))
	}
	for _, u := range slices.Concat(accounts("sam"), accounts("kim")) {
		if err := f.SetUserSites(ctx, u.ID, []string{"NYC"}); err != nil {
			t.Fatal(err)
		}
	}
	err := f.SetSitePeople(ctx, "NYC", []Person{
		{Key: "sam@example.com", Name: "Sam Host", UPN: "sam@example.com", Entra: "oid-sam"},
		{Key: "kim@example.net", Name: "Kim Host", UPN: "kim@example.net", Entra: "oid-kim"},
	})
	if err != nil {
		t.Fatal(err)
	}
	people := func(step string, want ...string) {
		t.Helper()
		list, err := f.People(ctx, "NYC")
		var keys []string
		for _, p := range list {
			keys = append(keys, p.Key)
		}
		if slices.Sort(keys); err != nil || !slices.Equal(keys, want) {
			t.Errorf("people of NYC %s: %q, error %v, want %q", step, keys, err, want)
		}
	}
	people("with both entries linked", "kim@corp.example.com", "kim@example.net", "sam@example.com")

	// A sign-in with another security identifier unlinks them: the entry
	// follows the Entra ID account, and the Active Directory account, which
	// keeps the sites, is a Host beside it.
	if _, _, err := f.SeeSourceUser(ctx, SourceOIDC, "oid-sam", Listed{Name: "Sam Host", SignIn: "sam@example.com", Role: RoleHost, UPN: "sam@example.com", SID: "S-1-5-21-1-2-3-2002"}, t0); err != nil {
		t.Fatal(err)
	}
	if sams := accounts("sam"); len(sams) != 2 {
		t.Fatalf("accounts of Sam Host after the sign-in: %d, want 2", len(sams))
	}
	people("after Sam Host's accounts were unlinked", "kim@corp.example.com", "kim@example.net", "sam@example.com", "sam@example.com")

	// A sign-in joins Kim Host's rows; the entry stays linked to the kept
	// row, so the Host is not listed beside it.
	if _, _, err := f.SeeSourceUser(ctx, SourceOIDC, "oid-kim", Listed{Name: "Kim Host", SignIn: "kim@example.net", Role: RoleHost, UPN: "kim@example.net", SID: "S-1-5-21-1-2-3-3003"}, t0); err != nil {
		t.Fatal(err)
	}
	if kims := accounts("kim"); len(kims) != 1 {
		t.Fatalf("accounts of Kim Host after the sign-in: %d, want 1", len(kims))
	}
	people("after Kim Host's rows were joined", "kim@example.net", "sam@example.com", "sam@example.com")
}

// Migration 21 links stored people to their accounts, so a Host among them
// is still one person before the next sync.
func TestMigrationLinksStoredPeople(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "visitor.db")
	earlier, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list {
		if m.version >= 21 {
			break
		}
		if err := m.apply(ctx, earlier); err != nil {
			t.Fatal(err)
		}
	}
	for _, statement := range []string{
		`INSERT INTO user (id, source, subject, name, role, created_at) VALUES
			(1, 'ldap', 'guid-hal', 'Hal Host', '` + RoleHost + `', '2026-01-01T00:00:00Z'),
			(2, 'oidc', 'oid-ada', 'Ada Host', '` + RoleHost + `', '2026-01-01T00:00:00Z'),
			(3, 'ldap', 'guid-kay', 'Kay Host', '` + RoleHost + `', '2026-01-01T00:00:00Z')`,
		`INSERT INTO user_identity (source, subject, user_id, upn) VALUES
			('ldap', 'guid-hal', 1, 'hal@example.com'), ('oidc', 'oid-ada', 2, 'ada@example.com'), ('ldap', 'guid-kay', 3, '')`,
		`INSERT INTO user_site (user_id, site) VALUES (1, 'NYC'), (2, 'NYC'), (3, 'NYC')`,
		`INSERT INTO site_person (site, person, name, upn, entra) VALUES
			('NYC', 'hal@example.com', 'Hal Host', 'Hal@example.com', ''),
			('NYC', 'ada.other@example.com', 'Ada Host', 'ada.other@example.com', 'oid-ada'),
			('NYC', 'ldap:guid-kay', 'Kay Host', '', ''),
			('NYC', 'name:Nobody Linked', 'Nobody Linked', '', '')`,
	} {
		if _, err := earlier.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := earlier.Close(); err != nil {
		t.Fatal(err)
	}
	s := reopen(t, path)
	rows, err := s.read.QueryContext(ctx, "SELECT person || '=' || COALESCE(user_id, 0) FROM site_person ORDER BY person")
	got, err := collect(rows, err, scanText)
	if want := []string{"ada.other@example.com=2", "hal@example.com=1", "ldap:guid-kay=3", "name:Nobody Linked=0"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("the accounts of the stored people after the migration: %q, error %v, want %q", got, err, want)
	}
	if people, err := s.People(ctx, "NYC"); err != nil || len(people) != 4 {
		t.Errorf("people of NYC after the migration: %+v, error %v, want the four stored people and no Host beside them", people, err)
	}
}

// A site's people are written only where they changed, each row once. What
// is stored is always the plain reading of the list (no person without a
// name or key; of two with one key, the first), and other sites are
// untouched.
func TestSetSitePeopleWritesOnlyWhatChanged(t *testing.T) {
	t.Parallel()
	s := setup(t).Store
	ctx := t.Context()
	written := func() (n int64) {
		t.Helper()
		if err := s.write.QueryRowContext(ctx, "SELECT total_changes()").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	stored := func(site string) []string {
		t.Helper()
		rows, err := s.read.Query("SELECT person, name, mail, upn, entra FROM site_person WHERE site = ? ORDER BY person", site)
		list, err := collect(rows, err, func(row scanner) (string, error) {
			var key, name, mail, upn, entra string
			err := row.Scan(&key, &name, &mail, &upn, &entra)
			return strings.Join([]string{key, name, mail, upn, entra}, "|"), err
		})
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	// reference is what the list gives, read the plainest way.
	reference := func(people []Person) []string {
		var list []string
		seen := map[string]bool{}
		for _, p := range people {
			if p.Name == "" || p.Key == "" || seen[p.Key] {
				continue
			}
			seen[p.Key] = true
			list = append(list, strings.Join([]string{p.Key, p.Name, p.Mail, p.UPN, p.Entra}, "|"))
		}
		slices.Sort(list)
		return list
	}
	set := func(step, site string, people []Person, writes int64) {
		t.Helper()
		before := written()
		if err := s.SetSitePeople(ctx, site, people); err != nil {
			t.Fatal(err)
		}
		if got, want := stored(site), reference(people); !slices.Equal(got, want) {
			t.Errorf("%s: the people of %s are %q, want %q", step, site, got, want)
		}
		if n := written() - before; n != writes {
			t.Errorf("%s: %d rows written, want %d", step, n, writes)
		}
	}
	person := func(n int) Person {
		name := "Person " + strconv.Itoa(n)
		return Person{Key: fmt.Sprintf("p%d@example.com", n), Name: name, Mail: fmt.Sprintf("p%d@example.com", n), UPN: fmt.Sprintf("p%d@example.com", n)}
	}
	var list []Person
	for n := range 20 {
		list = append(list, person(n))
	}
	// A nameless entry, a keyless one, and a second entry for a key. A
	// nameless entry ahead of a named one with its key does not count as
	// the first.
	list = slices.Insert(list, 6, Person{Key: "p6@example.com"})
	list = append(list, Person{Key: "nameless@example.com"}, Person{Name: "No Key"}, Person{Key: "p3@example.com", Name: "Second p3"})
	set("the first list", "NYC", list, 20)
	set("another site's first list", "STL", list[:5], 5)
	set("the same list again", "NYC", list, 0)
	// In the reverse order, the second entry for that key comes first.
	slices.Reverse(list)
	set("the same people in another order", "NYC", list, 1)

	// Three leave, two come, one is renamed and one gets an Entra ID object.
	var changed []Person
	for _, p := range list {
		switch p.Key {
		case "p1@example.com", "p5@example.com", "p9@example.com":
			continue
		case "p2@example.com":
			p.Name = "Renamed"
		case "p7@example.com":
			p.Entra = "5f0c7f4e-0000-4000-8000-000000000007"
		}
		changed = append(changed, p)
	}
	changed = append(changed, person(30), person(31), Person{Key: "p31@example.com", Name: "Later Entry"})
	set("a changed list", "NYC", changed, 7)
	set("the changed list again", "NYC", changed, 0)
	set("a list of other people", "NYC", []Person{person(40), person(41)}, 21)
	set("an empty list", "NYC", nil, 2)
	if got, want := stored("STL"), reference(list[len(list)-5:]); !slices.Equal(got, want) {
		t.Errorf("the people of STL after the changes at NYC: %q, want %q", got, want)
	}
}

// A site can be removed while a sync reads its groups. Nobody is stored for
// it then: no later sync looks at the site, so the names and addresses would
// stay.
func TestSetSitePeopleOfARemovedSiteStoresNobody(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	if err := errors.Join(
		f.SetSitePeople(ctx, "STL", byName("Grace Hopper")),
		f.RemoveSite(ctx, "STL", t0),
		f.SetSitePeople(ctx, "STL", byName("Grace Hopper", "Alan Turing")),
	); err != nil {
		t.Fatal(err)
	}
	if n := count(t, f.Store, "SELECT COUNT(*) FROM site_person"); n != 0 {
		t.Errorf("a sync that ended after the site was removed stored %d people, want none", n)
	}
}

// Every site syncs daily, most of them with nothing to do: a site without
// people that is given none looks up no account and deletes nothing.
func TestSetSitePeopleOfAnEmptySiteOnlyReadsItsPeople(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	asked, deleted := faults.Count(accountsOf), faults.Count("DELETE FROM site_person")
	if err := s.SetSitePeople(t.Context(), "NYC", nil); err != nil {
		t.Fatal(err)
	}
	if asked() != 0 || deleted() != 0 {
		t.Errorf("an empty list for a site without people: %d lookups of accounts and %d deletes, want none of either", asked(), deleted())
	}
}
