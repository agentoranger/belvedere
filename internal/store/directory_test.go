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

	// A site suggests the people the directory lists for it and the enabled
	// Hosts assigned to it, each name once, sorted by name without regard to
	// case. It does not suggest an Administrator, a Host of another site, or
	// a disabled Host.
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

	// A directory sync replaces the result of the previous sync, for that
	// site only.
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

	// A site suggests at most a thousand names, however many people it has.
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

// A site's people are the members of its directory groups and the Hosts
// assigned to it. Each person appears once, with the details from both
// sources combined.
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

	// Two people with the same name remain two people, distinguished by
	// their other details. Of two rows with the same key, the first is kept.
	// A row without a name or a key is dropped.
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

	// A Host assigned to the site is one of its people. A local account
	// appears with its name and the address an Administrator entered. A
	// directory user appears under their user principal name, with their
	// object ID if Entra ID has one for them.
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

	// A Host who is also in the site's group appears as one person. The name
	// comes from the directory sync of the group, and the account supplies
	// the details the sync did not provide.
	if err := f.SetSitePeople(ctx, "STL", []Person{{Key: "pat@example.com", Name: "Patricia Host", UPN: "pat@example.com"}}); err != nil {
		t.Fatal(err)
	}
	want[1].Name = "Patricia Host"
	if got := people("STL"); !slices.Equal(got, []Person{want[0], want[1]}) {
		t.Errorf("people of STL with a Host who is also in the site's group: %+v, want Hedy Host and one Patricia Host with the account's details", got)
	}

	// Several sites are read at once, each with its own people: a person is
	// merged with the Host of the same site only. A site without people has
	// no entry.
	elsewhere := Person{Key: "pat@example.com", Name: "Pat Elsewhere"}
	if err := f.SetSitePeople(ctx, "NYC", []Person{grace, elsewhere}); err != nil {
		t.Fatal(err)
	}
	all, err := f.PeopleOf(ctx, []string{"STL", "NYC", "LAX"})
	if err != nil || len(all) != 2 || !slices.Equal(all["STL"], want) || !slices.Equal(all["NYC"], []Person{grace, elsewhere}) {
		t.Errorf("people of STL, NYC and LAX read at once: %+v, error %v; want STL as before, and at NYC Grace Hopper and Pat Elsewhere without the details of the Host at STL", all, err)
	}
	if none, err := f.PeopleOf(ctx, nil); err != nil || len(none) != 0 {
		t.Errorf("people of no site: %+v, error %v; want none and no error", none, err)
	}

	// A disabled Host is not one of the site's people. An address entered
	// for a directory user is rejected, because the directory supplies that
	// user's address.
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

// A database from before migration 13 stores only names for a site. The
// site keeps suggesting those names until a directory sync replaces them
// with the site's people.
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

// The Hosts of a site are read from the index of each site's users. Read
// by user, every user is looked at for each site, however few are Hosts
// there: 39 ms for the Expected Guests page's 50 sites at 2,000 Hosts,
// where the index takes 12 ms.
func TestHostsOfASiteAreReadByTheSite(t *testing.T) {
	t.Parallel()
	s := open(t)
	plan := queryPlan(t, s.read, hostsOf+"IN (?, ?)", RoleHost, "NYC", "STL")
	if !strings.Contains(plan, "USING COVERING INDEX user_site_site (site=?)") || strings.Contains(plan, "SCAN") {
		t.Errorf("the Hosts of two sites are not read from the index of each site's users:\n%s", plan)
	}
}

// A site's people are written only where they changed: the same list writes
// no row, and a changed list deletes who left, inserts who came and updates
// who changed, each row once. What is stored is always what a plain reading
// of the list gives: no person without a name or a key, and of two with the
// same key the first. Another site's people are not touched.
func TestSetSitePeopleWritesOnlyWhatChanged(t *testing.T) {
	t.Parallel()
	s := open(t)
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
	// A person without a name, one without a key, and a second entry for a
	// key, which the first entry outranks.
	// An entry without a name ahead of the one with it for the same key does
	// not count as the first.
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
