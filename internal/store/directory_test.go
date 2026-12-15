package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

// byName is people of whom a directory said the name alone.
func byName(names ...string) []Person {
	list := make([]Person, len(names))
	for i, name := range names {
		list[i] = Person{Key: "name:" + name, Name: name}
	}
	return list
}

func TestTheNamesATabletSuggests(t *testing.T) {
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
		u, err := f.CreateLocalUser(ctx, name, "Host "+name, RoleHost, "hash", t0)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.SetUserSites(ctx, u.ID, sites); err != nil {
			t.Fatal(err)
		}
		if err := f.SetUserDisabled(ctx, u.ID, disabled); err != nil {
			t.Fatal(err)
		}
	}
	if got := suggested("NYC"); len(got) != 0 {
		t.Errorf("suggested before anything is known: %v", got)
	}

	// The directory's people of a site, and the enabled Hosts assigned to
	// it: each once, by name whatever its case. An Administrator is no
	// suggestion, and neither is a Host of another site or a disabled one.
	if err := f.SetSitePeople(ctx, "NYC", byName("Grace Hopper", "alan Turing", "Grace Hopper", "", "Host here")); err != nil {
		t.Fatal(err)
	}
	if err := f.SetSitePeople(ctx, "STL", byName("Katherine Johnson")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CreateLocalUser(ctx, "boss", "The boss", RoleAdministrator, "hash", t0); err != nil {
		t.Fatal(err)
	}
	host("here", false, "NYC")
	host("both", false, "NYC", "STL")
	host("there", false, "STL")
	host("gone", true, "NYC")
	if got, want := suggested("NYC"), []string{"alan Turing", "Grace Hopper", "Host both", "Host here"}; !slices.Equal(got, want) {
		t.Errorf("NYC suggests %v, want %v", got, want)
	}
	if got, want := suggested("STL"), []string{"Host both", "Host there", "Katherine Johnson"}; !slices.Equal(got, want) {
		t.Errorf("STL suggests %v, want %v", got, want)
	}

	// A read replaces what the last one found, at that site alone.
	if err := f.SetSitePeople(ctx, "NYC", byName("Ada Lovelace")); err != nil {
		t.Fatal(err)
	}
	if got, want := suggested("NYC"), []string{"Ada Lovelace", "Host both", "Host here"}; !slices.Equal(got, want) {
		t.Errorf("after the next read NYC suggests %v, want %v", got, want)
	}
	if err := f.SetSitePeople(ctx, "NYC", nil); err != nil {
		t.Fatal(err)
	}
	if got, want := suggested("NYC"), []string{"Host both", "Host here"}; !slices.Equal(got, want) {
		t.Errorf("with no group NYC suggests %v, want %v", got, want)
	}
	if got := suggested("STL"); len(got) != 3 {
		t.Errorf("STL after NYC's reads: %v", got)
	}

	// A thousand at most, however many there are.
	var many []string
	for i := range MaxSuggested + 5 {
		many = append(many, fmt.Sprintf("Person %04d", i))
	}
	if err := f.SetSitePeople(ctx, "NYC", byName(many...)); err != nil {
		t.Fatal(err)
	}
	if got := suggested("NYC"); len(got) != MaxSuggested {
		t.Errorf("%d names suggested", len(got))
	}
}

// A site's people are those its groups gave and the Hosts assigned to it,
// each person once, with what either knows of them.
func TestTheSitesPeople(t *testing.T) {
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
		t.Errorf("people before anything is known: %+v", got)
	}

	// Two people of one name are two people, told apart by what is beside
	// the name. Of two rows with one key the first is kept, and someone
	// without a name or a key is nobody.
	grace := Person{Key: "grace@example.com", Name: "Grace Hopper", Mail: "grace.hopper@example.com", UPN: "Grace@example.com", Entra: "oid-grace"}
	alan := Person{Key: "alan@example.com", Name: "Alan Turing", UPN: "alan@example.com"}
	other := Person{Key: "ldap:guid-alan", Name: "Alan Turing"}
	err := f.SetSitePeople(ctx, "NYC", []Person{grace, alan, other, {Key: "grace@example.com", Name: "Somebody Else"}, {Key: "x"}, {Name: "No Key"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := people("NYC"), []Person{alan, other, grace}; !slices.Equal(got, want) {
		t.Errorf("NYC's people: %+v, want %+v", got, want)
	}
	if got, err := f.Suggestions(ctx, "NYC"); err != nil || !slices.Equal(got, []string{"Alan Turing", "Grace Hopper"}) {
		t.Errorf("NYC suggests %v, %v", got, err)
	}
	if grace.Hint() != "Grace@example.com" || other.Hint() != "" || (Person{Mail: "a@example.com"}).Hint() != "a@example.com" {
		t.Error("what tells two people apart is the user principal name, else the address")
	}

	// A Host assigned to the site is one of its people: a local account by
	// its name and the address an Administrator entered, a person of a
	// directory under their user principal name, with their object ID where
	// Entra ID knows them.
	if _, err := f.CreateLocalUser(ctx, "boss", "The boss", RoleAdministrator, "hash", t0); err != nil {
		t.Fatal(err)
	}
	local, err := f.CreateLocalUser(ctx, "hedy", "Hedy Host", RoleHost, "hash", t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.SetUserMail(ctx, local.ID, "hedy@example.com"); err != nil {
		t.Fatal(err)
	}
	pat, _, err := f.SeeSourceUser(ctx, SourceOIDC, "oid-pat", Listed{Name: "Pat Host", Role: RoleHost, UPN: "Pat@Example.com", Mail: "pat.host@example.com"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{local.ID, pat.ID} {
		if err := f.SetUserSites(ctx, id, []string{"STL"}); err != nil {
			t.Fatal(err)
		}
	}
	want := []Person{
		{Key: "user:" + strconv.FormatInt(local.ID, 10), Name: "Hedy Host", Mail: "hedy@example.com"},
		{Key: "pat@example.com", Name: "Pat Host", Mail: "pat.host@example.com", UPN: "pat@example.com", Entra: "oid-pat"},
	}
	if got := people("STL"); !slices.Equal(got, want) {
		t.Errorf("STL's people: %+v, want %+v", got, want)
	}

	// A Host who is in the site's group as well is one person: the group's
	// read names them, and the account gives what the read did not say.
	if err := f.SetSitePeople(ctx, "STL", []Person{{Key: "pat@example.com", Name: "Patricia Host", UPN: "pat@example.com"}}); err != nil {
		t.Fatal(err)
	}
	want[1].Name = "Patricia Host"
	if got := people("STL"); !slices.Equal(got, []Person{want[0], want[1]}) {
		t.Errorf("STL's people with its group: %+v", got)
	}

	// A disabled Host is nobody's host, and an address that is entered for
	// someone of a directory is refused: theirs is the directory's.
	if err := f.SetUserDisabled(ctx, local.ID, true); err != nil {
		t.Fatal(err)
	}
	if got := people("STL"); len(got) != 1 || got[0].Name != "Patricia Host" {
		t.Errorf("STL's people with a Host disabled: %+v", got)
	}
	if err := f.SetUserMail(ctx, pat.ID, "other@example.com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an address entered for a person of a directory: %v", err)
	}
	if err := f.SetUserMail(ctx, local.ID, ""); err != nil {
		t.Fatal(err)
	}
	if u, err := f.User(ctx, local.ID); err != nil || u.Mail != "" {
		t.Errorf("an address taken away: %q, %v", u.Mail, err)
	}
}

// A site of an earlier version had names and nothing else. It suggests them
// until this version's first read, which replaces them with its people.
func TestASiteKeepsItsNamesUntilTheFirstRead(t *testing.T) {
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
		t.Errorf("NYC's people after the update: %+v, %v", got, err)
	}
	if got, err := s.Suggestions(ctx, "STL"); err != nil || !slices.Equal(got, []string{"Katherine Johnson"}) {
		t.Errorf("STL suggests %v, %v", got, err)
	}
	grace := Person{Key: "grace@example.com", Name: "Grace Hopper", Mail: "grace@example.com", UPN: "grace@example.com"}
	if err := s.SetSitePeople(ctx, "NYC", []Person{grace}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.People(ctx, "NYC"); err != nil || !slices.Equal(got, []Person{grace}) {
		t.Errorf("NYC's people after the first read: %+v, %v", got, err)
	}
}
