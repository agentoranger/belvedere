package store

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// usersReference is the statement of Users as it was before the page was
// chosen first: one statement that reads every column and sorts. It is the
// plainest reading of what Users returns.
const usersReference = "SELECT " + userColumns + ` FROM user u
	WHERE ?1 = '' OR ` + contains + `(u.name, ?1) OR ` + contains + `(u.mail, ?1)
		OR (u.source = 'local' AND ` + contains + `(u.subject, ?1))
		OR EXISTS (SELECT 1 FROM user_identity i WHERE i.user_id = u.id
			AND (` + contains + `(i.sign_in, ?1) OR ` + contains + `(i.upn, ?1)))
	ORDER BY u.source <> 'local', u.name COLLATE NOCASE, u.id LIMIT ?2`

// Users returns what the single sorting statement returns, row for row and
// field for field: for searches that find nobody, some, exactly 100 and more
// than 100 accounts, at the page's limit and without one, on accounts whose
// names sort against the order they were created in, share a name, differ
// only in case or have a letter outside ASCII, with local accounts among
// them, sites and identities in both directories.
func TestUsersPageMatchesTheSortingStatement(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	for n := range 3 {
		if _, err := s.CreateLocalUser(ctx, fmt.Sprintf("local%d", n), fmt.Sprintf("Zed Local %d", 2-n), RoleAdministrator, "", "hash", t0); err != nil {
			t.Fatal(err)
		}
	}
	// Each directory lists its people in an order against their names, and
	// a hundred of them have "centum" in their name.
	for _, source := range []string{SourceLDAP, SourceOIDC} {
		listed := map[string]Listed{}
		for n := range 250 {
			name := fmt.Sprintf("Host %03d", 249-n)
			switch {
			case n < 100 && source == SourceLDAP:
				name = fmt.Sprintf("Centum %03d", 99-n)
			case n%50 == 0:
				name = "\u00c9mile Same"
			case n%50 == 1:
				name = "\u00e9mile same"
			case n%50 == 2:
				name = fmt.Sprintf("host %03d in lower case", n)
			}
			// The last fifty are linked across the two directories.
			upn := fmt.Sprintf("p%03d@%s.example.com", n, source)
			if n >= 200 {
				upn = fmt.Sprintf("p%03d@example.com", n)
			}
			listed[fmt.Sprintf("%s-%03d", source, n)] = Listed{Name: name, SignIn: upn, Role: RoleHost, UPN: upn, Mail: upn}
		}
		syncList(t, s, source, listed)
	}
	all, err := s.Users(ctx, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for i, u := range all {
		if i%7 == 0 {
			if err := s.SetUserSites(ctx, u.ID, []string{"NYC", "STL"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	centum := 0
	for _, u := range all {
		if strings.Contains(strings.ToLower(u.Name), "centum") {
			centum++
		}
	}
	if centum != 100 {
		t.Fatalf("the accounts with \"centum\" in their name: %d, want 100", centum)
	}
	for _, c := range []struct {
		find string
		most int
	}{
		{"", 101}, {"", 0}, {"", 1}, {"nobody", 101}, {"\u00e9mile", 101}, {"\u00c9MILE", 3},
		{"centum", 101}, {"centum", 100}, {"centum", 99}, {"host", 101}, {"host", 0}, {"local", 101}, {"p01", 101},
	} {
		got, err := s.Users(ctx, c.find, c.most)
		if err != nil {
			t.Fatal(err)
		}
		limit := c.most
		if limit == 0 {
			limit = -1
		}
		rows, err := s.read.QueryContext(ctx, usersReference, strings.ToLower(c.find), limit)
		want, err := collect(rows, err, scanUser)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("Users(%q, %d): %d accounts, want the %d of the sorting statement in its order", c.find, c.most, len(got), len(want))
		}
		if c.find == "centum" && len(got) != min(c.most, 100) {
			t.Errorf("Users(%q, %d): %d accounts, want %d", c.find, c.most, len(got), min(c.most, 100))
		}
	}
	// The page's accounts are read by their key once chosen.
	if plan := queryPlan(t, s.read, usersQuery, "", 101); !strings.Contains(plan, "SEARCH u USING INTEGER PRIMARY KEY (rowid=?)") {
		t.Errorf("the query plan of Users does not read the chosen accounts by their key:\n%s", plan)
	}
}
