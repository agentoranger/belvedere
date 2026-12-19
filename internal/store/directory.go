package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
)

// MaxSuggested is the maximum number of names a tablet suggests at one site.
const MaxSuggested = 1000

// Person is one of a site's people: someone a guest may visit there.
type Person struct {
	// Key identifies a person within a site: the user principal name in
	// lower case, which is the same for a person in both directories, or,
	// for someone without one, a name that nobody else has.
	Key string
	// Name is the display name. It is the only information about a person
	// that a tablet receives.
	Name string
	// Mail is the address that messages for the person are sent to, UPN is
	// the user principal name, and Entra is the object ID in Entra ID. Each
	// is empty if no source provided it.
	Mail, UPN, Entra string
}

// Hint returns what distinguishes two people with the same name, if anything
// does: the user principal name, or else the email address.
func (p Person) Hint() string {
	return cmp.Or(p.UPN, p.Mail)
}

// SetSitePeople replaces the people read from the directories for one site.
// An empty list leaves the site with no such people. A person without a
// name or a key is skipped, and of two people with the same key the first
// is kept.
//
// Only the rows that differ are written: a person who left is deleted, one
// who came is inserted, and one whose values changed is updated. Every
// site is synced every day and its people rarely change, so deleting and
// inserting them all made each sync's transactions, and the write-ahead log,
// as large as the groups.
func (s *Store) SetSitePeople(ctx context.Context, site string, people []Person) error {
	listed := make(map[string]Person, len(people))
	for _, p := range people {
		if _, seen := listed[p.Key]; !seen && p.Name != "" && p.Key != "" {
			listed[p.Key] = p
		}
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT person, name, mail, upn, entra FROM site_person WHERE site = ?", site)
		stored, err := collect(rows, err, func(row scanner) (p Person, err error) {
			return p, row.Scan(&p.Key, &p.Name, &p.Mail, &p.UPN, &p.Entra)
		})
		if err != nil {
			return err
		}
		var left []string
		known := make(map[string]bool, len(stored))
		for _, p := range stored {
			known[p.Key] = true
			now, still := listed[p.Key]
			switch {
			case !still:
				left = append(left, p.Key)
			case now != p:
				if _, err := tx.ExecContext(ctx, "UPDATE site_person SET name = ?, mail = ?, upn = ?, entra = ? WHERE site = ? AND person = ?",
					now.Name, now.Mail, now.UPN, now.Entra, site, p.Key); err != nil {
					return err
				}
			}
		}
		// A site whose people have all left, as at the first sync of a site
		// that had only the names of an earlier release, is emptied at once.
		if len(left) > 0 && len(left) == len(stored) {
			left = nil
			if _, err := tx.ExecContext(ctx, "DELETE FROM site_person WHERE site = ?", site); err != nil {
				return err
			}
		}
		for _, key := range left {
			if _, err := tx.ExecContext(ctx, "DELETE FROM site_person WHERE site = ? AND person = ?", site, key); err != nil {
				return err
			}
		}
		for _, p := range people {
			if first, ok := listed[p.Key]; !ok || first != p || known[p.Key] {
				continue
			}
			known[p.Key] = true
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO site_person (site, person, name, mail, upn, entra)
				VALUES (?, ?, ?, ?, ?, ?)`, site, p.Key, p.Name, p.Mail, p.UPN, p.Entra); err != nil {
				return err
			}
		}
		return nil
	})
}

// OnePerKey merges the people who have the same key into one entry each,
// in the order in which each key is first listed. The first entry of a key
// provides the name, and each later one fills in the values that are still
// empty. The directory sync merges a person whom both directories list this
// way, and People merges a person who is in a site's group and is one of
// its Hosts.
func OnePerKey(people []Person) []Person {
	at := map[string]int{}
	once := make([]Person, 0, len(people))
	for _, p := range people {
		i, known := at[p.Key]
		if !known {
			at[p.Key] = len(once)
			once = append(once, p)
			continue
		}
		one := &once[i]
		one.Mail, one.UPN, one.Entra = cmp.Or(one.Mail, p.Mail), cmp.Or(one.UPN, p.UPN), cmp.Or(one.Entra, p.Entra)
	}
	return once
}

// hostsOf selects the enabled Hosts as the people of the sites they are
// assigned to. Each is keyed by the user principal name if a directory
// provided one, so that a Host who is also in the site's group appears as
// one person. The condition on the site follows it.
const hostsOf = `SELECT a.site, COALESCE((SELECT upn FROM user_identity WHERE user_id = u.id AND upn <> '' ORDER BY source LIMIT 1), 'user:' || u.id),
		u.name, u.mail,
		COALESCE((SELECT upn FROM user_identity WHERE user_id = u.id AND upn <> '' ORDER BY source LIMIT 1), ''),
		COALESCE((SELECT subject FROM user_identity WHERE user_id = u.id AND source = 'oidc' LIMIT 1), '')
	FROM user u JOIN user_site a ON a.user_id = u.id
	WHERE u.role = ? AND u.disabled = 0 AND a.site `

// People lists a site's people: those read from its directory groups and
// the enabled Hosts assigned to it, each person once, sorted by name. Where
// a person comes from both sources, any field the directory sync left empty
// is taken from the user account.
func (s *Store) People(ctx context.Context, site string) ([]Person, error) {
	people, err := s.PeopleOf(ctx, []string{site})
	return people[site], err
}

// PeopleOf lists the people of each given site, by site, as People lists
// them for one. The Expected Guests page lists the people of all of a
// user's sites, so all sites are read in one query. A site without people
// has no entry.
func (s *Store) PeopleOf(ctx context.Context, sites []string) (map[string][]Person, error) {
	type sited struct {
		site string
		Person
	}
	in, args := among(sites)
	rows, err := s.read.QueryContext(ctx, `SELECT site, person, name, mail, upn, entra FROM site_person WHERE site `+in+`
		UNION ALL `+hostsOf+in, slices.Concat(args, []any{RoleHost}, args)...)
	found, err := collect(rows, err, func(row scanner) (p sited, err error) {
		return p, row.Scan(&p.site, &p.Key, &p.Name, &p.Mail, &p.UPN, &p.Entra)
	})
	if err != nil {
		return nil, err
	}
	people := map[string][]Person{}
	for _, p := range found {
		people[p.site] = append(people[p.site], p.Person)
	}
	for site, listed := range people {
		listed = OnePerKey(listed)
		slices.SortStableFunc(listed, func(a, b Person) int {
			return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.Key, b.Key))
		})
		people[site] = listed
	}
	return people, nil
}

// Suggestions lists the names a site's tablet suggests for the person a
// guest is visiting: the names of the site's people, each once, at most
// MaxSuggested.
func (s *Store) Suggestions(ctx context.Context, site string) ([]string, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT name FROM site_person WHERE site = ?1
		UNION
		SELECT u.name FROM user u JOIN user_site a ON a.user_id = u.id
		WHERE a.site = ?1 AND u.role = ?2 AND u.disabled = 0
		ORDER BY 1 COLLATE NOCASE LIMIT ?3`, site, RoleHost, MaxSuggested)
	return collect(rows, err, scanText)
}
