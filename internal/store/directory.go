package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
)

// MaxSuggested is how many names a tablet suggests at one site.
const MaxSuggested = 1000

// Person is one of a site's people: someone a guest may be visiting there.
type Person struct {
	// Key is what makes two of a site's people two: the user principal name
	// in lower case, which one person has in both directories, and for
	// someone without one a name nobody else has.
	Key string
	// Name is the display name, which is all a tablet is given of anyone.
	Name string
	// Mail is the address a message for the person goes to, UPN their user
	// principal name and Entra their object ID in Entra ID. Each is empty
	// where nothing gave one.
	Mail, UPN, Entra string
}

// Hint is what tells two people of one name apart, where there is anything
// that does: the user principal name, else the address.
func (p Person) Hint() string {
	return cmp.Or(p.UPN, p.Mail)
}

// SetSitePeople replaces the people read from the directories for one site.
// Nobody leaves the site with none. Someone without a name or a key is left
// out, and of two with one key the first is kept.
func (s *Store) SetSitePeople(ctx context.Context, site string, people []Person) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM site_person WHERE site = ?", site); err != nil {
			return err
		}
		for _, p := range people {
			if p.Name == "" || p.Key == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO site_person (site, person, name, mail, upn, entra)
				VALUES (?, ?, ?, ?, ?, ?)`, site, p.Key, p.Name, p.Mail, p.UPN, p.Entra); err != nil {
				return err
			}
		}
		return nil
	})
}

// hostsOf selects the enabled Hosts assigned to a site as its people: each
// under their user principal name where a directory gave one, so that a
// Host who is in the site's group as well is one person.
const hostsOf = `SELECT COALESCE((SELECT upn FROM user_identity WHERE user_id = u.id AND upn <> '' ORDER BY source LIMIT 1), 'user:' || u.id),
		u.name, u.mail,
		COALESCE((SELECT upn FROM user_identity WHERE user_id = u.id AND upn <> '' ORDER BY source LIMIT 1), ''),
		COALESCE((SELECT subject FROM user_identity WHERE user_id = u.id AND source = 'oidc' LIMIT 1), '')
	FROM user u JOIN user_site a ON a.user_id = u.id
	WHERE a.site = ?1 AND u.role = ?2 AND u.disabled = 0`

// People lists a site's people: those read from its directory groups and
// the enabled Hosts assigned to it, each person once, by name. Where both
// know a person, what the directory's read did not say of them is the
// account's.
func (s *Store) People(ctx context.Context, site string) ([]Person, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT person, name, mail, upn, entra FROM site_person WHERE site = ?1
		UNION ALL `+hostsOf, site, RoleHost)
	found, err := collect(rows, err, func(row scanner) (p Person, err error) {
		return p, row.Scan(&p.Key, &p.Name, &p.Mail, &p.UPN, &p.Entra)
	})
	if err != nil {
		return nil, err
	}
	at := map[string]int{}
	people := found[:0]
	for _, p := range found {
		i, known := at[p.Key]
		if !known {
			at[p.Key] = len(people)
			people = append(people, p)
			continue
		}
		one := &people[i]
		one.Mail, one.UPN, one.Entra = cmp.Or(one.Mail, p.Mail), cmp.Or(one.UPN, p.UPN), cmp.Or(one.Entra, p.Entra)
	}
	slices.SortStableFunc(people, func(a, b Person) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.Key, b.Key))
	})
	return people, nil
}

// Suggestions lists the names a site's tablet suggests for who a guest is
// visiting: the names of the site's people, each once, MaxSuggested at
// most.
func (s *Store) Suggestions(ctx context.Context, site string) ([]string, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT name FROM site_person WHERE site = ?1
		UNION
		SELECT u.name FROM user u JOIN user_site a ON a.user_id = u.id
		WHERE a.site = ?1 AND u.role = ?2 AND u.disabled = 0
		ORDER BY 1 COLLATE NOCASE LIMIT ?3`, site, RoleHost, MaxSuggested)
	return collect(rows, err, scanText)
}
