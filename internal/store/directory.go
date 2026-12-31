package store

import (
	"cmp"
	"context"
	"encoding/json"
	"strings"
)

// MaxSuggested is the maximum number of names a tablet suggests at one site.
const MaxSuggested = 1000

// Person is one of a site's people: someone a guest may visit there.
type Person struct {
	// Key identifies a person within a site: the lowercase user principal
	// name, the same in both directories, or else a name unique to them.
	Key string
	// Name is the display name, the only thing about a person a tablet
	// receives.
	Name string
	// Mail is where messages for the person go; Entra is the Entra ID
	// object ID. Each is empty if no source provided it.
	Mail, UPN, Entra string
}

// Hint returns what tells two people of one name apart: the UPN, or else
// the email address.
func (p Person) Hint() string {
	return cmp.Or(p.UPN, p.Mail)
}

// InTeams names the person as Teams takes it: by object ID, or by UPN for a
// user listed only by Active Directory, as both directories share it. It is
// empty for a person whom Teams cannot reach, which told says in SQL.
func (p Person) InTeams() string {
	return cmp.Or(p.Entra, p.UPN)
}

// add fills what the person lacks from another entry of the same person. The
// entry that was read first keeps what it has.
func (p *Person) add(other Person) {
	p.Mail, p.UPN, p.Entra = cmp.Or(p.Mail, other.Mail), cmp.Or(p.UPN, other.UPN), cmp.Or(p.Entra, other.Entra)
}

// Listed returns the text a Host chooses a person by and submits back: the
// name, then the hint in parentheses.
func (p Person) Listed() string {
	if hint := p.Hint(); hint != "" {
		return p.Name + " (" + hint + ")"
	}
	return p.Name
}

// listedText is Listed in SQL, over a person's columns by their own names.
const listedText = `name || CASE WHEN upn <> '' THEN ' (' || upn || ')' WHEN mail <> '' THEN ' (' || mail || ')' ELSE '' END`

// accountsOf selects, for each entry of a JSON array of [Entra object ID,
// lowercase UPN, Active Directory identifier], its index and the account
// whose identity matches: by Entra ID, else by UPN, else by Active
// Directory. Migration 21 matches the same way. One statement for the list
// adds 2.7 ms to syncing an unchanged site of 1,000 people; one per person
// added 30 ms.
const accountsOf = `SELECT at, account FROM (SELECT j.key AS at, COALESCE(
	(SELECT user_id FROM user_identity WHERE source = 'oidc' AND subject = j.entra AND j.entra <> ''),
	(SELECT user_id FROM user_identity WHERE upn = j.upn AND upn <> '' ORDER BY source LIMIT 1),
	(SELECT user_id FROM user_identity WHERE source = 'ldap' AND subject = j.ldap AND j.ldap <> '')) AS account
FROM (SELECT key, value ->> 0 AS entra, value ->> 1 AS upn, value ->> 2 AS ldap FROM json_each(?)) j)
WHERE account IS NOT NULL`

// sited is a site's person as a sync stores them, with their linked account
// or 0.
type sited struct {
	Person
	account int64
}

// SetSitePeople replaces a site's people from the directories. A person
// without a name or key is skipped; of two with one key the first is kept.
//
// Each person is linked to the account their entry is an identity of
// (accountsOf), and the entries of one account merge as OnePerKey merges a
// key: two identities linked by email have different UPNs, so only the
// account makes them one person.
//
// Only differing rows are written, since every site syncs daily and rarely
// changes; rewriting all made each transaction and the WAL as large as the
// groups.
func (s *Store) SetSitePeople(ctx context.Context, site string, people []Person) error {
	return s.compiledTx(ctx, func(tx *compiled) error {
		var kept []Person
		var asked [][3]string
		seen := make(map[string]bool, len(people))
		for _, p := range people {
			if seen[p.Key] || p.Name == "" || p.Key == "" {
				continue
			}
			seen[p.Key] = true
			// Without a UPN, the key is the directory and its identifier.
			ldap := ""
			if subject, ok := strings.CutPrefix(p.Key, SourceLDAP+":"); ok {
				ldap = subject
			}
			kept = append(kept, p)
			asked = append(asked, [3]string{p.Entra, strings.ToLower(p.UPN), ldap})
		}
		accounts := make([]int64, len(kept))
		if len(kept) > 0 {
			list, err := json.Marshal(asked)
			if err != nil {
				return err
			}
			rows, err := tx.QueryContext(ctx, accountsOf, string(list))
			found, err := collect(rows, err, func(row scanner) (a [2]int64, err error) {
				return a, row.Scan(&a[0], &a[1])
			})
			if err != nil {
				return err
			}
			for _, a := range found {
				accounts[a[0]] = a[1]
			}
		}
		var order []string
		listed := make(map[string]sited, len(kept))
		of := map[int64]string{}
		for i, p := range kept {
			account := accounts[i]
			if key, known := of[account]; known {
				one := listed[key]
				one.add(p)
				listed[key] = one
				continue
			}
			if account != 0 {
				of[account] = p.Key
			}
			listed[p.Key] = sited{p, account}
			order = append(order, p.Key)
		}
		rows, err := tx.QueryContext(ctx, "SELECT person, name, mail, upn, entra, COALESCE(user_id, 0) FROM site_person WHERE site = ?", site)
		stored, err := collect(rows, err, func(row scanner) (p sited, err error) {
			return p, row.Scan(&p.Key, &p.Name, &p.Mail, &p.UPN, &p.Entra, &p.account)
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
				if _, err := tx.ExecContext(ctx, "UPDATE site_person SET name = ?, mail = ?, upn = ?, entra = ?, user_id = ? WHERE site = ? AND person = ?",
					now.Name, now.Mail, now.UPN, now.Entra, intOrNull(now.account), site, p.Key); err != nil {
					return err
				}
			}
		}
		// A site whose people have all left is emptied in one statement.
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
		for _, key := range order {
			if known[key] {
				continue
			}
			p := listed[key]
			// A site removed while its groups were read keeps nobody: no later
			// sync looks at it.
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO site_person (site, person, name, mail, upn, entra, user_id)
				SELECT code, ?, ?, ?, ?, ?, ? FROM site WHERE code = ?`, p.Key, p.Name, p.Mail, p.UPN, p.Entra, intOrNull(p.account), site); err != nil {
				return err
			}
		}
		return nil
	})
}

// OnePerKey merges people of one key, in first-seen order: the first entry
// gives the name and later ones fill empty values. The sync merges a person
// both directories list under one UPN this way.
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
		once[i].add(p)
	}
	return once
}

// hosts selects the Hosts u (assigned to site ?1 as a): enabled users of
// role ?2, except an account a directory person of the site is linked to,
// who is listed as that person.
const hosts = `a.site = ?1 AND u.role = ?2 AND u.disabled = 0
	AND NOT EXISTS (SELECT 1 FROM site_person p WHERE p.user_id = u.id AND p.site = ?1)`

// sitePeople selects site ?1's people once each (Host role ?2), with
// site_person's column names. A directory person takes values the sync left
// empty (mail, first UPN, Entra ID) from their linked account; a Host takes
// the same, keyed by UPN when a directory gave one.
const sitePeople = `SELECT sp.person AS person, sp.name AS name,
		CASE WHEN sp.mail = '' AND sp.user_id IS NOT NULL THEN (SELECT mail FROM user WHERE id = sp.user_id) ELSE sp.mail END AS mail,
		CASE WHEN sp.upn = '' AND sp.user_id IS NOT NULL
			THEN COALESCE((SELECT upn FROM user_identity WHERE user_id = sp.user_id AND upn <> '' ORDER BY source LIMIT 1), '') ELSE sp.upn END AS upn,
		CASE WHEN sp.entra = '' AND sp.user_id IS NOT NULL
			THEN COALESCE((SELECT subject FROM user_identity WHERE user_id = sp.user_id AND source = 'oidc' LIMIT 1), '') ELSE sp.entra END AS entra
	FROM site_person sp WHERE sp.site = ?1
	UNION ALL
	SELECT COALESCE((SELECT upn FROM user_identity WHERE user_id = u.id AND upn <> '' ORDER BY source LIMIT 1), 'user:' || u.id), u.name, u.mail,
		COALESCE((SELECT upn FROM user_identity WHERE user_id = u.id AND upn <> '' ORDER BY source LIMIT 1), ''),
		COALESCE((SELECT subject FROM user_identity WHERE user_id = u.id AND source = 'oidc' LIMIT 1), '')
	FROM user u JOIN user_site a ON a.user_id = u.id WHERE ` + hosts

// People lists a site's directory people and enabled Hosts, each once,
// sorted by name.
func (s *Store) People(ctx context.Context, site string) ([]Person, error) {
	return s.FindPeople(ctx, site, "", 0)
}

// FindPeople lists, as People does, at most most (0: no limit) of a site's
// people whose name, UPN, email or Listed text contains find, ignoring
// case; an empty find matches everyone. It reads one site (at most
// MaxSuggested directory people plus its Hosts), so the Expected Guests
// page stays bounded at any installation size.
func (s *Store) FindPeople(ctx context.Context, site, find string, most int) ([]Person, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT person, name, mail, upn, entra FROM (`+sitePeople+`)
		WHERE ?3 = '' OR `+contains+`(`+listedText+` || char(10) || mail, ?3)
		ORDER BY name COLLATE NOCASE, person LIMIT ?4`, site, RoleHost, strings.ToLower(find), cmp.Or(most, -1))
	return collect(rows, err, func(row scanner) (p Person, err error) {
		return p, row.Scan(&p.Key, &p.Name, &p.Mail, &p.UPN, &p.Entra)
	})
}

// Suggestions lists the distinct names a site's tablet suggests as the
// person visited, at most MaxSuggested.
func (s *Store) Suggestions(ctx context.Context, site string) ([]string, error) {
	rows, err := s.rows(ctx, `SELECT name FROM site_person WHERE site = ?1
		UNION
		SELECT u.name FROM user u JOIN user_site a ON a.user_id = u.id WHERE `+hosts+`
		ORDER BY 1 COLLATE NOCASE LIMIT ?3`, site, RoleHost, MaxSuggested)
	return collect(rows, err, scanText)
}
