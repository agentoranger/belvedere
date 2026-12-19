package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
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

// Listed returns the text that lists the person for a Host to choose, and
// that a Host submits back: the name, followed by the hint in parentheses.
// listedText is the same text in SQL.
func (p Person) Listed() string {
	if hint := p.Hint(); hint != "" {
		return p.Name + " (" + hint + ")"
	}
	return p.Name
}

// listedText is Listed in SQL, for a statement that selects a person's
// columns under their own names.
const listedText = `name || CASE WHEN upn <> '' THEN ' (' || upn || ')' WHEN mail <> '' THEN ' (' || mail || ')' ELSE '' END`

// accountsOf selects, for each entry of a JSON array of people that has
// one, its index and the user whose identity the person's directory entry
// is. An
// entry is [object ID in Entra ID, user principal name in lower case,
// Active Directory identifier], and the account is the one of the Entra ID
// identity with that object ID, otherwise of the identity with that user
// principal name, otherwise of the Active Directory identity. Migration 21
// finds the accounts of the people that a sync stored before it in the same
// way. One statement for the whole list adds 2.7 ms to the sync of a site
// of 1,000 people who did not change, where a statement for each person
// added 30 ms.
const accountsOf = `SELECT at, account FROM (SELECT j.key AS at, COALESCE(
	(SELECT user_id FROM user_identity WHERE source = 'oidc' AND subject = j.entra AND j.entra <> ''),
	(SELECT user_id FROM user_identity WHERE upn = j.upn AND upn <> '' ORDER BY source LIMIT 1),
	(SELECT user_id FROM user_identity WHERE source = 'ldap' AND subject = j.ldap AND j.ldap <> '')) AS account
FROM (SELECT key, value ->> 0 AS entra, value ->> 1 AS upn, value ->> 2 AS ldap FROM json_each(?)) j)
WHERE account IS NOT NULL`

// sited is one of a site's people as a sync stores them: with the account
// the person's directory entry is an identity of, or 0 for none.
type sited struct {
	Person
	account int64
}

// orNull stores an account of 0 as no account.
func orNull(account int64) any {
	if account == 0 {
		return nil
	}
	return account
}

// SetSitePeople replaces the people read from the directories for one site.
// An empty list leaves the site with no such people. A person without a
// name or a key is skipped, and of two people with the same key the first
// is kept.
//
// Each person is linked to the account their directory entry is an
// identity of (accountsOf). The entries of one account are one person: the
// first entry provides the key and the name, and each later one fills in
// the values that are still empty, as OnePerKey does for one key. The two
// accounts of a person that an email address linked have different user
// principal names, so only the account makes their two entries one.
//
// Only the rows that differ are written: a person who left is deleted, one
// who came is inserted, and one whose values changed is updated. Every
// site is synced every day and its people rarely change, so deleting and
// inserting them all made each sync's transactions, and the write-ahead log,
// as large as the groups.
func (s *Store) SetSitePeople(ctx context.Context, site string, people []Person) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var kept []Person
		var asked [][3]string
		seen := make(map[string]bool, len(people))
		for _, p := range people {
			if seen[p.Key] || p.Name == "" || p.Key == "" {
				continue
			}
			seen[p.Key] = true
			// The key of a person without a user principal name is the
			// directory and its identifier for them.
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
				one.Mail, one.UPN, one.Entra = cmp.Or(one.Mail, p.Mail), cmp.Or(one.UPN, p.UPN), cmp.Or(one.Entra, p.Entra)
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
					now.Name, now.Mail, now.UPN, now.Entra, orNull(now.account), site, p.Key); err != nil {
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
		for _, key := range order {
			if known[key] {
				continue
			}
			p := listed[key]
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO site_person (site, person, name, mail, upn, entra, user_id)
				VALUES (?, ?, ?, ?, ?, ?, ?)`, site, p.Key, p.Name, p.Mail, p.UPN, p.Entra, orNull(p.account)); err != nil {
				return err
			}
		}
		return nil
	})
}

// OnePerKey merges the people who have the same key into one entry each,
// in the order in which each key is first listed. The first entry of a key
// provides the name, and each later one fills in the values that are still
// empty. The directory sync merges a person whom both directories list
// under one user principal name this way.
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

// hosts is the condition on the users u, assigned to the site ?1 as a, who
// are the site's Hosts: the enabled users of the role ?2, other than an
// account that one of the site's people from the directories is linked to,
// who is that person already.
const hosts = `a.site = ?1 AND u.role = ?2 AND u.disabled = 0
	AND NOT EXISTS (SELECT 1 FROM site_person p WHERE p.user_id = u.id AND p.site = ?1)`

// sitePeople selects the people of the site ?1, given the role ?2 of a Host,
// each person once, under the column names of site_person. A member of the
// site's directory groups takes any value that the sync left empty from the
// account they are linked to: the address, the first user principal name
// and the Entra ID object ID. A Host has the same values, and is keyed by
// the user principal name if a directory provided one.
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

// People lists a site's people: those read from its directory groups and
// the enabled Hosts assigned to it, each person once, sorted by name.
func (s *Store) People(ctx context.Context, site string) ([]Person, error) {
	return s.FindPeople(ctx, site, "", 0)
}

// FindPeople lists the people of a site, as People does, that a search
// finds, and at most most of them; a most of 0 has no limit. A search finds
// a person whose name, user principal name or email address, or whose text
// as Listed gives it, contains its text, ignoring case. An empty search
// finds everyone.
//
// A site has at most MaxSuggested people from its directory groups, and
// every Host can be assigned to it, so the search reads one site's people
// and returns the first few: the Expected Guests page offers a Host at most
// a page of them, at any size of an installation.
func (s *Store) FindPeople(ctx context.Context, site, find string, most int) ([]Person, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT person, name, mail, upn, entra FROM (`+sitePeople+`)
		WHERE ?3 = '' OR `+contains+`(`+listedText+` || char(10) || mail, ?3)
		ORDER BY name COLLATE NOCASE, person LIMIT ?4`, site, RoleHost, strings.ToLower(find), cmp.Or(most, -1))
	return collect(rows, err, func(row scanner) (p Person, err error) {
		return p, row.Scan(&p.Key, &p.Name, &p.Mail, &p.UPN, &p.Entra)
	})
}

// Suggestions lists the names a site's tablet suggests for the person a
// guest is visiting: the names of the site's people, each once, at most
// MaxSuggested.
func (s *Store) Suggestions(ctx context.Context, site string) ([]string, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT name FROM site_person WHERE site = ?1
		UNION
		SELECT u.name FROM user u JOIN user_site a ON a.user_id = u.id WHERE `+hosts+`
		ORDER BY 1 COLLATE NOCASE LIMIT ?3`, site, RoleHost, MaxSuggested)
	return collect(rows, err, scanText)
}
