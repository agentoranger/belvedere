package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
)

// Identity is a person's identity in one directory.
type Identity struct {
	Source string
	// Subject is the directory's permanent identifier for the person, which
	// a rename does not change.
	Subject string
	// SignIn is the name the person signs in with in that directory, and
	// UPN is their user principal name, if the directory provided one.
	SignIn string
	UPN    string
	// SID is the security identifier of the Active Directory account, if
	// the directory provided one.
	SID string
	// Unlinked marks an account that an Administrator unlinked from the
	// person it was linked to. A name does not link it again.
	Unlinked bool
}

// The separators between and within a person's identities in the text that
// one query returns. Neither character occurs in any directory value.
const (
	betweenIdentities = "\x1e"
	withinAnIdentity  = "\x1f"
)

// identities parses the text that the user columns' query builds from a
// person's identities.
func identities(text string) []Identity {
	if text == "" {
		return nil
	}
	var list []Identity
	for one := range strings.SplitSeq(text, betweenIdentities) {
		parts := strings.Split(one, withinAnIdentity)
		if len(parts) == 6 {
			list = append(list, Identity{
				Source: parts[0], Subject: parts[1], SignIn: parts[2], UPN: parts[3], SID: parts[4], Unlinked: parts[5] == "1",
			})
		}
	}
	return list
}

// place finds the row of the person a directory names, or creates it, and
// updates the identity. It is the only way a directory's person is matched
// to a row, both at sign-in and during a directory sync:
//
//  1. A known identity belongs to its existing row.
//  2. An unknown identity belongs to the row of the person with the same
//     Active Directory account, matched by security identifier.
//  3. Otherwise it belongs to the row of the single person with the same
//     user principal name.
//  4. Otherwise it belongs to the row of the single person whose user
//     principal name or email address is this identity's email address,
//     or whose email address is this identity's user principal name.
//  5. Otherwise it gets a new row.
//
// If a known identity turns out to belong to a person who also has a second
// row, the two rows are merged.
//
// place also corrects a link. Two accounts that a name linked while one of
// them had no security identifier are unlinked once both have one and the
// two differ: they are two Active Directory accounts, so two people. The
// account is then placed again as an unknown identity. Only an account's
// first identifier is compared. A later change of identifier, as when the
// account moves to another domain, says nothing about the other account,
// which keeps the earlier identifier until its own directory provides the
// new one.
//
// moved says which other rows changed. A local account has no identity, so
// no identity is ever placed in a local account's row.
func place(ctx context.Context, tx *sql.Tx, source, subject string, said Listed, now time.Time) (id int64, moved Moved, err error) {
	upn, mail := strings.ToLower(said.UPN), strings.ToLower(said.Mail)
	if said.Was != "" && said.Was != subject {
		if moved.Joined, err = adopt(ctx, tx, source, said.Was, subject); err != nil {
			return 0, Moved{}, err
		}
	}
	var kept names
	var unlinked bool
	err = tx.QueryRowContext(ctx, "SELECT user_id, upn, mail, sid, unlinked FROM user_identity WHERE source = ? AND subject = ?",
		source, subject).Scan(&id, &kept.upn, &kept.mail, &kept.sid, &unlinked)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, Moved{}, err
	}
	// A value that a directory's list leaves empty is one the account no
	// longer has (see Listed), and it no longer links. A sign-in may not
	// provide a value at all: an Entra ID sign-in learns no email address.
	// The stored value is then used. No Entra ID list provides a security
	// identifier, so the one that a sign-in stored stays.
	by := names{upn: upn, mail: mail, sid: cmp.Or(said.SID, kept.sid)}
	if !said.whole {
		by.upn, by.mail = cmp.Or(upn, kept.upn), cmp.Or(mail, kept.mail)
	}
	stored := by
	// A name that the directory's own list gives to someone else as well
	// identifies neither of them, and no name links an account that an
	// Administrator unlinked.
	if said.sharedUPN || unlinked {
		by.upn = ""
	}
	if said.sharedMail || unlinked {
		by.mail = ""
	}
	// A person who has an identity in every other directory has no second
	// row to find, so samePerson is not asked: at a sync that is nearly
	// everyone a directory lists. The same statement reports whether one of
	// those identities has a security identifier that differs from the first
	// one this identity is given.
	var elsewhere int
	var differs bool
	if id != 0 {
		var first string
		if kept.sid == "" {
			first = said.SID
		}
		err = tx.QueryRowContext(ctx, `SELECT COUNT(DISTINCT source), COALESCE(MAX(?1 <> '' AND sid <> '' AND sid <> ?1), 0)
			FROM user_identity WHERE user_id = ?2 AND source <> ?3`, first, id, source).Scan(&elsewhere, &differs)
		if err != nil {
			return 0, Moved{}, err
		}
	}
	var made int64
	if differs {
		moved.Unlinked, elsewhere = id, 0
		if made, err = unlink(ctx, tx, id, now); err != nil {
			return 0, Moved{}, err
		}
		if source == SourceOIDC {
			id = made
		}
	}
	var other int64
	if elsewhere < directories-1 {
		if other, err = samePerson(ctx, tx, source, subject, id, by); err != nil {
			return 0, Moved{}, err
		}
	}
	switch {
	case id != 0 && other != 0:
		var gone int64
		if id, gone, err = join(ctx, tx, id, other); err != nil {
			return 0, Moved{}, err
		}
		// The row that unlink made a moment ago was never visible, so its
		// removal is not reported.
		if gone != made {
			moved.Joined = gone
		}
	case other != 0:
		id = other
	case id == 0:
		if err = release(ctx, tx, source, subject); err != nil {
			return 0, Moved{}, err
		}
		// A row that still has this source and subject has no identity at
		// all: it comes from a database that stored none. It was created
		// for this account, and the account takes it.
		err = tx.QueryRowContext(ctx, `INSERT INTO user (source, subject, name, role, created_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (source, subject) DO UPDATE SET name = excluded.name RETURNING id`,
			source, subject, said.Name, said.Role, formatTime(now)).Scan(&id)
		if err != nil {
			return 0, Moved{}, err
		}
	}
	// Only a security identifier finds an account that an Administrator
	// unlinked, and a link that it makes ends the separation.
	if other != 0 {
		if _, err = tx.ExecContext(ctx, "UPDATE user_identity SET unlinked = 0 WHERE user_id = ? AND unlinked <> 0", id); err != nil {
			return 0, Moved{}, err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO user_identity (source, subject, user_id, sign_in, upn, mail, sid) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (source, subject) DO UPDATE SET user_id = excluded.user_id, sign_in = excluded.sign_in,
			upn = excluded.upn, mail = excluded.mail, sid = excluded.sid`,
		source, subject, id, said.SignIn, stored.upn, stored.mail, stored.sid)
	switch {
	case err != nil:
	case said.Mail != "":
		_, err = tx.ExecContext(ctx, "UPDATE user SET mail = ? WHERE id = ?", said.Mail, id)
	case said.whole && kept.mail != "":
		// The directory removed the account's address. The person keeps an
		// address only while another of their accounts has one.
		_, err = tx.ExecContext(ctx, `UPDATE user SET mail = '' WHERE id = ?1
			AND NOT EXISTS (SELECT 1 FROM user_identity WHERE user_id = ?1 AND mail <> '')`, id)
	}
	return id, moved, err
}

// release takes the given source and subject off a row that no longer has
// that account, and gives the row those of an account it does have. A row
// is created with the source and subject of its first account. If a sync
// removes that account and the row stays with the person's other one, the
// row must not keep the pair. An account that returns is matched like any
// unknown account, by what its directory says now, and two accounts that
// nothing links are two rows. No two rows have the same source and subject,
// so a row that kept the pair would also refuse the account a row of its
// own.
func release(ctx context.Context, tx *sql.Tx, source, subject string) error {
	_, err := tx.ExecContext(ctx, `UPDATE OR IGNORE user SET (source, subject) =
			(SELECT i.source, i.subject FROM user_identity i WHERE i.user_id = user.id ORDER BY i.source, i.subject LIMIT 1)
		WHERE source = ?1 AND subject = ?2
		  AND EXISTS (SELECT 1 FROM user_identity i WHERE i.user_id = user.id)
		  AND NOT EXISTS (SELECT 1 FROM user_identity i WHERE i.user_id = user.id AND i.source = ?1 AND i.subject = ?2)`,
		source, subject)
	return err
}

// Moved says which other rows changed when a directory's person was placed.
// Joined is the row that was removed because it was the same person's, and
// Unlinked is the row that the person's Entra ID account left because the
// two accounts in it were not the same person's. Each is 0 if there was
// none.
type Moved struct{ Joined, Unlinked int64 }

// unlink gives the Entra ID account of a person in both directories a row
// of its own, and returns that row. The Active Directory account keeps the
// person's row with everything that belongs to this application: the sites,
// and the second factor, which is asked for after a password and therefore
// protects that account. The new row has the name, the role and the
// disabled flag of the old one until its own directory states them again,
// no sites, and has never signed in. The sessions that were signed in
// through Entra ID end, because the row they acted for is no longer
// theirs. Each row keeps the email address of its own account.
func unlink(ctx context.Context, tx *sql.Tx, row int64, now time.Time) (made int64, err error) {
	type account struct{ source, subject, mail string }
	var address string
	// The accounts are read with Entra ID's last.
	rows, err := tx.QueryContext(ctx, `SELECT i.source, i.subject, i.mail, u.mail FROM user_identity i JOIN user u ON u.id = i.user_id
		WHERE i.user_id = ? ORDER BY i.source = 'oidc', i.source, i.subject`, row)
	accounts, err := collect(rows, err, func(found scanner) (a account, err error) {
		return a, found.Scan(&a.source, &a.subject, &a.mail, &address)
	})
	if err != nil {
		return 0, err
	}
	if len(accounts) < 2 {
		return 0, ErrNotFound
	}
	stays, leaves := accounts[0], accounts[len(accounts)-1]
	// An identity stores its address in lower case. The row keeps the
	// address as the directory wrote it, where that is the same address.
	written := func(mail string) string {
		if strings.EqualFold(mail, address) {
			return address
		}
		return mail
	}
	// An identity may have no stored address until its directory's next
	// sync. The row then keeps the address it has, unless that is the
	// address of the account that leaves.
	staying := written(stays.mail)
	if stays.mail == "" && !strings.EqualFold(address, leaves.mail) {
		staying = address
	}
	// No two rows share a source and subject. Before the new row is created
	// with those of its account, no other row may hold either pair, and the
	// old row takes those of the account that stays. A row that has a pair
	// and no account at all gives nothing up in release: an older release
	// created it for the account after a rollback, nobody can sign in to it
	// while another row has the account, and it is removed. What it holds is
	// not carried over, because an unlinked account starts with nothing.
	for _, account := range accounts {
		if err = release(ctx, tx, account.source, account.subject); err != nil {
			return 0, err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM user WHERE source = ? AND subject = ?
			AND NOT EXISTS (SELECT 1 FROM user_identity i WHERE i.user_id = user.id)`, account.source, account.subject); err != nil {
			return 0, err
		}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE user SET source = ?, subject = ?, mail = ? WHERE id = ?",
		stays.source, stays.subject, staying, row); err != nil {
		return 0, err
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO user (source, subject, name, role, disabled, mail, created_at)
		SELECT ?, ?, name, role, disabled, ?, ? FROM user WHERE id = ? RETURNING id`,
		leaves.source, leaves.subject, written(leaves.mail), formatTime(now), row).Scan(&made)
	if err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE user_identity SET user_id = ? WHERE source = ? AND subject = ?",
		made, leaves.source, leaves.subject); err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM admin_session WHERE user_id = ? AND source = ?", row, leaves.source)
	return made, err
}

// adopt moves an identity to the subject its source now uses for the
// person, when the record stores it under the subject an earlier version
// read. The source itself states that the two subjects are one account, so
// nothing is guessed. If a directory sync has already listed the person
// under the new subject in a separate row, the two rows are merged, and
// joined returns the row that was removed.
func adopt(ctx context.Context, tx *sql.Tx, source, was, subject string) (joined int64, err error) {
	var old, listed int64
	err = tx.QueryRowContext(ctx, "SELECT user_id FROM user_identity WHERE source = ? AND subject = ?", source, was).Scan(&old)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	err = tx.QueryRowContext(ctx, "SELECT user_id FROM user_identity WHERE source = ? AND subject = ?", source, subject).Scan(&listed)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = tx.ExecContext(ctx, "UPDATE user_identity SET subject = ? WHERE source = ? AND subject = ?", subject, source, was)
	case err == nil:
		if _, err = tx.ExecContext(ctx, "DELETE FROM user_identity WHERE source = ? AND subject = ?", source, was); err == nil && listed != old {
			_, joined, err = join(ctx, tx, old, listed)
		}
	}
	if err != nil {
		return 0, err
	}
	// Move the row's creation pair to the new subject too, so that it names
	// an identity the row has. If another row was already created with the
	// new pair, this row keeps the old pair, which then matches no identity
	// and conflicts with nothing.
	_, err = tx.ExecContext(ctx, "UPDATE OR IGNORE user SET subject = ? WHERE source = ? AND subject = ?", subject, source, was)
	return joined, err
}

// names are the values of an identity that can show which person in the
// other directory it is: the user principal name and the email address,
// both in lower case, and the security identifier of the Active Directory
// account.
type names struct{ upn, mail, sid string }

// samePerson returns the single other row that is the person a directory
// names, or 0. The best anchor that finds exactly one row decides:
//
//   - the security identifier, where both directories provide one;
//   - then the user principal name;
//   - then the email address, compared with the other directory's user
//     principal names and email addresses, and the user principal name
//     compared with its email addresses. This links two accounts of one
//     person that no security identifier connects and whose user principal
//     names differ, such as an administrative account that exists
//     separately in each directory.
//
// A name is limited in what it links:
//
//   - It never decides against two security identifiers that differ.
//   - It never links an account that an Administrator unlinked. Such an
//     account still counts as having the name, so a name that it shares
//     with another account links neither of them.
//   - A value that more than one row has matches nobody.
//   - A value that this directory itself gives to a second account matches
//     nobody: a user principal name that another of its accounts has, or an
//     email address that another of its accounts has as its address or as
//     its user principal name. An administrative account whose address is
//     the mailbox of the person's everyday account is therefore not taken
//     for that account.
//
// The other row must have no identity from this directory, and must share
// no directory with own, the person's current row: two identities in the
// same directory are two different people.
func samePerson(ctx context.Context, tx *sql.Tx, source, subject string, own int64, by names) (int64, error) {
	// alone reports whether no second account of this directory has the
	// value in any of the given columns. It is asked only about a value
	// that found someone, which for most people at a sync is none.
	alone := func(value string, columns []string) (bool, error) {
		for _, column := range columns {
			var second bool
			if err := tx.QueryRowContext(ctx, secondAccountQuery(column), value, source, subject).Scan(&second); err != nil || second {
				return false, err
			}
		}
		return true, nil
	}
	// A lookup compares a value of this identity with a column of the other
	// directory's identities. mine are the columns in which no second
	// account of this directory may have the value.
	type lookup struct {
		column, value string
		mine          []string
	}
	// A match is a row that a lookup found, and whether the account that
	// has the value is one that an Administrator unlinked.
	type match struct {
		row      int64
		unlinked bool
	}
	asUPN, asMail := []string{"upn"}, []string{"upn", "mail"}
	asked := map[[2]string][]match{}
	for rung, lookups := range [][]lookup{
		{{"sid", by.sid, nil}},
		{{"upn", by.upn, asUPN}},
		{{"upn", by.mail, asMail}, {"mail", by.upn, asUPN}, {"mail", by.mail, asMail}},
	} {
		var found []match
		for _, look := range lookups {
			if look.value == "" {
				continue
			}
			// An address that is also the user principal name was looked up
			// as that already, and that answer is used again. This is right
			// only in the order of the lookups above: of two lookups with
			// the same column and value, the first has the shorter list in
			// mine (asUPN before asMail), and a rung merges what its lookups
			// find. The second lookup then finds only rows that the first
			// was entitled to. In the other order the stricter answer would
			// be stored: an everyday account whose user principal name is
			// its address would match nobody while an administrative account
			// has that address.
			key := [2]string{look.column, look.value}
			matches, done := asked[key]
			if !done {
				args := []any{look.value, source, own, source}
				unlessSID := by.sid != ""
				if unlessSID {
					args = append(args, by.sid)
				}
				rows, err := tx.QueryContext(ctx, samePersonQuery(look.column, unlessSID), args...)
				if matches, err = collect(rows, err, func(row scanner) (m match, err error) { return m, row.Scan(&m.row, &m.unlinked) }); err != nil {
					return 0, err
				}
				if len(matches) > 0 {
					if ok, err := alone(look.value, look.mine); err != nil {
						return 0, err
					} else if !ok {
						matches = nil
					}
				}
				asked[key] = matches
			}
			for _, m := range matches {
				if !slices.ContainsFunc(found, func(have match) bool { return have.row == m.row }) {
					found = append(found, m)
				}
			}
		}
		// Only the first rung, the security identifier, links an account
		// that an Administrator unlinked.
		if len(found) != 1 || rung > 0 && found[0].unlinked {
			continue
		}
		var shared int
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_identity a JOIN user_identity b ON b.source = a.source
			WHERE a.user_id = ? AND b.user_id = ?`, own, found[0].row).Scan(&shared)
		if err != nil {
			return 0, err
		}
		if shared == 0 {
			return found[0].row, nil
		}
	}
	return 0, nil
}

// secondAccountQuery returns the statement that reports whether a directory
// has the given value in a column of an account other than the given one.
// Like samePersonQuery, it repeats the condition of the column's partial
// index, so that it reads only that index.
func secondAccountQuery(column string) string {
	return `SELECT EXISTS (SELECT 1 FROM user_identity o
		WHERE o.` + column + ` = ? AND o.` + column + ` <> '' AND o.source = ? AND o.subject <> ?)`
}

// samePersonQuery returns the statement that lists the rows, at most two,
// that have the given value in a column of an identity from another
// directory, and no identity from this one. Each row comes with whether
// that identity is one that an Administrator unlinked. With unlessSID, a
// row is left out if any of its identities has a security identifier other
// than the given one.
//
// The directory sync runs the statement a few times for every person a
// directory lists, inside one write transaction, so it must read only the
// rows that match. The column's index does that, and SQLite uses a partial
// index only for a statement that repeats the index's own condition, which
// is why the statement says that the column is not empty. The row's other
// identities are looked up through the row, not through the directory: a
// directory has as many identities as it lists people.
func samePersonQuery(column string, unlessSID bool) string {
	query := `SELECT i.user_id, MAX(i.unlinked) FROM user_identity i
		WHERE i.` + column + ` = ? AND i.` + column + ` <> '' AND i.source <> ? AND i.user_id <> ?
		  AND NOT EXISTS (SELECT 1 FROM user_identity s WHERE s.user_id = i.user_id AND s.source = ?)`
	if unlessSID {
		query += ` AND NOT EXISTS (SELECT 1 FROM user_identity x WHERE x.user_id = i.user_id AND x.sid <> '' AND x.sid <> ?)`
	}
	return query + " GROUP BY i.user_id LIMIT 2"
}

// join merges two rows that are the same person into one, and returns the
// row that is kept and the row that is deleted. The row that has signed in
// is kept; if both or neither have, the older row is kept. The kept row
// takes the other row's identities and sites, its second factor and its
// email address if it has none of its own, and its disabled flag: an
// account an Administrator disabled stays disabled under either name. The
// other row's sessions end when it is deleted.
func join(ctx context.Context, tx *sql.Tx, a, b int64) (keep, drop int64, err error) {
	var seenA, seenB bool
	err = tx.QueryRowContext(ctx, `SELECT (SELECT seen_at IS NOT NULL FROM user WHERE id = ?),
		(SELECT seen_at IS NOT NULL FROM user WHERE id = ?)`, a, b).Scan(&seenA, &seenB)
	if err != nil {
		return 0, 0, err
	}
	keep, drop = min(a, b), max(a, b)
	if seenA != seenB {
		keep, drop = a, b
		if seenB {
			keep, drop = b, a
		}
	}
	for _, statement := range []string{
		`UPDATE user_identity SET user_id = ?1 WHERE user_id = ?2`,
		`INSERT OR IGNORE INTO user_site (user_id, site) SELECT ?1, site FROM user_site WHERE user_id = ?2`,
		`UPDATE user SET disabled = MAX(disabled, (SELECT disabled FROM user WHERE id = ?2)),
			totp_key = COALESCE(totp_key, (SELECT totp_key FROM user WHERE id = ?2)),
			totp_step = CASE WHEN totp_key IS NULL THEN (SELECT totp_step FROM user WHERE id = ?2) ELSE totp_step END,
			mail = CASE WHEN mail = '' THEN (SELECT mail FROM user WHERE id = ?2) ELSE mail END,
			seen_at = (SELECT MAX(seen_at) FROM user WHERE id IN (?1, ?2))
			WHERE id = ?1`,
		`DELETE FROM user WHERE id = ?2`,
	} {
		if _, err := tx.ExecContext(ctx, statement, keep, drop); err != nil {
			return 0, 0, err
		}
	}
	return keep, drop, nil
}
