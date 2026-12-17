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
		parts := strings.SplitN(one, withinAnIdentity, 4)
		if len(parts) == 4 {
			list = append(list, Identity{Source: parts[0], Subject: parts[1], SignIn: parts[2], UPN: parts[3]})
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
// row, the two rows are merged, and joined returns the row that was
// removed. A local account has no identity, so no identity is ever placed
// in a local account's row.
func place(ctx context.Context, tx *sql.Tx, source, subject string, said Listed, now time.Time) (id, joined int64, err error) {
	upn, mail := strings.ToLower(said.UPN), strings.ToLower(said.Mail)
	if said.Was != "" && said.Was != subject {
		if joined, err = adopt(ctx, tx, source, said.Was, subject); err != nil {
			return 0, 0, err
		}
	}
	// A sign-in or a sync that provides one of the three values not at all
	// is matched by the value that the directory gave earlier.
	var kept names
	err = tx.QueryRowContext(ctx, "SELECT user_id, upn, mail, sid FROM user_identity WHERE source = ? AND subject = ?",
		source, subject).Scan(&id, &kept.upn, &kept.mail, &kept.sid)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, 0, err
	}
	by := names{upn: cmp.Or(upn, kept.upn), mail: cmp.Or(mail, kept.mail), sid: cmp.Or(said.SID, kept.sid)}
	// A name that the directory's own list gives to someone else as well
	// identifies neither of them.
	if said.sharedUPN {
		by.upn = ""
	}
	if said.sharedMail {
		by.mail = ""
	}
	// A person who has an identity in every other directory already has no
	// second row to be found. At a sync that is nearly everyone a directory
	// lists, and no lookup is made for them.
	var elsewhere int
	if id != 0 {
		err = tx.QueryRowContext(ctx, "SELECT COUNT(DISTINCT source) FROM user_identity WHERE user_id = ? AND source <> ?", id, source).Scan(&elsewhere)
		if err != nil {
			return 0, 0, err
		}
	}
	var other int64
	if elsewhere < directories-1 {
		if other, err = samePerson(ctx, tx, source, subject, id, by); err != nil {
			return 0, 0, err
		}
	}
	switch {
	case id != 0 && other != 0:
		if id, joined, err = join(ctx, tx, id, other); err != nil {
			return 0, 0, err
		}
	case other != 0:
		id = other
	case id == 0:
		// The source and subject a row was created with stay on the row when
		// its identity is deleted, so an identity that returns finds that row
		// here.
		err = tx.QueryRowContext(ctx, `INSERT INTO user (source, subject, name, role, created_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (source, subject) DO UPDATE SET name = excluded.name RETURNING id`,
			source, subject, said.Name, said.Role, formatTime(now)).Scan(&id)
		if err != nil {
			return 0, 0, err
		}
	}
	// A sync or a sign-in that provides no user principal name, email
	// address or security identifier keeps the value that another one
	// stored: a directory sync learns no security identifier from Entra ID,
	// and an Entra ID sign-in learns no email address.
	_, err = tx.ExecContext(ctx, `INSERT INTO user_identity (source, subject, user_id, sign_in, upn, mail, sid) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (source, subject) DO UPDATE SET user_id = excluded.user_id, sign_in = excluded.sign_in,
			upn = CASE WHEN excluded.upn = '' THEN upn ELSE excluded.upn END,
			mail = CASE WHEN excluded.mail = '' THEN mail ELSE excluded.mail END,
			sid = CASE WHEN excluded.sid = '' THEN sid ELSE excluded.sid END`,
		source, subject, id, said.SignIn, upn, mail, said.SID)
	if err == nil && said.Mail != "" {
		_, err = tx.ExecContext(ctx, "UPDATE user SET mail = ? WHERE id = ?", said.Mail, id)
	}
	return id, joined, err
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
// A name never decides against two security identifiers that differ. A
// value that more than one row has matches nobody, and neither does a
// value that this directory itself gives to a second account: a user
// principal name that another of its accounts has, or an email address
// that another of its accounts has as its address or as its user principal
// name. An administrative account whose address is the mailbox of the
// person's everyday account is therefore not taken for that account. The
// other row must have no identity from this directory, and must share no
// directory with own, the person's current row: two identities in the same
// directory are two different people.
func samePerson(ctx context.Context, tx *sql.Tx, source, subject string, own int64, by names) (int64, error) {
	// alone reports whether this directory has a value in none of the given
	// columns of a second account. It is asked only about a value that
	// found someone, which for most people at a sync is none.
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
	asUPN, asMail := []string{"upn"}, []string{"upn", "mail"}
	asked := map[[2]string][]int64{}
	for rung, lookups := range [][]lookup{
		{{"sid", by.sid, nil}},
		{{"upn", by.upn, asUPN}},
		{{"upn", by.mail, asMail}, {"mail", by.upn, asUPN}, {"mail", by.mail, asMail}},
	} {
		var found []int64
		for _, look := range lookups {
			if look.value == "" {
				continue
			}
			// An address that is also the user principal name was looked up
			// as that already.
			key := [2]string{look.column, look.value}
			ids, done := asked[key]
			if !done {
				args := []any{look.value, source, own, source}
				unlessSID := rung > 0 && by.sid != ""
				if unlessSID {
					args = append(args, by.sid)
				}
				rows, err := tx.QueryContext(ctx, samePersonQuery(look.column, unlessSID), args...)
				if ids, err = collect(rows, err, func(row scanner) (id int64, err error) { return id, row.Scan(&id) }); err != nil {
					return 0, err
				}
				if len(ids) > 0 {
					if ok, err := alone(look.value, look.mine); err != nil {
						return 0, err
					} else if !ok {
						ids = nil
					}
				}
				asked[key] = ids
			}
			for _, id := range ids {
				if !slices.Contains(found, id) {
					found = append(found, id)
				}
			}
		}
		if len(found) != 1 {
			continue
		}
		var shared int
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_identity a JOIN user_identity b ON b.source = a.source
			WHERE a.user_id = ? AND b.user_id = ?`, own, found[0]).Scan(&shared)
		if err != nil {
			return 0, err
		}
		if shared == 0 {
			return found[0], nil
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
// directory, and no identity from this one. With unlessSID, a row is left
// out if any of its identities has a security identifier other than the
// given one.
//
// The directory sync runs the statement a few times for every person a
// directory lists, inside one write transaction, so it must read only the
// rows that match. The column's index does that, and SQLite uses a partial
// index only for a statement that repeats the index's own condition, which
// is why the statement says that the column is not empty. The row's other
// identities are looked up through the row, not through the directory: a
// directory has as many identities as it lists people.
func samePersonQuery(column string, unlessSID bool) string {
	query := `SELECT DISTINCT i.user_id FROM user_identity i
		WHERE i.` + column + ` = ? AND i.` + column + ` <> '' AND i.source <> ? AND i.user_id <> ?
		  AND NOT EXISTS (SELECT 1 FROM user_identity s WHERE s.user_id = i.user_id AND s.source = ?)`
	if unlessSID {
		query += ` AND NOT EXISTS (SELECT 1 FROM user_identity x WHERE x.user_id = i.user_id AND x.sid <> '' AND x.sid <> ?)`
	}
	return query + " LIMIT 2"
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
