package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Identity is one directory's own name for a person.
type Identity struct {
	Source string
	// Subject is the directory's lasting name for them, which no rename
	// changes.
	Subject string
	// SignIn is the name they sign in with there, and UPN their user
	// principal name, where the directory said one.
	SignIn string
	UPN    string
}

// The separators of a person's identities as one query returns them: no
// directory's name for anything holds either.
const (
	betweenIdentities = "\x1e"
	withinAnIdentity  = "\x1f"
)

// identities reads what the user columns' query made of a person's
// identities.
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

// place finds the row of the person a directory names, or makes it, and
// brings the identity up to date. It is the one way a person of a directory
// comes to a row, at a sign-in and at a read alike:
//
//  1. An identity the record knows is its row's.
//  2. One it does not know is the row's of whoever has the same account in
//     Active Directory, by its security identifier.
//  3. Else it is the row's of the one person with the same user principal
//     name.
//  4. Else it is a new row's.
//
// A known identity that turns out to be somebody the record keeps a second
// row for is joined with that row, and joined says which row went. A local
// account has no identity, so nothing is ever placed in one.
func place(ctx context.Context, tx *sql.Tx, source, subject string, said Listed, now time.Time) (id, joined int64, err error) {
	upn := strings.ToLower(said.UPN)
	if said.Was != "" && said.Was != subject {
		if joined, err = adopt(ctx, tx, source, said.Was, subject); err != nil {
			return 0, 0, err
		}
	}
	err = tx.QueryRowContext(ctx, "SELECT user_id FROM user_identity WHERE source = ? AND subject = ?", source, subject).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, 0, err
	}
	other, err := samePerson(ctx, tx, source, id, upn, said.SID)
	if err != nil {
		return 0, 0, err
	}
	switch {
	case id != 0 && other != 0:
		if id, joined, err = join(ctx, tx, id, other); err != nil {
			return 0, 0, err
		}
	case other != 0:
		id = other
	case id == 0:
		// The pair a row was made with stays the row's when its identity is
		// forgotten, so an identity that comes back finds that row here.
		err = tx.QueryRowContext(ctx, `INSERT INTO user (source, subject, name, role, created_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (source, subject) DO UPDATE SET name = excluded.name RETURNING id`,
			source, subject, said.Name, said.Role, formatTime(now)).Scan(&id)
		if err != nil {
			return 0, 0, err
		}
	}
	// A read that does not learn a name or an identifier leaves the one a
	// sign-in brought.
	_, err = tx.ExecContext(ctx, `INSERT INTO user_identity (source, subject, user_id, sign_in, upn, sid) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (source, subject) DO UPDATE SET user_id = excluded.user_id, sign_in = excluded.sign_in,
			upn = CASE WHEN excluded.upn = '' THEN upn ELSE excluded.upn END,
			sid = CASE WHEN excluded.sid = '' THEN sid ELSE excluded.sid END`,
		source, subject, id, said.SignIn, upn, said.SID)
	if err == nil && said.Mail != "" {
		_, err = tx.ExecContext(ctx, "UPDATE user SET mail = ? WHERE id = ?", said.Mail, id)
	}
	return id, joined, err
}

// adopt keeps an identity under the subject its source names the person by
// now, where the record has it under the one an earlier version read. The
// source itself says that the two are one account, so nothing is guessed.
// Where a read has already listed the person under the new subject, in a
// row of its own, the two rows are joined, and joined says which went.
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
	// The pair the row was made with follows, so that it names an identity
	// the row has. Where another row was made with the new pair, it stays as
	// it is: it finds nothing, and is in nothing's way.
	_, err = tx.ExecContext(ctx, "UPDATE OR IGNORE user SET subject = ? WHERE source = ? AND subject = ?", subject, source, was)
	return joined, err
}

// samePerson returns the one other row that is the person a directory
// names, or 0. The security identifier decides where both directories give
// one; the user principal name where they do not, and never against two
// identifiers that differ. A value that more than one row has names nobody.
// The other row is one no identity of this directory belongs to, and with
// own, the person's row so far, it shares no directory: two identities of
// one directory are two people.
func samePerson(ctx context.Context, tx *sql.Tx, source string, own int64, upn, sid string) (int64, error) {
	for _, by := range []struct{ column, value string }{{"sid", sid}, {"upn", upn}} {
		if by.value == "" {
			continue
		}
		query := `SELECT DISTINCT i.user_id FROM user_identity i
			WHERE i.` + by.column + ` = ? AND i.source <> ? AND i.user_id <> ?
			  AND i.user_id NOT IN (SELECT user_id FROM user_identity WHERE source = ?)`
		args := []any{by.value, source, own, source}
		if by.column == "upn" && sid != "" {
			query += ` AND NOT EXISTS (SELECT 1 FROM user_identity x WHERE x.user_id = i.user_id AND x.sid <> '' AND x.sid <> ?)`
			args = append(args, sid)
		}
		rows, err := tx.QueryContext(ctx, query+" LIMIT 2", args...)
		found, err := collect(rows, err, func(row scanner) (id int64, err error) { return id, row.Scan(&id) })
		if err != nil {
			return 0, err
		}
		if len(found) != 1 {
			continue
		}
		var shared int
		err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_identity a JOIN user_identity b ON b.source = a.source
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

// join makes one row of two that are the same person, and returns the row
// that stays and the one that went. The one that has signed in stays, and
// of two alike the older. It takes the other's identities and sites, its
// second factor and its address if it has none itself, and its disabled flag: an account an
// Administrator disabled stays disabled under either name. The other row's
// sessions end with it.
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
