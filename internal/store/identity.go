package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Identity is a person's identity in one directory.
type Identity struct {
	Source string
	// Subject is the directory's permanent identifier, unchanged by a
	// rename.
	Subject string
	// SignIn is the name the person signs in with there; UPN, if given.
	SignIn string
	UPN    string
	// SID is the Active Directory account's security identifier, if given.
	SID string
}

// Separators in the text the user columns' query builds from a person's
// identities; neither occurs in any directory value.
const (
	betweenIdentities = "\x1e"
	withinAnIdentity  = "\x1f"
)

func identities(text string) []Identity {
	if text == "" {
		return nil
	}
	var list []Identity
	for one := range strings.SplitSeq(text, betweenIdentities) {
		parts := strings.Split(one, withinAnIdentity)
		if len(parts) == 5 {
			list = append(list, Identity{Source: parts[0], Subject: parts[1], SignIn: parts[2], UPN: parts[3], SID: parts[4]})
		}
	}
	return list
}

// place finds or creates the row of the person a directory names and
// updates the identity and the row's name, role and address. It is the only
// matching of a directory person to a row, at sign-in and at sync:
//
//  1. A known identity belongs to its existing row.
//  2. Else the row with the same Active Directory account, by SID.
//  3. Else the single row with the same UPN.
//  4. Else the single row whose UPN or email is this identity's email, or
//     whose email is this identity's UPN.
//  5. Else a new row.
//
// A known identity found to have a second row is merged with it. Two
// accounts a name linked are unlinked once both have SIDs that differ (two
// AD accounts, two people), and the account is placed again as unknown.
// Only an account's first SID is compared: a later change (a domain move)
// says nothing about the other account.
//
// moved says which other rows changed. A local account has no identity, so
// none is ever placed in its row.
func place(ctx context.Context, tx *compiled, source, subject string, said Listed, now time.Time) (id int64, moved Moved, err error) {
	upn, mail := strings.ToLower(said.UPN), strings.ToLower(said.Mail)
	if said.Was != "" && said.Was != subject {
		if moved.Joined, err = adopt(ctx, tx, source, said.Was, subject); err != nil {
			return 0, Moved{}, err
		}
	}
	var kept names
	err = tx.QueryRowContext(ctx, "SELECT user_id, upn, mail, sid FROM user_identity WHERE source = ? AND subject = ?",
		source, subject).Scan(&id, &kept.upn, &kept.mail, &kept.sid)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, Moved{}, err
	}
	// A value a directory's list leaves empty is gone (see Listed) and no
	// longer links. A sign-in may omit a value (Entra ID learns no email),
	// so the stored one is used. No Entra ID list gives a SID, so a stored
	// one stays.
	by := names{upn: upn, mail: mail, sid: cmp.Or(said.SID, kept.sid)}
	if !said.whole {
		by.upn, by.mail = cmp.Or(upn, kept.upn), cmp.Or(mail, kept.mail)
	}
	stored := by
	// A name the directory's own list gives to two people identifies
	// neither.
	if said.sharedUPN {
		by.upn = ""
	}
	if said.sharedMail {
		by.mail = ""
	}
	// A person with an identity in every other directory (nearly everyone
	// at a sync) has no second row, so samePerson is skipped. The statement
	// also reports whether one of those identities has a SID differing from
	// the first one this identity is given. A sync of the only directory
	// (said.only) has neither to ask.
	var elsewhere int
	var differs bool
	if id != 0 && !said.only {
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
	if elsewhere < directories-1 && !said.only {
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
		// The row unlink just made was never visible; its removal is not
		// reported.
		if gone != made {
			moved.Joined = gone
		}
	case other != 0:
		id = other
	case id == 0:
		if err = release(ctx, tx, source, subject); err != nil {
			return 0, Moved{}, err
		}
		// A row that still has this source and subject has no identity; it
		// was created for this account, which takes it.
		err = tx.QueryRowContext(ctx, `INSERT INTO user (source, subject, name, role, created_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (source, subject) DO UPDATE SET name = excluded.name RETURNING id`,
			source, subject, said.Name, said.Role, formatTime(now)).Scan(&id)
		if err != nil {
			return 0, Moved{}, err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO user_identity (source, subject, user_id, sign_in, upn, mail, sid) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (source, subject) DO UPDATE SET user_id = excluded.user_id, sign_in = excluded.sign_in,
			upn = excluded.upn, mail = excluded.mail, sid = excluded.sid`,
		source, subject, id, said.SignIn, stored.upn, stored.mail, stored.sid)
	if err != nil {
		return 0, Moved{}, err
	}
	// The row holds what the directory said last; a missing address leaves
	// the row's.
	_, err = tx.ExecContext(ctx, `UPDATE user SET name = ?1, role = ?2, mail = CASE WHEN ?3 <> '' THEN ?3 ELSE mail END WHERE id = ?4`,
		said.Name, said.Role, said.Mail, id)
	if err == nil && said.Mail == "" && said.whole && kept.mail != "" {
		// The directory removed the address; the person keeps one only while
		// another of their accounts has one.
		_, err = tx.ExecContext(ctx, `UPDATE user SET mail = '' WHERE id = ?1
			AND NOT EXISTS (SELECT 1 FROM user_identity WHERE user_id = ?1 AND mail <> '')`, id)
	}
	return id, moved, err
}

// release moves a row's creation pair (source, subject) off an account the
// row no longer has, onto one it has. Pairs are unique, so a row keeping it
// would refuse a returning account a row of its own; that account must be
// matched afresh like any unknown one.
func release(ctx context.Context, tx *compiled, source, subject string) error {
	_, err := tx.ExecContext(ctx, `UPDATE OR IGNORE user SET (source, subject) =
			(SELECT i.source, i.subject FROM user_identity i WHERE i.user_id = user.id ORDER BY i.source, i.subject LIMIT 1)
		WHERE source = ?1 AND subject = ?2
		  AND EXISTS (SELECT 1 FROM user_identity i WHERE i.user_id = user.id)
		  AND NOT EXISTS (SELECT 1 FROM user_identity i WHERE i.user_id = user.id AND i.source = ?1 AND i.subject = ?2)`,
		source, subject)
	return err
}

// Moved says which other rows changed when a person was placed: Joined, a
// row removed as the same person's; Unlinked, the row the Entra ID account
// left as not the same person's. Each is 0 for none.
type Moved struct{ Joined, Unlinked int64 }

// unlink gives a row's Entra ID account a new row and returns it. The AD
// account keeps the sites and the second factor (asked after a password, so
// it protects that account). The new row copies name, role and disabled
// until its directory says otherwise, with no sites and no sign-in; Entra ID
// sessions end. Each row keeps its own account's address.
func unlink(ctx context.Context, tx *compiled, row int64, now time.Time) (made int64, err error) {
	type account struct{ source, subject, mail string }
	var address string
	// Entra ID's account last.
	rows, err := tx.QueryContext(ctx, `SELECT i.source, i.subject, i.mail, u.mail FROM user_identity i JOIN user u ON u.id = i.user_id
		WHERE i.user_id = ? ORDER BY i.source = 'oidc', i.source, i.subject`, row)
	accounts, err := collect(rows, err, func(found scanner) (a account, err error) {
		return a, found.Scan(&a.source, &a.subject, &a.mail, &address)
	})
	if err != nil {
		return 0, err
	}
	// place calls this only for a row with an account of each directory;
	// anything else is a bug here.
	if len(accounts) < 2 {
		return 0, fmt.Errorf("unlink user %d: accounts in the row: %d, want 2", row, len(accounts))
	}
	stays, leaves := accounts[0], accounts[len(accounts)-1]
	// Identities store addresses in lower case; the row keeps the
	// directory's casing of the same address.
	written := func(mail string) string {
		if strings.EqualFold(mail, address) {
			return address
		}
		return mail
	}
	// An identity may lack an address until its next sync; the row then
	// keeps its own unless it is the leaving account's.
	staying := written(stays.mail)
	if stays.mail == "" && !strings.EqualFold(address, leaves.mail) {
		staying = address
	}
	// Pairs are unique, so no other row may hold either before the new row
	// takes its account's. A row with a pair and no identity cannot be
	// signed in to while another row has the account; it is deleted, and
	// nothing of it carried over, as an unlinked account starts empty.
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
	// A site person with the leaving account's object ID follows it, until
	// the next sync links each entry anew.
	if _, err = tx.ExecContext(ctx, "UPDATE site_person SET user_id = ? WHERE user_id = ? AND entra = ? AND entra <> ''",
		made, row, leaves.subject); err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM admin_session WHERE user_id = ? AND source = ?", row, leaves.source)
	return made, err
}

// adopt moves an identity from subject was to the subject its source now
// uses; the source itself says they are one account. If a sync already made
// a row under the new subject, the rows merge and joined is the one removed.
func adopt(ctx context.Context, tx *compiled, source, was, subject string) (joined int64, err error) {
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
	// Move the creation pair too. If another row has the new pair, this one
	// keeps the old, which then conflicts with nothing.
	_, err = tx.ExecContext(ctx, "UPDATE OR IGNORE user SET subject = ? WHERE source = ? AND subject = ?", subject, source, was)
	return joined, err
}

// names are an identity's values that can match the other directory:
// lowercase UPN and email, and the AD account's SID.
type names struct{ upn, mail, sid string }

// samePerson returns the single other row that is this person, or 0. The
// first anchor finding exactly one row decides: the SID; then the UPN; then
// the email against the other directory's UPNs and emails, and the UPN
// against its emails (linking, say, an admin account kept separately in
// each directory). A name never overrides two differing SIDs, and matches
// nobody if more than one row has it or if this directory gives it to a
// second account (so an admin account whose address is the everyday
// mailbox is not taken for it). The other row must have no identity from
// this directory and share none with own: one directory's two identities
// are two people.
func samePerson(ctx context.Context, tx *compiled, source, subject string, own int64, by names) (int64, error) {
	// alone reports that no second account here has the value in columns.
	// It is asked only about a value that found someone.
	alone := func(value string, columns []string) (bool, error) {
		for _, column := range columns {
			var second bool
			if err := tx.QueryRowContext(ctx, secondAccountQuery(column), value, source, subject).Scan(&second); err != nil || second {
				return false, err
			}
		}
		return true, nil
	}
	// A lookup compares a value with a column of the other directory; mine
	// are the columns where no second account here may have it.
	type lookup struct {
		column, value string
		mine          []string
	}
	asUPN, asMail := []string{"upn"}, []string{"upn", "mail"}
	asked := map[[2]string][]int64{}
	for _, lookups := range [][]lookup{
		{{"sid", by.sid, nil}},
		{{"upn", by.upn, asUPN}},
		{{"upn", by.mail, asMail}, {"mail", by.upn, asUPN}, {"mail", by.mail, asMail}},
	} {
		var found []int64
		for _, look := range lookups {
			if look.value == "" {
				continue
			}
			// A repeated column and value reuses the first answer. That is
			// right only in the order above, where the first has the shorter
			// mine (asUPN before asMail). Reversed, the stricter answer would
			// stick: an everyday account whose UPN is its address would match
			// nobody while an admin account has that address.
			key := [2]string{look.column, look.value}
			matches, done := asked[key]
			if !done {
				args := []any{look.value, source, own, source}
				unlessSID := by.sid != ""
				if unlessSID {
					args = append(args, by.sid)
				}
				rows, err := tx.QueryContext(ctx, samePersonQuery(look.column, unlessSID), args...)
				if matches, err = collect(rows, err, func(row scanner) (id int64, err error) { return id, row.Scan(&id) }); err != nil {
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
			for _, row := range matches {
				if !slices.Contains(found, row) {
					found = append(found, row)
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

// secondAccountQuery reports whether another account of a directory has the
// value in a column. It repeats the partial index's condition, as
// samePersonQuery does.
func secondAccountQuery(column string) string {
	return `SELECT EXISTS (SELECT 1 FROM user_identity o
		WHERE o.` + column + ` = ? AND o.` + column + ` <> '' AND o.source = ? AND o.subject <> ?)`
}

// samePersonQuery lists at most two rows with the value in a column of
// another directory's identity and no identity from this one; with
// unlessSID, not a row with a differing SID.
//
// The sync runs it a few times per person in one write transaction, so it
// must read only matching rows: SQLite uses the column's partial index only
// when the statement repeats its condition (column <> ”). Other identities
// are looked up through the row, not the directory, which is as large as
// its people.
func samePersonQuery(column string, unlessSID bool) string {
	query := `SELECT i.user_id FROM user_identity i
		WHERE i.` + column + ` = ? AND i.` + column + ` <> '' AND i.source <> ? AND i.user_id <> ?
		  AND NOT EXISTS (SELECT 1 FROM user_identity s WHERE s.user_id = i.user_id AND s.source = ?)`
	if unlessSID {
		query += ` AND NOT EXISTS (SELECT 1 FROM user_identity x WHERE x.user_id = i.user_id AND x.sid <> '' AND x.sid <> ?)`
	}
	return query + " GROUP BY i.user_id LIMIT 2"
}

// join merges two rows of one person, keeping the one that has signed in,
// else the older. It takes the other's identities and sites, its second
// factor and address if it has none, and its disabled flag, so a disabled
// account stays disabled. The other row's sessions end with it.
func join(ctx context.Context, tx *compiled, a, b int64) (keep, drop int64, err error) {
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
		// Kept until the next sync finds the account again.
		`UPDATE site_person SET user_id = ?1 WHERE user_id = ?2`,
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
