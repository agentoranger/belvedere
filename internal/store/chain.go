package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/agentoranger/belvedere/internal/visit"
)

// Head is the last event's sequence number and hash. A head recorded where
// the service cannot rewrite it later reveals a rewritten or truncated chain.
type Head struct {
	Seq  int64
	Hash string
}

const eventColumns = `seq, visit_id, type, site, kiosk_id, at, nda_version_id,
	detail_digest, replaced_head, prev_hash, row_hash`

// scanner is the method that *sql.Row and *sql.Rows have in common.
type scanner interface {
	Scan(dest ...any) error
}

func scanEvent(row scanner) (visit.Event, error) {
	ev, _, err := readEvent(row)
	return ev, err
}

// readEvent reads an event and, for Verify, says how its row differs from
// the form appendEvent writes. The hash covers values, not their text, so a
// time rewritten with another offset, or an empty text or zero for no value,
// passes the hash; but the queries compare stored text, so such a row would
// move a visit to another day or count as a change to a visit.
func readEvent(row scanner) (ev visit.Event, odd string, err error) {
	var (
		visitID, site, digest, head sql.NullString
		kioskID, ndaVersion         sql.NullInt64
		kind, at                    string
	)
	if err := row.Scan(&ev.Seq, &visitID, &kind, &site, &kioskID, &at, &ndaVersion,
		&digest, &head, &ev.PrevHash, &ev.RowHash); err != nil {
		return visit.Event{}, "", err
	}
	ev.VisitID = visitID.String
	ev.Type = visit.EventType(kind)
	ev.Site = site.String
	ev.KioskID = kioskID.Int64
	ev.NDAVersion = ndaVersion.Int64
	ev.DetailDigest = digest.String
	ev.ReplacedHead = head.String
	if ev.At, err = parseTime(at); err != nil {
		return visit.Event{}, "", fmt.Errorf("event %d: %w", ev.Seq, err)
	}
	empty := func(text sql.NullString) bool { return text.Valid && text.String == "" }
	zero := func(number sql.NullInt64) bool { return number.Valid && number.Int64 == 0 }
	if at != formatTime(ev.At) {
		odd = "the time is not in the form it was written in"
	} else if empty(visitID) || empty(site) || empty(digest) || empty(head) || zero(kioskID) || zero(ndaVersion) {
		odd = "an empty text or a zero is stored where no value was written"
	}
	return ev, odd, nil
}

// headIn reads the chain's head; an empty log's head is zero and the genesis
// hash.
func headIn(ctx context.Context, q queryer) (Head, error) {
	h := Head{Hash: visit.GenesisHash}
	err := q.QueryRowContext(ctx, "SELECT seq, row_hash FROM event ORDER BY seq DESC LIMIT 1").Scan(&h.Seq, &h.Hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Head{}, fmt.Errorf("read chain head: %w", err)
	}
	return h, nil
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Head returns the chain's head.
func (s *Store) Head(ctx context.Context) (Head, error) {
	return headIn(ctx, s.read)
}

// appendEvent links an event to the end of the chain inside the caller's
// transaction. Every event is written through it; the single write
// connection keeps two appends from interleaving.
func appendEvent(ctx context.Context, tx *sql.Tx, ev visit.Event) (visit.Event, error) {
	return (&chainEnd{tx: tx}).append(ctx, ev)
}

// chainEnd appends several events in one write transaction, reading the head
// once and then linking each event to the one before. An appendEvent in
// between would reuse a sequence number, which the primary key refuses, so a
// misuse fails the transaction rather than forking the chain.
type chainEnd struct {
	tx   *sql.Tx
	head Head
	read bool
}

func (c *chainEnd) append(ctx context.Context, ev visit.Event) (visit.Event, error) {
	if !c.read {
		head, err := headIn(ctx, c.tx)
		if err != nil {
			return visit.Event{}, err
		}
		c.head, c.read = head, true
	}
	ev.Seq = c.head.Seq + 1
	ev.PrevHash = c.head.Hash
	ev.RowHash = visit.RowHash(ev)
	_, err := c.tx.ExecContext(ctx, `INSERT INTO event (`+eventColumns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.Seq, textOrNull(ev.VisitID), string(ev.Type), textOrNull(ev.Site), intOrNull(ev.KioskID),
		formatTime(ev.At), intOrNull(ev.NDAVersion), textOrNull(ev.DetailDigest),
		textOrNull(ev.ReplacedHead), ev.PrevHash, ev.RowHash)
	if err != nil {
		return visit.Event{}, fmt.Errorf("append %s event: %w", ev.Type, err)
	}
	c.head = Head{Seq: ev.Seq, Hash: ev.RowHash}
	return ev, nil
}

// Report is the result of Verify.
type Report struct {
	Events int64
	Head   Head
	// Problems holds the first maxProblems problems; Total counts all.
	Problems []string
	Total    int
	// Recorded, set when Verify was given a head, reports whether the chain
	// still contains it.
	Recorded *bool
}

// OK reports whether the record is intact.
func (r Report) OK() bool {
	return r.Total == 0
}

const maxProblems = 20

func (r *Report) problem(format string, args ...any) {
	r.Total++
	if len(r.Problems) < maxProblems {
		r.Problems = append(r.Problems, fmt.Sprintf(format, args...))
	}
}

// missingHead is the setting that keeps a recorded head the chain did not
// contain. Alerts live in memory, and without it a restart would verify
// without the head and clear the alert of a rewritten record.
const missingHead = "chain_missing_head"

// Verify checks every chain link, every detail row's digest against its
// check-in, that every visit without details has a purge event, every NDA
// text against its publish event, and, given a recorded head, that the chain
// still contains it. A given head the chain lacks is kept and checked by
// every later Verify, until a head the chain contains is given. A record
// that cannot be read to the end is reported as a problem; an error means
// only that the context ended.
func (s *Store) Verify(ctx context.Context, recorded *Head) (Report, error) {
	given := recorded != nil
	var unread error
	if !given {
		var kept string
		kept, unread = s.Kept(ctx, missingHead)
		var head Head
		if _, err := fmt.Sscanf(kept, "%d %s", &head.Seq, &head.Hash); unread == nil && err == nil {
			recorded = &head
		}
	}
	report, err := verify(ctx, s.read, recorded)
	if err != nil {
		return report, err
	}
	if unread != nil {
		report.problem("Failed to read the recorded chain head kept for later checks: %v", unread)
	}
	if !given {
		return report, nil
	}
	keep := ""
	if !*report.Recorded {
		keep = fmt.Sprintf("%d %s", recorded.Seq, recorded.Hash)
	}
	if err := s.Keep(ctx, missingHead, keep); err != nil {
		report.problem("Failed to keep the recorded chain head for later checks: %v", err)
	}
	return report, nil
}

// verify is Verify for any open database, including an uploaded restore.
func verify(ctx context.Context, db *sql.DB, recorded *Head) (Report, error) {
	report, err := walk(ctx, db, recorded)
	if err != nil && ctx.Err() == nil {
		report.problem("Failed to read the visit log to the end: %v", err)
		err = nil
	}
	return report, err
}

// walk returns what it found up to the error, if any, that stopped it.
func walk(ctx context.Context, db *sql.DB, recorded *Head) (Report, error) {
	report := Report{Head: Head{Hash: visit.GenesisHash}}
	// Set before the first read, as a chain that cannot be read to its end
	// is an answer too: the head was not found.
	if recorded != nil {
		report.Recorded = new(bool)
	}

	// One read transaction, so a concurrent check-in cannot make the events
	// and the details disagree.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return report, err
	}
	defer tx.Rollback()

	digests := map[string]string{} // visit id to its check-in's detail digest
	purged := map[string]bool{}
	published := map[int64]string{} // NDA version to the digest of its text

	rows, err := tx.QueryContext(ctx, `SELECT `+eventColumns+` FROM event ORDER BY seq`)
	if err != nil {
		return report, err
	}
	defer rows.Close()
	for rows.Next() {
		ev, odd, err := readEvent(rows)
		if err != nil {
			return report, err
		}
		if err := visit.CheckLink(report.Head.Seq, report.Head.Hash, ev); err != nil {
			report.problem("Visit log: %v", err)
		}
		if odd != "" {
			report.problem("Visit log: event %d: %s", ev.Seq, odd)
		}
		report.Head = Head{Seq: ev.Seq, Hash: ev.RowHash}
		report.Events++
		if recorded != nil && ev.Seq == recorded.Seq && ev.RowHash == recorded.Hash {
			*report.Recorded = true
		}
		// The service writes one check-in per visit and one publish per NDA
		// version. A second, linked in by someone with write access to the
		// file, would bind the record to other details or another text.
		switch ev.Type {
		case visit.CheckIn:
			if _, twice := digests[ev.VisitID]; twice {
				report.problem("Visit %s: duplicate check-in event (event %d)", ev.VisitID, ev.Seq)
			} else {
				digests[ev.VisitID] = ev.DetailDigest
			}
		case visit.Purge:
			purged[ev.VisitID] = true
		case visit.Publish:
			if _, twice := published[ev.NDAVersion]; twice {
				report.problem("NDA version %d: duplicate publish event (event %d)", ev.NDAVersion, ev.Seq)
			} else {
				published[ev.NDAVersion] = ev.DetailDigest
			}
		}
	}
	if err := rows.Err(); err != nil {
		return report, err
	}
	if recorded != nil && !*report.Recorded {
		report.problem("Recorded chain head not found (event %d, hash %s): the visit log was rewritten or truncated after the chain head was recorded, or the entered values are incorrect", recorded.Seq, recorded.Hash)
	}

	details, err := tx.QueryContext(ctx, `SELECT visit_id, salt, name, company, email, host, purpose, us_person
		FROM visitor_detail`)
	if err != nil {
		return report, err
	}
	defer details.Close()
	present := map[string]bool{}
	for details.Next() {
		d, exact, err := scanDetail(details)
		if err != nil {
			return report, err
		}
		present[d.VisitID] = true
		if !exact {
			report.problem("Visit %s: guest details are not stored in the form they were written in", d.VisitID)
		}
		switch digest, ok := digests[d.VisitID]; {
		case !ok:
			report.problem("Visit %s: guest details present without a check-in event", d.VisitID)
		case digest != visit.DetailDigest(d):
			report.problem("Visit %s: guest details modified after check-in", d.VisitID)
		case purged[d.VisitID]:
			report.problem("Visit %s: guest details present after a purge event", d.VisitID)
		}
	}
	if err := details.Err(); err != nil {
		return report, err
	}
	for _, id := range slices.Sorted(maps.Keys(digests)) {
		if !present[id] && !purged[id] {
			report.problem("Visit %s: guest details missing without a purge event", id)
		}
	}

	// A record with no publish event predates them; RecordNDAs adds them at
	// the next start.
	texts, err := ndaDigests(ctx, tx)
	if err != nil {
		return report, err
	}
	for _, id := range slices.Sorted(maps.Keys(texts)) {
		switch digest, ok := published[id]; {
		case !ok && len(published) > 0:
			report.problem("NDA version %d: no publish event", id)
		case ok && digest != texts[id]:
			report.problem("NDA version %d: text modified after publication", id)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(published)) {
		if _, ok := texts[id]; !ok {
			report.problem("NDA version %d: text missing despite a publish event", id)
		}
	}
	return report, nil
}

// scanDetail reads a detail row for Verify. exact reports the form CheckIn
// writes (lowercase hex salt, NULL for no email), which the digest does not
// distinguish.
func scanDetail(row scanner) (d visit.Detail, exact bool, err error) {
	var (
		salt  string
		email sql.NullString
		us    int64
	)
	if err := row.Scan(&d.VisitID, &salt, &d.Name, &d.Company, &email, &d.Host, &d.Purpose, &us); err != nil {
		return visit.Detail{}, false, err
	}
	if d.Salt, err = hex.DecodeString(salt); err != nil {
		return visit.Detail{}, false, fmt.Errorf("visit %s: salt: %w", d.VisitID, err)
	}
	d.Email = email.String
	d.USPerson = us == 1
	return d, salt == hex.EncodeToString(d.Salt) && (!email.Valid || email.String != ""), nil
}

// collect reads every row of a query through scan. It takes the query's
// results, error included, so a caller fetches a list in one call.
func collect[T any](rows *sql.Rows, err error, scan func(scanner) (T, error)) ([]T, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []T
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, item)
	}
	return list, rows.Err()
}

// pairs reads every row of a query of two columns into a map from the first
// to the second.
func pairs[K comparable](rows *sql.Rows, err error) (map[K]string, error) {
	found := map[K]string{}
	_, err = collect(rows, err, func(row scanner) (struct{}, error) {
		var key K
		var value string
		err := row.Scan(&key, &value)
		found[key] = value
		return struct{}{}, err
	})
	return found, err
}

// changed returns the rows a statement changed, taking its results directly
// so a caller has one error to check. A count that cannot be read is an
// error, never "no row changed".
func changed(result sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// changedOne is changed for a statement that must find its row: none is
// ErrNotFound.
func changedOne(result sql.Result, err error) error {
	n, err := changed(result, err)
	if err == nil && n == 0 {
		err = ErrNotFound
	}
	return err
}

func scanText(row scanner) (string, error) {
	var text string
	err := row.Scan(&text)
	return text, err
}
