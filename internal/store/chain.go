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

// Head is the end of the chain: the last event's sequence number and hash.
// A head recorded somewhere the service cannot rewrite (the log, a printed
// record) later reveals a chain that was rewritten or truncated.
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

// readEvent reads an event and, for Verify, says what its row does not hold
// in the form appendEvent writes it in, or nothing. The hash of an event is
// computed from the values, so it is the same for every text of one instant,
// whatever its offset or its fraction of a second, and the same for no
// value, an empty text and a zero. The queries compare what is stored: a
// time rewritten in another form passes the hash and moves the visit to
// another day in the check-out list, the midnight close, the purge and a
// search by date, and an event with an empty visit id counts as a change to
// a visit.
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

// headIn reads the chain's head, from the read pool or inside a transaction.
// The head of an empty log has sequence number zero and the genesis hash.
func headIn(ctx context.Context, q queryer) (Head, error) {
	h := Head{Hash: visit.GenesisHash}
	err := q.QueryRowContext(ctx, "SELECT seq, row_hash FROM event ORDER BY seq DESC LIMIT 1").Scan(&h.Seq, &h.Hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Head{}, fmt.Errorf("read chain head: %w", err)
	}
	return h, nil
}

// queryer is the set of query methods that *sql.DB and *sql.Tx have in
// common.
type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Head returns the chain's head.
func (s *Store) Head(ctx context.Context) (Head, error) {
	return headIn(ctx, s.read)
}

// appendEvent adds an event to the end of the chain: it gives the event the
// next sequence number, the head's hash as its previous hash, and its own
// hash. Every event is written through this function, inside the caller's
// transaction, and the single write connection keeps two appends from
// interleaving.
func appendEvent(ctx context.Context, tx *sql.Tx, ev visit.Event) (visit.Event, error) {
	return (&chainEnd{tx: tx}).append(ctx, ev)
}

// chainEnd appends several events in one write transaction, such as the
// closes of a midnight or the events of a purge. The first append reads the
// head inside the transaction, and each append then links to the event the
// one before it wrote, instead of reading the head again. The transaction
// holds the write lock from its start, so no other append can come between
// two of its own. An append through appendEvent in between would give the
// next one a sequence number that is taken, which the primary key refuses:
// a misuse fails the transaction and cannot fork the chain.
type chainEnd struct {
	tx   *sql.Tx
	head Head
	read bool
}

// append adds an event as appendEvent does.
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
	// Problems is empty when the record is intact. It holds the first few
	// problems as text an admin can read; Total counts all of them.
	Problems []string
	Total    int
	// Recorded is set when Verify was given a recorded head. It reports
	// whether the chain still contains that head.
	Recorded *bool
}

// OK reports whether the record is intact.
func (r Report) OK() bool {
	return r.Total == 0
}

// maxProblems is the number of problems a report describes in full.
const maxProblems = 20

func (r *Report) problem(format string, args ...any) {
	r.Total++
	if len(r.Problems) < maxProblems {
		r.Problems = append(r.Problems, fmt.Sprintf(format, args...))
	}
}

// Verify checks the whole record: every link of the chain, the digest of
// every detail row that still exists against its check-in event, that every
// visit without a detail row has a purge event, and the text of every NDA
// version against its publish event. Given a recorded head, it also reports
// whether the chain still contains it; this detects a chain that was
// rewritten or truncated after the head was recorded.
//
// A record that cannot be read to the end is reported as a problem like any
// other: a row that does not decode means the record was changed, and a
// record that cannot be read cannot be relied on. A returned error means
// only that the context was canceled or timed out.
func (s *Store) Verify(ctx context.Context, recorded *Head) (Report, error) {
	return verify(ctx, s.read, recorded)
}

// verify is Verify for any open database: the service's own, or a file that
// was uploaded for a restore.
func verify(ctx context.Context, db *sql.DB, recorded *Head) (Report, error) {
	report, err := walk(ctx, db, recorded)
	if err != nil && ctx.Err() == nil {
		report.problem("Failed to read the visit log to the end: %v", err)
		err = nil
	}
	return report, err
}

// walk reads the record once and returns what it found up to the error, if
// any, that stopped it. The report's head is the last event it read.
func walk(ctx context.Context, db *sql.DB, recorded *Head) (Report, error) {
	report := Report{Head: Head{Hash: visit.GenesisHash}}

	// Use one read transaction, so that a check-in during the walk cannot
	// make the events and the details disagree.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return report, err
	}
	defer tx.Rollback()

	digests := map[string]string{} // visit id to its check-in's detail digest
	purged := map[string]bool{}
	published := map[int64]string{} // NDA version to the digest of its text
	found := false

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
			found = true
		}
		// The first check-in event of a visit and the first publish event of
		// an NDA version are authoritative. The service writes only one of
		// each. A second one, linked into the chain by an attacker with write
		// access to the database file, would bind the record to different
		// details or a different text.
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
	if recorded != nil {
		report.Recorded = &found
		if !found {
			report.problem("Recorded chain head not found (event %d, hash %s): the visit log was rewritten or truncated after the chain head was recorded, or the entered values are incorrect", recorded.Seq, recorded.Hash)
		}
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

	// A record with no publish event dates from before the chain covered the
	// NDA texts: RecordNDAs adds the events at the next start.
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

// scanDetail reads a detail row for Verify. exact reports whether the row
// holds the detail in the form CheckIn writes it in: the salt in lowercase
// hex, and no value where the guest gave no email address. The digest is the
// same for the salt in capital letters and for an empty address.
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
// return values directly, error included, so that a caller can fetch a list
// in two lines.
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

// changed returns the number of rows that a statement changed. It takes the
// statement's return values directly, error included, so that a caller has
// one error to check: the statement's, or that of a count that could not be
// read. Such a count says nothing about the rows, so no caller takes it for
// "no row changed".
func changed(result sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// scanText reads a row that has a single text column.
func scanText(row scanner) (string, error) {
	var text string
	err := row.Scan(&text)
	return text, err
}
