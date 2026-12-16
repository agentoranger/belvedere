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
// record) is what later shows a chain that was rewritten or cut short.
type Head struct {
	Seq  int64
	Hash string
}

const eventColumns = `seq, visit_id, type, site, kiosk_id, at, nda_version_id,
	detail_digest, replaced_head, prev_hash, row_hash`

// scanner is what *sql.Row and *sql.Rows share.
type scanner interface {
	Scan(dest ...any) error
}

func scanEvent(row scanner) (visit.Event, error) {
	var (
		ev                          visit.Event
		visitID, site, digest, head sql.NullString
		kioskID, ndaVersion         sql.NullInt64
		kind, at                    string
	)
	if err := row.Scan(&ev.Seq, &visitID, &kind, &site, &kioskID, &at, &ndaVersion,
		&digest, &head, &ev.PrevHash, &ev.RowHash); err != nil {
		return visit.Event{}, err
	}
	ev.VisitID = visitID.String
	ev.Type = visit.EventType(kind)
	ev.Site = site.String
	ev.KioskID = kioskID.Int64
	ev.NDAVersion = ndaVersion.Int64
	ev.DetailDigest = digest.String
	ev.ReplacedHead = head.String
	when, err := parseTime(at)
	if err != nil {
		return visit.Event{}, fmt.Errorf("event %d: %w", ev.Seq, err)
	}
	ev.At = when
	return ev, nil
}

// headIn reads the chain's head, from the read pool or inside a transaction.
// An empty log has the head zero and the genesis hash.
func headIn(ctx context.Context, q queryer) (Head, error) {
	h := Head{Hash: visit.GenesisHash}
	err := q.QueryRowContext(ctx, "SELECT seq, row_hash FROM event ORDER BY seq DESC LIMIT 1").Scan(&h.Seq, &h.Hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Head{}, fmt.Errorf("read chain head: %w", err)
	}
	return h, nil
}

// queryer is what *sql.DB and *sql.Tx share.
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
// hash. Every write of an event goes through here, inside the caller's
// transaction, and the single writer connection keeps two appends apart.
func appendEvent(ctx context.Context, tx *sql.Tx, ev visit.Event) (visit.Event, error) {
	head, err := headIn(ctx, tx)
	if err != nil {
		return visit.Event{}, err
	}
	ev.Seq = head.Seq + 1
	ev.PrevHash = head.Hash
	ev.RowHash = visit.RowHash(ev)
	_, err = tx.ExecContext(ctx, `INSERT INTO event (`+eventColumns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.Seq, textOrNull(ev.VisitID), string(ev.Type), textOrNull(ev.Site), intOrNull(ev.KioskID),
		formatTime(ev.At), intOrNull(ev.NDAVersion), textOrNull(ev.DetailDigest),
		textOrNull(ev.ReplacedHead), ev.PrevHash, ev.RowHash)
	if err != nil {
		return visit.Event{}, fmt.Errorf("append %s event: %w", ev.Type, err)
	}
	return ev, nil
}

// Report is what Verify found.
type Report struct {
	Events int64
	Head   Head
	// Problems is empty when the record is whole. It holds the first few
	// problems in words an admin can read; Total counts them all.
	Problems []string
	Total    int
	// Recorded is set when Verify was given a recorded head: whether the
	// chain still contains it.
	Recorded *bool
}

// OK reports whether the record is whole.
func (r Report) OK() bool {
	return r.Total == 0
}

// maxProblems is how many problems a report spells out.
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
// version against its publish event. Given a recorded head, it also says
// whether the chain still contains it, which is what detects a chain that
// was rewritten or cut short after the head was recorded.
//
// A record that cannot be read to its end is a problem of the report like
// any other: a row that does not decode is a record that was changed, and
// one that cannot be read is no record to rely on. An error means only that
// the check was told to stop.
func (s *Store) Verify(ctx context.Context, recorded *Head) (Report, error) {
	return verify(ctx, s.read, recorded)
}

// verify is Verify on any open database: the service's own, or a file that
// was uploaded for a restore.
func verify(ctx context.Context, db *sql.DB, recorded *Head) (Report, error) {
	report, err := walk(ctx, db, recorded)
	if err != nil && ctx.Err() == nil {
		report.problem("Unable to read the visit log to the end: %v", err)
		err = nil
	}
	return report, err
}

// walk reads the record once, and returns what it found up to the error that
// stopped it. The report's head is the last event it read.
func walk(ctx context.Context, db *sql.DB, recorded *Head) (Report, error) {
	report := Report{Head: Head{Hash: visit.GenesisHash}}

	// One read transaction, so that a check-in during the walk cannot make
	// the events and the details disagree.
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
		ev, err := scanEvent(rows)
		if err != nil {
			return report, err
		}
		if err := visit.CheckLink(report.Head.Seq, report.Head.Hash, ev); err != nil {
			report.problem("Visit log: %v", err)
		}
		report.Head = Head{Seq: ev.Seq, Hash: ev.RowHash}
		report.Events++
		if recorded != nil && ev.Seq == recorded.Seq && ev.RowHash == recorded.Hash {
			found = true
		}
		// The first event of a visit's check-in and of a version's publishing
		// is the one that counts. The service writes one of each, and a second
		// one, linked into the chain by whoever can write the file, would
		// commit the record to other details or another text.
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
		d, err := scanDetail(details)
		if err != nil {
			return report, err
		}
		present[d.VisitID] = true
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

	// A record with no publish event is one from before the chain held the
	// texts: RecordNDAs gives it its events at the next start.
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

// scanDetail reads one visitor_detail row.
func scanDetail(row scanner) (visit.Detail, error) {
	var (
		d     visit.Detail
		salt  string
		email sql.NullString
		us    int64
	)
	if err := row.Scan(&d.VisitID, &salt, &d.Name, &d.Company, &email, &d.Host, &d.Purpose, &us); err != nil {
		return visit.Detail{}, err
	}
	raw, err := hex.DecodeString(salt)
	if err != nil {
		return visit.Detail{}, fmt.Errorf("visit %s: salt: %w", d.VisitID, err)
	}
	d.Salt = raw
	d.Email = email.String
	d.USPerson = us == 1
	return d, nil
}

// collect reads every row of a query through scan. It takes the query's
// own answer, error included, so that a list is asked for in two lines.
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

// scanText reads a row of one text column.
func scanText(row scanner) (string, error) {
	var text string
	err := row.Scan(&text)
	return text, err
}
