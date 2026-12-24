package store

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// The errors that handlers distinguish.
var (
	// ErrNotFound: a lookup by key found no row, or no valid one.
	ErrNotFound = errors.New("not found")
	// ErrStaleNDA: a check-in names an NDA version that is not current.
	ErrStaleNDA = errors.New("the NDA text was replaced")
	// ErrUnanswered: a guest was not asked the US person question and no
	// expected guest entry answers it.
	ErrUnanswered = errors.New("the US person question is not answered")
	// ErrNotOpen: the visit is not open, or (to a kiosk) not its to close.
	ErrNotOpen = errors.New("the visit is not open")
	// ErrUndo: the undo is too late or from another kiosk.
	ErrUndo = errors.New("the check-out can no longer be undone")
)

// UndoWindow is how long after a check-out the same kiosk may undo it.
const UndoWindow = 15 * time.Second

func (s *Store) tx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// compiled is a transaction that compiles each statement's text once, for
// a loop that runs the same few statements for every person or visit:
// SQLite takes longer to compile one than to run it. The transaction's end
// closes them.
type compiled struct {
	*sql.Tx
	made map[string]*sql.Stmt
}

func (c *compiled) statement(ctx context.Context, query string) (*sql.Stmt, error) {
	if made, ok := c.made[query]; ok {
		return made, nil
	}
	made, err := c.Tx.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	if c.made == nil {
		c.made = map[string]*sql.Stmt{}
	}
	c.made[query] = made
	return made, nil
}

func (c *compiled) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	made, err := c.statement(ctx, query)
	if err != nil {
		return nil, err
	}
	return made.ExecContext(ctx, args...)
}

// QueryRowContext leaves a text that does not compile to the transaction,
// whose row carries the error.
func (c *compiled) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	made, err := c.statement(ctx, query)
	if err != nil {
		return c.Tx.QueryRowContext(ctx, query, args...)
	}
	return made.QueryRowContext(ctx, args...)
}

// CheckIn stores a visit under the kiosk-chosen id, the visit's key: a
// retry after a dropped connection returns repeat and writes nothing.
//
// ndaVersion, the text the guest was shown, must be current. expected is
// the entry the form came from, or empty; it is deleted with the check-in.
// If its Host picked the person the guest names, that person is kept beside
// the visit, outside the record, for the arrival notification.
//
// answered means the detail holds the guest's US person answer; otherwise
// the entry's answer is used, or ErrUnanswered stores nothing. A missing
// email also comes from the entry. Both only if the entry's name matches
// the form: a retyped name is a different guest who tapped the wrong line.
func (s *Store) CheckIn(ctx context.Context, k Kiosk, d visit.Detail, ndaVersion int64, expected string, answered bool, now time.Time) (repeat bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM event
			WHERE visit_id = ? AND type = 'check_in')`, d.VisitID).Scan(&repeat)
		if err != nil || repeat {
			return err
		}

		var current sql.NullInt64
		if err := tx.QueryRowContext(ctx, "SELECT MAX(id) FROM nda_version").Scan(&current); err != nil {
			return err
		}
		if !current.Valid || current.Int64 != ndaVersion {
			return ErrStaleNDA
		}
		var picked Person
		var enteredBy string
		if expected != "" || !answered {
			// A missing entry, or one of another name, yields nothing.
			var us sql.NullBool
			var email sql.NullString
			err := tx.QueryRowContext(ctx, `SELECT us_person, email, host, host_mail, host_upn, host_entra, entered_by
				FROM expected_guest WHERE id = ? AND site = ? AND name = ?`, expected, k.Site, d.Name).
				Scan(&us, &email, &picked.Name, &picked.Mail, &picked.UPN, &picked.Entra, &enteredBy)
			switch {
			case err != nil && !errors.Is(err, sql.ErrNoRows):
				return err
			case !answered && !us.Valid:
				return ErrUnanswered
			case !answered:
				d.USPerson = us.Bool
			}
			if d.Email == "" {
				d.Email = email.String
			}
		}

		d.Salt = make([]byte, 16)
		rand.Read(d.Salt)
		if _, err := tx.ExecContext(ctx, `INSERT INTO visitor_detail
			(visit_id, salt, name, company, email, host, purpose, us_person)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			d.VisitID, hex.EncodeToString(d.Salt), d.Name, d.Company, textOrNull(d.Email),
			d.Host, d.Purpose, d.USPerson); err != nil {
			return fmt.Errorf("store visit details: %w", err)
		}
		err = appendEvent(ctx, tx, visit.Event{
			VisitID:      d.VisitID,
			Type:         visit.CheckIn,
			Site:         k.Site,
			KioskID:      k.ID,
			At:           now,
			NDAVersion:   ndaVersion,
			DetailDigest: visit.DetailDigest(d),
		})
		if err != nil {
			return err
		}
		// A person was picked if the entry holds more than a name for them.
		if picked.Name == d.Host && picked != (Person{Name: picked.Name}) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO visit_person (visit_id, name, mail, upn, entra, entered_by, at)
				VALUES (?, ?, ?, ?, ?, ?, ?)`, d.VisitID, picked.Name, picked.Mail, picked.UPN, picked.Entra, enteredBy, formatTime(now)); err != nil {
				return fmt.Errorf("keep the person visited: %w", err)
			}
		}
		if expected != "" {
			if _, err := tx.ExecContext(ctx, "DELETE FROM expected_guest WHERE id = ? AND site = ?", expected, k.Site); err != nil {
				return fmt.Errorf("remove the expected guest: %w", err)
			}
		}
		return nil
	})
	if at := formatTime(now); err == nil && !repeat {
		// Keep the purge's cached time no later than the oldest stored
		// check-in; the count tells a concurrent read its answer may lack
		// this visit.
		s.sweeping.Lock()
		s.arrived++
		if s.oldestDetail > at {
			s.oldestDetail = at
		}
		s.sweeping.Unlock()
	}
	return repeat, err
}

// OpenVisit is one line of the public check-out list, holding only what it
// may show.
type OpenVisit struct {
	ID      string
	First   string
	Initial string
	At      time.Time
}

// stands lists the state-changing event types explicitly, not as "all but
// purge", so a purge is never a visit's latest event and a new type changes
// no state until added here.
const stands = `('check_in', 'check_out', 'check_out_undone', 'staff_check_out', 'auto_close')`

// latestEvent selects a visit's newest state-changing event.
const latestEvent = `(SELECT MAX(x.seq) FROM event x WHERE x.visit_id = c.visit_id AND x.type IN ` + stands + `)`

// isOpen holds when latest event l leaves the visit open; it matches
// EventType.Opens.
const isOpen = `l.type IN ('check_in', 'check_out_undone')`

// OpenVisits lists the site's visits checked in since its midnight and
// still open, newest first.
func (s *Store) OpenVisits(ctx context.Context, site string, since time.Time) ([]OpenVisit, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT c.visit_id, d.name, c.at
		FROM event c
		JOIN visitor_detail d ON d.visit_id = c.visit_id
		JOIN event l ON l.seq = `+latestEvent+`
		WHERE c.type = 'check_in' AND c.site = ? AND c.at >= ? AND `+isOpen+`
		ORDER BY c.seq DESC`, site, formatTime(since))
	return collect(rows, err, func(row scanner) (OpenVisit, error) {
		var v OpenVisit
		var name, at string
		if err := row.Scan(&v.ID, &name, &at); err != nil {
			return v, err
		}
		v.First, v.Initial = visit.Label(name)
		v.At, err = parseTime(at)
		return v, err
	})
}

// latestIn reads a visit's check-in and newest state-changing event, or
// ErrNotFound.
func latestIn(ctx context.Context, tx *sql.Tx, id string) (checkIn, latest visit.Event, err error) {
	checkIn, err = scanEvent(tx.QueryRowContext(ctx, `SELECT `+eventColumns+` FROM event
		WHERE visit_id = ? AND type = 'check_in'`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return checkIn, latest, ErrNotFound
	}
	if err != nil {
		return checkIn, latest, err
	}
	latest, err = scanEvent(tx.QueryRowContext(ctx, `SELECT `+eventColumns+` FROM event
		WHERE visit_id = ? AND type IN `+stands+` ORDER BY seq DESC LIMIT 1`, id))
	return checkIn, latest, err
}

// CheckOut closes a visit open at the kiosk's site since its midnight.
// Anything else is ErrNotOpen, so a kiosk learns nothing of other visits.
func (s *Store) CheckOut(ctx context.Context, k Kiosk, id string, since, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		checkIn, latest, err := latestIn(ctx, tx, id)
		if errors.Is(err, ErrNotFound) {
			return ErrNotOpen
		}
		if err != nil {
			return err
		}
		if checkIn.Site != k.Site || checkIn.At.Before(since.Truncate(time.Second)) || !latest.Type.Opens() {
			return ErrNotOpen
		}
		err = appendEvent(ctx, tx, visit.Event{
			VisitID: id, Type: visit.CheckOut, Site: k.Site, KioskID: k.ID, At: now,
		})
		return err
	})
}

// UndoCheckOut reopens a visit after a mistaken tap, from the same kiosk
// within UndoWindow.
func (s *Store) UndoCheckOut(ctx context.Context, k Kiosk, id string, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		_, latest, err := latestIn(ctx, tx, id)
		if errors.Is(err, ErrNotFound) {
			return ErrUndo
		}
		if err != nil {
			return err
		}
		if latest.Type != visit.CheckOut || latest.KioskID != k.ID || now.Sub(latest.At) > UndoWindow {
			return ErrUndo
		}
		err = appendEvent(ctx, tx, visit.Event{
			VisitID: id, Type: visit.CheckOutUndone, Site: k.Site, KioskID: k.ID, At: now,
		})
		return err
	})
}

// StaffCheckOut closes an open visit from the staff pages, naming no
// kiosk. A closed visit is ErrNotOpen; a missing one, or one at a site the
// user cannot access, is ErrNotFound.
func (s *Store) StaffCheckOut(ctx context.Context, id string, by User, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		checkIn, latest, err := latestIn(ctx, tx, id)
		if err != nil {
			return err
		}
		if !by.Allows(checkIn.Site) {
			return ErrNotFound
		}
		if !latest.Type.Opens() {
			return ErrNotOpen
		}
		err = appendEvent(ctx, tx, visit.Event{
			VisitID: id, Type: visit.StaffCheckOut, Site: checkIn.Site, At: now,
		})
		return err
	})
}

// Day holds three counts for a site's current day.
type Day struct {
	Visits   int // checked in since the site's midnight
	Open     int // of those, still on site
	Expected int // expected on the day and not yet arrived
}

// SiteDay names a site's current day: its midnight and its date as text.
type SiteDay struct {
	Site  string
	Since time.Time
	Day   string
}

// Today returns each site's Day, in order. The Dashboard asks for every
// site at each refresh, so one query counts them all.
func (s *Store) Today(ctx context.Context, sites []SiteDay) ([]Day, error) {
	if len(sites) == 0 {
		return nil, nil
	}
	args := make([]any, 0, 4*len(sites))
	for i, site := range sites {
		args = append(args, i, site.Site, formatTime(site.Since), site.Day)
	}
	rows, err := s.read.QueryContext(ctx, todayQuery(len(sites)), args...)
	return collect(rows, err, func(row scanner) (d Day, err error) {
		return d, row.Scan(&d.Visits, &d.Open, &d.Expected)
	})
}

// todayQuery is separate so a test can inspect the query plan.
func todayQuery(sites int) string {
	return `WITH s(n, site, since, day) AS (VALUES ` + strings.TrimSuffix(strings.Repeat("(?,?,?,?),", sites), ",") + `)
		SELECT
		(SELECT COUNT(*) FROM event c WHERE c.type = 'check_in' AND c.site = s.site AND c.at >= s.since),
		(SELECT COUNT(*) FROM event c JOIN event l ON l.seq = ` + latestEvent + `
			WHERE c.type = 'check_in' AND c.site = s.site AND c.at >= s.since AND ` + isOpen + `),
		(SELECT COUNT(*) FROM expected_guest WHERE site = s.site AND day = s.day)
		FROM s ORDER BY s.n`
}

// stillOpen selects a site's visits checked in before a time and still
// open.
const stillOpen = `
	JOIN event l ON l.seq = ` + latestEvent + `
	WHERE c.type = 'check_in' AND c.site = ? AND c.at < ? AND ` + isOpen

// openBefore scans all of a site's visits. openSince starts from the events
// after a sequence number, so its cost grows only with them. openNext, for
// a new midnight, adds the visits checked in since the last scanned
// midnight (one day); an older visit is open only if it had an event since.
const (
	openBefore = `SELECT c.visit_id FROM event c` + stillOpen + ` ORDER BY c.seq`
	openSince  = `SELECT c.visit_id FROM event n
	CROSS JOIN event c ON c.visit_id = n.visit_id` + stillOpen + ` AND n.seq > ? GROUP BY c.seq`
	openNext = `SELECT visit_id FROM (
	SELECT c.seq AS seq, c.visit_id AS visit_id FROM event c` + stillOpen + ` AND c.at >= ?
	UNION SELECT c.seq, c.visit_id FROM event n
	CROSS JOIN event c ON c.visit_id = n.visit_id` + stillOpen + ` AND n.seq > ?) ORDER BY seq`
)

// swept records up to which event, and for which midnight, a site was
// scanned for the midnight close.
type swept struct {
	before time.Time
	seq    int64
}

// AutoClose closes a site's visits checked in before its midnight and still
// open, and returns the count; it is idempotent, safe twice or a day late.
//
// It runs every minute, so it reads the read pool and writes only when a
// visit is due. Only a site's first scan after a start reads all its
// visits; later scans read openSince or openNext.
func (s *Store) AutoClose(ctx context.Context, site string, before, now time.Time) (int, error) {
	var head int64
	if err := s.read.QueryRowContext(ctx, "SELECT COALESCE(MAX(seq), 0) FROM event").Scan(&head); err != nil {
		return 0, err
	}
	s.sweeping.Lock()
	last, again := s.swept[site]
	s.sweeping.Unlock()
	query, args := openBefore, []any{site, formatTime(before)}
	if again && !last.before.Equal(before) {
		query, args = openNext, []any{site, formatTime(before), formatTime(last.before), site, formatTime(before), last.seq}
	} else if again {
		if last.seq == head {
			return 0, nil
		}
		query, args = openSince, []any{site, formatTime(before), last.seq}
	}
	due, err := queryIDs(ctx, s.read, query, args...)
	if err != nil {
		return 0, err
	}
	closed := 0
	if len(due) > 0 {
		err = s.tx(ctx, func(tx *sql.Tx) error {
			// Again inside the transaction: a guest may have checked out.
			ids, err := queryIDs(ctx, tx, query, args...)
			if err != nil {
				return err
			}
			end := chainEnd{tx: &compiled{Tx: tx}}
			for _, id := range ids {
				if err := end.append(ctx, visit.Event{
					VisitID: id, Type: visit.AutoClose, Site: site, At: now,
				}); err != nil {
					return err
				}
			}
			closed = len(ids)
			return nil
		})
		if err != nil {
			return 0, err
		}
	}
	s.sweeping.Lock()
	s.swept[site] = swept{before: before, seq: head}
	s.sweeping.Unlock()
	return closed, nil
}

// purgeAtOnce caps one purge run, a write transaction that blocks every
// check-in. A first run after setting a retention period or a long outage
// may find a year due; later minutes take the rest.
const purgeAtOnce = 500

// purgeWait is how long the purge's checkpoint waits for a reader.
const purgeWait = 250 * time.Millisecond

// purgeDue selects up to a number of visits with details checked in before
// a time. It starts from the details (the retention period), not the
// check-ins (the whole record), in visit id order: any other order would
// read every due visit to choose a few.
const purgeDue = `SELECT c.visit_id, c.site FROM visitor_detail d
	CROSS JOIN event c ON c.visit_id = d.visit_id AND c.type = 'check_in'
	WHERE c.at < ? ORDER BY d.visit_id LIMIT ?`

// purgeFrom is purgeDue given due's cached time, no later than the oldest
// detail. Walking check-ins by time from it, oldest first, it reads only the
// due and recently purged visits, where purgeDue reads the whole retention
// period whenever fewer than a run's worth are due.
const purgeFrom = `SELECT c.visit_id, c.site FROM event c
	CROSS JOIN visitor_detail d ON d.visit_id = c.visit_id
	WHERE c.type = 'check_in' AND c.at >= ? AND c.at < ? ORDER BY c.at LIMIT ?`

// oldestKept selects the oldest check-in time with details, starting from
// the details.
const oldestKept = `SELECT MIN(c.at) FROM visitor_detail d
	CROSS JOIN event c ON c.visit_id = d.visit_id AND c.type = 'check_in'`

// oldestFrom is oldestKept given a time no later than it: walking check-ins
// from it to the first with details, it reads only visits purged since.
const oldestFrom = `SELECT c.at FROM event c
	CROSS JOIN visitor_detail d ON d.visit_id = c.visit_id
	WHERE c.type = 'check_in' AND c.at >= ? ORDER BY c.at LIMIT 1`

// due reports whether any visit before the time has details. It caches the
// oldest check-in with details, so the per-minute job reads nothing until
// it is due; an older check-in lowers it (see CheckIn). The cache is never
// later than the truth, which visitsQuery also relies on; at worst one
// extra query. Queries start from the cached time, so only the first after
// a start, or one with no details stored, reads every detail.
func (s *Store) due(ctx context.Context, before string) (bool, error) {
	s.sweeping.Lock()
	cached, arrived := s.oldestDetail, s.arrived
	s.sweeping.Unlock()
	if cached >= before {
		return false, nil
	}
	var oldest sql.NullString
	var err error
	if cached == "" {
		err = s.read.QueryRowContext(ctx, oldestKept).Scan(&oldest)
	} else {
		// No row: no visit has details.
		err = s.read.QueryRowContext(ctx, oldestFrom, cached).Scan(&oldest)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
	}
	if err != nil {
		return false, err
	}
	s.sweeping.Lock()
	// A check-in during the read may be missing from the answer, which is
	// then not cached.
	if s.arrived == arrived {
		s.oldestDetail = oldest.String
	}
	s.sweeping.Unlock()
	return oldest.Valid && oldest.String < before, nil
}

// Purge deletes the details of up to purgeAtOnce visits checked in before
// the time, appending a purge event for each in the same transaction, and
// returns the count; the chain shows the record existed and was purged.
//
// It then empties the WAL so no copy of the deleted rows remains. That
// checkpoint waits for readers, and check-ins wait behind it, so it runs
// only when owed: after a purge, after a blocked checkpoint, and once after
// a start. A minute with neither does not use the write connection.
func (s *Store) Purge(ctx context.Context, before, now time.Time) (int, error) {
	return s.purge(ctx, before, now, purgeAtOnce)
}

// purge takes the limit so a test reaches it with a few visits.
func (s *Store) purge(ctx context.Context, before, now time.Time, most int) (int, error) {
	purged := 0
	due, err := s.due(ctx, formatTime(before))
	if err != nil {
		return 0, err
	}
	if due {
		err = s.tx(ctx, func(tx *sql.Tx) error {
			// Read under the write lock. A check-in lowers it only after
			// its commit, so this run may miss that visit; the next takes
			// it.
			s.sweeping.Lock()
			from := s.oldestDetail
			s.sweeping.Unlock()
			query, args := purgeDue, []any{formatTime(before), most}
			if from != "" {
				query, args = purgeFrom, []any{from, formatTime(before), most}
			}
			type old struct{ id, site string }
			rows, err := tx.QueryContext(ctx, query, args...)
			list, err := collect(rows, err, func(row scanner) (old, error) {
				var v old
				err := row.Scan(&v.id, &v.site)
				return v, err
			})
			if err != nil {
				return err
			}
			every := &compiled{Tx: tx}
			end := chainEnd{tx: every}
			for _, v := range list {
				if _, err := every.ExecContext(ctx, "DELETE FROM visitor_detail WHERE visit_id = ?", v.id); err != nil {
					return err
				}
				if err := end.append(ctx, visit.Event{
					VisitID: v.id, Type: visit.Purge, Site: v.site, At: now,
				}); err != nil {
					return err
				}
			}
			purged = len(list)
			return nil
		})
		if err != nil {
			return 0, err
		}
	}
	s.sweeping.Lock()
	s.owed = s.owed || purged > 0
	owed := s.owed
	s.sweeping.Unlock()
	if !owed {
		return purged, nil
	}
	// Every check-in waits behind a checkpoint that waits for a reader, and
	// one that is held up is owed to the next run anyway: this one gives up
	// long before the busy timeout does.
	brief, cancel := context.WithTimeout(ctx, purgeWait)
	defer cancel()
	heldUp, err := s.checkpoint(brief)
	if err != nil && brief.Err() != nil && ctx.Err() == nil {
		heldUp, err = true, nil
	}
	if err == nil && heldUp {
		// The checkpoint is still owed; the next run retries it.
		err = errors.New("a reader blocked it")
	}
	if err != nil {
		return purged, fmt.Errorf("checkpoint after the purge: %w", err)
	}
	return purged, nil
}

func queryIDs(ctx context.Context, tx queryer, query string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	return collect(rows, err, scanText)
}

// State is a visit's current state; pages and the export label it.
type State string

// The states. A close by the service or by staff is never shown as the
// guest's own check-out, so the access log stays accurate.
const (
	StateOpen           State = "open"
	StateCheckedOut     State = "checked out"
	StateClosedBySystem State = "closed by the system"
	StateClosedByStaff  State = "closed by staff"
)

// Words returns the state as the pages, the export and the visitor log name
// it. A visit that the service or staff closed is never shown as the guest's
// own check-out.
func (s State) Words() string {
	switch s {
	case StateCheckedOut:
		return "Checked out"
	case StateClosedByStaff:
		return "Closed by staff"
	case StateClosedBySystem:
		return "Closed by system"
	default:
		return "On site"
	}
}

// Visit is one visit as an admin sees it.
type Visit struct {
	ID         string
	Site       string
	KioskID    int64
	NDAVersion int64
	CheckedIn  time.Time
	State      State
	// Ended is when the visit was checked out or closed; zero while open.
	Ended time.Time
	// Detail holds only the visit id once purged, and never the salt.
	Detail visit.Detail
	Purged bool
}

// Filter narrows a search of visits. Zero fields do not narrow.
type Filter struct {
	From time.Time // check-in at or after
	To   time.Time // check-in before
	Site string
	// Sites, if not nil, limits to a Host's own sites; empty returns none.
	Sites []string
	Query string // part of a name, company or host
	// Open and Ended narrow to open or to closed visits.
	Open, Ended bool
	Limit       int
}

// visitColumns are what scanVisit reads. c.seq comes last only to order a
// multi-site search, which can sort only by what it returns.
const visitColumns = `c.visit_id, c.site, c.kiosk_id, c.nda_version_id, c.at, l.type, l.at,
	d.visit_id IS NULL, d.name, d.company, d.email, d.host, d.purpose, d.us_person, c.seq`

// visitJoins joins a check-in c to its details d and its latest event l.
const visitJoins = `
	LEFT JOIN visitor_detail d ON d.visit_id = c.visit_id
	JOIN event l ON l.seq = ` + latestEvent

const visitFrom = ` FROM event c` + visitJoins + `
	WHERE c.type = 'check_in'`

func scanVisit(row scanner) (Visit, error) { return new(visitRow).read(row) }

// visitRow holds what Scan fills for one visit. A search reads every row
// through one: destinations made per row would each be allocated.
type visitRow struct {
	id, site                            string
	kioskID, ndaVersion, us, seq        sql.NullInt64
	checkedIn, latestType, latestAt     string
	purged                              bool
	name, company, email, host, purpose sql.NullString
	into                                []any
}

func (c *visitRow) read(row scanner) (Visit, error) {
	if c.into == nil {
		c.into = []any{&c.id, &c.site, &c.kioskID, &c.ndaVersion, &c.checkedIn, &c.latestType, &c.latestAt,
			&c.purged, &c.name, &c.company, &c.email, &c.host, &c.purpose, &c.us, &c.seq}
	}
	err := row.Scan(c.into...)
	if errors.Is(err, sql.ErrNoRows) {
		return Visit{}, ErrNotFound
	}
	if err != nil {
		return Visit{}, err
	}
	v := Visit{ID: c.id, Site: c.site, KioskID: c.kioskID.Int64, NDAVersion: c.ndaVersion.Int64, Purged: c.purged}
	if v.CheckedIn, err = parseTime(c.checkedIn); err != nil {
		return Visit{}, err
	}
	switch visit.EventType(c.latestType) {
	case visit.CheckOut:
		v.State = StateCheckedOut
	case visit.StaffCheckOut:
		v.State = StateClosedByStaff
	case visit.AutoClose:
		v.State = StateClosedBySystem
	default:
		v.State = StateOpen
	}
	if v.State != StateOpen {
		if v.Ended, err = parseTime(c.latestAt); err != nil {
			return Visit{}, err
		}
	}
	v.Detail = visit.Detail{
		VisitID:  v.ID,
		Name:     c.name.String,
		Company:  c.company.String,
		Email:    c.email.String,
		Host:     c.host.String,
		Purpose:  c.purpose.String,
		USPerson: c.us.Int64 == 1,
	}
	return v, nil
}

// Visits searches the visits, the newest first.
func (s *Store) Visits(ctx context.Context, f Filter) ([]Visit, error) {
	var list []Visit
	err := s.EachVisit(ctx, f, func(v Visit) error {
		list = append(list, v)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return list, nil
}

// EachVisit searches as Visits does, passing each visit to fn as read, so
// the export never holds them all; one statement gives one consistent state.
// It stops at fn's first error. The open read holds up the purge's
// checkpoint, so fn must not wait on anything, such as a client.
func (s *Store) EachVisit(ctx context.Context, f Filter, fn func(Visit) error) error {
	s.sweeping.Lock()
	oldest := s.oldestDetail
	s.sweeping.Unlock()
	query, args := visitsQuery(f, oldest)
	if query == "" {
		return nil
	}
	rows, err := s.read.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var row visitRow
	for rows.Next() {
		v, err := row.read(rows)
		if err != nil {
			return err
		}
		if err := fn(v); err != nil {
			return err
		}
	}
	return rows.Err()
}

// visitsQuery builds a search's SQL, separately so a test can inspect the
// plan. oldest is the purge's cached oldest detail time, or empty. A search
// limited to no site returns "".
func visitsQuery(f Filter, oldest string) (string, []any) {
	// nil for every site.
	sites := f.Sites
	if f.Site != "" {
		if sites != nil && !slices.Contains(sites, f.Site) {
			return "", nil
		}
		sites = []string{f.Site}
	}
	if sites != nil && len(sites) == 0 {
		return "", nil
	}
	// Numbered parameters, so every site's part shares each value.
	var args []any
	value := func(v any) string {
		args = append(args, v)
		return "?" + strconv.Itoa(len(args))
	}
	var where, since string
	if !f.From.IsZero() {
		since = formatTime(f.From)
	}
	// Text matches only visits with details. Without this bound, a search
	// matching less than a page reads every check-in of the record.
	text := strings.TrimSpace(f.Query)
	if text != "" && oldest > since {
		since = oldest
	}
	if since != "" {
		where += " AND c.at >= " + value(since)
	}
	if !f.To.IsZero() {
		where += " AND c.at < " + value(formatTime(f.To))
	}
	if text != "" {
		// One call for the three: each call from SQLite has a cost, and no
		// field contains a line break.
		where += " AND " + contains + "(d.name || char(10) || d.company || char(10) || d.host, " + value(strings.ToLower(text)) + ")"
	}
	if f.Open {
		where += " AND " + isOpen
	}
	if f.Ended {
		where += " AND NOT (" + isOpen + ")"
	}
	// Newest first follows the check-in time indexes (all-sites, or
	// per-site once per site, merged by SQLite), so a page is read without
	// a sort and a search reads about what it returns. A site named twice
	// is read once. LIMIT -1 is none: an ordered subquery without a limit
	// loses its order, and the merge with it.
	limit := " LIMIT " + value(cmp.Or(f.Limit, -1))
	if sites == nil {
		return `SELECT ` + visitColumns + visitFrom + where + ` ORDER BY c.at DESC, c.seq DESC` + limit, args
	}
	// Each site's part returns positions only, joining details or latest
	// event only when filtered on, and visits are read after the page is
	// chosen. Parts reading whole visits cost a Host of 50 sites 4 ms more
	// per statement.
	part := `SELECT c.seq AS seq, c.at AS at FROM event c`
	if text != "" {
		part += ` LEFT JOIN visitor_detail d ON d.visit_id = c.visit_id`
	}
	if f.Open || f.Ended {
		part += ` JOIN event l ON l.seq = ` + latestEvent
	}
	var each []string
	for _, site := range slices.Compact(slices.Sorted(slices.Values(sites))) {
		each = append(each, part+` WHERE c.type = 'check_in' AND c.site = `+value(site)+where)
	}
	return `SELECT ` + visitColumns + ` FROM (` + strings.Join(each, " UNION ALL ") + ` ORDER BY at DESC, seq DESC` + limit + `) p
		JOIN event c ON c.seq = p.seq` + visitJoins + ` ORDER BY p.at DESC, p.seq DESC`, args
}

// Record is everything the record view shows of one visit.
type Record struct {
	Visit  Visit
	NDA    NDA
	Kiosk  string // the kiosk's label
	Events []visit.Event
}

// Visit returns one visit in its current state, or ErrNotFound.
func (s *Store) Visit(ctx context.Context, id string) (Visit, error) {
	return scanVisit(s.read.QueryRowContext(ctx,
		`SELECT `+visitColumns+visitFrom+` AND c.visit_id = ?`, id))
}

// Change is an event that created a visit, changed its state, or purged it.
// Purge marks the last.
type Change struct {
	Seq     int64
	VisitID string
	Purge   bool
}

// Changes lists at most most changes after position after, in record
// order.
func (s *Store) Changes(ctx context.Context, after int64, most int) ([]Change, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT seq, visit_id, type = 'purge' FROM event
		WHERE seq > ? AND visit_id IS NOT NULL AND (type IN `+stands+` OR type = 'purge') ORDER BY seq LIMIT ?`, after, most)
	return collect(rows, err, func(row scanner) (c Change, err error) {
		err = row.Scan(&c.Seq, &c.VisitID, &c.Purge)
		return c, err
	})
}

// Record returns one visit with its NDA text, its kiosk and all its events.
func (s *Store) Record(ctx context.Context, id string) (Record, error) {
	var r Record
	v, err := s.Visit(ctx, id)
	if err != nil {
		return r, err
	}
	r.Visit = v
	if r.NDA, err = s.NDA(ctx, v.NDAVersion); err != nil {
		return r, err
	}
	err = s.read.QueryRowContext(ctx, "SELECT label FROM kiosk WHERE id = ?", v.KioskID).Scan(&r.Kiosk)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return r, err
	}
	rows, err := s.read.QueryContext(ctx, `SELECT `+eventColumns+` FROM event WHERE visit_id = ? ORDER BY seq`, id)
	r.Events, err = collect(rows, err, scanEvent)
	return r, err
}
