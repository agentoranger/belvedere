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
	// ErrNotFound is returned when a lookup by key finds no row, or finds a
	// row that is no longer valid.
	ErrNotFound = errors.New("not found")
	// ErrStaleNDA is returned for a check-in that names an NDA version
	// other than the current one: the guest read a text that has since been
	// replaced.
	ErrStaleNDA = errors.New("the NDA text was replaced")
	// ErrUnanswered is returned for a check-in of a guest who was not asked
	// the US person question and whose expected guest entry has no answer
	// or no longer exists.
	ErrUnanswered = errors.New("the US person question is not answered")
	// ErrNotOpen is returned for a check-out of a visit that is not open,
	// and to a kiosk for any visit it is not allowed to close.
	ErrNotOpen = errors.New("the visit is not open")
	// ErrUndo is returned for an undo that arrives too late, or from a kiosk
	// other than the one that checked the visit out.
	ErrUndo = errors.New("the check-out can no longer be undone")
)

// UndoWindow is how long after a check-out the same kiosk may undo it.
const UndoWindow = 15 * time.Second

// tx runs fn in one write transaction.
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

// CheckIn stores a visit under the id the kiosk chose. The id is the visit's
// key, so a retry after a dropped connection finds the visit already stored:
// CheckIn then returns repeat as true, and neither writes anything nor reads
// back what the first request stored.
//
// The salt of the detail is generated here. ndaVersion is the NDA version
// the guest was shown, and it must be the current one. expected is the id of
// the expected guest entry the form was filled in from, or empty; that row
// is deleted in the same transaction that stores the visit. If a Host picked
// the person visited for that guest, and the guest names the same person,
// the picked person is stored beside the visit, outside the record, for the
// notification of the arrival.
//
// answered reports that the guest answered the US person question, and the
// detail holds that answer. A guest who was not asked gets the answer the
// host entered in advance on the expected guest entry. If there is none,
// CheckIn returns ErrUnanswered and stores nothing. A guest who gave no
// email address gets the address from the entry. Both values are taken from
// the entry only if its name matches the name on the form: a form whose name
// was typed over belongs to a different guest, who tapped the wrong line.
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
		// The person visited as named by the entry, and the user who entered
		// the entry.
		var picked Person
		var enteredBy string
		if expected != "" || !answered {
			// Read what the host entered in advance for this guest. An entry
			// that no longer exists, or that has a different name, yields
			// nothing.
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
		_, err = appendEvent(ctx, tx, visit.Event{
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
		// Keep the purge's cached time no later than the oldest check-in
		// among the stored details. The count tells a purge that was reading
		// the details in the meantime that its answer may lack this visit.
		s.sweeping.Lock()
		s.arrived++
		if s.oldestDetail > at {
			s.oldestDetail = at
		}
		s.sweeping.Unlock()
	}
	return repeat, err
}

// OpenVisit is one line of the public check-out list. It holds only what that
// list is allowed to show.
type OpenVisit struct {
	ID      string
	First   string
	Initial string
	At      time.Time
}

// stands lists the event types that change a visit's state. The list is
// explicit, not "every type except purge". An event that says nothing about
// whether the guest left, such as a purge, is then never a visit's latest
// event, and a type added later does not affect a visit's state until it is
// added here.
const stands = `('check_in', 'check_out', 'check_out_undone', 'staff_check_out', 'auto_close')`

// latestEvent is the subquery for a visit's state: the visit's newest
// state-changing event.
const latestEvent = `(SELECT MAX(x.seq) FROM event x WHERE x.visit_id = c.visit_id AND x.type IN ` + stands + `)`

// isOpen is the condition on a visit whose latest event l leaves it open.
// It matches EventType.Opens.
const isOpen = `l.type IN ('check_in', 'check_out_undone')`

// OpenVisits lists the visits that were checked in at the site since the
// given time (the site's midnight) and are still open, the newest first.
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

// latestIn reads a visit's check-in event and its newest state-changing
// event. For a visit that was never checked in it returns ErrNotFound.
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

// CheckOut closes a visit that is open at the kiosk's own site and was
// checked in since the given time (the site's midnight). In every other
// case it returns ErrNotOpen, whatever the reason, so that the kiosk learns
// nothing about visits it is not allowed to see.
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
		_, err = appendEvent(ctx, tx, visit.Event{
			VisitID: id, Type: visit.CheckOut, Site: k.Site, KioskID: k.ID, At: now,
		})
		return err
	})
}

// UndoCheckOut reopens a visit after a mistaken tap. Only the kiosk that
// checked the visit out can undo it, and only within UndoWindow of the
// check-out.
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
		_, err = appendEvent(ctx, tx, visit.Event{
			VisitID: id, Type: visit.CheckOutUndone, Site: k.Site, KioskID: k.ID, At: now,
		})
		return err
	})
}

// StaffCheckOut closes an open visit from the staff pages, for a guest who
// left without using the tablet. The event names no kiosk. A visit that is
// not open returns ErrNotOpen. A visit that does not exist returns
// ErrNotFound, and so does a visit at a site the user has no access to,
// whatever its state: for that user the visit does not exist.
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
		_, err = appendEvent(ctx, tx, visit.Event{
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

// SiteDay names a site's current day: Since is the site's midnight, and Day
// is the site's date as text.
type SiteDay struct {
	Site  string
	Since time.Time
	Day   string
}

// Today counts the current day of each given site and returns the counts in
// the order of the sites: the visits checked in since the site's midnight,
// how many of them are still open, and the guests expected on the site's
// date. The Dashboard asks for every site at each refresh, so all sites are
// counted in one query.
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

// todayQuery builds the SQL of Today for a number of sites separately from
// running it, so that a test can inspect SQLite's query plan.
func todayQuery(sites int) string {
	return `WITH s(n, site, since, day) AS (VALUES ` + strings.TrimSuffix(strings.Repeat("(?,?,?,?),", sites), ",") + `)
		SELECT
		(SELECT COUNT(*) FROM event c WHERE c.type = 'check_in' AND c.site = s.site AND c.at >= s.since),
		(SELECT COUNT(*) FROM event c JOIN event l ON l.seq = ` + latestEvent + `
			WHERE c.type = 'check_in' AND c.site = s.site AND c.at >= s.since AND ` + isOpen + `),
		(SELECT COUNT(*) FROM expected_guest WHERE site = s.site AND day = s.day)
		FROM s ORDER BY s.n`
}

// stillOpen is the condition of a visit of a site that was checked in
// before a time and is still open.
const stillOpen = `
	JOIN event l ON l.seq = ` + latestEvent + `
	WHERE c.type = 'check_in' AND c.site = ? AND c.at < ? AND ` + isOpen

// openBefore scans all of a site's visits. openSince scans only the visits
// that have an event after a given sequence number: it starts from those
// events, so its cost grows only with their number.
//
// openNext is for a midnight other than the one the site was last scanned
// for. A visit that was checked in before that earlier midnight is open only
// if it has had an event since the scan, so openNext reads the visits of
// openSince and the visits checked in at or after the earlier midnight,
// which are one day of the site's check-ins.
const (
	openBefore = `SELECT c.visit_id FROM event c` + stillOpen + ` ORDER BY c.seq`
	openSince  = `SELECT c.visit_id FROM event n
	CROSS JOIN event c ON c.visit_id = n.visit_id` + stillOpen + ` AND n.seq > ? GROUP BY c.seq`
	openNext = `SELECT visit_id FROM (
	SELECT c.seq AS seq, c.visit_id AS visit_id FROM event c` + stillOpen + ` AND c.at >= ?
	UNION SELECT c.seq, c.visit_id FROM event n
	CROSS JOIN event c ON c.visit_id = n.visit_id` + stillOpen + ` AND n.seq > ?) ORDER BY seq`
)

// swept records how far a site's visits were scanned for the midnight
// auto-close: up to which event, and for which midnight.
type swept struct {
	before time.Time
	seq    int64
}

// AutoClose closes every visit of a site that was checked in before the
// given time (the site's midnight) and is still open, and returns the number
// closed. It brings the state up to date and is idempotent: run twice, or a
// day late, it closes what is still open and nothing else.
//
// It runs every minute, so it queries the read pool and takes the single
// write connection only when there is a visit to close. Only the first scan
// of a site after a start reads all of its visits. A later scan for the same
// midnight reads the visits that have had an event since the last scan: no
// other visit can have reopened. A scan for another midnight reads those
// and the visits checked in since the midnight of the last scan.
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
			// Query again inside the transaction: a guest may have checked
			// out between the read and the write.
			ids, err := queryIDs(ctx, tx, query, args...)
			if err != nil {
				return err
			}
			end := chainEnd{tx: tx}
			for _, id := range ids {
				if _, err := end.append(ctx, visit.Event{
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

// purgeAtOnce is the most visits that one run of the purge takes. A run is
// one transaction on the single write connection, and no guest can check in
// until it ends. The first run after a retention period is set, or after
// the service was down for long, may find a year of visits due: it takes
// this many, and the runs of the following minutes take the rest.
const purgeAtOnce = 500

// purgeDue selects visits that still have stored details and were checked
// in before a given time, up to a given number. It starts from the details,
// which hold only the visits within the retention period, and not from the
// check-in events, whose number grows with the whole record. Its order is
// that of the walk through the details, by visit id: any other order would
// make each run read every visit that is due to choose the few it takes.
const purgeDue = `SELECT c.visit_id, c.site FROM visitor_detail d
	CROSS JOIN event c ON c.visit_id = d.visit_id AND c.type = 'check_in'
	WHERE c.at < ? ORDER BY d.visit_id LIMIT ?`

// purgeFrom is purgeDue for a run that knows a time no later than the
// check-in of the oldest visit that still has its details: the time that due
// caches. It walks the check-ins by time from that time to the given one, so
// it reads the visits that are due and those purged since that time, and not
// every visit within the retention period, which purgeDue reads whenever
// fewer visits are due than a run takes. It takes the oldest visits first.
const purgeFrom = `SELECT c.visit_id, c.site FROM event c
	CROSS JOIN visitor_detail d ON d.visit_id = c.visit_id
	WHERE c.type = 'check_in' AND c.at >= ? AND c.at < ? ORDER BY c.at LIMIT ?`

// oldestKept selects the check-in time of the oldest visit that still has
// stored details. Like purgeDue, it starts from the details.
const oldestKept = `SELECT MIN(c.at) FROM visitor_detail d
	CROSS JOIN event c ON c.visit_id = d.visit_id AND c.type = 'check_in'`

// oldestFrom selects the same time as oldestKept, given a time that is no
// later than it. It walks the check-ins by time from that time and stops at
// the first visit that still has its details, so it reads only the visits
// purged since the given time, and not every visit within the retention
// period.
const oldestFrom = `SELECT c.at FROM event c
	CROSS JOIN visitor_detail d ON d.visit_id = c.visit_id
	WHERE c.type = 'check_in' AND c.at >= ? ORDER BY c.at LIMIT 1`

// due reports whether details are stored for any visit checked in before
// the given time. It queries the details once and caches the oldest
// check-in time among them, so that the per-minute job reads nothing until
// that visit is due. A new check-in is normally newer; one that is not
// lowers the cached time (see CheckIn). The cached time is never later than
// the true oldest, so the worst case is one extra query. A search by text
// relies on that as well (see visitsQuery).
//
// Once a time is cached, the query starts from it. A run that purged leaves
// the cached time where it was, so the next query reads the visits purged
// since that time and stops at the first that kept its details. Only the
// first query after a start, and a query while no details are stored, reads
// every detail.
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
		// No row means that no visit has its details: the cached time is no
		// later than the oldest of them, so none is older.
		err = s.read.QueryRowContext(ctx, oldestFrom, cached).Scan(&oldest)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
	}
	if err != nil {
		return false, err
	}
	s.sweeping.Lock()
	// A visit that was checked in while the details were read may be older
	// than the answer and missing from it. Such an answer is not cached, and
	// the next run reads again.
	if s.arrived == arrived {
		s.oldestDetail = oldest.String
	}
	s.sweeping.Unlock()
	return oldest.Valid && oldest.String < before, nil
}

// Purge deletes the details of the visits checked in before the given time,
// at most purgeAtOnce of them in one run, appends a purge event for each in
// the same transaction, and returns the number purged. The hash chain stays
// intact and shows that a record existed and was purged on schedule.
//
// After a purge the write-ahead log is emptied, so that the WAL file beside
// the database does not keep copies of the deleted rows. The checkpoint that
// does this waits for readers, and check-ins wait behind it, so it runs only
// when it is owed: after a purge, after a checkpoint that a reader blocked,
// and once after the service starts.
//
// Purge runs every minute. In a minute with nothing to purge (see due) and
// no checkpoint owed, it does not use the write connection.
func (s *Store) Purge(ctx context.Context, before, now time.Time) (int, error) {
	return s.purge(ctx, before, now, purgeAtOnce)
}

// purge is Purge with the most visits that one run takes. The limit is a
// parameter so that the test of a run that reaches it needs a few visits.
func (s *Store) purge(ctx context.Context, before, now time.Time, most int) (int, error) {
	purged := 0
	due, err := s.due(ctx, formatTime(before))
	if err != nil {
		return 0, err
	}
	if due {
		err = s.tx(ctx, func(tx *sql.Tx) error {
			// The cached time is read once the transaction holds the write
			// lock. A check-in that committed earlier with a time before it
			// lowers it only after its commit, so this run may miss that
			// visit; due then sees the lowered time, and the next run takes
			// it. A store that has cached no time reads every detail.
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
			end := chainEnd{tx: tx}
			for _, v := range list {
				if _, err := tx.ExecContext(ctx, "DELETE FROM visitor_detail WHERE visit_id = ?", v.id); err != nil {
					return err
				}
				if _, err := end.append(ctx, visit.Event{
					VisitID: v.id, Type: visit.Purge, Site: v.site, At: now,
				}); err != nil {
					return err
				}
			}
			purged = len(list)
			return nil
		})
		if err != nil {
			// The transaction was rolled back, so nothing was purged.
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
	heldUp, err := s.checkpoint(ctx)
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

// State is a visit's current state. The staff pages and the export each have
// their own labels for the states.
type State string

// The states. A visit closed by the service (at midnight, or when its site
// is removed) or by staff (for a guest who left without using the tablet) is
// never shown as the guest's own check-out, so that the access log stays
// accurate.
const (
	StateOpen           State = "open"
	StateCheckedOut     State = "checked out"
	StateClosedBySystem State = "closed by the system"
	StateClosedByStaff  State = "closed by staff"
)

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
	// Detail is empty, but for the visit id, once the visit is purged. It
	// never holds the salt, which only Verify needs.
	Detail visit.Detail
	Purged bool
}

// Filter narrows a search of visits. Zero fields do not narrow.
type Filter struct {
	From time.Time // check-in at or after
	To   time.Time // check-in before
	Site string
	// Sites, when not nil, are the only sites whose visits are returned: a
	// Host's own. An empty list returns none.
	Sites []string
	Query string // part of a name, company or host
	// Open narrows to the visits that are still open, and Ended to those
	// that were checked out or closed.
	Open, Ended bool
	Limit       int
}

// visitColumns are what scanVisit reads. The check-in's position in the
// record comes last, and only for the order of a search: a statement that
// reads several sites can order its result only by what it returns.
const visitColumns = `c.visit_id, c.site, c.kiosk_id, c.nda_version_id, c.at, l.type, l.at,
	d.visit_id IS NULL, d.name, d.company, d.email, d.host, d.purpose, d.us_person, c.seq`

// visitJoins joins a check-in c to its details d and its latest event l.
const visitJoins = `
	LEFT JOIN visitor_detail d ON d.visit_id = c.visit_id
	JOIN event l ON l.seq = ` + latestEvent

const visitFrom = ` FROM event c` + visitJoins + `
	WHERE c.type = 'check_in'`

func scanVisit(row scanner) (Visit, error) {
	var (
		v                                   Visit
		kioskID, ndaVersion, us, seq        sql.NullInt64
		checkedIn, latestType, latestAt     string
		name, company, email, host, purpose sql.NullString
		err                                 error
	)
	err = row.Scan(&v.ID, &v.Site, &kioskID, &ndaVersion, &checkedIn, &latestType, &latestAt,
		&v.Purged, &name, &company, &email, &host, &purpose, &us, &seq)
	if errors.Is(err, sql.ErrNoRows) {
		return Visit{}, ErrNotFound
	}
	if err != nil {
		return Visit{}, err
	}
	v.KioskID = kioskID.Int64
	v.NDAVersion = ndaVersion.Int64
	if v.CheckedIn, err = parseTime(checkedIn); err != nil {
		return Visit{}, err
	}
	switch visit.EventType(latestType) {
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
		if v.Ended, err = parseTime(latestAt); err != nil {
			return Visit{}, err
		}
	}
	v.Detail = visit.Detail{
		VisitID:  v.ID,
		Name:     name.String,
		Company:  company.String,
		Email:    email.String,
		Host:     host.String,
		Purpose:  purpose.String,
		USPerson: us.Int64 == 1,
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

// EachVisit searches the visits as Visits does and passes each one to fn
// as it is read, so that a caller that keeps less than the whole visit,
// such as the export, never holds every visit at once. All of them come
// from one statement, and so from one state of the record, whatever is
// written meanwhile. It stops at the first error fn returns and returns
// it. The read stays open while fn runs, and an open read holds up the
// purge's checkpoint, so fn must not wait for anything, such as a client.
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
	for rows.Next() {
		v, err := scanVisit(rows)
		if err != nil {
			return err
		}
		if err := fn(v); err != nil {
			return err
		}
	}
	return rows.Err()
}

// visitsQuery builds the SQL for a search separately from running it, so
// that a test can inspect SQLite's query plan. oldest is the purge's cached
// check-in time of the oldest visit that still has its details, or empty if
// the purge has not read it. A search that is limited to no site has no
// statement.
func visitsQuery(f Filter, oldest string) (string, []any) {
	// sites are the sites whose visits are read: nil for every site.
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
	// The conditions are the same for every site, so each value is given
	// once and a condition names it by its number.
	var args []any
	value := func(v any) string {
		args = append(args, v)
		return "?" + strconv.Itoa(len(args))
	}
	var where, since string
	if !f.From.IsZero() {
		since = formatTime(f.From)
	}
	// A text can match only a visit that still has its details, and those
	// are the visits within the retention period. Without this bound, a
	// search for a name that fewer visits match than a page holds reads
	// every check-in of the record.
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
		// The search text is matched literally: any % and _ in it are
		// escaped.
		like := value("%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(text) + "%")
		where += ` AND (d.name LIKE ` + like + ` ESCAPE '\' OR d.company LIKE ` + like + ` ESCAPE '\' OR d.host LIKE ` + like + ` ESCAPE '\')`
	}
	if f.Open {
		where += " AND " + isOpen
	}
	if f.Ended {
		where += " AND NOT (" + isOpen + ")"
	}
	// Newest first is the order of the two indexes on check-ins by time, so
	// a page of the newest visits is read backwards from the newest check-in
	// until the page is full, without a sort: from the all-sites index for
	// every site, and otherwise from the per-site index, once for each site.
	// SQLite merges the sites' visits as it reads them, so a search reads
	// about as many visits as it returns, however few of the record's
	// visits its sites have. A site that is named twice is read once. A
	// limit of -1 is none: an ordered subquery without a limit loses its
	// order, and the merge with it.
	limit := " LIMIT " + value(cmp.Or(f.Limit, -1))
	if sites == nil {
		return `SELECT ` + visitColumns + visitFrom + where + ` ORDER BY c.at DESC, c.seq DESC` + limit, args
	}
	// Each site's part of the statement returns the check-ins' positions,
	// joining the details and the latest event only for a condition on
	// them, and the visits are read once the page is chosen. SQLite
	// prepares each part for each site, and a part that read whole visits
	// cost a Host of 50 sites 4 ms more per statement.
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

// Change is an event in the record that created a visit, changed its state,
// or removed its details.
type Change struct {
	// Seq is the event's position in the record.
	Seq     int64
	VisitID string
}

// Changes lists the changes to visits after the given position in the
// record, in record order, and returns at most most of them.
func (s *Store) Changes(ctx context.Context, after int64, most int) ([]Change, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT seq, visit_id FROM event
		WHERE seq > ? AND visit_id IS NOT NULL AND (type IN `+stands+` OR type = 'purge') ORDER BY seq LIMIT ?`, after, most)
	return collect(rows, err, func(row scanner) (c Change, err error) {
		err = row.Scan(&c.Seq, &c.VisitID)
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
