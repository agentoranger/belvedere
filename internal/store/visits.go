package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// The errors a handler tells apart.
var (
	// ErrNotFound is returned for whatever was asked for by its key and
	// does not exist, or no longer counts.
	ErrNotFound = errors.New("not found")
	// ErrStaleNDA is returned for a check-in that names an NDA version
	// which is not the current one: the guest read a text since replaced.
	ErrStaleNDA = errors.New("the NDA text was replaced")
	// ErrUnanswered is returned for a check-in of a guest who was not asked
	// the US person question and whose expected entry holds no answer, or
	// is gone.
	ErrUnanswered = errors.New("the US person question is not answered")
	// ErrNotOpen is returned for a check-out of a visit that is not open,
	// and to a kiosk for any visit it may not close.
	ErrNotOpen = errors.New("the visit is not open")
	// ErrUndo is returned for an undo that comes too late or from another
	// kiosk than the one that checked the visit out.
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
// repeat says so, and nothing is written or read of what the first request
// stored.
//
// The detail's salt is made here. ndaVersion is the version the guest was
// shown, and has to be the current one. expected is the id of the expected
// guest the form was filled in from, or empty: that row is removed in the
// transaction that stores the visit. Where a Host picked the person visited
// for that guest and the guest names the same person, who was picked is
// kept beside the visit, outside the record, for whoever tells them of the
// arrival.
//
// answered says that the guest answered the US person question, and the
// detail holds that answer. A guest who was not asked has the answer their
// host gave ahead, which is the expected entry's and is read here, with the
// visit: without one the check-in is ErrUnanswered and nothing is stored.
// A guest who gave no email address has the one the entry holds. Both are
// given only to the name the entry holds: a form whose name was typed over
// is another guest's, who tapped the wrong line.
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
		// Whom the entry names as the person visited, and who entered it.
		var picked Person
		var enteredBy string
		if expected != "" || !answered {
			// What the host entered ahead, for the guest the entry names. An
			// entry that is gone, or is another name's, gives nothing.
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
		// A person is picked where the entry holds more of them than a name.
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
		// What the purge remembers stays the oldest of the kept details.
		s.sweeping.Lock()
		if s.kept > at {
			s.kept = at
		}
		s.sweeping.Unlock()
	}
	return repeat, err
}

// OpenVisit is one line of the public check-out list. It holds nothing but
// what that list may show.
type OpenVisit struct {
	ID      string
	First   string
	Initial string
	At      time.Time
}

// stands are the types of the events that say where a visit stands. They
// are named, and not everything but the purge: an event of a visit that says
// nothing about whether the guest left, as the purge does not, is not its
// latest, and a type added later is no state until it is added here.
const stands = `('check_in', 'check_out', 'check_out_undone', 'staff_check_out', 'auto_close')`

// latestEvent is the subquery for a visit's state: its newest event of those
// that say where it stands.
const latestEvent = `(SELECT MAX(x.seq) FROM event x WHERE x.visit_id = c.visit_id AND x.type IN ` + stands + `)`

// isOpen is the condition of a visit whose latest event l leaves it open,
// as EventType.Opens says it of an event.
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

// latestIn reads a visit's check-in and the newest of its events that say
// where it stands. A visit that was never checked in is ErrNotFound.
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
// checked in since the given time (the site's midnight). Anything else is
// ErrNotOpen, whatever the reason, so that the kiosk learns nothing about
// visits it may not see.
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

// UndoCheckOut reopens a visit, for a wrong tap: only from the kiosk that
// checked it out, and only within UndoWindow of that check-out.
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
// left without the tablet. The event names no kiosk. A visit that is not
// open is ErrNotOpen. One that never was is ErrNotFound, and so is one of a
// site the user does not reach, whatever its state: to that user it is no
// visit.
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

// Day is a site's day in three numbers.
type Day struct {
	Visits   int // checked in since the site's midnight
	Open     int // of those, still on site
	Expected int // expected on the day and not yet arrived
}

// Today counts a site's day: the visits checked in since the given time (the
// site's midnight), those of them still open, and the guests expected on the
// day, which is the site's date as text.
func (s *Store) Today(ctx context.Context, site string, since time.Time, day string) (Day, error) {
	var d Day
	err := s.read.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM event c WHERE c.type = 'check_in' AND c.site = ?1 AND c.at >= ?2),
		(SELECT COUNT(*) FROM event c JOIN event l ON l.seq = `+latestEvent+`
			WHERE c.type = 'check_in' AND c.site = ?1 AND c.at >= ?2 AND `+isOpen+`),
		(SELECT COUNT(*) FROM expected_guest WHERE site = ?1 AND day = ?3)`,
		site, formatTime(since), day).Scan(&d.Visits, &d.Open, &d.Expected)
	return d, err
}

// stillOpen is the condition of a visit of a site that was checked in
// before a time and is still open.
const stillOpen = `
	JOIN event l ON l.seq = ` + latestEvent + `
	WHERE c.type = 'check_in' AND c.site = ? AND c.at < ? AND ` + isOpen

// openBefore looks through all of a site's visits, and openSince through
// the visits an event was written for after a given one: it starts from
// those events, so it is as short as they are few.
const (
	openBefore = `SELECT c.visit_id FROM event c` + stillOpen + ` ORDER BY c.seq`
	openSince  = `SELECT c.visit_id FROM event n
	CROSS JOIN event c ON c.visit_id = n.visit_id` + stillOpen + ` AND n.seq > ? GROUP BY c.seq`
)

// swept is how far a site's visits were looked through for the close at
// midnight: up to which event, and for which midnight.
type swept struct {
	before time.Time
	seq    int64
}

// AutoClose closes every visit of a site that was checked in before the
// given time (the site's midnight) and is still open, and returns how many.
// It is written as "bring the state up to now": run twice, or a day late, it
// closes what is still open and nothing else.
//
// It is asked every minute, so it looks on the read pool and takes the one
// write connection only when there is a visit to close. Once it has looked
// through all of a site's visits for a midnight, it looks only at the visits
// an event was written for since: nothing else can have opened again.
func (s *Store) AutoClose(ctx context.Context, site string, before, now time.Time) (int, error) {
	var head int64
	if err := s.read.QueryRowContext(ctx, "SELECT COALESCE(MAX(seq), 0) FROM event").Scan(&head); err != nil {
		return 0, err
	}
	s.sweeping.Lock()
	last, again := s.swept[site]
	s.sweeping.Unlock()
	query, args := openBefore, []any{site, formatTime(before)}
	if again && last.before.Equal(before) {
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
			// Asked again inside the transaction: a guest may have checked out
			// between the look and the write.
			ids, err := queryIDs(ctx, tx, query, args...)
			if err != nil {
				return err
			}
			for _, id := range ids {
				if _, err := appendEvent(ctx, tx, visit.Event{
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

// purgeDue selects the visits whose details are still there and that were
// checked in before a time. It starts from the details, of which there are
// only as many as the retention period keeps, and not from the check-ins,
// of which there are as many as the record is long.
const purgeDue = `SELECT c.visit_id, c.site FROM visitor_detail d
	CROSS JOIN event c ON c.visit_id = d.visit_id AND c.type = 'check_in'
	WHERE c.at < ? ORDER BY c.seq`

// oldestKept is the check-in time of the oldest visit whose details are
// still there. It starts from the details, as purgeDue does.
const oldestKept = `SELECT MIN(c.at) FROM visitor_detail d
	CROSS JOIN event c ON c.visit_id = d.visit_id AND c.type = 'check_in'`

// due says whether details are kept of a visit checked in before the given
// time. It reads the details once and remembers the oldest check-in among
// them, so that the look of every minute reads nothing until that visit is
// due: a check-in is newer, and one that is not lowers what is remembered.
// What it remembers is never later than the oldest, so the worst it does is
// read once more.
func (s *Store) due(ctx context.Context, before string) (bool, error) {
	s.sweeping.Lock()
	kept := s.kept
	s.sweeping.Unlock()
	if kept >= before {
		return false, nil
	}
	var oldest sql.NullString
	if err := s.read.QueryRowContext(ctx, oldestKept).Scan(&oldest); err != nil {
		return false, err
	}
	s.sweeping.Lock()
	s.kept = oldest.String
	s.sweeping.Unlock()
	return oldest.Valid && oldest.String < before, nil
}

// Purge deletes the details of every visit checked in before the given time
// and appends a purge event for each, in one transaction, and returns how
// many. The chain stays whole and shows that a record existed and was purged
// on schedule.
//
// After a purge the write-ahead log is emptied, so that the file beside the
// database does not keep the rows as they were. The checkpoint that does
// this waits for readers, and check-ins wait behind it, so it runs only when
// it is owed: after a purge, after a checkpoint that a reader held up, and
// once after the service starts.
//
// Purge is called every minute. It looks on the read pool, reads the details
// only when the oldest of them is due, and opens its transaction only when
// there is something to purge. In a minute with nothing to purge and no
// checkpoint owed, it asks nothing of the write connection.
func (s *Store) Purge(ctx context.Context, before, now time.Time) (int, error) {
	purged := 0
	due, err := s.due(ctx, formatTime(before))
	if err != nil {
		return 0, err
	}
	if due {
		err = s.tx(ctx, func(tx *sql.Tx) error {
			type old struct{ id, site string }
			rows, err := tx.QueryContext(ctx, purgeDue, formatTime(before))
			list, err := collect(rows, err, func(row scanner) (old, error) {
				var v old
				err := row.Scan(&v.id, &v.site)
				return v, err
			})
			if err != nil {
				return err
			}
			for _, v := range list {
				if _, err := tx.ExecContext(ctx, "DELETE FROM visitor_detail WHERE visit_id = ?", v.id); err != nil {
					return err
				}
				if _, err := appendEvent(ctx, tx, visit.Event{
					VisitID: v.id, Type: visit.Purge, Site: v.site, At: now,
				}); err != nil {
					return err
				}
			}
			purged = len(list)
			return nil
		})
		if err != nil {
			// What was counted went with the transaction.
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
		// The checkpoint stays owed, and the next minute tries again.
		err = errors.New("a reader held it up")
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

// State is where a visit stands. The staff pages and the export have their
// own words for each.
type State string

// The states. A visit closed by the service, at midnight or with its site,
// or by staff for a guest who left without the tablet, is never shown as a
// guest's own check-out, so that the access log stays honest.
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

const visitColumns = `c.visit_id, c.site, c.kiosk_id, c.nda_version_id, c.at, l.type, l.at,
	d.visit_id IS NULL, d.name, d.company, d.email, d.host, d.purpose, d.us_person`

const visitFrom = ` FROM event c
	LEFT JOIN visitor_detail d ON d.visit_id = c.visit_id
	JOIN event l ON l.seq = ` + latestEvent + `
	WHERE c.type = 'check_in'`

func scanVisit(row scanner) (Visit, error) {
	var (
		v                                   Visit
		kioskID, ndaVersion, us             sql.NullInt64
		checkedIn, latestType, latestAt     string
		name, company, email, host, purpose sql.NullString
		err                                 error
	)
	if err := row.Scan(&v.ID, &v.Site, &kioskID, &ndaVersion, &checkedIn, &latestType, &latestAt,
		&v.Purged, &name, &company, &email, &host, &purpose, &us); err != nil {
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
	query, args := visitsQuery(f)
	rows, err := s.read.QueryContext(ctx, query, args...)
	return collect(rows, err, scanVisit)
}

// visitsQuery is a search as the database is asked it, apart from the asking
// so that a test can read how SQLite goes about it.
func visitsQuery(f Filter) (string, []any) {
	query := `SELECT ` + visitColumns + visitFrom
	var args []any
	if !f.From.IsZero() {
		query += " AND c.at >= ?"
		args = append(args, formatTime(f.From))
	}
	if !f.To.IsZero() {
		query += " AND c.at < ?"
		args = append(args, formatTime(f.To))
	}
	// The newest first is the order of the two indexes of check-ins by time,
	// so a page of the newest visits is read from the newest check-in back
	// until it is full, and nothing is sorted: a site's own index where one
	// site is asked for, and the index of every site's otherwise. Several
	// sites have no index that holds their visits in one order, and SQLite
	// would sort every visit of theirs to show a page: the plus sign keeps
	// it to the index of every site.
	if f.Site != "" {
		query += " AND c.site = ?"
		args = append(args, f.Site)
	}
	switch {
	case f.Sites == nil:
	case len(f.Sites) == 1:
		query += " AND c.site = ?"
		args = append(args, f.Sites[0])
	default:
		site := "c.site"
		if f.Limit > 0 && f.Site == "" && f.From.IsZero() && f.To.IsZero() {
			site = "+c.site"
		}
		in, sites := among(f.Sites)
		query += " AND " + site + " " + in
		args = append(args, sites...)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		// The guest's text is matched as text: its own % and _ are escaped.
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q) + "%"
		query += ` AND (d.name LIKE ? ESCAPE '\' OR d.company LIKE ? ESCAPE '\' OR d.host LIKE ? ESCAPE '\')`
		args = append(args, like, like, like)
	}
	if f.Open {
		query += " AND " + isOpen
	}
	if f.Ended {
		query += " AND NOT (" + isOpen + ")"
	}
	query += " ORDER BY c.at DESC, c.seq DESC"
	if f.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, f.Limit)
	}
	return query, args
}

// Record is everything the record view shows of one visit.
type Record struct {
	Visit  Visit
	NDA    NDA
	Kiosk  string // the kiosk's label
	Events []visit.Event
}

// Visit returns one visit as it stands now, or ErrNotFound.
func (s *Store) Visit(ctx context.Context, id string) (Visit, error) {
	v, err := scanVisit(s.read.QueryRowContext(ctx,
		`SELECT `+visitColumns+visitFrom+` AND c.visit_id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Visit{}, ErrNotFound
	}
	return v, err
}

// Change is an event of the record that made a visit, changed how it
// stands, or removed its details.
type Change struct {
	// Seq is the event's place in the record.
	Seq     int64
	VisitID string
}

// Changes lists the changes of visits after a place in the record, in its
// order, at most so many.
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
