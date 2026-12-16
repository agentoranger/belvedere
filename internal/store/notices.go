package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Arrival is a check-in as whoever tells someone of it reads it.
type Arrival struct {
	// Seq is the check-in's place in the record.
	Seq     int64
	VisitID string
	Site    string
	At      time.Time
	// Name, Company and Host are the guest's and the name of the person
	// visited, as the visit's details hold them. All are empty where the
	// details were purged.
	Name, Company, Host string
	// Person is the one of the site's people a Host picked for the guest
	// ahead of the visit, and EnteredBy who entered the guest. Both are zero
	// for a guest nobody expected, and for one who named somebody else at
	// the tablet.
	Person    Person
	EnteredBy string
}

// Arrivals lists the check-ins after a place in the record, in its order,
// at most so many.
func (s *Store) Arrivals(ctx context.Context, after int64, most int) ([]Arrival, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT e.seq, e.visit_id, e.site, e.at,
			COALESCE(d.name, ''), COALESCE(d.company, ''), COALESCE(d.host, ''),
			COALESCE(p.name, ''), COALESCE(p.mail, ''), COALESCE(p.upn, ''), COALESCE(p.entra, ''), COALESCE(p.entered_by, '')
		FROM event e
		LEFT JOIN visitor_detail d ON d.visit_id = e.visit_id
		LEFT JOIN visit_person p ON p.visit_id = e.visit_id
		WHERE e.seq > ? AND e.type = 'check_in' ORDER BY e.seq LIMIT ?`, after, most)
	return collect(rows, err, func(row scanner) (a Arrival, err error) {
		var at string
		if err := row.Scan(&a.Seq, &a.VisitID, &a.Site, &at, &a.Name, &a.Company, &a.Host,
			&a.Person.Name, &a.Person.Mail, &a.Person.UPN, &a.Person.Entra, &a.EnteredBy); err != nil {
			return a, err
		}
		a.At, err = parseTime(at)
		return a, err
	})
}

// ForgetArrivals removes whom the arrivals before a time were to be told
// to. Run twice, it removes what is still there and nothing else.
func (s *Store) ForgetArrivals(ctx context.Context, before time.Time) error {
	_, err := s.write.ExecContext(ctx, "DELETE FROM visit_person WHERE at < ?", formatTime(before))
	return err
}

// The ways a person is told.
const (
	ByMail  = "mail"
	ByTeams = "teams"
)

// told returns, for a way, the column that holds when an entry's person was
// told that way, and what an entry has to hold of the person for the way to
// reach them.
func told(way string) (column, reaches string, err error) {
	switch way {
	case ByMail:
		return "host_told", "host_mail <> ''", nil
	case ByTeams:
		return "host_told_teams", "(host_entra <> '' OR host_upn <> '')", nil
	}
	return "", "", fmt.Errorf("store: %q is no way a person is told", way)
}

// Untold lists the expected guests entered since a time whose person
// visited a way reaches and was not told that way that the guest is
// scheduled, the oldest entry first.
func (s *Store) Untold(ctx context.Context, way string, since time.Time) ([]Expected, error) {
	column, reaches, err := told(way)
	if err != nil {
		return nil, err
	}
	return s.expected(ctx, "WHERE "+column+" = '' AND "+reaches+" AND entered_at >= ? ORDER BY entered_at, id", formatTime(since))
}

// Told stores that a way's message of an expected guest is settled: sent,
// or refused for that person. An entry that is gone meanwhile is no error.
func (s *Store) Told(ctx context.Context, way, id string, now time.Time) error {
	column, _, err := told(way)
	if err != nil {
		return err
	}
	_, err = s.write.ExecContext(ctx, "UPDATE expected_guest SET "+column+" = ? WHERE id = ?", formatTime(now), id)
	return err
}

// Kept returns what the service keeps for itself under a key of the
// settings, such as how far a follower of the record has come. It is empty
// where nothing is kept.
func (s *Store) Kept(ctx context.Context, key string) (string, error) {
	var value string
	err := s.read.QueryRowContext(ctx, "SELECT value FROM setting WHERE key = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

// Keep stores what Kept returns. Nothing kept is an empty value.
func (s *Store) Keep(ctx context.Context, key, value string) error {
	return s.PutSettings(ctx, map[string]string{key: value})
}
