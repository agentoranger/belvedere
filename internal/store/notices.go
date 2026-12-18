package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Arrival is a check-in as the arrival notifications read it.
type Arrival struct {
	// Seq is the check-in's position in the record.
	Seq     int64
	VisitID string
	Site    string
	At      time.Time
	// Name and Company are the guest's, and Host is the name of the person
	// visited, as stored in the visit's details. All are empty if the
	// details were purged.
	Name, Company, Host string
	// Person is the site person a Host picked for the guest before the
	// visit, and EnteredBy is the user who entered the guest. Both are zero
	// for a guest who was not expected, and for a guest who named a
	// different person at the tablet.
	Person    Person
	EnteredBy string
}

// Arrivals lists the check-ins after the given position in the record, in
// record order, and returns at most most of them.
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

// ForgetArrivals deletes the stored notification recipients of arrivals
// before the given time. Run twice, it deletes what is still there and
// nothing else.
func (s *Store) ForgetArrivals(ctx context.Context, before time.Time) error {
	_, err := s.write.ExecContext(ctx, "DELETE FROM visit_person WHERE at < ?", formatTime(before))
	return err
}

// The notification channels.
const (
	ByMail  = "mail"
	ByTeams = "teams"
)

// told returns, for a channel, the column that stores when an entry's person
// was notified through that channel, and the condition an entry must meet
// for the channel to reach the person.
func told(way string) (column, reaches string, err error) {
	switch way {
	case ByMail:
		return "host_told", "host_mail <> ''", nil
	case ByTeams:
		return "host_told_teams", "(host_entra <> '' OR host_upn <> '')", nil
	}
	return "", "", fmt.Errorf("store: %q is not a notification channel", way)
}

// Untold lists the expected guests, entered since the given time, whose
// person visited can be reached through the channel and has not yet been
// told through it that the guest is scheduled. The oldest entry is first.
func (s *Store) Untold(ctx context.Context, way string, since time.Time) ([]Expected, error) {
	column, reaches, err := told(way)
	if err != nil {
		return nil, err
	}
	return s.expected(ctx, "WHERE "+column+" = '' AND "+reaches+" AND entered_at >= ? ORDER BY entered_at, id", formatTime(since))
}

// Told records that a channel's notification about an expected guest is
// done: either sent, or rejected for that person. An entry that was deleted
// in the meantime is not an error.
func (s *Store) Told(ctx context.Context, way, id string, now time.Time) error {
	column, _, err := told(way)
	if err != nil {
		return err
	}
	_, err = s.write.ExecContext(ctx, "UPDATE expected_guest SET "+column+" = ? WHERE id = ?", formatTime(now), id)
	return err
}

// Kept returns internal state that the service stores under a key in the
// setting table, such as the position a follower of the record has
// reached. It returns an empty string if nothing is stored.
func (s *Store) Kept(ctx context.Context, key string) (string, error) {
	var value string
	err := s.read.QueryRowContext(ctx, "SELECT value FROM setting WHERE key = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

// Keep stores what Kept returns. An empty value deletes the key.
func (s *Store) Keep(ctx context.Context, key, value string) error {
	return s.PutSettings(ctx, map[string]string{key: value})
}
