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
	// Name, Company and Host come from the visit's details; empty once
	// purged.
	Name, Company, Host string
	// Person is the site person a Host picked in advance and EnteredBy who
	// entered the guest; both are zero for an unexpected guest or one who
	// named someone else at the tablet.
	Person    Person
	EnteredBy string
}

// Arrivals lists at most most check-ins after position after, in record
// order.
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
// before the given time.
func (s *Store) ForgetArrivals(ctx context.Context, before time.Time) error {
	_, err := s.write.ExecContext(ctx, "DELETE FROM visit_person WHERE at < ?", formatTime(before))
	return err
}

// The notification channels.
const (
	ByMail  = "mail"
	ByTeams = "teams"
)

// told returns a channel's column of when the person was notified, and the
// condition under which the channel can reach them.
func told(way string) (column, reaches string, err error) {
	switch way {
	case ByMail:
		return "host_told", "host_mail <> ''", nil
	case ByTeams:
		return "host_told_teams", "(host_entra <> '' OR host_upn <> '')", nil
	}
	return "", "", fmt.Errorf("store: %q is not a notification channel", way)
}

// Untold lists, oldest first, the expected guests entered since the given
// time whose person visited the channel can reach and has not yet told.
func (s *Store) Untold(ctx context.Context, way string, since time.Time) ([]Expected, error) {
	column, reaches, err := told(way)
	if err != nil {
		return nil, err
	}
	return s.expected(ctx, "WHERE "+column+" = '' AND "+reaches+" AND entered_at >= ? ORDER BY entered_at, id", formatTime(since))
}

// Told records a channel's notification about an expected guest as done
// (sent, or rejected for that person). A deleted entry is not an error.
func (s *Store) Told(ctx context.Context, way, id string, now time.Time) error {
	column, _, err := told(way)
	if err != nil {
		return err
	}
	_, err = s.write.ExecContext(ctx, "UPDATE expected_guest SET "+column+" = ? WHERE id = ?", formatTime(now), id)
	return err
}

// Kept returns internal state stored under a key in the setting table, or
// "" if none.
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
