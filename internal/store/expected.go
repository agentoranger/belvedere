package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Expected is a guest a Host entered ahead of the visit: a form filled in
// early. It is not part of the record and not in the chain.
type Expected struct {
	ID   string
	Site string
	// Day is the day of the visit on the site's own calendar, as YYYY-MM-DD.
	Day     string
	Name    string
	Company string
	// Email is the guest's address, where the host entered one. It is the
	// visit's unless the guest gives their own.
	Email string
	// Host is the name of the person the guest visits, as the record will
	// keep it. Person is that person where the Host picked one of the site's
	// people, as they were then, and zero where the name is nobody's of
	// them.
	Host    string
	Person  Person
	Purpose string
	// Told is true, when an entry is made, where the person visited is not
	// owed the message that the guest is scheduled: they entered the guest
	// themselves, or nobody is told by email then. ToldTeams is the same of
	// the notification in Teams.
	Told, ToldTeams bool
	// USPerson is the host's answer to the US person question, where the
	// host gave one: the guest is then not asked it. Nil leaves the question
	// to the guest.
	USPerson *bool
	// EnteredBy is the display name of whoever entered the guest.
	EnteredBy string
	EnteredAt time.Time
}

// ValidExpectedID reports whether s has the form of an expected guest's id,
// which is 26 characters of crypto/rand.Text.
func ValidExpectedID(s string) bool {
	if len(s) != 26 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

const expectedColumns = "id, site, day, name, company, host, purpose, entered_by, entered_at, us_person, email, host_mail, host_upn, host_entra"

func scanExpected(row scanner) (Expected, error) {
	var e Expected
	var at string
	var us sql.NullBool
	var email sql.NullString
	err := row.Scan(&e.ID, &e.Site, &e.Day, &e.Name, &e.Company, &e.Host, &e.Purpose, &e.EnteredBy, &at, &us, &email,
		&e.Person.Mail, &e.Person.UPN, &e.Person.Entra)
	if err != nil {
		return Expected{}, err
	}
	if e.Person != (Person{}) {
		e.Person.Name = e.Host
	}
	e.Email = email.String
	if us.Valid {
		e.USPerson = &us.Bool
	}
	e.EnteredAt, err = parseTime(at)
	return e, err
}

// Expect stores an expected guest under a new id, which no earlier guest had.
func (s *Store) Expect(ctx context.Context, e Expected, now time.Time) (Expected, error) {
	e.ID, e.EnteredAt = rand.Text(), now
	var us any
	if e.USPerson != nil {
		us = *e.USPerson
	}
	when := func(told bool) string {
		if told {
			return formatTime(now)
		}
		return ""
	}
	_, err := s.write.ExecContext(ctx, `INSERT INTO expected_guest (`+expectedColumns+`, host_told, host_told_teams)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.Site, e.Day, e.Name, e.Company, e.Host, e.Purpose, e.EnteredBy, formatTime(now), us, textOrNull(e.Email),
		e.Person.Mail, e.Person.UPN, e.Person.Entra, when(e.Told), when(e.ToldTeams))
	return e, err
}

func (s *Store) expected(ctx context.Context, where string, args ...any) ([]Expected, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT `+expectedColumns+` FROM expected_guest `+where, args...)
	return collect(rows, err, scanExpected)
}

// ExpectedGuests lists the expected guests of the given sites, or of every
// site when sites is nil, by day, then site, then name.
func (s *Store) ExpectedGuests(ctx context.Context, sites []string) ([]Expected, error) {
	const order = " ORDER BY day, site, name COLLATE NOCASE, id"
	if sites == nil {
		return s.expected(ctx, order)
	}
	in, args := among(sites)
	return s.expected(ctx, "WHERE site "+in+order, args...)
}

// among is the condition that a column is one of the given sites, with its
// arguments. No site at all matches nothing.
func among(sites []string) (string, []any) {
	args := make([]any, len(sites))
	for i, site := range sites {
		args[i] = site
	}
	return "IN (" + strings.TrimSuffix(strings.Repeat("?,", len(sites)), ",") + ")", args
}

// ExpectedOn lists the guests expected at a site on a day, by name.
func (s *Store) ExpectedOn(ctx context.Context, site, day string) ([]Expected, error) {
	return s.expected(ctx, "WHERE site = ? AND day = ? ORDER BY name COLLATE NOCASE, id", site, day)
}

// ExpectedGuest returns one expected guest.
func (s *Store) ExpectedGuest(ctx context.Context, id string) (Expected, error) {
	e, err := scanExpected(s.read.QueryRowContext(ctx, `SELECT `+expectedColumns+` FROM expected_guest WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Expected{}, ErrNotFound
	}
	return e, err
}

// RemoveExpected removes an expected guest that was not used.
func (s *Store) RemoveExpected(ctx context.Context, id string) error {
	result, err := s.write.ExecContext(ctx, "DELETE FROM expected_guest WHERE id = ?", id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		err = ErrNotFound
	}
	return err
}

// ExpireExpected removes the guests who were expected at a site before the
// given day and did not come, and returns how many. Run twice, or a week
// late, it removes what is still there and nothing else.
func (s *Store) ExpireExpected(ctx context.Context, site, day string) (int, error) {
	result, err := s.write.ExecContext(ctx, "DELETE FROM expected_guest WHERE site = ? AND day < ?", site, day)
	if err != nil {
		return 0, err
	}
	n, err := result.RowsAffected()
	return int(n), err
}
