package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Expected is a guest a Host entered before the visit: a form filled in in
// advance. It is not part of the record and not in the hash chain.
type Expected struct {
	ID   string
	Site string
	// Day is the day of the visit on the site's own calendar, as YYYY-MM-DD.
	Day     string
	Name    string
	Company string
	// Email is the guest's address, if the host entered one. The visit uses
	// it unless the guest gives their own.
	Email string
	// Host is the name of the person the guest visits, as the record will
	// store it. Person is that person if the Host picked one of the site's
	// people, as the person was at that time, and zero if the name matches
	// none of them.
	Host    string
	Person  Person
	Purpose string
	// Told is set when the entry is created, if the person visited is not to
	// be emailed that the guest is scheduled: they entered the guest
	// themselves, or email notifications are off at that time. ToldTeams is
	// the same for the Teams notification.
	Told, ToldTeams bool
	// USPerson is the host's answer to the US person question, if the host
	// gave one; the guest is then not asked. Nil leaves the question to the
	// guest.
	USPerson *bool
	// EnteredBy is the display name of the user who entered the guest.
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

// Expect stores an expected guest under a new id that no earlier guest had.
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

// among returns the condition that a column is one of the given sites, and
// its arguments. An empty list matches nothing.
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

// RemoveExpected removes an expected guest that was not used. A guest who
// does not exist returns ErrNotFound, and so does a guest at a site the
// user has no access to: for that user the guest does not exist.
func (s *Store) RemoveExpected(ctx context.Context, id string, by User) error {
	where, args := "", []any{id}
	if !by.Administrator() {
		in, sites := among(by.Sites)
		where, args = " AND site "+in, append(args, sites...)
	}
	n, err := changed(s.write.ExecContext(ctx, "DELETE FROM expected_guest WHERE id = ?"+where, args...))
	if err == nil && n == 0 {
		err = ErrNotFound
	}
	return err
}

// ExpireExpected deletes the guests who were expected at a site before the
// given day and did not arrive, and returns the number deleted. Run twice,
// or a week late, it deletes what is still there and nothing else.
func (s *Store) ExpireExpected(ctx context.Context, site, day string) (int, error) {
	n, err := changed(s.write.ExecContext(ctx, "DELETE FROM expected_guest WHERE site = ? AND day < ?", site, day))
	return int(n), err
}
