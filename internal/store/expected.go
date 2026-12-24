package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Expected is a guest a Host entered before the visit. It is not part of
// the record or the hash chain.
type Expected struct {
	ID   string
	Site string
	// Day is the visit's day on the site's calendar, as YYYY-MM-DD.
	Day     string
	Name    string
	Company string
	// Email, if entered, is used unless the guest gives their own.
	Email string
	// Host is the name of the person visited, as the record will store it.
	// Person is the site person the Host picked, as they were then, or zero.
	Host    string
	Person  Person
	Purpose string
	// Told, set at creation, means the person visited is not to be emailed
	// (they entered the guest, or email notifications are off); ToldTeams
	// is the same for Teams.
	Told, ToldTeams bool
	// USPerson is the host's answer to the US person question; nil leaves
	// it to the guest.
	USPerson *bool
	// EnteredBy is the display name of the user who entered the guest.
	EnteredBy string
	EnteredAt time.Time
}

// ValidExpectedID reports whether s has the form of an expected guest's id:
// 26 characters of crypto/rand.Text.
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
	if errors.Is(err, sql.ErrNoRows) {
		return Expected{}, ErrNotFound
	}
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

// Expect stores an expected guest under a new id.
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

// ExpectedGuests lists the expected guests of sites (nil: all) by day, site
// and name.
func (s *Store) ExpectedGuests(ctx context.Context, sites []string) ([]Expected, error) {
	const order = " ORDER BY day, site, name COLLATE NOCASE, id"
	if sites == nil {
		return s.expected(ctx, order)
	}
	in, args := among(sites)
	return s.expected(ctx, "WHERE site "+in+order, args...)
}

// among returns an IN condition on sites and its arguments; an empty list
// matches nothing.
func among(sites []string) (string, []any) {
	args := make([]any, len(sites))
	for i, site := range sites {
		args[i] = site
	}
	return "IN (" + strings.TrimSuffix(strings.Repeat("?,", len(sites)), ",") + ")", args
}

// ExpectedOn lists the guests expected at a site on a day, by name.
func (s *Store) ExpectedOn(ctx context.Context, site, day string) ([]Expected, error) {
	rows, err := s.rows(ctx, `SELECT `+expectedColumns+` FROM expected_guest WHERE site = ? AND day = ?
		ORDER BY name COLLATE NOCASE, id`, site, day)
	return collect(rows, err, scanExpected)
}

// ExpectedGuest returns one expected guest, or ErrNotFound.
func (s *Store) ExpectedGuest(ctx context.Context, id string) (Expected, error) {
	return scanExpected(s.row(ctx, `SELECT `+expectedColumns+` FROM expected_guest WHERE id = ?`, id))
}

// RemoveExpected removes an unused expected guest. A guest at a site the
// user cannot access is ErrNotFound, like a missing one.
func (s *Store) RemoveExpected(ctx context.Context, id string, by User) error {
	where, args := "", []any{id}
	if !by.Administrator() {
		in, sites := among(by.Sites)
		where, args = " AND site "+in, append(args, sites...)
	}
	return changedOne(s.write.ExecContext(ctx, "DELETE FROM expected_guest WHERE id = ?"+where, args...))
}

// ExpireExpected deletes a site's expected guests from before day and
// returns the count. It is safe to run twice or late.
func (s *Store) ExpireExpected(ctx context.Context, site, day string) (int, error) {
	n, err := changed(s.write.ExecContext(ctx, "DELETE FROM expected_guest WHERE site = ? AND day < ?", site, day))
	return int(n), err
}
