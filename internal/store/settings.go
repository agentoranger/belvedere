package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// Site is a site as it is stored. Zone is the name of a time zone.
type Site struct {
	Code string
	Name string
	Zone string
	// DeskMail is the address of the site's front desk, or empty.
	DeskMail string
}

// ErrInUse is returned for an attempt to remove something that something
// else still depends on.
var ErrInUse = errors.New("in use")

// Sites returns the sites in the order they were added.
func (s *Store) Sites(ctx context.Context) ([]Site, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT code, name, zone, desk_mail FROM site ORDER BY position, code`)
	list, err := collect(rows, err, func(row scanner) (Site, error) {
		var site Site
		err := row.Scan(&site.Code, &site.Name, &site.Zone, &site.DeskMail)
		return site, err
	})
	if err != nil {
		return nil, fmt.Errorf("sites: %w", err)
	}
	return list, nil
}

// PutSite adds a site after the existing ones. If a site with that code
// exists, PutSite updates its name, zone and front desk address and keeps
// its position.
func (s *Store) PutSite(ctx context.Context, site Site) error {
	_, err := s.write.ExecContext(ctx, `
		INSERT INTO site (code, name, zone, desk_mail, position)
		VALUES (?, ?, ?, ?, (SELECT COALESCE(MAX(position), 0) + 1 FROM site))
		ON CONFLICT (code) DO UPDATE SET name = excluded.name, zone = excluded.zone, desk_mail = excluded.desk_mail`,
		site.Code, site.Name, site.Zone, site.DeskMail)
	if err != nil {
		return fmt.Errorf("put site: %w", err)
	}
	return nil
}

// RemoveSite removes a site and the data that only concerns its future: the
// Hosts' assignments to it, its expected guests and the names its tablet
// suggests. Its visits stay in the record under its code. A visit that is
// still open is closed here by the system, because the midnight auto-close
// runs only for existing sites and the visit would otherwise stay open
// forever. For a site where a tablet is still registered, RemoveSite returns
// ErrInUse: the tablet must be revoked first.
func (s *Store) RemoveSite(ctx context.Context, code string, now time.Time) error {
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var tablets int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM kiosk WHERE site = ? AND revoked_at IS NULL`, code).Scan(&tablets); err != nil {
			return err
		}
		if tablets > 0 {
			return ErrInUse
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM site WHERE code = ?`, code)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		for _, table := range []string{"user_site", "expected_guest", "directory_person", "site_person"} {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE site = ?`, code); err != nil {
				return err
			}
		}
		// Every stored time is before the year 9999.
		open, err := queryIDs(ctx, tx, openBefore, code, "9999")
		if err != nil {
			return err
		}
		for _, id := range open {
			if _, err := appendEvent(ctx, tx, visit.Event{VisitID: id, Type: visit.AutoClose, Site: code, At: now}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("remove site: %w", err)
	}
	return nil
}

// Settings returns every setting that has a value.
func (s *Store) Settings(ctx context.Context) (map[string]string, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT key, value FROM setting`)
	if err != nil {
		return nil, fmt.Errorf("settings: %w", err)
	}
	defer rows.Close()
	settings := map[string]string{}
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, fmt.Errorf("settings: %w", err)
		}
		settings[key] = value
	}
	return settings, rows.Err()
}

// PutSettings stores the given settings in one transaction: all of them or
// none. An empty value deletes the setting, so that it is unset again.
func (s *Store) PutSettings(ctx context.Context, settings map[string]string) error {
	err := s.tx(ctx, func(tx *sql.Tx) error {
		for key, value := range settings {
			var err error
			if value == "" {
				_, err = tx.ExecContext(ctx, `DELETE FROM setting WHERE key = ?`, key)
			} else {
				_, err = tx.ExecContext(ctx, `
					INSERT INTO setting (key, value) VALUES (?, ?)
					ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("put settings: %w", err)
	}
	return nil
}

// carrySettings copies the sites and the settings into a newly created
// database: a reset clears the record and the people, and keeps the
// installation's configuration.
func (s *Store) carrySettings(ctx context.Context, fresh *Store) error {
	sites, err := s.Sites(ctx)
	if err != nil {
		return err
	}
	for _, site := range sites {
		if err := fresh.PutSite(ctx, site); err != nil {
			return err
		}
	}
	settings, err := s.Settings(ctx)
	if err != nil {
		return err
	}
	return fresh.PutSettings(ctx, settings)
}
