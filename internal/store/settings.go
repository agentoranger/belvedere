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

// ErrInUse refuses removing something another thing still depends on.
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

// PutSite adds a site after the existing ones, or updates an existing one
// in place.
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

// RemoveSite removes a site with its Host assignments, expected guests and
// people; its visits stay in the record. Open visits are closed here, as
// the midnight close skips removed sites. A site with an unrevoked tablet is
// ErrInUse.
func (s *Store) RemoveSite(ctx context.Context, code string, now time.Time) error {
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var tablets int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM kiosk WHERE site = ? AND revoked_at IS NULL`, code).Scan(&tablets); err != nil {
			return err
		}
		if tablets > 0 {
			return ErrInUse
		}
		n, err := changed(tx.ExecContext(ctx, `DELETE FROM site WHERE code = ?`, code))
		if err != nil {
			return err
		}
		if n == 0 {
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
		end := chainEnd{tx: tx}
		for _, id := range open {
			if _, err := end.append(ctx, visit.Event{VisitID: id, Type: visit.AutoClose, Site: code, At: now}); err != nil {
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

// PutSettings stores the settings atomically; an empty value unsets one.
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

// carrySettings copies the sites and settings into a fresh database, so a
// reset keeps the configuration.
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
	// A new chain cannot hold a head of the old one.
	delete(settings, missingHead)
	return fresh.PutSettings(ctx, settings)
}
