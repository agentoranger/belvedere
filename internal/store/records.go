package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// hashSecret is how tokens, one-time codes and session ids are stored, so a
// copy of the database signs no one in. They are long and random, so a
// plain SHA-256 suffices. NDA digests use it too.
func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// NDA is one published NDA text.
type NDA struct {
	ID          int64
	Body        string
	SHA256      string
	PublishedAt time.Time
	PublishedBy string
}

const ndaColumns = "id, body, body_sha256, published_at, published_by"

func scanNDA(row scanner) (NDA, error) {
	var n NDA
	var at string
	err := row.Scan(&n.ID, &n.Body, &n.SHA256, &at, &n.PublishedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return NDA{}, ErrNotFound
	}
	if err != nil {
		return NDA{}, err
	}
	n.PublishedAt, err = parseTime(at)
	return n, err
}

// PublishNDA stores a new current NDA text and appends the publish event
// that binds the chain to it. Earlier visits keep their text.
func (s *Store) PublishNDA(ctx context.Context, body, by string, now time.Time) (NDA, error) {
	n := NDA{Body: body, SHA256: hashSecret(body), PublishedAt: now.UTC().Truncate(time.Second), PublishedBy: by}
	err := s.tx(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO nda_version (body, body_sha256, published_at, published_by)
			VALUES (?, ?, ?, ?)`, n.Body, n.SHA256, formatTime(now), by)
		if err != nil {
			return err
		}
		if n.ID, err = result.LastInsertId(); err != nil {
			return err
		}
		_, err = appendEvent(ctx, tx, visit.Event{Type: visit.Publish, At: now, NDAVersion: n.ID, DetailDigest: n.SHA256})
		return err
	})
	if err != nil {
		return NDA{}, fmt.Errorf("publish NDA: %w", err)
	}
	return n, nil
}

// ndaDigests hashes every stored NDA text by version. It hashes the text,
// not the row's stored digest, which whoever can write the row can change.
func ndaDigests(ctx context.Context, q queryer) (map[int64]string, error) {
	rows, err := q.QueryContext(ctx, "SELECT id, body FROM nda_version")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	digests := map[int64]string{}
	for rows.Next() {
		var id int64
		var body string
		if err := rows.Scan(&id, &body); err != nil {
			return nil, err
		}
		digests[id] = hashSecret(body)
	}
	return digests, rows.Err()
}

// RecordNDAs appends a publish event for every NDA text, and returns the
// count, only in a record with no publish event at all (one predating
// them, or a restored snapshot of one). Elsewhere a text without its event
// is for Verify to report.
func (s *Store) RecordNDAs(ctx context.Context, now time.Time) (int, error) {
	var count int
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var held bool
		err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM event WHERE type = 'publish')").Scan(&held)
		if err != nil || held {
			return err
		}
		digests, err := ndaDigests(ctx, tx)
		if err != nil {
			return err
		}
		end := chainEnd{tx: tx}
		for _, id := range slices.Sorted(maps.Keys(digests)) {
			if _, err := end.append(ctx, visit.Event{Type: visit.Publish, At: now, NDAVersion: id, DetailDigest: digests[id]}); err != nil {
				return err
			}
		}
		count = len(digests)
		return nil
	})
	return count, err
}

// CurrentNDA returns the newest NDA text, or ErrNotFound while none is
// published.
func (s *Store) CurrentNDA(ctx context.Context) (NDA, error) {
	return scanNDA(s.read.QueryRowContext(ctx, `SELECT `+ndaColumns+` FROM nda_version ORDER BY id DESC LIMIT 1`))
}

// CurrentNDAID returns the newest NDA's id, or zero. The health route
// reports it; the kiosk reloads when it changes.
func (s *Store) CurrentNDAID(ctx context.Context) (int64, error) {
	var id sql.NullInt64
	err := s.read.QueryRowContext(ctx, "SELECT MAX(id) FROM nda_version").Scan(&id)
	return id.Int64, err
}

// NDA returns one NDA text by its id.
func (s *Store) NDA(ctx context.Context, id int64) (NDA, error) {
	return scanNDA(s.read.QueryRowContext(ctx, `SELECT `+ndaColumns+` FROM nda_version WHERE id = ?`, id))
}

// NDAs lists every NDA text, the newest first.
func (s *Store) NDAs(ctx context.Context) ([]NDA, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT `+ndaColumns+` FROM nda_version ORDER BY id DESC`)
	return collect(rows, err, scanNDA)
}

// Kiosk is one tablet. One neither enrolled nor revoked awaits its one-time
// code.
type Kiosk struct {
	ID         int64
	Site       string
	Label      string
	EnrolledAt time.Time // zero until the code was entered
	RevokedAt  time.Time // zero unless revoked
	// CodeExpiresAt is zero once the code was used.
	CodeExpiresAt time.Time
	// Key is the browser's public key, which gets a new token when the
	// cookie is lost; nil until sent.
	Key []byte
}

// CodeLifetime is how long a one-time enrollment code works.
const CodeLifetime = 10 * time.Minute

// codeLength: 8 characters of crypto/rand.Text give 40 bits, behind a rate
// limit of five attempts in ten minutes.
const codeLength = 8

const kioskColumns = "id, site, label, enrolled_at, revoked_at, code_expires_at, device_key"

func scanKiosk(row scanner) (Kiosk, error) {
	var k Kiosk
	var enrolled, revoked, expires sql.NullString
	err := row.Scan(&k.ID, &k.Site, &k.Label, &enrolled, &revoked, &expires, &k.Key)
	if errors.Is(err, sql.ErrNoRows) {
		return Kiosk{}, ErrNotFound
	}
	if err != nil {
		return Kiosk{}, err
	}
	for _, field := range []struct {
		text sql.NullString
		into *time.Time
	}{{enrolled, &k.EnrolledAt}, {revoked, &k.RevokedAt}, {expires, &k.CodeExpiresAt}} {
		if !field.text.Valid {
			continue
		}
		if *field.into, err = parseTime(field.text.String); err != nil {
			return Kiosk{}, err
		}
	}
	return k, nil
}

// CreateKiosk registers a tablet and returns its one-time code, shown once
// and stored hashed. Insert and read back share a transaction, so a failed
// read leaves no kiosk whose code nobody saw.
func (s *Store) CreateKiosk(ctx context.Context, site, label string, now time.Time) (Kiosk, string, error) {
	code := rand.Text()[:codeLength]
	var k Kiosk
	err := s.tx(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO kiosk (site, label, code_hash, code_expires_at, created_at)
			VALUES (?, ?, ?, ?, ?)`, site, label, hashSecret(code), formatTime(now.Add(CodeLifetime)), formatTime(now))
		if err != nil {
			return fmt.Errorf("create kiosk: %w", err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			return err
		}
		k, err = scanKiosk(tx.QueryRowContext(ctx, `SELECT `+kioskColumns+` FROM kiosk WHERE id = ?`, id))
		return err
	})
	if err != nil {
		return Kiosk{}, "", err
	}
	return k, code, nil
}

// Enroll exchanges a one-time code for the kiosk's token and records the
// browser's key (nil if none) atomically. A used or expired code is
// ErrNotFound. The token has 260 random bits and is stored hashed.
func (s *Store) Enroll(ctx context.Context, code string, key []byte, now time.Time) (string, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	token := rand.Text() + rand.Text()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		// A row holding the key is the same browser's earlier enrollment and
		// loses it. A nil key matches no row.
		if _, err := tx.ExecContext(ctx, `UPDATE kiosk SET device_key = NULL WHERE device_key = ?`, key); err != nil {
			return err
		}
		n, err := changed(tx.ExecContext(ctx, `UPDATE kiosk
			SET token_hash = ?, enrolled_at = ?, code_hash = NULL, code_expires_at = NULL, device_key = ?
			WHERE code_hash = ? AND code_expires_at > ? AND revoked_at IS NULL`,
			hashSecret(token), formatTime(now), key, hashSecret(code), formatTime(now)))
		if err == nil && n != 1 {
			return ErrNotFound
		}
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound):
		return "", ErrNotFound
	case err != nil:
		return "", fmt.Errorf("enroll kiosk: %w", err)
	}
	return token, nil
}

// KioskByToken returns the unrevoked kiosk holding the token, or
// ErrNotFound.
func (s *Store) KioskByToken(ctx context.Context, token string) (Kiosk, error) {
	if token == "" {
		return Kiosk{}, ErrNotFound
	}
	return scanKiosk(s.read.QueryRowContext(ctx, `SELECT `+kioskColumns+` FROM kiosk
		WHERE token_hash = ? AND revoked_at IS NULL`, hashSecret(token)))
}

// RevokeKiosk ends a tablet's access at once, clearing its token and key.
// The row stays, as events refer to it.
func (s *Store) RevokeKiosk(ctx context.Context, id int64, now time.Time) error {
	n, err := changed(s.write.ExecContext(ctx, `UPDATE kiosk
		SET revoked_at = ?, token_hash = NULL, code_hash = NULL, code_expires_at = NULL, device_key = NULL
		WHERE id = ? AND revoked_at IS NULL`, formatTime(now), id))
	if err != nil {
		return fmt.Errorf("revoke kiosk: %w", err)
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

// KioskByKey returns the enrolled, unrevoked kiosk whose browser holds the
// key, or ErrNotFound.
func (s *Store) KioskByKey(ctx context.Context, key []byte) (Kiosk, error) {
	if len(key) == 0 {
		return Kiosk{}, ErrNotFound
	}
	return scanKiosk(s.read.QueryRowContext(ctx, `SELECT `+kioskColumns+` FROM kiosk
		WHERE device_key = ? AND token_hash IS NOT NULL AND revoked_at IS NULL`, key))
}

// Reenroll replaces an enrolled kiosk's token, given in exchange for a
// signature by its key. An unenrolled kiosk is ErrNotFound.
func (s *Store) Reenroll(ctx context.Context, id int64) (string, error) {
	token := rand.Text() + rand.Text()
	n, err := changed(s.write.ExecContext(ctx, `UPDATE kiosk SET token_hash = ?
		WHERE id = ? AND token_hash IS NOT NULL AND revoked_at IS NULL`, hashSecret(token), id))
	if err != nil {
		return "", fmt.Errorf("reenroll kiosk: %w", err)
	}
	if n != 1 {
		return "", ErrNotFound
	}
	return token, nil
}

// Kiosks lists every tablet, the newest first.
func (s *Store) Kiosks(ctx context.Context) ([]Kiosk, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT `+kioskColumns+` FROM kiosk ORDER BY id DESC`)
	return collect(rows, err, scanKiosk)
}

// Snapshot writes a consistent copy of the database to a new file, with
// VACUUM INTO rather than copying a live WAL. Every backup and the
// pre-migration copy use it.
func (s *Store) Snapshot(ctx context.Context, path string) error {
	if _, err := s.write.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	return nil
}
