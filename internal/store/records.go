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

// hashSecret is how a token, a one-time code or a session id is stored: as
// its SHA-256 hash, so that a copy of the database cannot sign anyone in.
// The secrets are long and random, so a plain hash is sufficient. The digest
// of an NDA text, which is not secret, is computed the same way.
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

// PublishNDA stores a new NDA text, which becomes the current one, and
// appends the publish event that binds the hash chain to it. Earlier visits
// keep pointing at the text they agreed to.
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

// ndaDigests returns the SHA-256 of every NDA text as currently stored,
// keyed by version. The digest is computed from the text: the digest stored
// in the row proves nothing against an attacker who can write the row.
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

// RecordNDAs appends a publish event for every NDA text and returns the
// number appended. It does this only for a record that has no publish event
// at all: a record from before the chain covered the NDA texts, at the first
// start of a version that supports them, or a snapshot of such a record
// after it is restored. In any other record, a text without its publish
// event is a problem for Verify to report, and is left unchanged.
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
		for _, id := range slices.Sorted(maps.Keys(digests)) {
			if _, err := appendEvent(ctx, tx, visit.Event{Type: visit.Publish, At: now, NDAVersion: id, DetailDigest: digests[id]}); err != nil {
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

// CurrentNDAID returns the id of the newest NDA text, or zero while none is
// published. The health route reports it, and the kiosk reloads when it
// changes.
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

// Kiosk is one tablet. A kiosk that is neither enrolled nor revoked is
// waiting for its one-time code to be entered.
type Kiosk struct {
	ID         int64
	Site       string
	Label      string
	EnrolledAt time.Time // zero until the code was entered
	RevokedAt  time.Time // zero unless revoked
	// CodeExpiresAt is when the one-time code expires; zero once it has
	// been used.
	CodeExpiresAt time.Time
	// Key is the public key held by the tablet's browser, which lets the
	// tablet obtain a new token when its cookie is lost; nil until its page
	// has sent one.
	Key []byte
}

// CodeLifetime is how long a one-time enrollment code works.
const CodeLifetime = 10 * time.Minute

// codeLength is the length of a one-time code: 8 characters from
// crypto/rand.Text's alphabet give 40 bits, protected by a rate limit of
// five attempts in ten minutes.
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

// CreateKiosk registers a tablet for a site and returns the one-time code
// that enrolls it. Only the code's hash is stored: the code is shown once.
// The row is inserted and read back in one transaction: a kiosk that the
// caller did not get, with a code that nobody saw, is not left behind.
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

// Enroll exchanges a one-time code for the kiosk's token. The code works
// once and only until it expires; in every other case Enroll returns
// ErrNotFound. The token has 260 random bits and is returned once: only its
// hash is stored.
func (s *Store) Enroll(ctx context.Context, code string, now time.Time) (string, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	token := rand.Text() + rand.Text()
	result, err := s.write.ExecContext(ctx, `UPDATE kiosk
		SET token_hash = ?, enrolled_at = ?, code_hash = NULL, code_expires_at = NULL
		WHERE code_hash = ? AND code_expires_at > ? AND revoked_at IS NULL`,
		hashSecret(token), formatTime(now), hashSecret(code), formatTime(now))
	if err != nil {
		return "", fmt.Errorf("enroll kiosk: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return "", errors.Join(ErrNotFound, err)
	}
	return token, nil
}

// KioskByToken returns the enrolled kiosk that holds the token. For an
// unknown token or a revoked kiosk it returns ErrNotFound.
func (s *Store) KioskByToken(ctx context.Context, token string) (Kiosk, error) {
	if token == "" {
		return Kiosk{}, ErrNotFound
	}
	return scanKiosk(s.read.QueryRowContext(ctx, `SELECT `+kioskColumns+` FROM kiosk
		WHERE token_hash = ? AND revoked_at IS NULL`, hashSecret(token)))
}

// RevokeKiosk ends a tablet's access immediately: it clears the token and
// the key that could obtain a new one. The row is kept, because events
// refer to it.
func (s *Store) RevokeKiosk(ctx context.Context, id int64, now time.Time) error {
	result, err := s.write.ExecContext(ctx, `UPDATE kiosk
		SET revoked_at = ?, token_hash = NULL, code_hash = NULL, code_expires_at = NULL, device_key = NULL
		WHERE id = ? AND revoked_at IS NULL`, formatTime(now), id)
	if err != nil {
		return fmt.Errorf("revoke kiosk: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.Join(ErrNotFound, err)
	}
	return nil
}

// SetKioskKey records the public key held by an enrolled tablet's browser.
// A key belongs to one browser: any other row that held it, which is an
// earlier enrollment of the same browser, loses it.
func (s *Store) SetKioskKey(ctx context.Context, id int64, key []byte) error {
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE kiosk SET device_key = NULL WHERE device_key = ? AND id <> ?`, key, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE kiosk SET device_key = ?
			WHERE id = ? AND token_hash IS NOT NULL AND revoked_at IS NULL`, key, id)
		return err
	})
	if err != nil {
		return fmt.Errorf("kiosk key: %w", err)
	}
	return nil
}

// KioskByKey returns the enrolled kiosk whose browser holds the key. For an
// unknown key or a revoked kiosk it returns ErrNotFound.
func (s *Store) KioskByKey(ctx context.Context, key []byte) (Kiosk, error) {
	if len(key) == 0 {
		return Kiosk{}, ErrNotFound
	}
	return scanKiosk(s.read.QueryRowContext(ctx, `SELECT `+kioskColumns+` FROM kiosk
		WHERE device_key = ? AND token_hash IS NOT NULL AND revoked_at IS NULL`, key))
}

// Reenroll gives an enrolled kiosk a new token, which invalidates its old
// one. A tablet receives it in exchange for a signature made with its key.
// For a kiosk that is not enrolled it returns ErrNotFound.
func (s *Store) Reenroll(ctx context.Context, id int64) (string, error) {
	token := rand.Text() + rand.Text()
	result, err := s.write.ExecContext(ctx, `UPDATE kiosk SET token_hash = ?
		WHERE id = ? AND token_hash IS NOT NULL AND revoked_at IS NULL`, hashSecret(token), id)
	if err != nil {
		return "", fmt.Errorf("reenroll kiosk: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return "", errors.Join(ErrNotFound, err)
	}
	return token, nil
}

// Kiosks lists every tablet, the newest first.
func (s *Store) Kiosks(ctx context.Context) ([]Kiosk, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT `+kioskColumns+` FROM kiosk ORDER BY id DESC`)
	return collect(rows, err, scanKiosk)
}

// Snapshot writes a consistent copy of the whole database to a new file. It
// never relies on a crash-consistent copy of a live write-ahead log; that
// is why every backup, and the copy before a migration, is made this way.
func (s *Store) Snapshot(ctx context.Context, path string) error {
	if _, err := s.write.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	return nil
}
