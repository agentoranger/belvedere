// Package store is the kiosk's SQLite database: the schema's migrations, the
// append-only event log and its hash chain, and every query the handlers
// need. It is the only package that imports the SQLite driver.
//
// The database is opened twice: a write handle limited to one connection,
// whose transactions use BEGIN IMMEDIATE, and a read-only connection pool.
// All writes therefore queue inside this process and never wait on a
// database lock.
//
// The canonical serialization that the hashes are computed over is defined
// in internal/visit; the columns of the event table follow its field order.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // the SQLite driver, pure Go

	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/migrations"
)

// ApplicationID identifies a database file as this service's database. A
// file uploaded for a restore must carry it.
const ApplicationID = 0x564b3031 // "VK01"

// Store is an open database.
type Store struct {
	write *sql.DB
	read  *sql.DB
	path  string
	// dir is the directory that contains the database file. Every file the
	// store keeps beside the database (a safety copy, a staged replacement)
	// is opened through it, so that no file name can resolve to a path
	// outside that directory.
	dir *os.Root
	// staging is held while a restore or a reset is being staged.
	staging sync.Mutex
	// sweeping guards the state cached by the two per-minute jobs, which
	// keeps each job cheap. swept records how far each site's visits were
	// scanned for the midnight auto-close. oldestDetail is the check-in time
	// of the oldest visit whose details the purge found; it is empty until
	// the purge has run its query. arrived counts the check-ins, so that the
	// purge does not cache an answer that a check-in outran.
	sweeping     sync.Mutex
	swept        map[string]swept
	oldestDetail string
	arrived      int64
	// owed is true while the write-ahead log may still contain details that
	// a purge deleted: from the purge until a checkpoint empties the log. It
	// starts true, because the service may have stopped between the two.
	// Guarded by sweeping.
	owed bool
	// tuning holds the settings the database was opened with.
	tuning Tuning
}

// Open opens the database file at path, creating it if it does not exist,
// and migrates its schema to the newest migration. Before a database is
// migrated, it is copied to before-migration.db in the same directory.
func Open(ctx context.Context, path string) (*Store, error) {
	return openFile(ctx, path, true)
}

// OpenWith is Open through another database/sql driver. Only tests call it,
// with a driver of internal/storetest that fails the statements a test
// chooses.
func OpenWith(ctx context.Context, path, driver string) (*Store, error) {
	return openWith(ctx, driver, path, true)
}

// openFile is Open with an optional safety copy before a migration: a file
// that is itself an upload or a copy does not need one.
func openFile(ctx context.Context, path string, keepCopy bool) (*Store, error) {
	return openWith(ctx, "sqlite", path, keepCopy)
}

// openWith opens both handles through the named driver.
func openWith(ctx context.Context, driver, path string, keepCopy bool) (*Store, error) {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	tuning := readTuning(dir.FS())
	write, err := sql.Open(driver, dsn(path, false, tuning))
	if err != nil {
		dir.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	write.SetMaxOpenConns(1)

	s := &Store{write: write, path: path, dir: dir, tuning: tuning, swept: map[string]swept{}, owed: true}
	list, err := loadMigrations()
	if err == nil {
		err = s.migrate(ctx, list, keepCopy)
	}
	if err == nil {
		err = forgetSamples(ctx, write)
	}
	if err != nil {
		write.Close()
		dir.Close()
		return nil, err
	}

	// The read pool is opened after the migrations, so that it never sees a
	// file that does not exist yet.
	read, err := sql.Open(driver, dsn(path, true, tuning))
	if err != nil {
		write.Close()
		dir.Close()
		return nil, fmt.Errorf("open database for reading: %w", err)
	}
	s.read = read
	if err := read.PingContext(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("open database for reading: %w", err)
	}
	return s, nil
}

// forgetSamples removes the sampled index keys that a full ANALYZE keeps in
// sqlite_stat4: staff sign-in names, addresses and token hashes, which stay
// there after the directory removes an account, until the index is analyzed
// again. The service never gathers samples itself (its Optimize task
// analyzes with a limit), so only an ANALYZE run by hand on the file, or on
// a snapshot that was then restored, leaves any. A restore passes through
// the next start, and secure_delete overwrites the removed rows. The row
// counts in sqlite_stat1 hold no value of a row and stay.
func forgetSamples(ctx context.Context, write *sql.DB) error {
	var tables int
	err := write.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name = 'sqlite_stat4'").Scan(&tables)
	if err != nil || tables == 0 {
		return err
	}
	_, err = write.ExecContext(ctx, "DELETE FROM sqlite_stat4")
	return err
}

// dsn builds the connection string. At this volume durability matters more
// than write speed: synchronous is FULL unless an Administrator chose
// another setting. secure_delete overwrites a purged row in the file, so
// that it does not remain in a free page; it is not configurable.
func dsn(path string, readOnly bool, t Tuning) string {
	q := url.Values{}
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", t.BusySeconds*1000))
	// A negative size is in KiB.
	q.Add("_pragma", fmt.Sprintf("cache_size(%d)", -t.CacheMB*1000))
	q.Add("_pragma", "foreign_keys(ON)")
	if readOnly {
		q.Set("mode", "ro")
		q.Add("_pragma", "query_only(ON)")
	} else {
		q.Add("_pragma", "journal_mode(WAL)")
		q.Add("_pragma", "synchronous("+t.Synchronous+")")
		q.Add("_pragma", fmt.Sprintf("wal_autocheckpoint(%d)", t.CheckpointPages))
		q.Add("_pragma", "secure_delete(ON)")
		q.Set("_txlock", "immediate")
	}
	return "file:" + path + "?" + q.Encode()
}

// Close checkpoints the write-ahead log into the database file and closes
// both handles.
func (s *Store) Close() error {
	var errs []error
	if s.read != nil {
		errs = append(errs, s.read.Close())
	}
	if _, err := s.write.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		errs = append(errs, fmt.Errorf("checkpoint: %w", err))
	}
	errs = append(errs, s.write.Close(), s.dir.Close())
	return errors.Join(errs...)
}

// Writable reports whether the database accepts a write transaction, for the
// health check.
func (s *Store) Writable(ctx context.Context) error {
	tx, err := s.write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	return tx.Rollback()
}

// migration is one numbered SQL file.
type migration struct {
	version int
	name    string
	sql     string
}

// loadMigrations reads the embedded migration files in numeric order and
// rejects a gap or a duplicate number: the numbers are the schema versions.
func loadMigrations() ([]migration, error) {
	names, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	var list []migration
	for i, name := range names {
		number, _, ok := strings.Cut(path.Base(name), "_")
		version, err := strconv.Atoi(number)
		if !ok || err != nil {
			return nil, fmt.Errorf("migration %s: the name does not start with its number", name)
		}
		if version != i+1 {
			return nil, fmt.Errorf("migration %s: expected number %d", name, i+1)
		}
		body, err := fs.ReadFile(migrations.Files, name)
		if err != nil {
			return nil, err
		}
		list = append(list, migration{version: version, name: name, sql: string(body)})
	}
	return list, nil
}

// migrate applies every migration the file does not have yet, each in its
// own transaction together with its version number. A file from a newer
// binary is left unchanged: migrations only add, so this binary can still
// use it.
func (s *Store) migrate(ctx context.Context, list []migration, keepCopy bool) error {
	var have int
	if err := s.write.QueryRowContext(ctx, "PRAGMA user_version").Scan(&have); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	// An existing database, which may hold a record, is copied before its
	// schema changes.
	if keepCopy && have > 0 && have < len(list) {
		if err := s.safetyCopy(ctx, beforeMigration); err != nil {
			return fmt.Errorf("copy the database before its migration: %w", err)
		}
	}
	for _, m := range list {
		if m.version <= have {
			continue
		}
		if err := m.apply(ctx, s.write); err != nil {
			return err
		}
	}
	return nil
}

// apply runs one migration and sets the version it brings the schema to.
func (m migration) apply(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		tx.Rollback()
		return fmt.Errorf("migration %s: %w", m.name, err)
	}
	// PRAGMA does not accept bound parameters; both values come from this
	// package, not from input.
	pragmas := fmt.Sprintf("PRAGMA user_version = %d; PRAGMA application_id = %d", m.version, ApplicationID)
	if _, err := tx.ExecContext(ctx, pragmas); err != nil {
		tx.Rollback()
		return fmt.Errorf("migration %s: %w", m.name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("migration %s: %w", m.name, err)
	}
	return nil
}

// Times are stored as RFC 3339 text in UTC, truncated to the second. Text in
// this single format sorts in time order, and the queries rely on that. It
// is the format of the canonical serialization, so that an event's hash
// covers the text of its time.

func formatTime(t time.Time) string {
	return visit.FormatTime(t)
}

func parseTime(s string) (time.Time, error) {
	return time.Parse(time.RFC3339, s)
}

// textOrNull stores the empty string as null.
func textOrNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// intOrNull stores zero as null.
func intOrNull(n int64) any {
	if n == 0 {
		return nil
	}
	return n
}
