// Package store is the kiosk's SQLite database: migrations, the append-only
// event log and its hash chain, and every query the handlers need. It is the
// only package that imports the SQLite driver.
//
// The database is opened twice: one write connection using BEGIN IMMEDIATE,
// so writes queue in this process and never wait on a database lock, and a
// read-only pool. The event table's columns follow the field order of the
// canonical serialization in internal/visit.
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

// ApplicationID marks a file as this service's database; a restore upload
// must carry it.
const ApplicationID = 0x564b3031 // "VK01"

// Store is an open database.
type Store struct {
	write *sql.DB
	read  *sql.DB
	// kept holds the statements kept compiled (see statements.go), by keptStatement.
	kept sync.Map
	path string
	// dir holds the database; every file beside it is opened through dir so
	// that no name can resolve outside it.
	dir *os.Root
	// staging is held while a restore or a reset is being staged, and while
	// the tuning is saved: two writers of one file would share its new copy.
	staging sync.Mutex
	// sweeping guards what the two per-minute jobs cache to stay cheap:
	// swept, how far each site was scanned for the midnight close;
	// oldestDetail, the check-in time of the oldest visit with details,
	// empty until the purge has queried; arrived, a check-in count so the
	// purge does not cache an answer a check-in outran.
	sweeping     sync.Mutex
	swept        map[string]swept
	oldestDetail string
	arrived      int64
	// owed is true while the WAL may still hold purged details, until a
	// checkpoint empties it. It starts true, as the service may have stopped
	// in between. Guarded by sweeping.
	owed bool
	// tuning holds the settings the database was opened with.
	tuning Tuning
}

// Open opens or creates the database at path and migrates it, first copying
// an existing database to before-migration.db beside it.
func Open(ctx context.Context, path string) (*Store, error) {
	return openFile(ctx, path, true)
}

// OpenWith is Open through another driver, for tests using internal/storetest
// to fail chosen statements.
func OpenWith(ctx context.Context, path, driver string) (*Store, error) {
	return openWith(ctx, driver, path, true)
}

// openFile skips the safety copy for a file that is itself an upload or a
// copy.
func openFile(ctx context.Context, path string, keepCopy bool) (*Store, error) {
	return openWith(ctx, "sqlite", path, keepCopy)
}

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

	// Opened after the migrations, so it never sees a file not yet created.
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

// forgetSamples deletes sqlite_stat4, whose sampled index keys (sign-in
// names, addresses, token hashes) outlive a removed account. Only an ANALYZE
// run by hand, possibly on a restored snapshot, creates it; Optimize
// analyzes with a limit. sqlite_stat1 holds only counts and stays.
func forgetSamples(ctx context.Context, write *sql.DB) error {
	var tables int
	err := write.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name = 'sqlite_stat4'").Scan(&tables)
	if err != nil || tables == 0 {
		return err
	}
	_, err = write.ExecContext(ctx, "DELETE FROM sqlite_stat4")
	return err
}

// dsn builds the connection string. secure_delete, not configurable, keeps a
// purged row out of the file's free pages.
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

// Close checkpoints the WAL and closes both handles.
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

type migration struct {
	version int
	name    string
	sql     string
}

// loadMigrations reads the embedded migrations in order, rejecting a gap or
// a duplicate: the numbers are the schema versions.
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

// migrate applies each missing migration in its own transaction with its
// version. A newer file is left as is: migrations only add, so it still
// works.
func (s *Store) migrate(ctx context.Context, list []migration, keepCopy bool) error {
	var have int
	if err := s.write.QueryRowContext(ctx, "PRAGMA user_version").Scan(&have); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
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

func (m migration) apply(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		tx.Rollback()
		return fmt.Errorf("migration %s: %w", m.name, err)
	}
	// PRAGMA takes no bound parameters; both values are constants here.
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

// Times are stored as RFC 3339 UTC text to the second, the canonical
// serialization's format. The queries rely on that text sorting in time
// order.

func formatTime(t time.Time) string {
	return visit.FormatTime(t)
}

func parseTime(s string) (time.Time, error) {
	return time.Parse(time.RFC3339, s)
}

func textOrNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func intOrNull(n int64) any {
	if n == 0 {
		return nil
	}
	return n
}
