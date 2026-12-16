// Package store is the kiosk's SQLite database: the schema's migrations, the
// append-only event log and its hash chain, and every query the handlers
// need. It is the only package that imports the SQLite driver.
//
// The database is opened twice: one handle capped at a single connection for
// writes, whose transactions begin immediate, and one read-only pool. All
// writes therefore queue in this process and never meet a lock.
//
// The canonical serialization that the hashes are computed over lives in
// internal/visit; the event table's columns follow its field order.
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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // the SQLite driver, pure Go

	"github.com/agentoranger/belvedere/migrations"
)

// ApplicationID marks a database file as the kiosk's own. A file offered for
// a restore has to carry it.
const ApplicationID = 0x564b3031 // "VK01"

// Store is an open database.
type Store struct {
	write *sql.DB
	read  *sql.DB
	path  string
	// dir is the folder the database file is in. Every file the store keeps
	// beside the database (a safety copy, a staged replacement) is reached
	// through it, so that no name leads anywhere else.
	dir *os.Root
	// staging is held while a restore or a reset is being staged.
	staging sync.Mutex
	// sweeping guards what the two looks of every minute remember, so that
	// each stays a short one: swept, how far each site was looked through
	// for the close at midnight, and kept, the check-in time of the oldest
	// visit whose details the purge found, empty until it has looked.
	sweeping sync.Mutex
	swept    map[string]swept
	kept     string
	// owed is true while the write-ahead log may still hold details that a
	// purge deleted: from a purge until a checkpoint empties the log. It
	// starts true, because the service may have stopped between the two.
	// Guarded by sweeping.
	owed bool
	// tuning is what the database was opened with.
	tuning Tuning
}

// Open opens the database file at path, creating it when there is none, and
// brings its schema up to the newest migration. A database that is about to
// be migrated is first copied to before-migration.db beside it.
func Open(ctx context.Context, path string) (*Store, error) {
	return openFile(ctx, path, true)
}

// openFile is Open, with or without the safety copy before a migration: a file
// that is itself an upload or a copy needs none.
func openFile(ctx context.Context, path string, keepCopy bool) (*Store, error) {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	tuning := readTuning(dir.FS())
	write, err := sql.Open("sqlite", dsn(path, false, tuning))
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
	if err != nil {
		write.Close()
		dir.Close()
		return nil, err
	}

	// The read pool is opened after the migrations, so that it never sees a
	// file that does not exist yet.
	read, err := sql.Open("sqlite", dsn(path, true, tuning))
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

// dsn builds the connection string. Durability wins over write speed at this
// volume: synchronous is FULL unless an Administrator chose otherwise.
// secure_delete overwrites a purged row in the file, so that it does not
// live on in a free page, and is nobody's choice.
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

// Writable reports whether the database takes a write, for the health check.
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

// loadMigrations reads the embedded files, in the order of their numbers,
// and refuses a gap or a repeat: the numbers are the schema's versions.
func loadMigrations() ([]migration, error) {
	names, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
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

// migrate applies every migration the file has not had yet, each in one
// transaction with its version number. A file from a newer binary is left as
// it is: migrations only add, so this binary can still work with it.
func (s *Store) migrate(ctx context.Context, list []migration, keepCopy bool) error {
	var have int
	if err := s.write.QueryRowContext(ctx, "PRAGMA user_version").Scan(&have); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	// A database that holds a record is copied before its schema changes.
	if keepCopy && have > 0 && have < len(list) {
		if err := s.keep(ctx, beforeMigration); err != nil {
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
	// A pragma takes no parameter; both values are this package's own.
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

// Times are stored as RFC 3339 text in UTC, to the second. Text in that one
// form sorts as the times do, which the queries rely on.

func formatTime(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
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
