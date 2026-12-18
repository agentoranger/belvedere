package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/agentoranger/belvedere/internal/atomicfile"
)

// Tuning holds the few database settings an Administrator may change. They
// trade speed against memory, and in one case against durability; none of
// them changes what the record holds. They take effect when the database is
// next opened, which is at the service's next start.
//
// Settings that are not here are not configurable: the write-ahead log,
// foreign keys, and secure_delete, which the purge depends on to leave no
// visitor data in a free page.
type Tuning struct {
	// Synchronous sets how durable a write is before it is acknowledged:
	// FULL (the default) and EXTRA sync every transaction, NORMAL syncs
	// only at a checkpoint.
	Synchronous string `json:"synchronous"`
	// CacheMB is the page cache size for each connection.
	CacheMB int `json:"cache_mb"`
	// BusySeconds is how long a statement waits for a lock.
	BusySeconds int `json:"busy_seconds"`
	// CheckpointPages is the size of the write-ahead log, in pages, at
	// which it is written back into the database file.
	CheckpointPages int `json:"checkpoint_pages"`
}

// The allowed values of each setting.
var (
	SynchronousModes = []string{"FULL", "EXTRA", "NORMAL"}
	CacheSizes       = []int{2, 8, 32, 64}
	CheckpointSizes  = []int{100, 1000, 4000}
)

// DefaultTuning favors durability over speed and uses SQLite's default
// sizes.
func DefaultTuning() Tuning {
	return Tuning{Synchronous: "FULL", CacheMB: 2, BusySeconds: 5, CheckpointPages: 1000}
}

// Valid returns an error that describes what is wrong with a tuning, or nil.
func (t Tuning) Valid() error {
	switch {
	case !slices.Contains(SynchronousModes, t.Synchronous):
		return Refused("Synchronous must be FULL, EXTRA, or NORMAL.")
	case !slices.Contains(CacheSizes, t.CacheMB):
		return Refused("Unknown cache size.")
	case t.BusySeconds < 1 || t.BusySeconds > 60:
		return Refused("Busy timeout must be between 1 and 60 seconds.")
	case !slices.Contains(CheckpointSizes, t.CheckpointPages):
		return Refused("Unknown WAL autocheckpoint size.")
	}
	return nil
}

// tuningFile is stored beside the database, not in it: it describes how
// this machine opens a database, and a restore brings in another machine's
// record but not its settings.
const tuningFile = "database.json"

// readTuning returns the stored tuning. If there is none, or it is not
// valid, it returns the defaults: a file that SaveTuning could not have
// written does not prevent the database from opening.
func readTuning(dir fs.FS) Tuning {
	tuning, _ := storedTuning(dir)
	return tuning
}

// storedTuning returns the stored tuning. For a file that cannot be used it
// returns the defaults and the reason. No file is not a fault.
func storedTuning(dir fs.FS) (Tuning, error) {
	text, err := fs.ReadFile(dir, tuningFile)
	if errors.Is(err, fs.ErrNotExist) {
		return DefaultTuning(), nil
	}
	var tuning Tuning
	if err == nil {
		err = json.Unmarshal(text, &tuning)
	}
	if err == nil {
		err = tuning.Valid()
	}
	if err != nil {
		return DefaultTuning(), fmt.Errorf("%s: %w", tuningFile, err)
	}
	return tuning, nil
}

// Tuning returns the tuning the database was opened with, and the tuning
// stored for the next start.
func (s *Store) Tuning() (open, next Tuning) {
	return s.tuning, readTuning(s.dir.FS())
}

// TuningFault returns the reason the stored tuning cannot be used, or nil.
// The database then opens with the defaults. Nothing else shows that an
// Administrator's tuning is not in effect, so the start logs the reason.
func (s *Store) TuningFault() error {
	_, err := storedTuning(s.dir.FS())
	return err
}

// SaveTuning stores a tuning for the next start.
func (s *Store) SaveTuning(tuning Tuning) error {
	if err := tuning.Valid(); err != nil {
		return err
	}
	text, err := json.MarshalIndent(tuning, "", "\t")
	if err != nil {
		return err
	}
	return atomicfile.Write(s.dir, tuningFile, append(text, '\n'))
}

// Facts describes the database as it is currently open.
type Facts struct {
	// SQLite is the library's version.
	SQLite string
	File   string
	// Size and Log are the sizes, in bytes, of the database file and its
	// write-ahead log.
	Size, Log int64
	// PageSize is in bytes; Pages and FreePages count pages of the file.
	PageSize, Pages, FreePages int64
	Journal                    string
	Synchronous                string
	SecureDelete               bool
	ForeignKeys                bool
	AutoVacuum                 string
	// BusyTimeout is in milliseconds. CacheKB is in KiB.
	BusyTimeout, CacheKB, CheckpointPages int64
	// Schema is the number of the newest migration applied to the file.
	Schema int64
	// Options are the compile options of the library.
	Options []string
}

// Free returns the size of the file's free pages, in bytes.
func (f Facts) Free() int64 { return f.FreePages * f.PageSize }

// Database reads the facts from the write connection, because several of
// them are settings of that connection.
func (s *Store) Database(ctx context.Context) (Facts, error) {
	f := Facts{File: s.path}
	var synchronous, vacuum, secure, foreign, cache int64
	for query, into := range map[string]any{
		"SELECT sqlite_version()":   &f.SQLite,
		"PRAGMA page_size":          &f.PageSize,
		"PRAGMA page_count":         &f.Pages,
		"PRAGMA freelist_count":     &f.FreePages,
		"PRAGMA journal_mode":       &f.Journal,
		"PRAGMA synchronous":        &synchronous,
		"PRAGMA secure_delete":      &secure,
		"PRAGMA foreign_keys":       &foreign,
		"PRAGMA auto_vacuum":        &vacuum,
		"PRAGMA busy_timeout":       &f.BusyTimeout,
		"PRAGMA cache_size":         &cache,
		"PRAGMA wal_autocheckpoint": &f.CheckpointPages,
		"PRAGMA user_version":       &f.Schema,
	} {
		if err := s.write.QueryRowContext(ctx, query).Scan(into); err != nil {
			return f, fmt.Errorf("%s: %w", query, err)
		}
	}
	f.Journal = strings.ToUpper(f.Journal)
	f.Synchronous = word([]string{"OFF", "NORMAL", "FULL", "EXTRA"}, synchronous)
	f.AutoVacuum = word([]string{"NONE", "FULL", "INCREMENTAL"}, vacuum)
	f.SecureDelete, f.ForeignKeys = secure == 1, foreign == 1
	// SQLite returns a size in KiB as a negative number, and a size in pages
	// as a positive one.
	if f.CacheKB = -cache; cache > 0 {
		f.CacheKB = cache * f.PageSize / 1024
	}
	rows, err := s.write.QueryContext(ctx, "PRAGMA compile_options")
	if f.Options, err = collect(rows, err, scanText); err != nil {
		return f, err
	}
	base := filepath.Base(s.path)
	if info, err := s.dir.Stat(base); err == nil {
		f.Size = info.Size()
	}
	if info, err := s.dir.Stat(base + "-wal"); err == nil {
		f.Log = info.Size()
	}
	return f, nil
}

func word(words []string, n int64) string {
	if n < 0 || int(n) >= len(words) {
		return fmt.Sprint(n)
	}
	return words[n]
}

// The maintenance tasks an Administrator may run manually. None of them
// changes what the record holds.
const (
	// Checkpoint writes the write-ahead log back into the database file.
	Checkpoint = "checkpoint"
	// Optimize lets SQLite refresh its query planner statistics.
	Optimize = "optimize"
	// Check has SQLite read every page and index to detect corruption. It
	// checks the file; Verify checks the record.
	Check = "check"
	// Compact rebuilds the file without its free pages.
	Compact = "compact"
)

// checkpoint writes the write-ahead log back into the database file and
// empties the log. It waits for readers for as long as the busy timeout
// allows. heldUp reports that a reader outlasted the wait, in which case the
// log was not emptied. SQLite reports this in its result row, not as an
// error.
func (s *Store) checkpoint(ctx context.Context) (heldUp bool, err error) {
	var busy, frames, moved int64
	if err := s.write.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &moved); err != nil {
		return false, err
	}
	if busy != 0 {
		return true, nil
	}
	s.sweeping.Lock()
	s.owed = false
	s.sweeping.Unlock()
	return false, nil
}

// ErrHeldUp reports that a checkpoint did not empty the write-ahead log,
// because a reader was still using it.
var ErrHeldUp = errors.New("the write-ahead log was in use")

// Maintain runs one maintenance task and returns a message that describes
// the result.
func (s *Store) Maintain(ctx context.Context, action string) (string, error) {
	switch action {
	case Checkpoint:
		heldUp, err := s.checkpoint(ctx)
		if err != nil {
			return "", err
		}
		if heldUp {
			return "", ErrHeldUp
		}
		return "Successfully completed the checkpoint.", nil
	case Optimize:
		if _, err := s.write.ExecContext(ctx, "PRAGMA optimize"); err != nil {
			return "", err
		}
		return "Successfully optimized the database.", nil
	case Check:
		// Run on the read pool, so that a check-in does not wait for the
		// check.
		rows, err := s.read.QueryContext(ctx, "PRAGMA integrity_check(20)")
		found, err := collect(rows, err, scanText)
		if err != nil {
			return "", err
		}
		if len(found) == 1 && found[0] == "ok" {
			return "Successfully completed the integrity check. No problems were found.", nil
		}
		return "", Refused("Integrity check failed: " + strings.Join(found, "; ") + ". Restore the most recent backup that passes verification.")
	case Compact:
		before, err := s.Database(ctx)
		if err != nil {
			return "", err
		}
		if _, err := s.write.ExecContext(ctx, "VACUUM"); err != nil {
			return "", err
		}
		heldUp, err := s.checkpoint(ctx)
		if err != nil {
			return "", err
		}
		if heldUp {
			// The rebuilt pages are still in the log, so the file has not shrunk yet.
			return "Successfully compacted the database. The write-ahead log was in use. Run Checkpoint to finish.", nil
		}
		after, err := s.Database(ctx)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("Successfully compacted the database from %d KB to %d KB.", before.Size/1024, after.Size/1024), nil
	}
	return "", errors.Join(ErrNotFound, errors.New("unknown maintenance task"))
}
