package store

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// A stored tuning takes effect at the next start. A file SaveTuning could
// not have written, even well-formed, is ignored for the defaults.
func TestTuningFallsBackToDefaults(t *testing.T) {
	t.Parallel()
	s := open(t)
	want := Tuning{Synchronous: "NORMAL", CacheMB: 8, BusySeconds: 10, CheckpointPages: 4000}
	if err := s.SaveTuning(want); err != nil {
		t.Fatal(err)
	}
	if now, next := s.Tuning(); now != DefaultTuning() || next != want {
		t.Errorf("Tuning after SaveTuning: open with %+v, next %+v, want the defaults and then %+v", now, next, want)
	}
	if err := s.TuningFault(); err != nil {
		t.Errorf("TuningFault for a file that SaveTuning wrote: %v, want nil", err)
	}
	// Synchronous OFF is not among the allowed modes.
	stored := `{"synchronous":"OFF","cache_mb":8,"busy_seconds":10,"checkpoint_pages":4000}`
	if err := os.WriteFile(s.sibling(tuningFile), []byte(stored), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, next := s.Tuning(); next != DefaultTuning() {
		t.Errorf("Tuning for the next start, read from a file with a mode that is not allowed: %+v, want the defaults", next)
	}
	// Nobody chose these defaults, so the store gives the reason for the log.
	if err := s.TuningFault(); err == nil || !strings.Contains(err.Error(), tuningFile) || !strings.Contains(err.Error(), "Synchronous must be") {
		t.Errorf("TuningFault for a file with a mode that is not allowed: %v, want an error that names %s and the setting", err, tuningFile)
	}
	if err := os.WriteFile(s.sibling(tuningFile), []byte(`{"synchronous":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.TuningFault(); err == nil || !strings.Contains(err.Error(), tuningFile) {
		t.Errorf("TuningFault for a file that is not complete JSON: %v, want an error that names %s", err, tuningFile)
	}
	if again := reopen(t, s.path); again.tuning != DefaultTuning() {
		t.Errorf("the tuning of a database opened beside a file that is not complete JSON: %+v, want the defaults", again.tuning)
	}
	if err := os.Remove(s.sibling(tuningFile)); err != nil {
		t.Fatal(err)
	}
	if err := s.TuningFault(); err != nil {
		t.Errorf("TuningFault without a stored file: %v, want nil", err)
	}
}

// Both ends of the range the Database page names are accepted and nothing
// outside it: with a timeout of 0, a statement that meets a lock fails at
// once.
func TestTuningBusyTimeoutLimits(t *testing.T) {
	t.Parallel()
	for seconds, fits := range map[int]bool{0: false, 1: true, 60: true, 61: false} {
		tuning := DefaultTuning()
		tuning.BusySeconds = seconds
		err := tuning.Valid()
		var refused Refused
		if fits && err != nil || !fits && (!errors.As(err, &refused) || !strings.Contains(string(refused), "Busy timeout must be between 1 and 60 seconds")) {
			t.Errorf("Valid for a busy timeout of %d seconds: %v; want it accepted: %v, or else refused with \"Busy timeout must be between 1 and 60 seconds\"", seconds, err, fits)
		}
	}
}

// The Database page shows the file as it is and the settings the write
// connection runs with.
func TestDatabaseFacts(t *testing.T) {
	t.Parallel()
	f := setup(t)
	facts, err := f.Database(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Stat(f.path)
	if err != nil {
		t.Fatal(err)
	}
	// The setup wrote to the database, so its write-ahead log is not empty.
	log, err := os.Stat(f.path + "-wal")
	if err != nil {
		t.Fatal(err)
	}
	if facts.Size != file.Size() || facts.Log != log.Size() || facts.Log == 0 {
		t.Errorf("sizes in the facts: file %d, log %d, want %d and %d, the sizes of the files", facts.Size, facts.Log, file.Size(), log.Size())
	}
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	// What depends on the SQLite build only has to be present.
	want := facts
	want.File, want.Size, want.Log = f.path, file.Size(), log.Size()
	want.Journal, want.Synchronous, want.AutoVacuum = "WAL", "FULL", "NONE"
	want.SecureDelete, want.ForeignKeys = true, true
	want.BusyTimeout, want.CacheKB, want.CheckpointPages, want.Schema = 5000, 2000, 1000, int64(len(list))
	if facts.SQLite == "" || facts.PageSize == 0 || facts.Pages == 0 || len(facts.Options) == 0 || !reflect.DeepEqual(facts, want) {
		t.Errorf("facts of a database opened with the default tuning: %+v, want %+v, with a version, a page size, a page count and compile options", facts, want)
	}

	names := []string{"NONE", "FULL"}
	for n, name := range map[int64]string{-1: "-1", 0: "NONE", 1: "FULL", 2: "2"} {
		if got := word(names, n); got != name {
			t.Errorf("word for the value %d of a setting with 2 names: %q, want %q", n, got, name)
		}
	}
}

// The integrity check passes only when SQLite's whole answer is "ok".
func TestMaintainCheckReportsDamage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	if did, err := f.Maintain(ctx, Check); err != nil || len(did.Damage) != 0 {
		t.Fatalf("Maintain with the check, on an intact database: damage %q, error %v, want no damage and no error", did.Damage, err)
	}
	// Closing the store writes the whole database into its file.
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	miscount(t, f.path)
	s := reopen(t, f.path)
	if did, err := s.Maintain(ctx, Check); err != nil || len(did.Damage) == 0 || slices.Contains(did.Damage, "ok") {
		t.Errorf("Maintain with the check, on a file whose free page count is wrong: damage %q, error %v, want what SQLite found, without \"ok\", and no error", did.Damage, err)
	}
}

func TestMaintainCompactReportsBothSizes(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	before, err := os.Stat(f.path)
	if err != nil {
		t.Fatal(err)
	}
	did, err := f.Maintain(ctx, Compact)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Maintained{Before: before.Size(), After: after.Size()}); !reflect.DeepEqual(did, want) || did.After == 0 {
		t.Errorf("Maintain with the compaction: %+v, want %+v with a size afterwards", did, want)
	}
}
