package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
)

// These tests follow a purged guest's details into everything the database
// keeps on disk: the database file, its write-ahead log, and the planner's
// statistics. secure_delete overwrites a deleted row in its page, but the
// page's earlier version stays in the log until a checkpoint empties it, so
// the purge owes that checkpoint until one succeeds.

// onDisk returns the bytes of the database file and its write-ahead log.
func onDisk(t *testing.T, path string) []byte {
	t.Helper()
	database, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	log, err := os.ReadFile(path + "-wal")
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return append(database, log...)
}

// owes reports whether the store still owes the checkpoint after a purge.
func owes(s *Store) bool {
	s.sweeping.Lock()
	defer s.sweeping.Unlock()
	return s.owed
}

// A reader that holds a snapshot from before a purge blocks the checkpoint
// that empties the log. The purge reports the checkpoint as owed, and the
// purged name stays on disk while it is. The debt outlives a stop of the
// service: the stop's own checkpoint is blocked as well, and the store that
// opens next owes the checkpoint from its start. It retries on each run,
// fails while the reader is there, and succeeds once it has gone. Only then
// is the name gone from the file and the log.
func TestPurgeErasureIsOwedAcrossARestart(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Purged Guest", t0.Add(-48*time.Hour))
	f.checkIn(t, 2, "Kept Guest", t0)
	before := t0.Add(-24 * time.Hour)

	// The reader is a connection of its own, as another process's would be,
	// so that closing the store does not end its snapshot.
	reader, err := sql.Open("sqlite", "file:"+f.path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	snapshot, err := reader.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Rollback()
	var n int
	if err := snapshot.QueryRow("SELECT COUNT(*) FROM visitor_detail").Scan(&n); err != nil || n != 2 {
		t.Fatalf("the reader's snapshot: %d visits with details, error %v, want 2", n, err)
	}
	// Each checkpoint waits for the reader for 100 ms, not for 5 seconds.
	if _, err := f.write.Exec("PRAGMA busy_timeout = 100"); err != nil {
		t.Fatal(err)
	}
	if purged, err := f.Purge(ctx, before, t0); purged != 1 || err == nil || !strings.Contains(err.Error(), "a reader blocked it") || !owes(f.Store) {
		t.Fatalf("Purge while a reader holds a snapshot: purged %d, error %v, checkpoint owed %v, want 1, an error that a reader blocked it, and owed", purged, err, owes(f.Store))
	}
	if !bytes.Contains(onDisk(t, f.path), []byte("Purged Guest")) {
		t.Fatal("the purged name is not on disk while the checkpoint is owed, so the test proves nothing about the checkpoint")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(onDisk(t, f.path), []byte("Purged Guest")) {
		t.Fatal("the purged name is not on disk after the store closed while the reader held its snapshot, so the restart proves nothing")
	}

	s := reopen(t, f.path)
	if !owes(s) {
		t.Error("a store opened after a stop owes no checkpoint, want one owed: the stop may have come between a purge and its checkpoint")
	}
	if _, err := s.write.Exec("PRAGMA busy_timeout = 100"); err != nil {
		t.Fatal(err)
	}
	if purged, err := s.Purge(ctx, before, t0); purged != 0 || err == nil || !strings.Contains(err.Error(), "a reader blocked it") || !owes(s) {
		t.Errorf("Purge after the restart while the reader is still there: purged %d, error %v, owed %v, want 0, an error that a reader blocked it, and owed", purged, err, owes(s))
	}
	if err := snapshot.Rollback(); err != nil {
		t.Fatal(err)
	}
	if purged, err := s.Purge(ctx, before, t0); purged != 0 || err != nil || owes(s) {
		t.Fatalf("Purge after the reader ended: purged %d, error %v, owed %v, want 0, no error and nothing owed", purged, err, owes(s))
	}
	if log, err := os.Stat(s.path + "-wal"); err != nil || log.Size() != 0 {
		t.Errorf("the write-ahead log after the checkpoint: %v, error %v, want it empty", log, err)
	}
	if left := onDisk(t, s.path); bytes.Contains(left, []byte("Purged Guest")) {
		t.Error("the purged name is still in the database file or its write-ahead log after the checkpoint")
	} else if !bytes.Contains(left, []byte("Kept Guest")) {
		t.Error("the name of the visit that was not purged is not on disk either, so the search proves nothing")
	}
	intact(t, s, 4, "after the purge and the restart")
}

// statRow is one row of SQLite's planner statistics: the index it describes
// and, for sqlite_stat4, one sampled key of that index.
type statRow struct {
	table, index string
	sample       []any
	raw          []byte
}

// statistics returns the rows of sqlite_stat1 and sqlite_stat4, if the
// tables exist.
func statistics(t *testing.T, s *Store) (stat1 []string, stat4 []statRow) {
	t.Helper()
	ctx := t.Context()
	rows, err := s.read.QueryContext(ctx, "SELECT name FROM sqlite_schema WHERE type = 'table' AND name IN ('sqlite_stat1', 'sqlite_stat4')")
	present, err := collect(rows, err, scanText)
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range present {
		switch table {
		case "sqlite_stat1":
			rows, err := s.read.QueryContext(ctx, "SELECT tbl || ' ' || COALESCE(idx, '') || ': ' || stat FROM sqlite_stat1 ORDER BY tbl, idx")
			if stat1, err = collect(rows, err, scanText); err != nil {
				t.Fatal(err)
			}
		case "sqlite_stat4":
			rows, err := s.read.QueryContext(ctx, "SELECT tbl, idx, sample FROM sqlite_stat4 ORDER BY tbl, idx, sample")
			stat4, err = collect(rows, err, func(row scanner) (statRow, error) {
				var r statRow
				err := row.Scan(&r.table, &r.index, &r.raw)
				r.sample = record(r.raw)
				return r, err
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	return stat1, stat4
}

// record decodes the values of a record in SQLite's file format, the form in
// which sqlite_stat4 keeps a sampled index key. A value it cannot decode
// ends the list.
func record(b []byte) []any {
	varint := func(b []byte) (uint64, int) {
		var v uint64
		for i := 0; i < len(b) && i < 9; i++ {
			if i == 8 {
				return v<<8 | uint64(b[i]), 9
			}
			v = v<<7 | uint64(b[i]&0x7f)
			if b[i] < 0x80 {
				return v, i + 1
			}
		}
		return 0, 0
	}
	size, n := varint(b)
	if n == 0 || int(size) > len(b) {
		return nil
	}
	var kinds []uint64
	for at := n; at < int(size); {
		kind, n := varint(b[at:])
		if n == 0 {
			return nil
		}
		kinds, at = append(kinds, kind), at+n
	}
	var values []any
	body := b[size:]
	for _, kind := range kinds {
		width := map[uint64]int{0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8, 7: 8, 8: 0, 9: 0}[kind]
		if kind >= 12 {
			width = int(kind-12) / 2
		}
		if width > len(body) {
			return values
		}
		field := body[:width]
		body = body[width:]
		switch {
		case kind == 0:
			values = append(values, nil)
		case kind == 8, kind == 9:
			values = append(values, int64(kind-8))
		case kind == 7:
			values = append(values, math.Float64frombits(binary.BigEndian.Uint64(field)))
		case kind <= 6:
			v := int64(int8(field[0]))
			for _, c := range field[1:] {
				v = v<<8 | int64(c)
			}
			values = append(values, v)
		case kind%2 == 1:
			values = append(values, string(field))
		default:
			values = append(values, field)
		}
	}
	return values
}

// SQLite keeps sampled keys of an index in sqlite_stat4 when it analyzes the
// index in full. The Optimize task on the Database page analyzes with a
// limit and gathers no samples, so a database that only this service has
// analyzed holds none. A full ANALYZE of the file, or of a snapshot that is
// then restored, samples every index, until the next start removes the
// samples (TestStartForgetsSampledKeys). No index holds a guest's details,
// so no guest's name, company, address, host or purpose is sampled in either
// case, and the purged names are gone from the file once a checkpoint has
// run after the purge. The accounts of the directories are indexed: the test
// logs what their samples keep after an account is removed, while the
// service runs on. A sample stays until its index is analyzed again, which
// the Optimize task does only after a large change.
func TestPlannerStatisticsHoldNoGuestDetails(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	values := []string{"Purgeable Visitor", "Kept Visitor", "Visitor Company", "visitor@example.com", "Visitor Purpose", "Visitor Host"}
	for n := range 20 {
		d := detail(n+1, fmt.Sprintf("Purgeable Visitor %02d", n))
		if n%2 == 1 {
			d.Name = fmt.Sprintf("Kept Visitor %02d", n)
		}
		d.Company, d.Email, d.Purpose, d.Host = "Visitor Company", "visitor@example.com", "Visitor Purpose", "Visitor Host"
		at := t0.Add(-48 * time.Hour)
		if n%2 == 1 {
			at = t0
		}
		if _, err := f.CheckIn(ctx, f.kiosk, d, f.nda.ID, "", true, at); err != nil {
			t.Fatal(err)
		}
	}
	people := map[string]Listed{}
	for n := range 10 {
		subject := fmt.Sprintf("oid-staff-%02d", n)
		people[subject] = Listed{Name: fmt.Sprintf("Staff Person %02d", n), Role: RoleHost,
			UPN: fmt.Sprintf("staff%02d@example.com", n), Mail: fmt.Sprintf("staff%02d.mail@example.com", n)}
	}
	if _, _, err := f.KnowSourceUsers(ctx, SourceOIDC, people, t0); err != nil {
		t.Fatal(err)
	}

	facts, err := f.Database(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("SQLite %s, compiled with ENABLE_STAT4: %v", facts.SQLite, slices.Contains(facts.Options, "ENABLE_STAT4"))

	report := func(when string) {
		t.Helper()
		stat1, stat4 := statistics(t, f.Store)
		t.Logf("%s: sqlite_stat1 has %d rows, sqlite_stat4 %d", when, len(stat1), len(stat4))
		for _, row := range stat1 {
			t.Logf("  stat1 %s", row)
		}
		indexes := map[string][]string{}
		for _, row := range stat4 {
			key := row.table + "." + row.index
			indexes[key] = append(indexes[key], fmt.Sprint(row.sample))
			for _, value := range values {
				if bytes.Contains(row.raw, []byte(value)) {
					t.Errorf("%s: sqlite_stat4 holds the guest detail %q in a sample of %s: %v", when, value, key, row.sample)
				}
			}
		}
		for _, key := range slices.Sorted(maps.Keys(indexes)) {
			samples := indexes[key]
			t.Logf("  stat4 %s: %d samples, first %s, last %s", key, len(samples), samples[0], samples[len(samples)-1])
		}
		for _, row := range stat1 {
			for _, value := range values {
				if strings.Contains(row, value) {
					t.Errorf("%s: sqlite_stat1 holds the guest detail %q: %s", when, value, row)
				}
			}
		}
	}

	if _, err := f.Maintain(ctx, Optimize); err != nil {
		t.Fatal(err)
	}
	report("after the Optimize task")
	// The Optimize task analyzes with a limit, which gathers no samples: in a
	// database that was never analyzed in full, no key of any index is
	// sampled at all.
	if _, stat4 := statistics(t, f.Store); len(stat4) != 0 {
		t.Errorf("sqlite_stat4 after the Optimize task: %d samples, want none", len(stat4))
	}
	// The worst case: every index analyzed, as a full ANALYZE leaves it.
	if _, err := f.write.ExecContext(ctx, "ANALYZE"); err != nil {
		t.Fatal(err)
	}
	report("after ANALYZE")

	// sampled counts the samples that hold a text, and onFile reports whether
	// the database file or its log holds it, after a checkpoint, so that only
	// the live pages count.
	sampled := func(text string) (n int) {
		_, stat4 := statistics(t, f.Store)
		for _, row := range stat4 {
			if bytes.Contains(row.raw, []byte(text)) {
				n++
			}
		}
		return n
	}
	onFile := func(text string) bool {
		t.Helper()
		if did, err := f.Maintain(ctx, Checkpoint); err != nil || did.HeldUp {
			t.Fatalf("Maintain(Checkpoint): %+v, error %v", did, err)
		}
		return bytes.Contains(onDisk(t, f.path), []byte(text))
	}

	// Half the guests are due, and the directory stops listing one account.
	delete(people, "oid-staff-00")
	if _, _, err := f.KnowSourceUsers(ctx, SourceOIDC, people, t0); err != nil {
		t.Fatal(err)
	}
	if purged, err := f.Purge(ctx, t0.Add(-24*time.Hour), t0); err != nil || purged != 10 {
		t.Fatalf("Purge: %d, error %v, want 10 and no error", purged, err)
	}
	if _, err := f.Maintain(ctx, Optimize); err != nil {
		t.Fatal(err)
	}
	report("after the purge, the removal of one account and the Optimize task")
	if onFile("Purgeable Visitor") {
		t.Error("a purged guest's name is still on disk after the purge and a checkpoint")
	}
	t.Logf("the removed account in sqlite_stat4: %d samples hold its address, %d its subject; on disk after a checkpoint: %v",
		sampled("staff00@example.com"), sampled("oid-staff-00"), onFile("staff00@example.com"))

	// The directory stops listing everyone: the change is large enough for
	// the Optimize task to analyze the accounts again.
	if _, _, err := f.KnowSourceUsers(ctx, SourceOIDC, nil, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Maintain(ctx, Optimize); err != nil {
		t.Fatal(err)
	}
	report("after the removal of every account and the Optimize task")
	t.Logf("removed accounts in sqlite_stat4: %d samples hold an address; an address on disk after a checkpoint: %v",
		sampled("@example.com"), onFile("staff01@example.com"))
}

// A start removes the sampled index keys that a full ANALYZE leaves in
// sqlite_stat4, whether the file itself was analyzed or a snapshot that was
// then restored, and keeps the row counts of sqlite_stat1.
func TestStartForgetsSampledKeys(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	people := map[string]Listed{}
	for n := range 10 {
		people[fmt.Sprintf("oid-staff-%02d", n)] = Listed{Name: fmt.Sprintf("Staff Person %02d", n),
			Role: RoleHost, UPN: fmt.Sprintf("staff%02d@example.com", n)}
	}
	if _, _, err := f.KnowSourceUsers(ctx, SourceOIDC, people, t0); err != nil {
		t.Fatal(err)
	}
	analyzed := func(s *Store) int {
		t.Helper()
		if _, err := s.write.ExecContext(ctx, "ANALYZE"); err != nil {
			t.Fatal(err)
		}
		stat1, stat4 := statistics(t, s)
		if len(stat4) == 0 {
			t.Fatal("ANALYZE sampled no index key, so a start has nothing to remove")
		}
		return len(stat1)
	}
	forgot := func(when string, s *Store, want int) {
		t.Helper()
		if stat1, stat4 := statistics(t, s); len(stat4) != 0 || len(stat1) != want {
			t.Errorf("%s: %d rows in sqlite_stat1 and %d in sqlite_stat4, want %d and none", when, len(stat1), len(stat4), want)
		}
	}

	want := analyzed(f.Store)
	f.Close()
	s := reopen(t, f.path)
	forgot("after a start", s, want)

	want = analyzed(s)
	if err := stage(t, s, snapshot(t, s)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := ApplyPending(ctx, f.path, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	forgot("after a restore of an analyzed snapshot", reopen(t, f.path), want)
}

// A start that cannot remove the sampled keys fails, whether the look for
// the table or the delete fails, so that the service never serves a file
// whose samples it meant to remove.
func TestStartFailsWhenTheSamplesCannotBeRemoved(t *testing.T) {
	t.Parallel()
	for _, fragment := range []string{"name = 'sqlite_stat4'", "DELETE FROM sqlite_stat4"} {
		t.Run(fragment, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			if _, err := f.write.ExecContext(t.Context(), "ANALYZE"); err != nil {
				t.Fatal(err)
			}
			f.Close()
			// OpenFaulty registers the faulty driver with a scratch database
			// of its own; the analyzed file is then opened through it.
			var driver string
			_, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "scratch.db"), func(ctx context.Context, path, name string) (*Store, error) {
				driver = name
				return OpenWith(ctx, path, name)
			})
			faults.Fail(fragment, 0, errBroken)
			s, err := OpenWith(t.Context(), f.path, driver)
			if err == nil {
				s.Close()
			}
			if !errors.Is(err, errBroken) {
				t.Errorf("a start whose statement %q fails: error %v, want %v", fragment, err, errBroken)
			}
		})
	}
}
