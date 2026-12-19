package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// These tests kill the process that writes the database while a write is in
// flight, and open the file again as the next start would. Process
// termination is not power loss: the operating system still writes out
// whatever the killed process had handed to it, so what this shows is what
// SQLite promises for a crashed process in WAL mode with synchronous FULL.
// Every transaction whose commit returned is in the file, and nothing of the
// transaction that had not committed is, even where its pages had already
// reached the write-ahead log. What a power cut or a disk that acknowledges
// a write it has not made does to the file is not tested here, and cannot be
// in the lab: that rests on SQLite's fsync calls and on the storage keeping
// its word.

// The environment of the child process: the write it is killed in, and the
// database file it writes.
const (
	childWrite    = "STORE_TEST_KILLED_WRITE"
	childDatabase = "STORE_TEST_KILLED_DATABASE"
)

// childSays starts every line the child writes for the parent, so that the
// test binary's own output is never taken for one.
const childSays = "killed-writer:"

// The writes that the child commits before the one it is killed in: half of
// them old enough for the purge.
const acknowledged = 12

// A writer that is killed loses nothing it acknowledged and leaves nothing
// half written. The test binary runs again as a child process, which commits
// check-ins one at a time and reports each to the parent only once the call
// has returned, then starts one more write and stops inside its transaction.
// The parent kills it there and opens the file again: SQLite finds the file
// intact, every foreign key holds, the record verifies against the chain head
// the child recorded after its last acknowledged write, every acknowledged
// visit is there with its details, and nothing of the write in flight is.
// A change to an event in the file then makes Verify fail. This holds for a
// file the current schema created, for one an early release created and a
// later one migrated, and for one a restore put in place.
func TestKilledWriterLosesNothingAcknowledged(t *testing.T) {
	t.Parallel()
	if write := os.Getenv(childWrite); write != "" {
		killedWriter(t, write, os.Getenv(childDatabase))
		return
	}
	for _, kind := range []struct {
		name string
		make func(t *testing.T) string
	}{
		{"current schema", freshDatabase},
		{"migrated", migratedDatabase},
		{"restored", restoredDatabase},
	} {
		for _, write := range []string{"check-in", "purge"} {
			t.Run(kind.name+", killed in a "+write, func(t *testing.T) {
				t.Parallel()
				killWhileWriting(t, kind.make(t), write)
			})
		}
	}
}

// freshDatabase returns a file with the current schema and no record.
func freshDatabase(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "visitor.db")
	if err := storetest.Open(t, path, Open).Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// migratedDatabase returns a file that the first migration created and that
// release wrote a visit to, migrated by Open to the current schema, with the
// publish event the first start of a newer release appends.
func migratedDatabase(t *testing.T) string {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "visitor.db")
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if err := list[0].apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	// The visit as the first release wrote it: its details and its check-in
	// event, in the columns that release had.
	first := detail(1001, "Early Guest")
	first.Salt = bytes.Repeat([]byte{7}, 16)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO nda_version (body, body_sha256, published_at, published_by) VALUES (?, ?, ?, ?)",
		"An early text.", hashSecret("An early text."), formatTime(t0.Add(-72*time.Hour)), admin)
	if err == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO visitor_detail (visit_id, salt, name, company, email, host, purpose, us_person)
			VALUES (?, ?, ?, ?, NULL, ?, ?, 1)`, first.VisitID, fmt.Sprintf("%x", first.Salt), first.Name, first.Company, first.Host, first.Purpose)
	}
	if err == nil {
		_, err = appendEvent(ctx, tx, visit.Event{VisitID: first.VisitID, Type: visit.CheckIn, Site: "NYC", KioskID: 1,
			At: t0.Add(-72 * time.Hour), NDAVersion: 1, DetailDigest: visit.DetailDigest(first)})
	}
	if err = errors.Join(err, tx.Commit(), db.Close()); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	var version int
	if err := s.read.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != len(list) {
		t.Fatalf("the schema version after the migration: %d, error %v, want %d", version, err, len(list))
	}
	if _, err := os.Stat(s.sibling(beforeMigration)); err != nil {
		t.Errorf("the safety copy before the migration: %v", err)
	}
	if n, err := s.RecordNDAs(ctx, t0.Add(-71*time.Hour)); err != nil || n != 1 {
		t.Fatalf("RecordNDAs on the migrated record: %d, error %v, want 1", n, err)
	}
	intact(t, s, 2, "of the migrated record")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// restoredDatabase returns the file of an installation that a snapshot of
// another one has replaced.
func restoredDatabase(t *testing.T) string {
	t.Helper()
	origin := setup(t)
	origin.checkIn(t, 1001, "Restored Guest", t0.Add(-72*time.Hour))
	path := snapshot(t, origin.Store)
	here := setup(t)
	if err := stage(t, here.Store, path); err != nil {
		t.Fatal(err)
	}
	if err := here.Close(); err != nil {
		t.Fatal(err)
	}
	if replaced, err := ApplyPending(t.Context(), here.path, t0.Add(-71*time.Hour)); err != nil || replaced == nil {
		t.Fatalf("ApplyPending: %+v, error %v, want a restore", replaced, err)
	}
	return here.path
}

// killWhileWriting runs the child on the file, kills it once it is inside
// the given write, and checks the file as the next start opens it.
func killWhileWriting(t *testing.T, path, write string) {
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Minute)
	defer stop()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKilledWriterLosesNothingAcknowledged$", "-test.count=1")
	child.Env = append(os.Environ(), childWrite+"="+write, childDatabase+"="+path)
	var stderr bytes.Buffer
	child.Stderr = &stderr
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	// Whatever happens below, the child does not outlive the test.
	defer func() {
		child.Process.Kill()
		child.Wait()
	}()

	var acked []string
	var head Head
	var lines []string
	// committed and inFlight describe the write-ahead log after the last
	// acknowledged write and inside the write in flight: its size and the
	// digest of its bytes.
	var committed, inFlight string
	killed := false
	for scanner := bufio.NewScanner(out); !killed && scanner.Scan(); {
		line := scanner.Text()
		lines = append(lines, line)
		fields := strings.Fields(strings.TrimPrefix(line, childSays))
		if !strings.HasPrefix(line, childSays) || len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "ack":
			acked = append(acked, fields[1])
		case "head":
			head.Seq, _ = strconv.ParseInt(fields[1], 10, 64)
			head.Hash = fields[2]
			committed = fields[3]
		case "inflight":
			inFlight = fields[1]
			// SIGKILL: the child runs no deferred function, closes nothing
			// and gets no chance to roll back.
			if err := child.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			killed = true
		}
	}
	if !killed {
		child.Process.Kill()
		child.Wait()
		t.Fatalf("the child ended before its write in flight:\n%s\n%s", strings.Join(lines, "\n"), stderr.String())
	}
	child.Wait()
	if len(acked) != acknowledged || head.Seq == 0 {
		t.Fatalf("the child acknowledged %d writes and recorded the chain head %+v, want %d writes and a head", len(acked), head, acknowledged)
	}
	before, _, _ := strings.Cut(committed, ":")
	after, _, _ := strings.Cut(inFlight, ":")
	t.Logf("the write-ahead log: %s bytes after the last acknowledged write, %s bytes when the child was killed, changed in between: %v", before, after, committed != inFlight)
	if write == "check-in" && committed == inFlight {
		t.Errorf("the write-ahead log did not change during the check-in in flight, so no uncommitted page reached it and the test shows less than it should")
	}

	s := reopen(t, path)
	rows, err := s.read.QueryContext(ctx, "PRAGMA integrity_check")
	if found, err := collect(rows, err, scanText); err != nil || len(found) != 1 || found[0] != "ok" {
		t.Errorf("integrity_check after the kill: %q, error %v, want ok", found, err)
	}
	rows, err = s.read.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		t.Fatal(err)
	}
	broken := 0
	for rows.Next() {
		broken++
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil || broken != 0 {
		t.Errorf("foreign_key_check after the kill: %d rows, error %v, want none", broken, err)
	}
	report, err := s.Verify(ctx, &head)
	if err != nil || !report.OK() || report.Recorded == nil || !*report.Recorded || report.Head != head {
		t.Errorf("Verify after the kill against the head recorded after the last acknowledged write: %+v, error %v, want no problem and that very head as the newest", report, err)
	}
	for n, id := range acked {
		if v, err := s.Visit(ctx, id); err != nil || v.Purged || v.Detail.Name != fmt.Sprintf("Guest %02d", n) {
			t.Errorf("acknowledged visit %s after the kill: %+v, error %v, want it with its details", id, v, err)
		}
	}
	if n := count(t, s, "SELECT COUNT(*) FROM visitor_detail WHERE visit_id = ?", storetest.VisitID(99)); n != 0 {
		t.Errorf("details of the check-in in flight after the kill: %d rows, want none", n)
	}
	if n := count(t, s, "SELECT COUNT(*) FROM event WHERE type = 'purge'"); n != 0 {
		t.Errorf("purge events after the kill: %d, want none: the purge never committed", n)
	}

	// Someone with the file changes one event of the record. Verify finds it,
	// also against the recorded head.
	record, err := s.Record(ctx, acked[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	past(t, "file:"+path, "event_no_update", fmt.Sprintf("UPDATE event SET site = 'PIT' WHERE seq = %d", record.Events[0].Seq))
	tampered := reopen(t, path)
	for _, recorded := range []*Head{nil, &head} {
		if report, err := tampered.Verify(ctx, recorded); err != nil || report.OK() || !strings.Contains(strings.Join(report.Problems, "\n"), "was modified") {
			t.Errorf("Verify after an event was changed, against the head %v: problems %q, error %v, want the event reported as modified", recorded, report.Problems, err)
		}
	}
}

// killedWriter is the child: it commits the acknowledged check-ins, then
// starts the given write and stops inside its transaction until it is
// killed.
func killedWriter(t *testing.T, write, path string) {
	ctx := t.Context()
	// The database at path is opened through storetest's driver, so that the
	// child can stop between two statements. OpenFaulty registers that driver
	// for a scratch database of its own.
	var driver string
	_, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "scratch.db"), func(ctx context.Context, path, name string) (*Store, error) {
		driver = name
		return OpenWith(ctx, path, name)
	})
	s, err := OpenWith(ctx, path, driver)
	if err != nil {
		t.Fatal(err)
	}
	f := fit(t, s)
	say := func(format string, args ...any) {
		fmt.Printf(childSays+" "+format+"\n", args...)
	}
	// logState describes the write-ahead log by its size and the digest of
	// its bytes: a log that SQLite starts again from its beginning keeps its
	// size and changes its bytes.
	logState := func() string {
		log, err := os.ReadFile(path + "-wal")
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%d:%x", len(log), sha256.Sum256(log))
	}
	for n := range acknowledged {
		at := t0
		if n%2 == 0 {
			at = t0.Add(-48 * time.Hour)
		}
		d := detail(n+1, fmt.Sprintf("Guest %02d", n))
		if _, err := f.CheckIn(ctx, f.kiosk, d, f.nda.ID, "", true, at); err != nil {
			t.Fatal(err)
		}
		// Only a write whose commit returned is acknowledged.
		say("ack %s", d.VisitID)
	}
	head := headOf(t, s)
	say("head %d %s %s", head.Seq, head.Hash, logState())

	stay := func() {
		say("inflight %s", logState())
		for {
			time.Sleep(time.Hour)
		}
	}
	switch write {
	case "check-in":
		// The details are written; the event is next. They take 3 MB, more
		// than the write connection's cache of 2 MB holds, so SQLite has
		// written pages of the transaction to the write-ahead log before
		// its commit.
		large := detail(99, "In Flight")
		large.Purpose = strings.Repeat("A long purpose. ", 3<<16)
		faults.After(headRead, stay)
		f.CheckIn(ctx, f.kiosk, large, f.nda.ID, "", true, t0)
	case "purge":
		// The first visit's details are deleted, and its purge event is
		// next: the run reads the chain head once, at its first append.
		faults.After(headRead, stay)
		f.Purge(ctx, t0.Add(-24*time.Hour), t0)
	}
	t.Fatalf("the %s in flight returned", write)
}
