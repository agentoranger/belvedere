package store

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

// Every request of a tablet begins with this lookup, and compiling it takes
// longer than running it: it is compiled when first met and kept.
func TestALookupOfEveryRequestIsCompiledOnce(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	const lookup = "WHERE token_hash = ? AND revoked_at IS NULL"
	compiled := faults.Compiled(lookup)
	f := fit(t, s)
	ran := faults.Count(lookup)
	for range 5 {
		if k, err := f.KioskByToken(t.Context(), f.token); err != nil || k.ID != f.kiosk.ID {
			t.Fatalf("KioskByToken: %+v, error %v, want the kiosk %d", k, err, f.kiosk.ID)
		}
	}
	// One request at a time uses one connection of the read pool.
	if compiled() != 1 || ran() != 5 {
		t.Errorf("five lookups of a tablet, one after another: compiled %d times since the store was opened and run %d times, want 1 and 5", compiled(), ran())
	}
}

// Requests that meet a text at the same time keep one statement for it, and
// each still gets its answer.
func TestRequestsThatCompileATextTogetherKeepOneStatement(t *testing.T) {
	t.Parallel()
	s := open(t)
	const text = "SELECT 7"
	kept := make([]any, 16)
	errs := together(len(kept), func(i int) error {
		made, err := s.statement(t.Context(), s.read, text)
		kept[i] = made
		if err != nil {
			return err
		}
		var n int
		if err := s.row(t.Context(), text).Scan(&n); err != nil || n != 7 {
			t.Errorf("the row of %q: %d, error %v, want 7", text, n, err)
		}
		return nil
	})
	for i, err := range errs {
		if err != nil || kept[i] != kept[0] {
			t.Errorf("request %d: error %v, and its statement is the first request's: %v; want no error and the same statement", i, err, kept[i] == kept[0])
		}
	}
	if stored, ok := s.kept.Load(keptStatement{s.read, text}); !ok || stored != kept[0] {
		t.Errorf("the statement the store keeps for %q is the one every request got: %v, want true", text, ok && stored == kept[0])
	}
}

// A text that does not compile fails where the pool's or the transaction's
// own statement would: at the call that runs it, or at the row's Scan.
func TestATextThatDoesNotCompileIsReported(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	named := func(err error) bool { return err != nil && strings.Contains(err.Error(), "nowhere") }
	var n int
	if err := s.row(ctx, "SELECT 1 FROM nowhere").Scan(&n); !named(err) {
		t.Errorf("a row of a table that does not exist: error %v, want an error that names the table", err)
	}
	if rows, err := s.rows(ctx, "SELECT 1 FROM nowhere"); !named(err) {
		rows.Close()
		t.Errorf("rows of a table that does not exist: error %v, want an error that names the table", err)
	}
	err := s.compiledTx(ctx, func(tx *compiled) error {
		if result, err := tx.ExecContext(ctx, "DELETE FROM nowhere"); !named(err) {
			t.Errorf("a statement on a table that does not exist: result %v, error %v, want an error that names the table", result, err)
		}
		if err := tx.QueryRowContext(ctx, "SELECT 1 FROM nowhere").Scan(&n); !named(err) {
			t.Errorf("a query on a table that does not exist: error %v, want an error that names the table", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A purge run is a transaction that every check-in waits for, and compiling
// a statement takes longer than running it. The run that first meets a
// statement compiles it once for its visits and once to keep; the event's
// statement is kept since the check-ins, and a later run compiles nothing.
func TestPurgeCompilesItsStatementsOnce(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	deletes, appends := faults.Compiled("DELETE FROM visitor_detail"), faults.Compiled("INSERT INTO event")
	ran := faults.Count("DELETE FROM visitor_detail")
	for run := 1; run <= 2; run++ {
		for n := 1; n <= 3; n++ {
			f.checkIn(t, 3*run+n, "Old Guest", t0.Add(-48*time.Hour))
		}
		before := appends()
		purged, err := f.Purge(t.Context(), t0.Add(-24*time.Hour), t0)
		if err != nil || purged != 3 || ran() != 3*run || deletes() != 2 || appends() != before {
			t.Errorf("Purge run %d of three visits: purged %d with error %v, %d deletions so far, compiled %d times, and the event's statement compiled %d times during the run; want 3, no error, %d, 2 and 0",
				run, purged, err, ran(), deletes(), appends()-before, 3*run)
		}
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("Verify after the purges reported problems: %+v", report.Problems)
	}
}

// A statement of a transaction that failed is still the kept one in the
// next: a rolled-back check-in leaves the store able to check in.
func TestAKeptStatementSurvivesATransactionThatFails(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	f.checkIn(t, 1, "First Guest", t0)
	faults.Fail("INSERT INTO event", 0, errBroken)
	if _, err := f.CheckIn(t.Context(), f.kiosk, detail(2, "Second Guest"), f.nda.SHA256, "", true, t0); err == nil {
		t.Fatal("a check-in whose event cannot be written: no error")
	}
	f.checkIn(t, 3, "Third Guest", t0)
	if report := f.verify(t, nil); !report.OK() || report.Events != 3 {
		t.Errorf("Verify after a failed check-in between two: %d events, problems %v; want 3 events (the NDA text and two check-ins) and none", report.Events, report.Problems)
	}
}

// Keeping a text takes the write connection once more. A request that
// another writer waits behind does not take it: the text is kept by the
// next transaction that ends with the connection free.
func TestATextIsKeptOnlyWhileTheWriteConnectionIsFree(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	const text = "DELETE FROM expected_guest WHERE id = 'nobody'"
	isKept := func() bool {
		_, ok := s.kept.Load(keptStatement{s.write, text})
		return ok
	}
	run := func(inside func()) error {
		return s.compiledTx(ctx, func(tx *compiled) error {
			_, err := tx.ExecContext(ctx, text)
			inside()
			return err
		})
	}
	release, waited := make(chan struct{}), make(chan error, 1)
	err := run(func() {
		before := s.write.Stats().WaitCount
		go func() {
			waited <- s.tx(ctx, func(*sql.Tx) error {
				// Or after a while, so that a store which waits for the
				// connection fails this test and does not hang it.
				select {
				case <-release:
				case <-time.After(2 * time.Second):
				}
				return nil
			})
		}()
		for s.write.Stats().WaitCount == before {
			time.Sleep(time.Millisecond)
		}
	})
	kept := isKept()
	close(release)
	if err := errors.Join(err, <-waited); err != nil {
		t.Fatal(err)
	}
	if kept {
		t.Error("a text first met by a transaction that another writer waited behind was kept at once, want it left for a later transaction")
	}
	if err := run(func() {}); err != nil || !isKept() {
		t.Errorf("the same text in a transaction nobody waits behind: error %v, kept %v, want no error and true", err, isKept())
	}
}
