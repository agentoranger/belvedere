package store

import (
	"context"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests compare what the purge leaves with a plain reference: the
// visits that keep their details are exactly those that the runs had no
// reason or no room to take.

// kept returns the check-in time of every visit that still has its details,
// by visit id, read by the plainest query.
func kept(t *testing.T, s *Store) map[string]string {
	t.Helper()
	rows, err := s.read.Query(`SELECT c.visit_id, c.at FROM event c
		WHERE c.type = 'check_in' AND c.visit_id IN (SELECT visit_id FROM visitor_detail)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	list := map[string]string{}
	for rows.Next() {
		var id, at string
		if err := rows.Scan(&id, &at); err != nil {
			t.Fatal(err)
		}
		list[id] = at
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return list
}

// purgeRun is one run of the purge checked against the reference: it takes
// min(most, due) visits, every one of them due, and leaves the cached time
// no later than the true oldest. It returns the number purged.
func purgeRun(t *testing.T, s *Store, before time.Time, most int) int {
	t.Helper()
	was := kept(t, s)
	due := 0
	for _, at := range was {
		if at < formatTime(before) {
			due++
		}
	}
	purged, err := s.purge(t.Context(), before, t0, most)
	if err != nil {
		t.Fatalf("purge before %s, %d at most: purged %d, error %v, want no error", formatTime(before), most, purged, err)
	}
	now := kept(t, s)
	if want := min(most, due); purged != want || len(was)-len(now) != want {
		t.Errorf("purge before %s, %d at most, with %d of %d visits due: purged %d, and %d lost their details, want %d",
			formatTime(before), most, due, len(was), purged, len(was)-len(now), want)
	}
	for id, at := range was {
		if _, ok := now[id]; !ok && at >= formatTime(before) {
			t.Errorf("purge before %s purged the visit %s, checked in at %s, which is not due", formatTime(before), id, at)
		}
	}
	for id := range now {
		if _, ok := was[id]; !ok {
			t.Errorf("after the purge, the visit %s has details it did not have", id)
		}
	}
	if len(now) > 0 {
		if oldest := slices.Min(slices.Collect(maps.Values(now))); s.oldestDetail > oldest {
			t.Errorf("after the purge, the cached oldest kept check-in is %q, later than the true oldest %q", s.oldestDetail, oldest)
		}
	}
	return purged
}

// purgeAll runs the purge until a run takes nothing, and then checks that
// no visit that is due keeps its details.
func purgeAll(t *testing.T, s *Store, before time.Time, most int) {
	t.Helper()
	for range 1000 {
		if purgeRun(t, s, before, most) == 0 {
			break
		}
	}
	for id, at := range kept(t, s) {
		if at < formatTime(before) {
			t.Errorf("after the runs of the purge before %s, the visit %s, checked in at %s, keeps its details", formatTime(before), id, at)
		}
	}
}

// purgedOnce checks that every visit without details has exactly one purge
// event, every visit with details none, and that the record verifies.
func purgedOnce(t *testing.T, s *Store) {
	t.Helper()
	var wrong int
	err := s.read.QueryRow(`SELECT COUNT(*) FROM event c WHERE c.type = 'check_in'
		AND (SELECT COUNT(*) FROM event p WHERE p.visit_id = c.visit_id AND p.type = 'purge')
			<> (c.visit_id NOT IN (SELECT visit_id FROM visitor_detail))`).Scan(&wrong)
	if err != nil || wrong != 0 {
		t.Errorf("%d visits whose purge events do not match whether they keep their details, error %v, want none", wrong, err)
	}
	report, err := s.Verify(t.Context(), nil)
	if err != nil || !report.OK() {
		t.Errorf("Verify after the purges: %+v, error %v, want no problems", report.Problems, err)
	}
}

// The purge takes exactly the visits that are due, in runs of at most the
// given number, on a record whose check-ins share times and whose visit ids
// are in another order than the times. A check-in recorded with a time
// before the cached one, as after the clock was set back, is purged; a run
// whose transaction fails takes nothing and the next takes what is due; and
// after a restart, which loses the cached time, nothing is missed either.
func TestPurgeTakesExactlyTheVisitsThatAreDue(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	ctx := t.Context()
	const day = 24 * time.Hour
	random := rand.New(rand.NewPCG(5, 21))
	// Sixty visits on twelve days, five a day, all at the same time of day,
	// and ids that follow no order of the times.
	ids := random.Perm(60)
	for i, n := range ids {
		f.checkIn(t, n+1, "Guest", t0.Add(-time.Duration(i%12)*day))
	}
	purgeAll(t, f.Store, t0.Add(-8*day), 3)
	if f.oldestDetail != formatTime(t0.Add(-8*day)) {
		t.Errorf("after the runs of the purge, the cached oldest kept check-in is %q, want %q", f.oldestDetail, formatTime(t0.Add(-8*day)))
	}

	// A guest checked in with a time before every other.
	f.checkIn(t, 100, "Set Back", t0.Add(-30*day))
	purgeAll(t, f.Store, t0.Add(-8*day), 3)

	// A run whose transaction fails part way takes nothing, and leaves the
	// chain as it was.
	head, was := headOf(t, f.Store), kept(t, f.Store)
	faults.Fail("DELETE FROM visitor_detail WHERE visit_id = ?", 1, errBroken)
	if purged, err := f.purge(ctx, t0.Add(-6*day), t0, 3); err == nil || purged != 0 {
		t.Errorf("a purge whose second delete fails: purged %d, error %v, want 0 and an error", purged, err)
	}
	faults.Fail(purgeFrom, 0, errBroken)
	if purged, err := f.purge(ctx, t0.Add(-6*day), t0, 3); err == nil || purged != 0 {
		t.Errorf("a purge whose query of the due visits fails: purged %d, error %v, want 0 and an error", purged, err)
	}
	if now := kept(t, f.Store); headOf(t, f.Store) != head || !maps.Equal(now, was) {
		t.Errorf("after the failed purges: head %+v and %d visits with details, want %+v and %d", headOf(t, f.Store), len(now), head, len(was))
	}
	purgeAll(t, f.Store, t0.Add(-6*day), 3)
	purgedOnce(t, f.Store)

	// A restart loses the cached time. A guest checked in before the first
	// run, with a time before every other, is purged too.
	path := f.path
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	g := fixture{Store: reopened, nda: f.nda, kiosk: f.kiosk, token: f.token}
	g.checkIn(t, 101, "Set Back Again", t0.Add(-40*day))
	if g.oldestDetail != "" {
		t.Errorf("after a restart, the cached oldest kept check-in is %q, want none", g.oldestDetail)
	}
	purgeAll(t, g.Store, t0.Add(-3*day), 4)
	purgeAll(t, g.Store, t0.Add(time.Hour), purgeAtOnce)
	if n := len(kept(t, g.Store)); n != 0 {
		t.Errorf("after the purge of every visit, %d visits keep their details, want none", n)
	}
	purgedOnce(t, g.Store)
}

// Guests checked in while the purge runs, some with a time before the cached
// one, change nothing of the result: once the check-ins end and the runs
// catch up, exactly the visits that are due are purged, each once, the
// cached time is no later than the true oldest, and the record verifies.
func TestPurgeDuringCheckInsTakesExactlyTheVisitsThatAreDue(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const day = 24 * time.Hour
	before := t0.Add(-10 * day)
	var writers sync.WaitGroup
	for w := range 4 {
		writers.Go(func() {
			random := rand.New(rand.NewPCG(uint64(w), 7))
			for i := range 40 {
				n := 1 + w*1000 + i
				if _, err := f.CheckIn(ctx, f.kiosk, detail(n, "Guest"), f.nda.ID, "", true, t0.Add(-time.Duration(random.IntN(20))*day)); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	done := make(chan struct{})
	purged := 0
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			n, err := f.purge(ctx, before, t0, 5)
			// A checkpoint that a check-in held up is retried by the next
			// run; what the run purged is still counted.
			if err != nil && !strings.Contains(err.Error(), "a reader blocked it") {
				if ctx.Err() == nil {
					t.Error(err)
				}
				return
			}
			purged += n
			// Nothing is due most of the time: let the check-ins run.
			time.Sleep(time.Millisecond)
		}
	}()
	writers.Wait()
	cancel()
	<-done
	purgeAll(t, f.Store, before, 5)
	var events int
	if err := f.read.QueryRow("SELECT COUNT(*) FROM event WHERE type = 'purge'").Scan(&events); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d visits purged while guests checked in, %d in all", purged, events)
	purgedOnce(t, f.Store)
}

// The query of the visits that are due from the cached time reads the
// check-ins between the two times through their index and looks up each
// one's details: it neither scans a table nor sorts, in a new database and
// after ANALYZE.
func TestPurgeFromTheCachedTimeReadsTheCheckInsByTime(t *testing.T) {
	t.Parallel()
	f := setup(t)
	check := func(when string) {
		t.Helper()
		got := queryPlan(t, f.read, purgeFrom, formatTime(t0.Add(-time.Hour)), formatTime(t0), purgeAtOnce)
		if !strings.Contains(got, "SEARCH c USING INDEX event_check_in_every_site (at>? AND at<?)") || !strings.Contains(got, "SEARCH d USING PRIMARY KEY (visit_id=?)") ||
			strings.Contains(got, "SCAN") || strings.Contains(got, "TEMP B-TREE") {
			t.Errorf("the query plan of purgeFrom %s does not read the check-ins between the two times by their index, or scans, or sorts:\n%s", when, got)
		}
	}
	check("in a new database")
	for n := range 50 {
		f.checkIn(t, n+1, "Guest", t0.Add(-time.Duration(n)*time.Hour))
	}
	if _, err := f.write.ExecContext(t.Context(), "ANALYZE"); err != nil {
		t.Fatal(err)
	}
	check("after ANALYZE")
}

// The purge opens its write transaction only when a visit is due: not when
// the oldest kept check-in is exactly the time given, which is not before
// it, and not when no visit has details. A run whose cached time is that
// time reads nothing at all.
func TestPurgeOpensNoTransactionWhenNothingIsDue(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	ctx := t.Context()
	const day = 24 * time.Hour
	whole := faults.Count("SELECT MIN(c.at) FROM visitor_detail")
	from := faults.Count(oldestFrom)
	runs := faults.Count("SELECT c.visit_id, c.site FROM ")
	purge := func(step string, before time.Time, want int) {
		t.Helper()
		if purged, err := f.Purge(ctx, before, t0); err != nil || purged != want {
			t.Fatalf("%s: purged %d, error %v, want %d and no error", step, purged, err, want)
		}
	}
	f.checkIn(t, 1, "Guest", t0.Add(-2*day))
	purge("a run at the time of the oldest check-in", t0.Add(-2*day), 0)
	purge("the next run at that time", t0.Add(-2*day), 0)
	if whole() != 1 || from() != 0 || runs() != 0 {
		t.Errorf("two runs at the time of the oldest check-in read every detail %d times, from the cached time %d times and the due visits %d times, want 1, 0 and 0",
			whole(), from(), runs())
	}
	purge("a run that purges the visit", t0, 1)
	purge("a run with no details left", t0, 0)
	purge("the next run with no details left", t0, 0)
	if runs() != 1 {
		t.Errorf("the runs read the due visits %d times, want once: only the run that purged", runs())
	}
}
