//go:build budget

package store

// This test checks the store's own latency budgets: the 99th percentile of
// each method that a request or the per-minute job calls, on the reference
// fixture (5,000 visits over 250 days at 50 sites, 1,000 Hosts in each of
// two directories), with the database on disk and synchronous FULL, as the
// service runs. Each budget is a few times the 99th percentile measured on
// the lab's builder and far under the guide's 50 milliseconds for a whole
// request, so that a lost index or a statement that reads the whole record
// fails it while the builder's noise does not. It also checks two bounds
// that no clock decides: the allocations of the hot reads, and the pages
// that the idle per-minute job reads, which must not grow with the record.
// The check script runs it beside the handlers' budgets:
//
//	go test -tags budget -run TimeBudget -p 1 ./internal/store

import (
	"database/sql"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
	"modernc.org/sqlite"
)

// budgetRounds is the number of times each case runs. The 99th percentile
// of 100 rounds is the second slowest round.
const budgetRounds = 100

// budgetCases are the names that the test must have measured: a case that
// is renamed or no longer runs fails the test instead of passing unseen.
var budgetCases = []string{
	"the Visits page",
	"the Visits page of one site",
	"the Visits page of a Host of 50 sites",
	"the Dashboard's open visits",
	"the Dashboard's fill of a Host of 50 sites",
	"a search by text",
	"a search by date",
	"the Dashboard's counts",
	"the check-out list",
	"the Users page",
	"a search on the Users page",
	"the people of a site",
	"a search of a site's people",
	"the suggestions",
	"the idle midnight close of 50 sites",
	"the idle purge",
	"a check-in",
	"a check-out",
}

// Not parallel: it measures time, and nothing else may run beside it.
func TestStoreTimeBudget(t *testing.T) {
	ctx := t.Context()
	f := openScaled(t, scaleDefault)
	steady(t, f)
	measured := map[string][]time.Duration{}
	// measure runs a case for every round, checks each result, and checks
	// the 99th percentile against the budget. The check of a result is not
	// timed.
	measure := func(name string, budget time.Duration, run func(i int) error) {
		t.Helper()
		times := make([]time.Duration, 0, budgetRounds)
		for i := range budgetRounds {
			began := time.Now()
			err := run(i)
			took := time.Since(began)
			if err != nil {
				t.Errorf("%s, round %d: %v", name, i, err)
				return
			}
			times = append(times, took)
		}
		measured[name] = times
		slices.Sort(times)
		p99 := times[budgetRounds*99/100-1]
		t.Logf("%-42s median %-12s 99th percentile %-12s budget %s", name, times[budgetRounds/2], p99, budget)
		if p99 > budget {
			t.Errorf("%s: the 99th percentile is %s, over the budget of %s", name, p99, budget)
		}
	}

	// The Visits page and the Dashboard. In three runs on the builder the
	// 99th percentiles were: the pages of 501 rows 2.9 to 3.2 ms, a Host of
	// 50 sites 4.6 to 4.8, the fill of a Host of 50 sites 4.3 to 4.6 (it
	// prepares a statement part for each site), a search by text 5.2 to 5.8
	// (it reads every stored detail), and the short lists 0.25 to 0.45. Each
	// budget is four to seven times that.
	for _, c := range []struct {
		name   string
		filter Filter
		budget time.Duration
	}{
		{"the Visits page", Filter{Limit: 501}, 15 * time.Millisecond},
		{"the Visits page of one site", Filter{Site: "NYC", Limit: 501}, 15 * time.Millisecond},
		{"the Visits page of a Host of 50 sites", Filter{Sites: everySite, Limit: 501}, 20 * time.Millisecond},
		{"the Dashboard's open visits", Filter{From: midnight, Open: true, Limit: 50}, 3 * time.Millisecond},
		{"the Dashboard's fill of a Host of 50 sites", Filter{Sites: everySite, Ended: true, Limit: 12}, 20 * time.Millisecond},
		{"a search by text", Filter{Query: "zelda", Limit: 501}, 25 * time.Millisecond},
		{"a search by date", Filter{From: dayStart(240), To: dayStart(241), Limit: 501}, 3 * time.Millisecond},
	} {
		want := f.want(c.filter)
		if len(want) == 0 {
			t.Fatalf("%s: the fixture has no visit that it lists", c.name)
		}
		measure(c.name, c.budget, func(int) error {
			list, err := f.Visits(ctx, c.filter)
			if err == nil && !slices.Equal(visitIDs(list), want) {
				err = fmt.Errorf("%d visits, want %d", len(list), len(want))
			}
			return err
		})
	}
	// Today counts 50 sites in one statement: 0.47 to 0.65 ms.
	days, today := siteDays(), f.today()
	measure("the Dashboard's counts", 4*time.Millisecond, func(int) error {
		got, err := f.Today(ctx, days)
		if err == nil && !slices.Equal(got, today) {
			err = fmt.Errorf("%v, want %v", got, today)
		}
		return err
	})
	// The check-out list of the busiest site: 0.13 to 0.16 ms.
	open := f.openToday("NYC")
	measure("the check-out list", 2*time.Millisecond, func(int) error {
		list, err := f.OpenVisits(ctx, "NYC", midnight)
		ids := make([]string, len(list))
		for i, v := range list {
			ids[i] = v.ID
		}
		if err == nil && !slices.Equal(ids, open) {
			err = fmt.Errorf("%d open visits, want %d", len(ids), len(open))
		}
		return err
	})

	// The accounts. The Users page reads and sorts all 2,000 accounts: 1.9 to
	// 2.4 ms, and its search 6.0 to 6.1; the suggestions of a tablet 1.3 to
	// 1.4. The people of the site with the most, and a search of them, read
	// that site's 1,000 people from its groups and its Hosts: 2.5 to 2.8 ms,
	// and the search 1.6 to 1.8.
	for _, c := range []struct {
		name, find string
		want       int
		budget     time.Duration
	}{
		{"the Users page", "", 101, 10 * time.Millisecond},
		{"a search on the Users page", "host1", 101, 25 * time.Millisecond},
	} {
		measure(c.name, c.budget, func(int) error {
			list, err := f.Users(ctx, c.find, 101)
			if err == nil && len(list) != c.want {
				err = fmt.Errorf("%d accounts, want %d", len(list), c.want)
			}
			return err
		})
	}
	measure("the people of a site", 10*time.Millisecond, func(int) error {
		people, err := f.People(ctx, "NYC")
		if want := MaxSuggested + 2*f.people/len(everySite); err == nil && len(people) != want {
			err = fmt.Errorf("%d people at NYC, want %d", len(people), want)
		}
		return err
	})
	measure("a search of a site's people", 6*time.Millisecond, func(int) error {
		people, err := f.FindPeople(ctx, "NYC", "number1", 21)
		if err == nil && len(people) != 21 {
			err = fmt.Errorf("%d people found at NYC, want 21", len(people))
		}
		return err
	})
	measure("the suggestions", 7*time.Millisecond, func(int) error {
		names, err := f.Suggestions(ctx, "NYC")
		if err == nil && len(names) != MaxSuggested {
			err = fmt.Errorf("%d names, want %d", len(names), MaxSuggested)
		}
		return err
	})

	// The idle per-minute job: the midnight close of every site reads the
	// newest event's number 50 times, 0.89 to 0.96 ms in all, and the purge
	// reads nothing, under a microsecond. A purge that read the details again
	// each minute would take milliseconds.
	measure("the idle midnight close of 50 sites", 5*time.Millisecond, func(int) error {
		for _, site := range everySite {
			if closed, err := f.AutoClose(ctx, site, midnight, t0); err != nil || closed != 0 {
				return fmt.Errorf("%s: closed %d, error %v", site, closed, err)
			}
		}
		return nil
	})
	measure("the idle purge", 250*time.Microsecond, func(int) error {
		if purged, err := f.Purge(ctx, t0.Add(-scaleRetention), t0); err != nil || purged != 0 {
			return fmt.Errorf("purged %d, error %v", purged, err)
		}
		return nil
	})

	// The writes, with synchronous FULL: each waits for the disk, 0.29 to
	// 0.43 ms for a check-in and 0.18 to 0.21 for a check-out on the
	// builder's disk, which other work shares. The budget leaves room for a
	// slower flush and still fails a write that waits behind a long one.
	k := f.kiosks["S10"]
	ids := make([]string, budgetRounds)
	measure("a check-in", 10*time.Millisecond, func(i int) error {
		ids[i] = newVisitID(i + 1)
		d := visit.Detail{VisitID: ids[i], Name: fmt.Sprintf("Budget Guest%d", i), Company: "Acme Corp", Host: "Host Number1", Purpose: "Meeting"}
		repeat, err := f.CheckIn(ctx, k, d, f.nda.ID, "", true, t0)
		if err == nil && repeat {
			err = fmt.Errorf("the check-in of %s was taken for a repeat", ids[i])
		}
		return err
	})
	measure("a check-out", 10*time.Millisecond, func(i int) error {
		return f.CheckOut(ctx, k, ids[i], midnight, t0)
	})
	// Every visit the test checked in was checked out again, so S10's open
	// visits are the fixture's.
	if list, err := f.OpenVisits(ctx, "S10", midnight); err != nil || len(list) != len(f.openToday("S10")) {
		t.Errorf("S10 has %d open visits after the writes, error %v, want %d", len(list), err, len(f.openToday("S10")))
	}
	if report, err := f.Verify(ctx, &f.top); err != nil || !report.OK() {
		t.Errorf("Verify after the writes: %+v, error %v", report, err)
	}

	// The evidence: every case ran every round and took time.
	for _, name := range budgetCases {
		times, ok := measured[name]
		switch {
		case !ok:
			t.Errorf("%s: not measured", name)
		case len(times) != budgetRounds || times[len(times)-1] <= 0:
			t.Errorf("%s: %d rounds, the slowest %s", name, len(times), times[len(times)-1])
		}
	}
	for name := range measured {
		if !slices.Contains(budgetCases, name) {
			t.Errorf("%s: measured, but not in the list of cases", name)
		}
	}

	allocationBounds(t, f)
	workBounds(t)
}

// allocationBounds checks the allocations of the hot reads. They depend on
// the rows a read returns and on the driver, not on the clock, so they are
// the same on every run; each bound is about a third over what the builder
// counted (1, 23, 68, 390 to 392 and 176 to 179 in three runs), so that
// a change that copies every row again fails it.
func allocationBounds(t *testing.T, f scaledStore) {
	t.Helper()
	ctx := t.Context()
	for _, c := range []struct {
		name  string
		bound float64
		run   func()
	}{
		{"the idle purge", 2, func() { f.Purge(ctx, t0.Add(-scaleRetention), t0) }},
		{"the idle midnight close of a site", 30, func() { f.AutoClose(ctx, "NYC", midnight, t0) }},
		{"the check-out list", 90, func() { f.OpenVisits(ctx, "NYC", midnight) }},
		{"the Dashboard's counts", 520, func() { f.Today(ctx, siteDays()) }},
		{"the Dashboard's open visits", 240, func() { f.Visits(ctx, Filter{From: midnight, Open: true, Limit: 50}) }},
	} {
		got := testing.AllocsPerRun(20, c.run)
		t.Logf("%-42s %6.0f allocations, bound %.0f", c.name, got, c.bound)
		if got > c.bound {
			t.Errorf("%s: %.0f allocations, over the bound of %.0f", c.name, got, c.bound)
		}
	}
}

// pagesRead counts the pages that SQLite has read through the page cache of
// the store's two pools, each held to one connection, so that the count is
// the work of everything the store ran.
func pagesRead(t *testing.T, s *Store) int {
	t.Helper()
	total := 0
	for _, db := range []*sql.DB{s.read, s.write} {
		conn, err := db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		err = conn.Raw(func(dc any) error {
			status, ok := dc.(sqlite.DBStatus)
			if !ok {
				return fmt.Errorf("the connection %T has no counters", dc)
			}
			for _, op := range []sqlite.DBStatusOp{sqlite.DBStatusCacheHit, sqlite.DBStatusCacheMiss} {
				n, _, err := status.Status(op, false)
				if err != nil {
					return err
				}
				total += n
			}
			return nil
		})
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	return total
}

// workBounds checks that the idle per-minute job reads no more pages when
// the record is four times as long: in a service that has run for years it
// must cost what it cost in the first month. A B-tree that grows a level
// reads one more page per search: the idle close searches once per site
// and the close after a check-in three times, and the bounds allow one page
// more for each. On the builder the counts were 150 and 200 pages for the
// idle close of 50 sites, 550 and 700 after a check-in, and none for the
// idle purge, the same on every run; a close that read a site's history
// would read hundreds of pages more.
func workBounds(t *testing.T) {
	t.Helper()
	type work struct{ idleClose, closeAfterCheckIn, idlePurge int }
	measure := func(size int) work {
		f := openScaled(t, size)
		for _, db := range []*sql.DB{f.Store.read, f.Store.write} {
			db.SetMaxOpenConns(1)
			db.SetMaxIdleConns(1)
		}
		steady(t, f)
		ctx := t.Context()
		var w work
		pages := func(run func() error) int {
			before := pagesRead(t, f.Store)
			if err := run(); err != nil {
				t.Fatalf("%d visits: %v", size, err)
			}
			return pagesRead(t, f.Store) - before
		}
		closeAll := func() error {
			for _, site := range everySite {
				if _, err := f.AutoClose(ctx, site, midnight, t0); err != nil {
					return err
				}
			}
			return nil
		}
		w.idleClose = pages(closeAll)
		d := visit.Detail{VisitID: newVisitID(1), Name: "Budget Guest", Company: "Acme Corp", Host: "Host Number1", Purpose: "Meeting"}
		if _, err := f.CheckIn(ctx, f.kiosks["S10"], d, f.nda.ID, "", true, t0); err != nil {
			t.Fatal(err)
		}
		w.closeAfterCheckIn = pages(closeAll)
		w.idlePurge = pages(func() error {
			_, err := f.Purge(ctx, t0.Add(-scaleRetention), t0)
			return err
		})
		return w
	}
	small, large := measure(scaleDefault/4), measure(scaleDefault)
	t.Logf("pages read by the idle job at %d and %d visits: %+v and %+v", scaleDefault/4, scaleDefault, small, large)
	for _, c := range []struct {
		name         string
		small, large int
		bound        int
	}{
		{"the idle midnight close of 50 sites", small.idleClose, large.idleClose, small.idleClose + len(everySite)},
		{"the midnight close of 50 sites after a check-in", small.closeAfterCheckIn, large.closeAfterCheckIn, small.closeAfterCheckIn + 3*len(everySite)},
		{"the idle purge", small.idlePurge, large.idlePurge, 0},
	} {
		if c.small < 0 || c.large < 0 || (c.bound > 0 && c.small == 0) {
			t.Errorf("%s: %d and %d pages: the counters did not count", c.name, c.small, c.large)
		}
		if c.large > c.bound {
			t.Errorf("%s: %d pages at %d visits against %d at %d, over the bound of %d: the job reads more as the record grows",
				c.name, c.large, scaleDefault, c.small, scaleDefault/4, c.bound)
		}
	}
}
