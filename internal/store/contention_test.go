//go:build contention

package store

// The contention suite runs the store as the service does when many clients
// use it at once: tablets that check guests in and out, staff pages that
// read, and the long jobs (the export, Verify, a directory sync, a purge
// that has work, a snapshot) beside the tablets. It measures what each
// client waits, from the moment it submitted its request, and what the two
// connection pools did. It reports and checks correctness; it sets no time
// budget, because its numbers depend on the machine and on the settings
// under study. It never runs in the check:
//
//	TMPDIR=/var/tmp go test -tags contention -run Contention -v ./internal/store
//
// BELVEDERE_READERS sets the most connections of the read pool (database/sql
// allows any number by default), BELVEDERE_CACHE_MB the page cache of each
// connection, through the database.json that the service reads beside its
// database, and BELVEDERE_BENCH_VISITS the size of the fixture.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// opTimeout is the most one request may take. It is longer than the busy
// timeout of five seconds, so that a statement that waits for a lock fails
// with the lock's error rather than the deadline.
const opTimeout = 8 * time.Second

// client is one simulated tablet, staff page or job.
type client struct {
	// name is the kind of request it makes, the key of its latencies.
	name string
	// rounds is the number of requests it makes.
	rounds int
	// every is the interval at which it submits a request; zero submits the
	// next one as soon as the last one is answered.
	every time.Duration
	// offset delays a scheduled client's first request, so that clients
	// with the same interval can be spread over it.
	offset time.Duration
	// run makes request i.
	run func(ctx context.Context, i int) error
}

// outcome counts what a scenario's requests came to.
type outcome struct {
	mu        sync.Mutex
	latencies map[string][]time.Duration
	failures  []string
	timeouts  int
	busy      int
}

func (o *outcome) add(name string, took time.Duration, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	switch {
	case err == nil:
		o.latencies[name] = append(o.latencies[name], took)
	case errors.Is(err, context.DeadlineExceeded):
		o.timeouts++
	case strings.Contains(err.Error(), "SQLITE_BUSY") || strings.Contains(err.Error(), "database is locked"):
		o.busy++
		o.failures = append(o.failures, name+": "+err.Error())
	default:
		o.failures = append(o.failures, name+": "+err.Error())
	}
}

// poolStats is what a pool did during a scenario.
type poolStats struct {
	WaitCount    int64 `json:"wait_count"`
	WaitNS       int64 `json:"wait_ns"`
	MaxOpen      int   `json:"max_open"`
	OpenPeak     int   `json:"open_peak"`
	InUsePeak    int   `json:"in_use_peak"`
	ClosedIdle   int64 `json:"max_idle_closed"`
	ClosedByTime int64 `json:"max_lifetime_closed"`
}

// latency is the summary of one kind of request.
type latency struct {
	N     int   `json:"n"`
	P50NS int64 `json:"p50_ns"`
	P95NS int64 `json:"p95_ns"`
	P99NS int64 `json:"p99_ns"`
	MaxNS int64 `json:"max_ns"`
}

// report is the JSON line of a scenario.
type report struct {
	Scenario  string             `json:"scenario"`
	Visits    int                `json:"visits"`
	Readers   int                `json:"readers"`
	CacheMB   int                `json:"cache_mb"`
	Seconds   float64            `json:"seconds"`
	Requests  map[string]latency `json:"requests"`
	Failures  int                `json:"failures"`
	Timeouts  int                `json:"timeouts"`
	Busy      int                `json:"busy"`
	Read      poolStats          `json:"read_pool"`
	Write     poolStats          `json:"write_pool"`
	HeapPeak  uint64             `json:"heap_peak_bytes"`
	DBBytes   int64              `json:"db_bytes"`
	WALBytes  int64              `json:"wal_bytes"`
	CheckIns  int                `json:"check_ins"`
	CheckOuts int                `json:"check_outs"`
}

// contentionSettings reads the environment's settings.
func contentionSettings(t *testing.T) (readers, cacheMB int) {
	t.Helper()
	if text := os.Getenv("BELVEDERE_READERS"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 {
			t.Fatalf("BELVEDERE_READERS=%q: want a number of connections of at least 1", text)
		}
		readers = n
	}
	cacheMB = DefaultTuning().CacheMB
	if text := os.Getenv("BELVEDERE_CACHE_MB"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || !slices.Contains(CacheSizes, n) {
			t.Fatalf("BELVEDERE_CACHE_MB=%q: want one of the sizes the service allows, %v", text, CacheSizes)
		}
		cacheMB = n
	}
	return readers, cacheMB
}

// openContended opens a fresh copy of the fixture with the settings.
func openContended(t *testing.T, size, readers, cacheMB int) scaledStore {
	t.Helper()
	sc := scaledFixture(t, size)
	dir := t.TempDir()
	tuning := DefaultTuning()
	tuning.CacheMB = cacheMB
	text, err := json.Marshal(tuning)
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, tuningFile), text, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "visitor.db")
	s, err := sc.open(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if got := s.tuning.CacheMB; got != cacheMB {
		t.Fatalf("the store opened with a cache of %d MB, want %d", got, cacheMB)
	}
	if readers > 0 {
		s.read.SetMaxOpenConns(readers)
		s.read.SetMaxIdleConns(readers)
	}
	f := scaledStore{Store: s, scaled: sc, file: file}
	steady(t, f)
	return f
}

// simTablet is a simulated kiosk that checks a guest in and, on the next
// request, out again. Its visits' ids are its own range.
type simTablet struct {
	f        scaledStore
	k        Kiosk
	base     int
	ins      atomic.Int64
	outs     atomic.Int64
	clock    atomic.Int64
	lastOpen atomic.Value
}

func newTablet(f scaledStore, site string, number int) *simTablet {
	return &simTablet{f: f, k: f.kiosks[site], base: 1_000_000 * (number + 1)}
}

// request makes the tablet's request i: even ones check a guest in, odd
// ones check the last guest out.
func (tb *simTablet) request(ctx context.Context, i int) error {
	now := t0.Add(time.Duration(tb.clock.Add(1)) * time.Millisecond)
	id := newVisitID(tb.base + i/2)
	if i%2 == 0 {
		d := visit.Detail{VisitID: id, Name: fmt.Sprintf("Contended Guest%d", tb.base+i/2), Company: "Acme Corp", Host: "Host Number1", Purpose: "Meeting"}
		repeat, err := tb.f.CheckIn(ctx, tb.k, d, tb.f.nda.ID, "", true, now)
		if err == nil && repeat {
			err = fmt.Errorf("the check-in of %s was taken for a repeat", id)
		}
		if err == nil {
			tb.ins.Add(1)
			tb.lastOpen.Store(id)
		}
		return err
	}
	open, _ := tb.lastOpen.Load().(string)
	if open != id {
		// The check-in failed; there is nothing to check out.
		return nil
	}
	if _, err := tb.f.OpenVisits(ctx, tb.k.Site, midnight); err != nil {
		return err
	}
	err := tb.f.CheckOut(ctx, tb.k, id, midnight, now)
	if err == nil {
		tb.outs.Add(1)
	}
	return err
}

// tabletClients returns n tablets at the busiest sites and their clients.
func tabletClients(f scaledStore, n, rounds int, every time.Duration) ([]*simTablet, []client) {
	sites := []string{"NYC", "S10", "S11", "S12"}
	var tablets []*simTablet
	var clients []client
	for i := range n {
		tb := newTablet(f, sites[i%len(sites)], i)
		tablets = append(tablets, tb)
		clients = append(clients, client{name: "a tablet's request", rounds: rounds, every: every, run: tb.request})
	}
	return tablets, clients
}

// staffClients returns n staff pages that each, in turn, load the
// Dashboard's counts, its open visits and the Visits page.
func staffClients(f scaledStore, n, rounds int, every time.Duration) []client {
	days := siteDays()
	var clients []client
	for range n {
		clients = append(clients, client{name: "a staff page", rounds: rounds, every: every, run: func(ctx context.Context, i int) error {
			switch i % 3 {
			case 0:
				_, err := f.Today(ctx, days)
				return err
			case 1:
				_, err := f.Visits(ctx, Filter{From: midnight, Open: true, Limit: 50})
				return err
			default:
				list, err := f.Visits(ctx, Filter{Limit: 501})
				if err == nil && len(list) != 501 {
					err = fmt.Errorf("the Visits page lists %d visits, want 501", len(list))
				}
				return err
			}
		}})
	}
	return clients
}

// healthClients returns n tablets' polls of the health route, which reads
// the NDA id and then begins and rolls back a transaction on the write
// connection, as the route does. Spread, the polls are spaced evenly over
// the interval, as tablets that loaded their pages at different moments
// poll; otherwise every tablet polls at the same moment, as tablets that
// all loaded their pages together do.
func healthClients(f scaledStore, n, rounds int, every time.Duration, spread bool) []client {
	var clients []client
	for i := range n {
		c := client{name: "a health check", rounds: rounds, every: every, run: func(ctx context.Context, _ int) error {
			id, err := f.CurrentNDAID(ctx)
			if err == nil && id != f.nda.ID {
				err = fmt.Errorf("the health check read NDA %d, want %d", id, f.nda.ID)
			}
			if err == nil {
				err = f.Writable(ctx)
			}
			return err
		}}
		if spread {
			c.offset = every * time.Duration(i) / time.Duration(n)
		}
		clients = append(clients, c)
	}
	return clients
}

// syncClient alternates two directory syncs, one that changes every person
// and one that changes them back, each a single write transaction.
func syncClient(f scaledStore, rounds int) client {
	lists := []map[string]Listed{scaledListed(SourceOIDC, f.people, true), f.listed[SourceOIDC]}
	return client{name: "a directory sync", rounds: rounds, run: func(ctx context.Context, i int) error {
		_, _, err := f.KnowSourceUsers(ctx, SourceOIDC, lists[i%2], t0)
		return err
	}}
}

// snapshotClient writes snapshots, which hold the write connection for as
// long as each takes.
func snapshotClient(f scaledStore, rounds int) client {
	dir := filepath.Dir(f.file)
	return client{name: "a snapshot", rounds: rounds, run: func(ctx context.Context, i int) error {
		file := filepath.Join(dir, fmt.Sprintf("snapshot%d.db", i))
		defer os.Remove(file)
		return f.Snapshot(ctx, file)
	}}
}

// runScenario starts every client at once, waits for all of them, checks
// what they wrote and reports.
func runScenario(t *testing.T, name string, f scaledStore, readers, cacheMB int, tablets []*simTablet, clients []client) report {
	t.Helper()
	o := &outcome{latencies: map[string][]time.Duration{}}
	readBefore, writeBefore := f.Store.read.Stats(), f.Store.write.Stats()
	var openPeak, inUsePeak, writeOpenPeak, writeInUsePeak int
	var heapPeak uint64
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	stop := make(chan struct{})
	var sampler sync.WaitGroup
	sampler.Go(func() {
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			r, w := f.Store.read.Stats(), f.Store.write.Stats()
			openPeak, inUsePeak = max(openPeak, r.OpenConnections), max(inUsePeak, r.InUse)
			writeOpenPeak, writeInUsePeak = max(writeOpenPeak, w.OpenConnections), max(writeInUsePeak, w.InUse)
			metrics.Read(sample)
			if sample[0].Value.Kind() == metrics.KindUint64 {
				heapPeak = max(heapPeak, sample[0].Value.Uint64())
			}
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	})

	// Every client waits at the gate, so that they start together.
	gate := make(chan struct{})
	var ready, done sync.WaitGroup
	for _, c := range clients {
		ready.Add(1)
		done.Go(func() {
			ready.Done()
			<-gate
			start := time.Now()
			for i := range c.rounds {
				// A request is submitted at its time in the schedule, or at
				// once by a client without one. Its latency counts from then,
				// so that a client held up by a slow request also counts the
				// time its next requests waited to be made.
				submitted := time.Now()
				if c.every > 0 {
					submitted = start.Add(c.offset + time.Duration(i)*c.every)
					if wait := time.Until(submitted); wait > 0 {
						time.Sleep(wait)
					}
				}
				ctx, cancel := context.WithTimeout(t.Context(), opTimeout)
				err := c.run(ctx, i)
				if err == nil && ctx.Err() != nil {
					err = ctx.Err()
				}
				cancel()
				o.add(c.name, time.Since(submitted), err)
			}
		})
	}
	ready.Wait()
	began := time.Now()
	close(gate)
	done.Wait()
	took := time.Since(began)
	close(stop)
	sampler.Wait()

	readAfter, writeAfter := f.Store.read.Stats(), f.Store.write.Stats()
	r := report{
		Scenario: name, Visits: f.size, Readers: readers, CacheMB: cacheMB, Seconds: took.Seconds(),
		Requests: map[string]latency{}, Failures: len(o.failures), Timeouts: o.timeouts, Busy: o.busy,
		Read:     pool(readBefore, readAfter, openPeak, inUsePeak),
		Write:    pool(writeBefore, writeAfter, writeOpenPeak, writeInUsePeak),
		HeapPeak: heapPeak,
	}
	for kind, times := range o.latencies {
		slices.Sort(times)
		at := func(p int) int64 { return int64(times[(len(times)*p+99)/100-1]) }
		r.Requests[kind] = latency{N: len(times), P50NS: at(50), P95NS: at(95), P99NS: at(99), MaxNS: int64(times[len(times)-1])}
	}
	if info, err := os.Stat(f.file); err == nil {
		r.DBBytes = info.Size()
	}
	if info, err := os.Stat(f.file + "-wal"); err == nil {
		r.WALBytes = info.Size()
	}
	for _, tb := range tablets {
		r.CheckIns += int(tb.ins.Load())
		r.CheckOuts += int(tb.outs.Load())
	}

	// The completion checks: every request that the tablets were answered
	// for is in the record, each checked-out guest is gone from the open
	// visits, and the record verifies.
	ctx := t.Context()
	var written int
	if err := f.Store.read.QueryRowContext(ctx, "SELECT COUNT(*) FROM event WHERE type = 'check_in' AND visit_id >= ?", newVisitID(1_000_000)).Scan(&written); err != nil {
		t.Fatal(err)
	}
	if written != r.CheckIns {
		t.Errorf("%s: %d check-ins in the record, but the tablets were answered for %d", name, written, r.CheckIns)
	}
	var stillOpen int
	if err := f.Store.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM event c JOIN event l ON l.seq = `+latestEvent+`
		WHERE c.type = 'check_in' AND c.visit_id >= ? AND `+isOpen, newVisitID(1_000_000)).Scan(&stillOpen); err != nil {
		t.Fatal(err)
	}
	if stillOpen != r.CheckIns-r.CheckOuts {
		t.Errorf("%s: %d of the tablets' visits are open, want %d", name, stillOpen, r.CheckIns-r.CheckOuts)
	}
	if report, err := f.Verify(ctx, nil); err != nil || !report.OK() {
		t.Errorf("%s: Verify after the scenario: %+v, error %v", name, report, err)
	}
	for i, failure := range o.failures {
		if i == 5 {
			t.Errorf("%s: and %d more failures", name, len(o.failures)-5)
			break
		}
		t.Errorf("%s: %s", name, failure)
	}
	if o.timeouts > 0 {
		t.Errorf("%s: %d requests timed out after %s", name, o.timeouts, opTimeout)
	}
	for _, c := range clients {
		if len(o.latencies[c.name]) == 0 {
			t.Errorf("%s: no request of %s was answered", name, c.name)
		}
	}

	line, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("contention %s\n", line)
	t.Logf("%s: %d clients for %s, %d check-ins, %d failures, %d timeouts, %d locked; read pool waited %d times for %s, at most %d open; heap peak %d MB; WAL %d KB",
		name, len(clients), took.Round(time.Millisecond), r.CheckIns, r.Failures, r.Timeouts, r.Busy,
		r.Read.WaitCount, time.Duration(r.Read.WaitNS).Round(time.Microsecond), r.Read.OpenPeak, r.HeapPeak>>20, r.WALBytes>>10)
	for _, kind := range slices.Sorted(func(yield func(string) bool) {
		for k := range r.Requests {
			if !yield(k) {
				return
			}
		}
	}) {
		l := r.Requests[kind]
		t.Logf("  %-26s n %5d  p50 %-10s p95 %-10s p99 %-10s max %s", kind, l.N,
			time.Duration(l.P50NS).Round(time.Microsecond), time.Duration(l.P95NS).Round(time.Microsecond),
			time.Duration(l.P99NS).Round(time.Microsecond), time.Duration(l.MaxNS).Round(time.Microsecond))
	}
	return r
}

func pool(before, after sql.DBStats, openPeak, inUsePeak int) poolStats {
	return poolStats{
		WaitCount:    after.WaitCount - before.WaitCount,
		WaitNS:       int64(after.WaitDuration - before.WaitDuration),
		MaxOpen:      after.MaxOpenConnections,
		OpenPeak:     openPeak,
		InUsePeak:    inUsePeak,
		ClosedIdle:   after.MaxIdleClosed - before.MaxIdleClosed,
		ClosedByTime: after.MaxLifetimeClosed - before.MaxLifetimeClosed,
	}
}

// Not parallel: it measures how clients wait for each other, and nothing
// else may run beside it.
func TestContention(t *testing.T) {
	size := scaleSize(t)
	readers, cacheMB := contentionSettings(t)
	scenario := func(name string, build func(f scaledStore) ([]*simTablet, []client)) {
		t.Run(name, func(t *testing.T) {
			f := openContended(t, size, readers, cacheMB)
			tablets, clients := build(f)
			runScenario(t, name, f, readers, cacheMB, tablets, clients)
		})
	}

	scenario("a single client", func(f scaledStore) ([]*simTablet, []client) {
		return tabletClients(f, 1, 400, 0)
	})
	// Four tablets with a guest every quarter of a second each, a busy
	// lobby, and three staff pages that refresh every second.
	scenario("realistic", func(f scaledStore) ([]*simTablet, []client) {
		tablets, clients := tabletClients(f, 4, 40, 250*time.Millisecond)
		return tablets, append(clients, staffClients(f, 3, 10, time.Second)...)
	})
	scenario("stress", func(f scaledStore) ([]*simTablet, []client) {
		tablets, clients := tabletClients(f, 16, 100, 0)
		return tablets, append(clients, staffClients(f, 16, 30, 0)...)
	})

	// The tablets beside one heavy reader or job at a time. The tablets
	// submit every 50 ms each, faster than any lobby, so that each job meets
	// many writes.
	for _, c := range []struct {
		name string
		job  func(f scaledStore) client
	}{
		{"the Dashboard", func(f scaledStore) client {
			return staffClients(f, 1, 60, 0)[0]
		}},
		{"the export", func(f scaledStore) client {
			return client{name: "the export", rounds: 5, run: func(ctx context.Context, _ int) error {
				list, err := f.Visits(ctx, Filter{})
				if err == nil && len(list) < len(f.plan) {
					err = fmt.Errorf("the export lists %d visits, want at least %d", len(list), len(f.plan))
				}
				return err
			}}
		}},
		{"Verify", func(f scaledStore) client {
			return client{name: "Verify", rounds: 5, run: func(ctx context.Context, _ int) error {
				report, err := f.Verify(ctx, &f.top)
				if err == nil && !report.OK() {
					err = fmt.Errorf("Verify: %+v", report)
				}
				return err
			}}
		}},
		{"a directory sync", func(f scaledStore) client {
			return syncClient(f, 4)
		}},
		{"a purge with work", func(f scaledStore) client {
			// A retention period cut by 50 days makes a third of the stored
			// details due, more than one run takes.
			cutoff := t0.Add(-scaleRetention + 50*24*time.Hour)
			return client{name: "a purge with work", rounds: 6, run: func(ctx context.Context, _ int) error {
				_, err := f.Purge(ctx, cutoff, t0)
				return err
			}}
		}},
		{"a snapshot", func(f scaledStore) client {
			return snapshotClient(f, 3)
		}},
	} {
		scenario("the tablets and "+c.name, func(f scaledStore) ([]*simTablet, []client) {
			tablets, clients := tabletClients(f, 4, 60, 50*time.Millisecond)
			return tablets, append(clients, c.job(f))
		})
	}

	// The health route's write probe beside guests and the two jobs that
	// hold the write connection longest. A hundred tablets poll every
	// second, thirty times as often as the page does, spread over the second
	// or all at once; the scenario without polls is the guests' baseline.
	// Compare the tablets' percentiles across the three, and read a health
	// check's wait against the five seconds the update run allows it.
	for _, polls := range []string{"none", "spread", "burst"} {
		scenario("health polls, "+polls, func(f scaledStore) ([]*simTablet, []client) {
			tablets, clients := tabletClients(f, 4, 100, 50*time.Millisecond)
			clients = append(clients, syncClient(f, 4), snapshotClient(f, 3))
			if polls != "none" {
				clients = append(clients, healthClients(f, 100, 5, time.Second, polls == "spread")...)
			}
			return tablets, clients
		})
	}
}
