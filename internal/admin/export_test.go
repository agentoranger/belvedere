package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"syscall"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// withVisits returns an installation whose record holds n visits, the newest
// checked in at start and each other one three minutes before the next:
// most at NYC, one in five at STL, and one in fifty at a site that is no
// longer configured. Visits from before the last day are closed, and those
// older than 150 days are purged. The database is written with synchronous
// NORMAL, which makes building it faster and changes nothing that a read
// measures. It also returns an Administrator's session.
func withVisits(tb testing.TB, n int) (*fixture, map[string]string) {
	tb.Helper()
	f := installOn(tb, true, func(path string) *store.Store {
		tuning := store.DefaultTuning()
		tuning.Synchronous = "NORMAL"
		text, err := json.Marshal(tuning)
		if err == nil {
			err = os.WriteFile(filepath.Join(filepath.Dir(path), "database.json"), text, 0o600)
		}
		if err != nil {
			tb.Fatal(err)
		}
		return storetest.Open(tb, path, store.Open)
	})
	ctx := tb.Context()
	kiosks := map[string]store.Kiosk{"NYC": f.kiosk}
	for _, site := range []string{"STL", "OLD"} {
		k, _, err := f.store.CreateKiosk(ctx, site, "Lobby", f.now)
		if err != nil {
			tb.Fatal(err)
		}
		kiosks[site] = k
	}
	for i := n - 1; i >= 0; i-- {
		site := "NYC"
		switch {
		case i%50 == 7:
			site = "OLD"
		case i%5 == 1:
			site = "STL"
		}
		d := visit.Detail{
			VisitID: storetest.VisitID(i), Name: fmt.Sprintf("Guest Number%d", i), Company: fmt.Sprintf("Example Corp %d", i%300),
			Email: fmt.Sprintf("guest%d@example.com", i), Host: fmt.Sprintf("Host Number%d", i%40), Purpose: "Meeting", USPerson: i%3 == 0,
		}
		if _, err := f.store.CheckIn(ctx, kiosks[site], d, f.nda.ID, "", true, start.Add(-3*time.Duration(i)*time.Minute)); err != nil {
			tb.Fatal(err)
		}
	}
	for site := range kiosks {
		if _, err := f.store.AutoClose(ctx, site, start.Add(-24*time.Hour), f.now); err != nil {
			tb.Fatal(err)
		}
	}
	for {
		purged, err := f.store.Purge(ctx, start.Add(-150*24*time.Hour), f.now)
		if err != nil {
			tb.Fatal(err)
		}
		if purged == 0 {
			break
		}
	}
	return f, f.signIn()
}

// heapPeak samples the heap while a request runs. objects is the most heap
// memory that held objects, live or not yet freed, and live the most that
// a collection found live, both above what was in use when it started.
type heapPeak struct {
	stop          chan struct{}
	done          chan struct{}
	objects, live uint64
}

const (
	heapObjects = "/memory/classes/heap/objects:bytes"
	heapLive    = "/gc/heap/live:bytes"
)

func watchHeap() *heapPeak {
	p := &heapPeak{stop: make(chan struct{}), done: make(chan struct{})}
	samples := []metrics.Sample{{Name: heapObjects}, {Name: heapLive}}
	metrics.Read(samples)
	objects, live := samples[0].Value.Uint64(), samples[1].Value.Uint64()
	go func() {
		defer close(p.done)
		tick := time.NewTicker(200 * time.Microsecond)
		defer tick.Stop()
		for {
			metrics.Read(samples)
			p.objects = max(p.objects, samples[0].Value.Uint64()-min(objects, samples[0].Value.Uint64()))
			p.live = max(p.live, samples[1].Value.Uint64()-min(live, samples[1].Value.Uint64()))
			select {
			case <-p.stop:
				return
			case <-tick.C:
			}
		}
	}()
	return p
}

func (p *heapPeak) end() {
	close(p.stop)
	<-p.done
}

// cpuTime is the processor time the test process has used.
func cpuTime(tb testing.TB) time.Duration {
	var use syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &use); err != nil {
		tb.Fatal(err)
	}
	return time.Duration(use.Utime.Nano() + use.Stime.Nano())
}

// received is what a client read of an export: its bytes and lines, and when
// the first byte arrived. It keeps nothing else, so that the client does
// not hold the file in memory.
type received struct {
	first        time.Duration
	bytes, lines int
}

// fetchExport downloads the export over a real connection, as a browser
// does, and reads at most most bytes of it (all, for -1). It returns once
// the handler has returned, and reports how long that took after the client
// stopped reading.
func fetchExport(tb testing.TB, client *http.Client, server string, session map[string]string, ended <-chan struct{}, most int) (received, time.Duration) {
	tb.Helper()
	ctx, cancel := context.WithCancel(tb.Context())
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, "GET", server+"/admin/export.csv", nil)
	if err != nil {
		tb.Fatal(err)
	}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Accept-Encoding", "gzip")
	for name, value := range session {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	began := time.Now()
	resp, err := client.Do(r)
	if err != nil {
		tb.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" {
		tb.Fatalf("GET /admin/export.csv: status %d, encoding %q, want 200 and none", resp.StatusCode, resp.Header.Get("Content-Encoding"))
	}
	var got received
	buf := make([]byte, 32<<10)
	for most < 0 || got.bytes < most {
		n, err := resp.Body.Read(buf)
		if n > 0 && got.bytes == 0 {
			got.first = time.Since(began)
		}
		got.bytes += n
		for _, c := range buf[:n] {
			if c == '\n' {
				got.lines++
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			tb.Fatal(err)
		}
	}
	left := time.Now()
	cancel()
	resp.Body.Close()
	<-ended
	return got, time.Since(left)
}

// BenchmarkExport measures the export of a small, a typical and a large
// record through a real HTTP connection: the time to the first byte and to
// the last, the processor time, the allocations, and the heap it needs above
// what was in use before it began. "a client that leaves" reads the first
// 64 KB and disconnects, and leave-ns is the time the handler takes to
// return after that.
func BenchmarkExport(b *testing.B) {
	for _, n := range []int{20, 5000, 100000} {
		b.Run(fmt.Sprintf("%d visits", n), func(b *testing.B) {
			f, session := withVisits(b, n)
			ended := make(chan struct{}, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer func() { ended <- struct{}{} }()
				f.handler.ServeHTTP(w, r)
			}))
			defer server.Close()
			client := server.Client()
			b.Run("the whole file", func(b *testing.B) {
				b.ReportAllocs()
				var first, cpu time.Duration
				var objects, live uint64
				for b.Loop() {
					b.StopTimer()
					runtime.GC()
					began := cpuTime(b)
					peak := watchHeap()
					b.StartTimer()
					got, _ := fetchExport(b, client, server.URL, session, ended, -1)
					b.StopTimer()
					peak.end()
					cpu += cpuTime(b) - began
					b.StartTimer()
					if got.lines != n+1 {
						b.Fatalf("the export has %d lines, want %d", got.lines, n+1)
					}
					first += got.first
					objects, live = max(objects, peak.objects), max(live, peak.live)
				}
				b.ReportMetric(float64(first.Nanoseconds())/float64(b.N), "first-byte-ns/op")
				b.ReportMetric(float64(cpu.Nanoseconds())/float64(b.N), "cpu-ns/op")
				b.ReportMetric(float64(objects), "peak-heap-bytes")
				b.ReportMetric(float64(live), "peak-live-bytes")
			})
			if n < 5000 {
				// The whole file is smaller than what the client reads before
				// it leaves.
				return
			}
			b.Run("a client that leaves", func(b *testing.B) {
				var leave time.Duration
				for b.Loop() {
					_, after := fetchExport(b, client, server.URL, session, ended, 64<<10)
					leave += after
				}
				b.ReportMetric(float64(leave.Nanoseconds())/float64(b.N), "leave-ns/op")
			})
		})
	}
}
