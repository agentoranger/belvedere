//go:build budget

package admin

// This test applies the time budget of internal/kiosk's test to the staff
// pages that count and list visits, and to the two checks that the scheduler
// runs every minute. The record is large enough to expose a query whose cost
// grows with it. The check script runs this test separately, without the
// race detector:
//
//	go test -tags budget -run HandlerTime ./internal/admin

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// Not parallel: it measures time, and nothing else may run beside it.
func TestHandlerTimeBudget(t *testing.T) {
	const (
		rounds = 200
		budget = 50 * time.Millisecond
		record = 5000 // visits, over the last 250 days
	)
	f := setup(t)
	ctx := t.Context()
	for i := range record {
		at := f.now.Add(-time.Duration(record-i) * 72 * time.Minute)
		d := visit.Detail{VisitID: fmt.Sprintf("3f2b8c1e-5d4a-4f6b-9a7c-%012d", i), Name: fmt.Sprintf("Guest Number%d", i), Company: "Acme", Host: "Sam Host", Purpose: "Meeting"}
		if _, err := f.store.CheckIn(ctx, f.kiosk, d, f.nda.ID, "", true, at); err != nil {
			t.Fatal(err)
		}
	}
	session := f.signIn()
	measure := func(name string, run func() error) {
		t.Helper()
		times := make([]time.Duration, 0, rounds)
		for range rounds {
			began := time.Now()
			if err := run(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			times = append(times, time.Since(began))
		}
		slices.Sort(times)
		p99 := times[rounds*99/100-1]
		t.Logf("%-22s median %-12s 99th percentile %s", name, times[rounds/2], p99)
		if p99 > budget {
			t.Errorf("%s: the 99th percentile is %s, over the budget of %s", name, p99, budget)
		}
	}
	page := func(target string) func() error {
		return func() error {
			if code := f.request("GET", target, session, nil).Code; code != http.StatusOK {
				return fmt.Errorf("status %d", code)
			}
			return nil
		}
	}
	measure("the home page", page("/admin/"))
	measure("the visits", page("/admin/visits"))

	// The first midnight auto-close scans the whole record and closes the
	// open visits. Each later call is the check that runs every minute.
	site, _ := f.settings.Get().Site("NYC")
	midnight := site.Midnight(f.now)
	if _, err := f.store.AutoClose(ctx, "NYC", midnight, f.now); err != nil {
		t.Fatal(err)
	}
	measure("the close at midnight", func() error {
		_, err := f.store.AutoClose(ctx, "NYC", midnight, f.now)
		return err
	})
	if _, err := f.store.Purge(ctx, f.now.Add(-200*24*time.Hour), f.now); err != nil {
		t.Fatal(err)
	}
	measure("the purge", func() error {
		_, err := f.store.Purge(ctx, f.now.Add(-200*24*time.Hour), f.now)
		return err
	})
}
