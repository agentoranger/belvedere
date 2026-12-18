//go:build budget

package kiosk

// This test checks the guide's latency budget for the server's handlers:
// the 99th percentile of each kiosk request stays under 50 milliseconds. The
// budget is absolute, with no stored baseline, and is measured against a
// real database file, where every write waits for the disk. The check
// script runs this test separately, without the race detector, which would
// make it several times slower:
//
//	go test -tags budget -run HandlerTime ./internal/kiosk

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
)

// Not parallel: it measures time, and nothing else may run beside it.
func TestHandlerTimeBudget(t *testing.T) {
	const (
		rounds = 300
		budget = 50 * time.Millisecond
	)
	f := setup(t)
	// measure times one kind of request over all rounds and checks the 99th
	// percentile against the budget.
	measure := func(name string, want int, request func(i int) int) {
		t.Helper()
		times := make([]time.Duration, 0, rounds)
		for i := range rounds {
			began := time.Now()
			code := request(i)
			times = append(times, time.Since(began))
			if code != want {
				t.Fatalf("%s, round %d: status %d, want %d", name, i, code, want)
			}
		}
		slices.Sort(times)
		p99 := times[rounds*99/100-1]
		t.Logf("%-22s median %-12s 99th percentile %s", name, times[rounds/2], p99)
		if p99 > budget {
			t.Errorf("%s: the 99th percentile is %s, over the budget of %s", name, p99, budget)
		}
	}

	// A busy day's number of expected guests, for the two requests of the I
	// am expected screen.
	var expected string
	for i := range 50 {
		expected = f.expect("NYC", 0, fmt.Sprintf("Guest Number%d", i)).ID
	}

	// The page at its largest: it suggests the maximum number of names.
	var names []string
	for i := range store.MaxSuggested {
		names = append(names, fmt.Sprintf("Person Number%d", i))
	}
	if err := f.store.SetSitePeople(t.Context(), "NYC", people(names)); err != nil {
		t.Fatal(err)
	}
	measure("the kiosk page", http.StatusOK, func(int) int {
		return f.request("GET", "/", f.token, "", "").Code
	})
	measure("the health check", http.StatusOK, func(int) int {
		return f.request("GET", "/healthz", f.token, "", "").Code
	})
	measure("a check-in", http.StatusCreated, func(i int) int {
		// Advance the clock so that the rate limit of ten check-ins per
		// minute does not affect the measurement.
		f.now = f.now.Add(7 * time.Second)
		return f.send("PUT", "/api/visits/"+storetest.VisitID(i), f.token, f.visitBody("Guest Number")).Code
	})
	measure("the expected list", http.StatusOK, func(int) int {
		return f.send("GET", "/api/expected", f.token, "").Code
	})
	measure("an expected guest", http.StatusOK, func(int) int {
		return f.send("GET", "/api/expected/"+expected, f.token, "").Code
	})
	// The list is at its longest here: all of the visits are still open.
	measure("the check-out list", http.StatusOK, func(int) int {
		return f.send("GET", "/api/visits/open", f.token, "").Code
	})
	measure("a check-out", http.StatusNoContent, func(i int) int {
		return f.send("POST", "/api/visits/"+storetest.VisitID(i)+"/checkout", f.token, "").Code
	})
	measure("an undo", http.StatusNoContent, func(i int) int {
		return f.send("POST", "/api/visits/"+storetest.VisitID(i)+"/checkout/undo", f.token, "").Code
	})
}
