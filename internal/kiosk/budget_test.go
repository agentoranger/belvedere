//go:build budget

package kiosk

// The guide's budget for the server's handlers: the 99th percentile of each
// request a kiosk makes stays under 50 milliseconds. It is an absolute
// budget with no stored baseline, measured against a real database file,
// where every write waits for the disk. The check script runs it by itself,
// without the race detector, which would make it several times slower:
//
//	go test -tags budget -run HandlerTime ./internal/kiosk

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
)

func TestHandlerTimeBudget(t *testing.T) {
	const (
		rounds = 300
		budget = 50 * time.Millisecond
	)
	f := setup(t)
	visit := func(i int) string {
		return fmt.Sprintf("3f2b8c1e-5d4a-4f6b-9a7c-%012d", i)
	}
	// measure times one kind of request, round after round, and holds the
	// 99th percentile to the budget.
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

	// A busy day's worth of expected guests, for the two requests of I am
	// expected.
	var expected string
	for i := range 50 {
		expected = f.expect("NYC", 0, fmt.Sprintf("Guest Number%d", i)).ID
	}

	// The page at its heaviest: it suggests as many names as it ever does.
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
	measure("the status route", http.StatusOK, func(int) int {
		return f.request("GET", "/healthz", f.token, "", "").Code
	})
	measure("a check-in", http.StatusCreated, func(i int) int {
		// The kiosk's clock moves on, so that the limit of ten check-ins a
		// minute is not what gets measured.
		f.now = f.now.Add(7 * time.Second)
		return f.send("PUT", "/api/visits/"+visit(i), f.token, f.visitBody("Guest Number")).Code
	})
	measure("the expected list", http.StatusOK, func(int) int {
		return f.send("GET", "/api/expected", f.token, "").Code
	})
	measure("an expected guest", http.StatusOK, func(int) int {
		return f.send("GET", "/api/expected/"+expected, f.token, "").Code
	})
	// The list is at its longest here: every one of the visits is open.
	measure("the check-out list", http.StatusOK, func(int) int {
		return f.send("GET", "/api/visits/open", f.token, "").Code
	})
	measure("a check-out", http.StatusNoContent, func(i int) int {
		return f.send("POST", "/api/visits/"+visit(i)+"/checkout", f.token, "").Code
	})
	measure("an undo", http.StatusNoContent, func(i int) int {
		return f.send("POST", "/api/visits/"+visit(i)+"/checkout/undo", f.token, "").Code
	})
}
