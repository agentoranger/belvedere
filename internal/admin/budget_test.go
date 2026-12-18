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

	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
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
		t.Logf("%-31s median %-12s 99th percentile %s", name, times[rounds/2], p99)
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
	measure("GET /admin/", page("/admin/"))
	measure("GET /admin/visits", page("/admin/visits"))

	// The Dashboard counts the day of every site, and the Expected Guests
	// page lists the people of every site. Both are measured again with as
	// many sites as an installation can have, each with people of its own
	// and a guest expected today.
	const people = 20
	for i := len(f.settings.Get().Sites); i < settings.MaxSites; i++ {
		code := fmt.Sprintf("S%02d", i)
		if err := f.settings.SaveSite(ctx, code, "", "America/Chicago", ""); err != nil {
			t.Fatal(err)
		}
		list := make([]store.Person, people)
		for n := range list {
			upn := fmt.Sprintf("person%d@%s.example.com", n, code)
			list[n] = store.Person{Key: upn, Name: fmt.Sprintf("Person %d of %s", n, code), Mail: upn, UPN: upn}
		}
		if err := f.store.SetSitePeople(ctx, code, list); err != nil {
			t.Fatal(err)
		}
		site, _ := f.settings.Get().Site(code)
		if _, err := f.store.Expect(ctx, store.Expected{Site: code, Day: site.Day(f.now), Name: "Guest of " + code, Host: "Sam Host", EnteredBy: "admin"}, f.now); err != nil {
			t.Fatal(err)
		}
	}
	measure("GET /admin/ at 50 sites", page("/admin/"))
	measure("GET /admin/expected at 50 sites", page("/admin/expected"))

	// The first midnight auto-close scans the whole record and closes the
	// open visits. Each later call is the check that runs every minute.
	site, _ := f.settings.Get().Site("NYC")
	midnight := site.Midnight(f.now)
	if _, err := f.store.AutoClose(ctx, "NYC", midnight, f.now); err != nil {
		t.Fatal(err)
	}
	measure("midnight auto-close", func() error {
		_, err := f.store.AutoClose(ctx, "NYC", midnight, f.now)
		return err
	})
	if _, err := f.store.Purge(ctx, f.now.Add(-200*24*time.Hour), f.now); err != nil {
		t.Fatal(err)
	}
	measure("purge", func() error {
		_, err := f.store.Purge(ctx, f.now.Add(-200*24*time.Hour), f.now)
		return err
	})
}
