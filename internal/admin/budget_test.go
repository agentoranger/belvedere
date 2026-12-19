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
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// Not parallel: it measures time, and nothing else may run beside it.
func TestHandlerTimeBudget(t *testing.T) {
	const (
		// The 99th percentile of 100 rounds is the second slowest round, as
		// in the store's budget test. What the budget catches is a cost that
		// grows with the record, which slows every round, so more rounds
		// would only sample the builder's noise for longer.
		rounds = 100
		budget = 50 * time.Millisecond
		record = 5000 // visits, over the last 250 days
	)
	f := setup(t)
	ctx := t.Context()
	for i := range record {
		at := f.now.Add(-time.Duration(record-i) * 72 * time.Minute)
		d := visit.Detail{VisitID: storetest.VisitID(i), Name: fmt.Sprintf("Guest Number%d", i), Company: "Acme", Host: "Sam Host", Purpose: "Meeting"}
		if _, err := f.store.CheckIn(ctx, f.kiosk, d, f.nda.ID, "", true, at); err != nil {
			t.Fatal(err)
		}
	}
	// The record is as the service leaves it: every visit of an earlier day
	// was closed at the site's midnight, and only today's are open. This
	// first close reads the whole record.
	site, _ := f.settings.Get().Site("NYC")
	midnight := site.Midnight(f.now)
	if _, err := f.store.AutoClose(ctx, "NYC", midnight, f.now); err != nil {
		t.Fatal(err)
	}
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
		t.Logf("%-39s median %-12s 99th percentile %s", name, times[rounds/2], p99)
		if p99 > budget {
			t.Errorf("%s: the 99th percentile is %s, over the budget of %s", name, p99, budget)
		}
	}
	page := func(session map[string]string, target string) func() error {
		return func() error {
			if code := f.request("GET", target, session, nil).Code; code != http.StatusOK {
				return fmt.Errorf("status %d", code)
			}
			return nil
		}
	}
	administrator := f.signIn()
	measure("GET /admin/", page(administrator, "/admin/"))
	measure("GET /admin/visits", page(administrator, "/admin/visits"))

	// A Host's lists are limited to the Host's sites. Two sites without a
	// visit, beside the 5,000 visits of another site, are the case in which
	// a list that is read from every site's visits never fills and reads
	// them all.
	if err := f.settings.SaveSite(ctx, "LON", "", "Europe/London", ""); err != nil {
		t.Fatal(err)
	}
	f.local("quiet", store.RoleHost, "STL", "LON")
	quiet := f.as("quiet")
	measure("GET /admin/ as a Host of 2 sites", page(quiet, "/admin/"))
	measure("GET /admin/visits as a Host of 2 sites", page(quiet, "/admin/visits"))

	// The Dashboard counts the day of every site, and the Expected Guests
	// page lists the people of every site. Both are measured again with as
	// many sites as an installation can have, each with people of its own
	// and a guest expected today. A Host of all of them has the longest
	// list of sites that a search can be limited to.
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
	measure("GET /admin/ at 50 sites", page(administrator, "/admin/"))
	measure("GET /admin/expected at 50 sites", page(administrator, "/admin/expected"))
	var codes []string
	for _, site := range f.settings.Get().Sites {
		codes = append(codes, site.Code)
	}
	hostOfAll := f.local("everywhere", store.RoleHost, codes...)
	everywhere := f.as("everywhere")
	measure("GET /admin/ as a Host of 50 sites", page(everywhere, "/admin/"))
	measure("GET /admin/visits as a Host of 50 sites", page(everywhere, "/admin/visits"))

	// A Host's row on the Users page offers every site. Each directory's
	// sync may bring as many Hosts as its group may have members, and two
	// directories that link nobody bring twice as many. The page is
	// measured as the response to a row's change, which reads and shows it
	// whole after the write, and with a search that matches more accounts
	// than it lists.
	for _, source := range []string{store.SourceOIDC, store.SourceLDAP} {
		listed := make(map[string]store.Listed, auth.MaxPeople)
		for i := range auth.MaxPeople {
			upn := fmt.Sprintf("host%d@%s.example.com", i, source)
			listed[fmt.Sprintf("subject-%d", i)] = store.Listed{Name: fmt.Sprintf("Host Number%d", i), SignIn: upn, Role: store.RoleHost, UPN: upn, Mail: upn}
		}
		if _, _, err := f.store.KnowSourceUsers(ctx, source, listed, f.now); err != nil {
			t.Fatal(err)
		}
	}
	measure("GET /admin/users?q=host1 at 50 sites", page(administrator, "/admin/users?q=host1"))
	unchanged := url.Values{"action": {"edit"}, "host": {"1"}, "site": codes}
	measure("a Users row saved at 50 sites", func() error {
		if code := f.request("POST", fmt.Sprintf("/admin/users/%d", hostOfAll.ID), administrator, unchanged).Code; code != http.StatusOK {
			return fmt.Errorf("status %d", code)
		}
		return nil
	})
	// Each Host assigned to a site makes them one of its people, whom a
	// tablet suggests and the Expected Guests page offers.
	accounts, err := f.store.Users(ctx, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for i, u := range accounts {
		if err := f.store.SetUserSites(ctx, u.ID, []string{codes[i%len(codes)]}); err != nil {
			t.Fatal(err)
		}
	}
	measure("GET /admin/expected with 2,000 Hosts", page(administrator, "/admin/expected"))
	// With every Host assigned to every site, each site has 2,000 people,
	// and the sites together 100,000.
	for _, u := range accounts {
		if err := f.store.SetUserSites(ctx, u.ID, codes); err != nil {
			t.Fatal(err)
		}
	}
	measure("GET /admin/expected, 50 sites per Host", page(administrator, "/admin/expected"))

	// The visits were closed above, so each call is the check that runs
	// every minute.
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
