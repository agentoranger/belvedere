//go:build budget

package admin

// This test applies internal/kiosk's time budget to the staff pages that
// count and list visits and to the scheduler's two per-minute checks, on a
// record large enough to expose a cost that grows with it. The check script
// runs it separately, without the race detector:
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
		// The 99th percentile of 100 rounds is the second slowest, as in the
		// store's budget test. A cost growing with the record slows every
		// round, so more rounds would only sample noise for longer.
		rounds = 100
		budget = 50 * time.Millisecond
		record = 5000 // visits, over the last 250 days
	)
	f := setup(t)
	ctx := t.Context()
	for i := range record {
		at := f.now.Add(-time.Duration(record-i) * 72 * time.Minute)
		d := visit.Detail{VisitID: storetest.VisitID(i), Name: fmt.Sprintf("Guest Number%d", i), Company: "Acme", Host: "Sam Host", Purpose: "Meeting"}
		if _, err := f.store.CheckIn(ctx, f.kiosk, d, f.nda.SHA256, "", true, at); err != nil {
			t.Fatal(err)
		}
	}
	// As the service leaves it, only today's visits are open; this first
	// close reads the whole record.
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
	// Two weeks of a busy site's log, in which nine lines of ten are a page's
	// own refresh. The page reads the two newest files whole.
	for day := range 14 {
		at, name := f.now.AddDate(0, 0, -day), ""
		if day > 0 {
			name = at.Format("20060102")
		}
		lines := make([]string, 5000)
		for i := range lines {
			refresh := ""
			if i%10 > 0 {
				refresh = `,"refresh":true`
			}
			lines[i] = logLine(at.Add(time.Duration(i-len(lines))*time.Second), "INFO", "request", `,"request":"ABCDEFGHIJKL","route":"GET /admin/{$}","status":200,"duration":2742531,"admin":"admin","user":1`+refresh)
		}
		f.wrote(name, lines...)
	}
	measure("GET /admin/log", page(administrator, "/admin/log"))

	// A Host of two empty sites beside another's 5,000 visits: a list read
	// from every site's visits would never fill and read them all.
	if err := f.settings.SaveSite(ctx, "LON", "", "Europe/London", ""); err != nil {
		t.Fatal(err)
	}
	f.local("quiet", store.RoleHost, "STL", "LON")
	quiet := f.as("quiet")
	measure("GET /admin/ as a Host of 2 sites", page(quiet, "/admin/"))
	measure("GET /admin/visits as a Host of 2 sites", page(quiet, "/admin/visits"))

	// The Dashboard and Expected Guests read every site, so measure them at
	// the most sites, each with people and a guest expected today. A Host of
	// all of them has the longest site list a search can be limited to.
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

	// A Users row offers every site, and two unlinked directories may each
	// bring a full group of Hosts. Measured as a row change's response,
	// which reads the whole page after the write, and as a search matching
	// more than it lists.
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
	// A Host assigned to a site becomes one of its people.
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
	// Every Host at every site: 2,000 people per site, 100,000 in all.
	for _, u := range accounts {
		if err := f.store.SetUserSites(ctx, u.ID, codes); err != nil {
			t.Fatal(err)
		}
	}
	measure("GET /admin/expected, 50 sites per Host", page(administrator, "/admin/expected"))

	// Already closed above, so each call is the per-minute check.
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
