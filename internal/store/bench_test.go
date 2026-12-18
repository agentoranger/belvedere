package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// The benchmarks time the statements behind the Dashboard and the Visits
// page without the handler and the template, on the record of the time
// budget test in internal/admin. They tell a statement's share of a page's
// time from the rendering's:
//
//	go test -run '^$' -bench 'VisitsPage|Today' -benchmem ./internal/store

// quietSites are two sites without a visit, and everySite lists as many
// sites as an installation can have: NYC, the quiet two and 47 more.
var quietSites, everySite = []string{"STL", "LON"}, func() []string {
	sites := []string{"NYC", "STL", "LON"}
	for i := len(sites); i < 50; i++ {
		sites = append(sites, fmt.Sprintf("S%02d", i))
	}
	return sites
}()

// recorded returns a store whose record is as the service leaves it after
// 250 days: 5,000 visits at NYC, each of an earlier day closed at the
// site's midnight, and today's still open.
func recorded(b *testing.B) fixture {
	b.Helper()
	f := setup(b)
	ctx := b.Context()
	const record = 5000
	for i := range record {
		d := visit.Detail{VisitID: storetest.VisitID(i), Name: fmt.Sprintf("Guest Number%d", i), Company: "Acme", Host: "Sam Host", Purpose: "Meeting"}
		if _, err := f.CheckIn(ctx, f.kiosk, d, f.nda.ID, "", true, t0.Add(-time.Duration(record-i)*72*time.Minute)); err != nil {
			b.Fatal(err)
		}
	}
	if _, err := f.AutoClose(ctx, "NYC", midnight, t0); err != nil {
		b.Fatal(err)
	}
	return f
}

// The Visits page asks for one visit more than it shows. The Dashboard
// fills a short list with the visits that ended last.
func BenchmarkVisitsPage(b *testing.B) {
	f := recorded(b)
	for _, c := range []struct {
		name   string
		filter Filter
	}{
		{"every site", Filter{Limit: 501}},
		{"a Host of two quiet sites", Filter{Sites: quietSites, Limit: 501}},
		{"a Host of 50 sites", Filter{Sites: everySite, Limit: 501}},
		{"the fill for two quiet sites", Filter{Sites: quietSites, Ended: true, Limit: 12}},
		{"the fill for 50 sites", Filter{Sites: everySite, Ended: true, Limit: 12}},
	} {
		b.Run(c.name, func(b *testing.B) {
			for b.Loop() {
				if _, err := f.Visits(b.Context(), c.filter); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// The Dashboard counts the day of every site in one statement.
func BenchmarkToday(b *testing.B) {
	f := recorded(b)
	days := make([]SiteDay, len(everySite))
	for i, site := range everySite {
		days[i] = SiteDay{Site: site, Since: midnight, Day: "2026-12-10"}
	}
	for b.Loop() {
		if _, err := f.Today(b.Context(), days); err != nil {
			b.Fatal(err)
		}
	}
}
