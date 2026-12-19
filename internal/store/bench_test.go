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
	logEnv(b, f.Store)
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

// hosted returns a store with the accounts that two directories' syncs
// bring at most: the 1,000 Hosts of each, none of them linked.
func hosted(b *testing.B) fixture {
	b.Helper()
	f := setup(b)
	for _, source := range []string{SourceOIDC, SourceLDAP} {
		listed := make(map[string]Listed, 1000)
		for i := range 1000 {
			upn := fmt.Sprintf("host%d@%s.example.com", i, source)
			listed[fmt.Sprintf("subject-%d", i)] = Listed{Name: fmt.Sprintf("Host Number%d", i), SignIn: upn, Role: RoleHost, UPN: upn, Mail: upn}
		}
		if _, _, err := f.KnowSourceUsers(b.Context(), source, listed, t0); err != nil {
			b.Fatal(err)
		}
	}
	return f
}

// The Users page reads a page of accounts, or those a search finds.
func BenchmarkUsers(b *testing.B) {
	f := hosted(b)
	logEnv(b, f.Store)
	for _, c := range []struct {
		name, find string
		most       int
	}{
		{"every account", "", 0},
		{"the page", "", 101},
		{"a search", "host1", 101},
		{"a search that finds nobody", "nobody", 101},
	} {
		b.Run(c.name, func(b *testing.B) {
			for b.Loop() {
				if _, err := f.Users(b.Context(), c.find, c.most); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// A site's people are the people of its directory groups and its Hosts. The
// 2,000 Hosts are assigned one site each, and NYC has 1,000 people of its
// own: its tablet suggests names from both, and the Expected Guests page
// searches them for a Host.
func BenchmarkPeople(b *testing.B) {
	f := hosted(b)
	logEnv(b, f.Store)
	ctx := b.Context()
	all, err := f.Users(ctx, "", 0)
	if err != nil {
		b.Fatal(err)
	}
	for i, u := range all {
		if err := f.SetUserSites(ctx, u.ID, []string{everySite[i%len(everySite)]}); err != nil {
			b.Fatal(err)
		}
	}
	people := make([]Person, MaxSuggested)
	for i := range people {
		people[i] = Person{Key: fmt.Sprintf("person%d@example.com", i), Name: fmt.Sprintf("Person Number%d", i)}
	}
	if err := f.SetSitePeople(ctx, "NYC", people); err != nil {
		b.Fatal(err)
	}
	b.Run("suggestions", func(b *testing.B) {
		for b.Loop() {
			if _, err := f.Suggestions(ctx, "NYC"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("a site", func(b *testing.B) {
		for b.Loop() {
			if _, err := f.People(ctx, "NYC"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("a search", func(b *testing.B) {
		for b.Loop() {
			if _, err := f.FindPeople(ctx, "NYC", "number1", 21); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// The Dashboard counts the day of every site in one statement.
func BenchmarkToday(b *testing.B) {
	f := recorded(b)
	logEnv(b, f.Store)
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

// A directory sync stores each site's people from the site's group, as many
// as a tablet may suggest, and on most days nobody changed. The renamed case
// alternates between two lists that differ in a tenth of the people, so that
// every iteration changes as many.
func BenchmarkSitePeople(b *testing.B) {
	list := func(renamed int) []Person {
		people := make([]Person, MaxSuggested)
		for i := range people {
			name := fmt.Sprintf("Person Number%d", i)
			if i < renamed {
				name = fmt.Sprintf("Person Renamed%d", i)
			}
			key := fmt.Sprintf("person%d@example.com", i)
			people[i] = Person{Key: key, Name: name, Mail: key, UPN: key}
		}
		return people
	}
	for _, c := range []struct {
		name    string
		renamed int
	}{
		{"unchanged", 0},
		{"a tenth renamed", MaxSuggested / 10},
	} {
		b.Run(c.name, func(b *testing.B) {
			f := setup(b)
			ctx := b.Context()
			lists := [2][]Person{list(0), list(c.renamed)}
			if err := f.SetSitePeople(ctx, "NYC", lists[0]); err != nil {
				b.Fatal(err)
			}
			for i := 0; b.Loop(); i++ {
				if err := f.SetSitePeople(ctx, "NYC", lists[(i+1)%2]); err != nil {
					b.Fatal(err)
				}
			}
			names, err := f.Suggestions(ctx, "NYC")
			if err != nil || len(names) != MaxSuggested {
				b.Fatalf("the site's people after the syncs: %d, error %v, want %d", len(names), err, MaxSuggested)
			}
		})
	}
}
