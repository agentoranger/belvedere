package store

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// The reference tests compare the store's searches with the raw tables
// filtered and ordered in Go by the documented rules, on the small scaled
// fixture plus the cases that break searches (see addAdversarial). The
// statements may take any path but must return what the reference returns.

type refVisit struct {
	id, site, at string
	seq          int64
	latest       visit.EventType
	stored       bool
	name         string
	company      string
	host         string
}

func (v refVisit) state() State {
	switch v.latest {
	case visit.CheckOut:
		return StateCheckedOut
	case visit.StaffCheckOut:
		return StateClosedByStaff
	case visit.AutoClose:
		return StateClosedBySystem
	}
	return StateOpen
}

func (v refVisit) open() bool {
	return v.latest == visit.CheckIn || v.latest == visit.CheckOutUndone
}

func rawVisits(t *testing.T, s *Store) []refVisit {
	t.Helper()
	ctx := t.Context()
	byID := map[string]*refVisit{}
	var order []string
	rows, err := s.read.QueryContext(ctx, "SELECT seq, visit_id, type, COALESCE(site, ''), at FROM event WHERE visit_id IS NOT NULL ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var seq int64
		var id, kind, site, at string
		if err := rows.Scan(&seq, &id, &kind, &site, &at); err != nil {
			t.Fatal(err)
		}
		switch k := visit.EventType(kind); k {
		case visit.CheckIn:
			byID[id] = &refVisit{id: id, site: site, at: at, seq: seq, latest: k}
			order = append(order, id)
		case visit.CheckOut, visit.CheckOutUndone, visit.StaffCheckOut, visit.AutoClose:
			byID[id].latest = k
		}
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	rows, err = s.read.QueryContext(ctx, "SELECT visit_id, name, company, host FROM visitor_detail")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id, name, company, host string
		if err := rows.Scan(&id, &name, &company, &host); err != nil {
			t.Fatal(err)
		}
		v := byID[id]
		v.stored, v.name, v.company, v.host = true, name, company, host
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	list := make([]refVisit, len(order))
	for i, id := range order {
		list[i] = *byID[id]
	}
	return list
}

// refSearch is Visits by the reference: text matches a stored name,
// company or Host ignoring case; newest first, ties by later seq.
func refSearch(list []refVisit, f Filter) []refVisit {
	sites := f.Sites
	if f.Site != "" {
		if sites != nil && !slices.Contains(sites, f.Site) {
			return nil
		}
		sites = []string{f.Site}
	}
	text := strings.ToLower(strings.TrimSpace(f.Query))
	var found []refVisit
	for _, v := range list {
		switch {
		case sites != nil && !slices.Contains(sites, v.site),
			!f.From.IsZero() && v.at < formatTime(f.From),
			!f.To.IsZero() && v.at >= formatTime(f.To),
			text != "" && !(v.stored && (strings.Contains(strings.ToLower(v.name), text) ||
				strings.Contains(strings.ToLower(v.company), text) || strings.Contains(strings.ToLower(v.host), text))),
			f.Open && !v.open(),
			f.Ended && v.open():
			continue
		}
		found = append(found, v)
	}
	slices.SortFunc(found, func(a, b refVisit) int {
		return cmp.Or(strings.Compare(b.at, a.at), cmp.Compare(b.seq, a.seq))
	})
	if f.Limit > 0 && len(found) > f.Limit {
		found = found[:f.Limit]
	}
	return found
}

// addAdversarial adds equal times, LIKE's special characters, a name whose
// case only Unicode folds, a backdated check-in and a removed site to the fixture.
func addAdversarial(t *testing.T, f scaledStore) {
	t.Helper()
	ctx := t.Context()
	n := 0
	checkIn := func(site, name string, at time.Time) string {
		t.Helper()
		n++
		d := visit.Detail{VisitID: newVisitID(n), Name: name, Company: "Acme Corp", Host: "Host Number2", Purpose: "Meeting"}
		if _, err := f.CheckIn(ctx, f.kiosks[site], d, f.nda.SHA256, "", true, at); err != nil {
			t.Fatalf("check-in of %s at %s: %v", name, site, err)
		}
		return d.VisitID
	}
	// Three visits at one time at a quiet site, one checked out.
	same := t0.Add(-time.Minute)
	checkIn("LON", "Same Time1", same)
	checkIn("LON", "Same Time2", same)
	out := checkIn("LON", "Same Time3", same)
	if err := f.CheckOut(ctx, f.kiosks["LON"], out, midnight, t0); err != nil {
		t.Fatal(err)
	}
	// % and _ must match literally, not the look-alike.
	checkIn("NYC", "Percent 100% Off_Name", t0)
	checkIn("NYC", "Percent 1000 OffXName", t0)
	checkIn("NYC", "Élise Unicode", t0)
	// The search by text bounds its read by the oldest visit with details,
	// which this backdated check-in must lower.
	checkIn("S20", "Backdated Zelda", t0.Add(-scaleRetention-48*time.Hour))
	// A removed site's visits stay in the record, closed.
	checkIn("S11", "Removed Site Guest", t0)
	if err := f.RevokeKiosk(ctx, f.kiosks["S11"].ID, t0); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveSite(ctx, "S11", t0); err != nil {
		t.Fatal(err)
	}
}

func referenceFilters() []Filter {
	return []Filter{
		{},
		{Limit: 501},
		{Limit: 7},
		{Site: "NYC", Limit: 501},
		{Site: "LON"},
		{Site: "STL"},
		{Site: "S11"},
		{Site: "S03"},
		{Sites: quietSites},
		{Sites: []string{}},
		{Sites: []string{"LON", "LON", "NYC"}, Limit: 20},
		{Sites: everySite, Limit: 501},
		{Site: "NYC", Sites: quietSites},
		{Site: "LON", Sites: quietSites},
		{From: midnight},
		{From: midnight, Open: true, Limit: 50},
		{Sites: everySite, From: midnight, Open: true, Limit: 50},
		{Ended: true, Limit: 12},
		{Sites: quietSites, Ended: true, Limit: 12},
		{From: t0.Add(-time.Minute), To: t0},
		{From: dayStart(100), To: dayStart(140)},
		{To: t0.Add(-scaleRetention)},
		{Query: "zelda"},
		{Query: "  ZELDA  ", Limit: 2},
		{Query: "zelda", Sites: everySite},
		{Query: "zelda", To: t0.Add(-scaleRetention)},
		{Query: "100%"},
		{Query: "off_name"},
		{Query: `\`},
		{Query: "éLISE"},
		{Query: "acme", Site: "LON"},
		{Query: "host number2", Open: true},
		{Query: "nobody at all", Sites: everySite},
		{Query: "same time", Sites: quietSites, Ended: true},
	}
}

// The store opened anew lacks the purge's cached oldest detail.
func TestSearchesAgainstReference(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := openScaled(t, planSize)
	if _, err := f.Purge(ctx, t0.Add(-scaleRetention), t0); err != nil {
		t.Fatal(err)
	}
	addAdversarial(t, f)
	again, err := Open(ctx, f.file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { again.Close() })
	raw := rawVisits(t, f.Store)
	for _, s := range []struct {
		name  string
		store *Store
	}{{"the running store", f.Store}, {"a store opened anew", again}} {
		for _, filter := range referenceFilters() {
			want := refSearch(raw, filter)
			got, err := s.store.Visits(ctx, filter)
			if err != nil {
				t.Errorf("%s, %+v: %v", s.name, filter, err)
				continue
			}
			if problem := compareVisits(got, want); problem != "" {
				t.Errorf("%s, %+v: %s", s.name, filter, problem)
			}
		}
	}
	// The cases must be in the data, or an empty search would agree.
	for _, c := range []struct {
		filter Filter
		want   int
	}{
		{Filter{Query: "100%"}, 1},
		{Filter{Query: "off_name"}, 1},
		{Filter{Query: "éLISE"}, 1},
		{Filter{Query: "zelda", To: t0.Add(-scaleRetention)}, 1},
		{Filter{Site: "LON"}, 3},
		{Filter{Site: "STL"}, 0},
		{Filter{Site: "S11", Open: true}, 0},
		{Filter{To: t0.Add(-scaleRetention), Limit: 1}, 1},
	} {
		if got := len(refSearch(raw, c.filter)); got != c.want {
			t.Errorf("the reference finds %d visits for %+v, want %d: the data lacks a case", got, c.filter, c.want)
		}
	}
	if !slices.ContainsFunc(raw, func(v refVisit) bool { return !v.stored }) {
		t.Error("no visit in the data was purged")
	}

	days, err := f.Today(ctx, siteDays())
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]int{}
	rows, err := f.Store.read.QueryContext(ctx, "SELECT site FROM expected_guest WHERE day = ?", t0.Format(time.DateOnly))
	sites, err := collect(rows, err, scanText)
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range sites {
		expected[site]++
	}
	for i, site := range everySite {
		since := refSearch(raw, Filter{Site: site, From: midnight})
		open := refSearch(raw, Filter{Site: site, From: midnight, Open: true})
		want := Day{Visits: len(since), Open: len(open), Expected: expected[site]}
		if days[i] != want {
			t.Errorf("Today at %s: %+v, want %+v", site, days[i], want)
		}
		list, err := f.OpenVisits(ctx, site, midnight)
		if err != nil {
			t.Fatal(err)
		}
		// The check-out list: open visits with details, newest seq first.
		slices.SortFunc(open, func(a, b refVisit) int { return cmp.Compare(b.seq, a.seq) })
		var wantIDs []string
		for _, v := range open {
			if v.stored {
				wantIDs = append(wantIDs, v.id)
			}
		}
		ids := make([]string, len(list))
		for j, v := range list {
			ids[j] = v.ID
		}
		if !slices.Equal(ids, wantIDs) {
			t.Errorf("OpenVisits at %s: %v, want %v", site, ids, wantIDs)
		}
	}
}

func compareVisits(got []Visit, want []refVisit) string {
	if len(got) != len(want) {
		return fmt.Sprintf("%d visits, want %d", len(got), len(want))
	}
	for i, v := range got {
		w := want[i]
		switch {
		case v.ID != w.id:
			return fmt.Sprintf("visit %d is %s, want %s", i, v.ID, w.id)
		case v.Site != w.site || formatTime(v.CheckedIn) != w.at:
			return fmt.Sprintf("%s: at %s %s, want %s %s", v.ID, v.Site, formatTime(v.CheckedIn), w.site, w.at)
		case v.State != w.state() || v.Purged == w.stored:
			return fmt.Sprintf("%s: %s, purged %v, want %s, purged %v", v.ID, v.State, v.Purged, w.state(), !w.stored)
		case v.Detail.Name != w.name:
			return fmt.Sprintf("%s: named %q, want %q", v.ID, v.Detail.Name, w.name)
		}
	}
	return ""
}

func TestReferenceSearch(t *testing.T) {
	t.Parallel()
	at := func(minute int) string { return formatTime(t0.Add(time.Duration(minute) * time.Minute)) }
	list := []refVisit{
		{id: "a", site: "NYC", at: at(0), seq: 1, latest: visit.CheckIn, stored: true, name: "Ann"},
		{id: "b", site: "NYC", at: at(0), seq: 2, latest: visit.CheckOut, stored: true, name: "Bob"},
		{id: "c", site: "LON", at: at(1), seq: 3, latest: visit.CheckOutUndone, name: ""},
		{id: "d", site: "STL", at: at(-1), seq: 4, latest: visit.AutoClose, stored: true, name: "Dee 5%"},
	}
	for _, c := range []struct {
		filter Filter
		want   string
	}{
		{Filter{}, "c,b,a,d"},
		{Filter{Limit: 2}, "c,b"},
		{Filter{Open: true}, "c,a"},
		{Filter{Ended: true}, "b,d"},
		{Filter{Site: "NYC"}, "b,a"},
		{Filter{Sites: []string{}}, ""},
		{Filter{Site: "NYC", Sites: []string{"LON"}}, ""},
		{Filter{Query: " BOB "}, "b"},
		{Filter{Query: "5%"}, "d"},
		{Filter{Query: "c"}, ""},
		{Filter{From: t0, To: t0.Add(time.Minute)}, "b,a"},
	} {
		var out []string
		for _, v := range refSearch(list, c.filter) {
			out = append(out, v.id)
		}
		if got := strings.Join(out, ","); got != c.want {
			t.Errorf("refSearch(%+v): %q, want %q", c.filter, got, c.want)
		}
	}
}
