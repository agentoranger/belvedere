package store

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// plain is the reference search: one statement that reads every check-in,
// filters by a site list and sorts.
func plain(f Filter) (string, []any) {
	query := `SELECT ` + visitColumns + visitFrom
	var args []any
	and := func(condition string, values ...any) {
		query += " AND " + condition
		args = append(args, values...)
	}
	if f.Site != "" {
		and("c.site = ?", f.Site)
	}
	if f.Sites != nil {
		in, sites := among(f.Sites)
		and("c.site "+in, sites...)
	}
	if !f.From.IsZero() {
		and("c.at >= ?", formatTime(f.From))
	}
	if !f.To.IsZero() {
		and("c.at < ?", formatTime(f.To))
	}
	if f.Query != "" {
		like := "%" + f.Query + "%"
		and("(d.name LIKE ? OR d.company LIKE ? OR d.host LIKE ?)", like, like, like)
	}
	if f.Open {
		and(isOpen)
	}
	if f.Ended {
		and("NOT (" + isOpen + ")")
	}
	query += " ORDER BY c.at DESC, c.seq DESC"
	if f.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, f.Limit)
	}
	return query, args
}

// A search limited to sites merges one read of the per-site index per site,
// returning what plain returns without sorting or reading other sites, so a
// Host with few visits does not read the record back to its start.
func TestSearchOfSeveralSitesMergesThePerSiteIndex(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	// Check-in times are out of record order, and each time is shared by six
	// visits of two sites, so ties exercise the order by seq.
	busy := []string{"NYC", "LON", "STL", "CHI"}
	kiosks := map[string]Kiosk{"NYC": f.kiosk}
	for _, site := range busy[1:] {
		_, code, err := f.CreateKiosk(ctx, site, "Lobby", t0)
		if err != nil {
			t.Fatal(err)
		}
		token, err := f.Enroll(ctx, code, nil, t0)
		if err != nil {
			t.Fatal(err)
		}
		if kiosks[site], err = f.KioskByToken(ctx, token); err != nil {
			t.Fatal(err)
		}
	}
	const (
		visits = 60
		hour   = time.Hour
	)
	for i := range visits {
		d := visit.Detail{VisitID: storetest.VisitID(i), Name: "Guest", Company: "Acme", Host: "Sam Host", Purpose: "Meeting"}
		switch {
		case i%7 == 0:
			d.Name = "Dana Doe"
		case i%11 == 0:
			d.Company = "Doe and Daughters"
		case i%13 == 0:
			d.Host = "Jo Doe"
		}
		if _, err := f.CheckIn(ctx, kiosks[busy[i%4]], d, f.nda.SHA256, "", true, t0.Add(time.Duration(i*7%10)*hour)); err != nil {
			t.Fatal(err)
		}
	}
	// Visits end every way: auto-closed (all of LON's, part of CHI's), every
	// fifth closed by staff, and the oldest purged.
	for site, before := range map[string]time.Duration{"LON": 5 * hour, "CHI": 24 * hour} {
		if _, err := f.AutoClose(ctx, site, t0.Add(before), t0.Add(24*hour)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < visits; i += 5 {
		if err := f.StaffCheckOut(ctx, storetest.VisitID(i), User{Role: RoleAdministrator}, t0.Add(24*hour)); err != nil && !errors.Is(err, ErrNotOpen) {
			t.Fatal(err)
		}
	}
	if purged, err := f.Purge(ctx, t0.Add(2*hour), t0.Add(25*hour)); err != nil || purged != 12 {
		t.Fatalf("Purge: purged %d, error %v, want 12 and no error", purged, err)
	}

	// Scopes include a site without visits, a Site outside the list, a site
	// named twice (one site) and an empty list (no site).
	six := append([]string{"SFO", "PAR"}, busy...)
	two := []string{"NYC", "LON"}
	scopes := []Filter{{}, {Site: "LON"}, {Sites: []string{"LON"}}, {Sites: two}, {Sites: two, Site: "LON"}, {Sites: two, Site: "STL"},
		{Sites: []string{"STL", "SFO"}}, {Sites: six}, {Sites: six, Site: "CHI"}, {Sites: []string{"LON", "CHI", "LON"}}, {Sites: []string{}}}
	// An export, the newest page, the Dashboard's two lists, by date, by text.
	from, to := t0.Add(3*hour), t0.Add(8*hour)
	asked := []Filter{{}, {Limit: 7}, {Ended: true, Limit: 7}, {From: from, Open: true, Limit: 7},
		{From: from, To: to}, {Query: "doe"}, {From: from, To: to, Query: "doe", Ended: true, Limit: 3}}
	for _, scope := range scopes {
		for _, filter := range asked {
			filter.Sites, filter.Site = scope.Sites, scope.Site
			got, err := f.Visits(ctx, filter)
			if err != nil {
				t.Fatal(err)
			}
			query, args := plain(filter)
			sorted, err := f.read.QueryContext(ctx, query, args...)
			want, err := collect(sorted, err, scanVisit)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("Visits(%+v) returned %d visits, and the one statement that sorts returned %d: the visits or their order differ", filter, len(got), len(want))
			}
		}
	}
	if all, err := f.Visits(ctx, Filter{Sites: six}); err != nil || len(all) != visits {
		t.Fatalf("the visits of all four sites: %d, error %v, want %d", len(all), err, visits)
	}
	// EachVisit stops at its function's first error and returns it, so an
	// export stops reading when it cannot go on.
	enough, calls := errors.New("enough"), 0
	err := f.EachVisit(ctx, Filter{}, func(Visit) error {
		if calls++; calls == 3 {
			return enough
		}
		return nil
	})
	if !errors.Is(err, enough) || calls != 3 {
		t.Errorf("EachVisit with a function that fails on the third visit: called %d times, error %v, want 3 calls and that error", calls, err)
	}

	// Plans are checked with and without statistics: the Database page's
	// Optimize collects them, and SQLite then chooses by them.
	const day = 24 * hour
	plans := func(when string) {
		t.Helper()
		for name, c := range map[string]struct {
			filter Filter
			want   string
		}{
			"the newest visits":            {Filter{Sites: two, Limit: 51}, "(site=?)"},
			"the newest visits that ended": {Filter{Sites: two, Ended: true, Limit: 12}, "(site=?)"},
			"the newest visits, six sites": {Filter{Sites: six, Limit: 501}, "(site=?)"},
			"by date":                      {Filter{Sites: two, From: t0, To: t0.Add(day), Limit: 51}, "(site=? AND at>? AND at<?)"},
			"by text":                      {Filter{Sites: two, Query: "doe", Limit: 501}, "(site=? AND at>?)"},
			"an export":                    {Filter{Sites: two, From: t0, To: t0.Add(day)}, "(site=? AND at>? AND at<?)"},
		} {
			query, args := visitsQuery(c.filter, formatTime(t0))
			got := queryPlan(t, f.read, query, args...)
			if strings.Count(got, "INDEX event_check_in_at "+c.want+"\n") != len(c.filter.Sites) || !strings.Contains(got, "MERGE (UNION ALL)") ||
				strings.Contains(got, "SCAN c") || strings.Contains(got, "TEMP B-TREE") {
				t.Errorf("%s, %s: the query plan does not merge one read of the per-site index for each of the %d sites, or it reads every check-in, or it sorts:\n%s",
					when, name, len(c.filter.Sites), got)
			}
		}
	}
	plans("in a new database")
	if _, err := f.write.ExecContext(ctx, "ANALYZE"); err != nil {
		t.Fatal(err)
	}
	plans("with statistics")
}

// A search that no site can answer runs no statement: a Host without sites,
// and one site that is not among the Host's.
func TestSearchLimitedToNoSiteHasNoStatement(t *testing.T) {
	t.Parallel()
	for name, filter := range map[string]Filter{
		"no sites":             {Sites: []string{}, Limit: 51},
		"a site not in a list": {Site: "STL", Sites: []string{"NYC", "LON"}, Limit: 51},
	} {
		if query, args := visitsQuery(filter, ""); query != "" || args != nil {
			t.Errorf("%s: the statement is %q with %d values, want none", name, query, len(args))
		}
	}
	f := setup(t)
	f.checkIn(t, 1, "Jordan Doe", t0)
	if list, err := f.Visits(t.Context(), Filter{Sites: []string{}}); err != nil || len(list) != 0 {
		t.Errorf("Visits for a Host without sites: %d visits, error %v, want none and no error", len(list), err)
	}
}
