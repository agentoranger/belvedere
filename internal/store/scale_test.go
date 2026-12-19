package store

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// The scaled fixture is the record of an installation with 50 sites after
// 250 days, written through the store's own methods: check-ins, check-outs
// with some undone, staff check-outs, repeated submissions, the midnight
// close, the purge, expected guests and two directories' accounts. NYC has
// most of the visits, STL and LON have none, seven sites have a few, and the
// other 40 share the rest. The times are fixed and derived from t0, so that
// two runs build the same record but for the salts, and every tenth visit
// begins a group of three check-ins with the same time.
//
// It is built once per size in a test process, checked (Verify against its
// head, and the counts against what was written), and kept as the bytes of
// a snapshot made with VACUUM INTO. Each benchmark or test writes those bytes
// to a file of its own and opens it with Open, so that every run starts from
// the same, separate database that holds nothing from an earlier run.

const (
	// scaleDays is the length of the record in days; the last day is today.
	scaleDays = 250
	// scaleRetention is the retention period the fixture was purged with: the
	// visits of the oldest 100 days have no details.
	scaleRetention = 150 * 24 * time.Hour
	// scaleRecent is the number of days before today whose visits were
	// closed at their own site's midnight. Visits that were left open before
	// those days were closed in one sweep at the midnight that begins them:
	// one close per site and day over the whole record would read every
	// event once per site, which takes minutes at the scale size and tests
	// nothing the recent days do not.
	scaleRecent = 14
	// scaleDefault is the size of the fast reference: 5,000 visits.
	scaleDefault = 5000
)

// scaleSize is the number of visits of the scaled fixture for this run:
// BELVEDERE_BENCH_VISITS, or 5,000. The scale run uses 100,000, and a run of
// 1,000,000 is possible but takes long to build.
func scaleSize(tb testing.TB) int {
	text := os.Getenv("BELVEDERE_BENCH_VISITS")
	if text == "" {
		return scaleDefault
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1000 {
		tb.Fatalf("BELVEDERE_BENCH_VISITS=%q: want a number of visits of at least 1000", text)
	}
	return n
}

// dayStart is the site's midnight of a day of the fixture, where day
// scaleDays-1 is today. Every site of the fixture keeps UTC-5 without
// daylight saving time, the zone of midnight.
func dayStart(day int) time.Time {
	return midnight.Add(-time.Duration(scaleDays-1-day) * 24 * time.Hour)
}

// planned is one visit of the scaled fixture as it was written, which is
// what a benchmark checks a result against.
type planned struct {
	n                   int
	id, site            string
	name, company, host string
	at                  time.Time
	state               State
	ended               time.Time
	purged              bool
}

// scaled is a built fixture: the bytes of its snapshot and what it holds.
type scaled struct {
	size     int
	snapshot []byte
	plan     []planned
	kiosks   map[string]Kiosk
	// people is the number of people each of the two directories lists.
	people int
	// tokens are the kiosks' tokens, by site.
	tokens map[string]string
	nda    NDA
	top    Head
	// expectedToday counts the expected guests of today, by site.
	expectedToday map[string]int
	// listed is what each directory's sync gave the fixture.
	listed map[string]map[string]Listed
	// built is how long building and checking the fixture took.
	built time.Duration
}

var (
	scaledMu    sync.Mutex
	scaledBuilt = map[int]*scaled{}
)

// scaledFixture returns the fixture of a size, building it the first time a
// test process asks for that size.
func scaledFixture(tb testing.TB, size int) *scaled {
	tb.Helper()
	scaledMu.Lock()
	defer scaledMu.Unlock()
	if sc, ok := scaledBuilt[size]; ok {
		return sc
	}
	began := time.Now()
	sc, err := buildScaled(context.Background(), size)
	if err != nil {
		tb.Fatalf("build the scaled fixture of %d visits: %v", size, err)
	}
	sc.built = time.Since(began)
	tb.Logf("built the scaled fixture of %d visits in %s: %d events, %d bytes", size, sc.built.Round(time.Millisecond), sc.top.Seq, len(sc.snapshot))
	scaledBuilt[size] = sc
	return sc
}

// scaledStore is an open copy of a scaled fixture.
type scaledStore struct {
	*Store
	*scaled
	file string
}

// openScaled writes the fixture of a size to a new file, opens it with the
// default tuning (synchronous FULL) and closes it when the test ends.
func openScaled(tb testing.TB, size int) scaledStore {
	tb.Helper()
	sc := scaledFixture(tb, size)
	file := filepath.Join(tb.TempDir(), "visitor.db")
	s, err := sc.open(file)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { s.Close() })
	// A run of benchmarks reports its environment once, whichever of them
	// runs first on the fixture of the run's size.
	if b, ok := tb.(*testing.B); ok && size == scaleSize(b) {
		logEnv(b, s)
	}
	return scaledStore{Store: s, scaled: sc, file: file}
}

// open writes the snapshot to a file and opens it.
func (sc *scaled) open(file string) (*Store, error) {
	if err := os.WriteFile(file, sc.snapshot, 0o600); err != nil {
		return nil, err
	}
	return Open(context.Background(), file)
}

// scaledSite is the site of the nth visit: 80% at NYC, one in a thousand at
// one of the seven sites S03 to S09, and the rest spread over S10 to S49.
// The share is taken from n*37 rather than n, so that every day, today's
// last visits included, has visits at NYC.
func scaledSite(n int) string {
	switch r := n * 37 % 100; {
	case r < 80:
		return "NYC"
	case r == 99 && n/100%10 == 0:
		return everySite[3+n/1000%7]
	default:
		return everySite[10+n*31%40]
	}
}

// scaledName is the guest's name of the nth visit. One visit in 997 has a
// name that a search for "zelda" finds, a text that few visits match.
func scaledName(n int) string {
	if n%997 == 0 {
		return fmt.Sprintf("Zelda Rare%d", n)
	}
	return fmt.Sprintf("Guest Number%d", n)
}

// The actions of a day, in the order of their times.
const (
	actCheckIn = iota
	actRepeat
	actCheckOut
	actUndo
	actStaff
)

type action struct {
	at   time.Time
	kind int
	v    int
}

// buildScaled writes the fixture through the store's methods and returns its
// snapshot. The database is built with synchronous NORMAL, which is faster
// and changes nothing in the file; the copies that benchmarks open use the
// default, FULL, because no database.json is written beside them.
func buildScaled(ctx context.Context, size int) (*scaled, error) {
	dir, err := os.MkdirTemp("", "belvedere-scaled")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	tuning := DefaultTuning()
	tuning.Synchronous = "NORMAL"
	text, err := json.Marshal(tuning)
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, tuningFile), text, 0o600)
	}
	if err != nil {
		return nil, err
	}
	s, err := Open(ctx, filepath.Join(dir, "visitor.db"))
	if err != nil {
		return nil, err
	}
	defer s.Close()
	// A fixture smaller than the reference, which the ordinary tests use, has
	// fewer people, so that it builds quickly under the race detector.
	people := 1000
	if size < scaleDefault {
		people = 100
	}
	sc := &scaled{size: size, people: people, kiosks: map[string]Kiosk{}, tokens: map[string]string{}, expectedToday: map[string]int{}, listed: map[string]map[string]Listed{}}
	if err := sc.write(ctx, s); err != nil {
		return nil, err
	}
	if err := sc.check(ctx, s); err != nil {
		return nil, fmt.Errorf("the fixture is not what was written: %w", err)
	}
	file := filepath.Join(dir, "snapshot.db")
	if err := s.Snapshot(ctx, file); err != nil {
		return nil, err
	}
	if sc.snapshot, err = os.ReadFile(file); err != nil {
		return nil, err
	}
	return sc, nil
}

// write writes the whole fixture.
func (sc *scaled) write(ctx context.Context, s *Store) error {
	first := dayStart(0).Add(-24 * time.Hour)
	var err error
	if sc.nda, err = s.PublishNDA(ctx, "Keep it confidential.", "admin@example.com", first); err != nil {
		return err
	}
	for _, site := range everySite {
		if err := s.PutSite(ctx, Site{Code: site, Name: "Site " + site, Zone: "Etc/GMT+5"}); err != nil {
			return err
		}
		_, code, err := s.CreateKiosk(ctx, site, "Lobby "+site, first)
		if err != nil {
			return err
		}
		token, err := s.Enroll(ctx, code, nil, first)
		if err != nil {
			return err
		}
		sc.tokens[site] = token
		if sc.kiosks[site], err = s.KioskByToken(ctx, token); err != nil {
			return err
		}
	}
	if err := sc.writeDirectory(ctx, s); err != nil {
		return err
	}
	if err := sc.writeVisits(ctx, s); err != nil {
		return err
	}
	// The purge takes at most 500 visits a run; the scheduler runs it until
	// nothing is left.
	cutoff := t0.Add(-scaleRetention)
	purged := 0
	for {
		n, err := s.Purge(ctx, cutoff, t0)
		if err != nil {
			return err
		}
		if n == 0 {
			break
		}
		purged += n
	}
	want := 0
	for i := range sc.plan {
		if sc.plan[i].at.Before(cutoff) {
			sc.plan[i].purged = true
			want++
		}
	}
	if purged != want {
		return fmt.Errorf("the purge took %d visits, want %d", purged, want)
	}
	// Today's expected guests, and some for later days.
	today := t0.Format(time.DateOnly)
	for i := range 60 {
		e := Expected{Site: everySite[[]int{0, 0, 0, 0, 10, 11}[i%6]], Day: today, Name: fmt.Sprintf("Expected Guest%d", i), Host: "Host Number1", EnteredBy: "admin"}
		if i%4 == 3 {
			e.Day = t0.AddDate(0, 0, 1+i%9).Format(time.DateOnly)
		} else {
			sc.expectedToday[e.Site]++
		}
		if _, err := s.Expect(ctx, e, t0); err != nil {
			return err
		}
	}
	sc.top, err = s.Head(ctx)
	return err
}

// scaledListed is what a directory's sync lists: a number of Hosts. A
// changed list renames one in ten of them.
func scaledListed(source string, count int, changed bool) map[string]Listed {
	listed := make(map[string]Listed, count)
	for i := range count {
		upn := fmt.Sprintf("host%d@%s.example.com", i, source)
		name := fmt.Sprintf("Host Number%d", i)
		if changed && i%10 == 0 {
			name += " Renamed"
		}
		person := Listed{Name: name, SignIn: upn, Role: RoleHost, UPN: upn, Mail: upn}
		if source == SourceLDAP {
			person.SignIn = fmt.Sprintf("host%d", i)
			person.SID = fmt.Sprintf("S-1-5-21-1000-2000-3000-%d", 5000+i)
		}
		listed[fmt.Sprintf("%s-subject-%d", source, i)] = person
	}
	return listed
}

// writeDirectory adds the accounts of two directories, each assigned to one
// site, and the people of two sites' groups.
func (sc *scaled) writeDirectory(ctx context.Context, s *Store) error {
	for _, source := range []string{SourceOIDC, SourceLDAP} {
		sc.listed[source] = scaledListed(source, sc.people, false)
		if _, _, err := s.KnowSourceUsers(ctx, source, sc.listed[source], t0); err != nil {
			return err
		}
	}
	users, err := s.Users(ctx, "", 0)
	if err != nil {
		return err
	}
	for i, u := range users {
		if err := s.SetUserSites(ctx, u.ID, []string{everySite[i%len(everySite)]}); err != nil {
			return err
		}
	}
	for site, count := range map[string]int{"NYC": MaxSuggested, "S10": 200} {
		people := make([]Person, count)
		for i := range people {
			people[i] = Person{Key: fmt.Sprintf("person%d@example.com", i), Name: fmt.Sprintf("Person Number%d", i)}
		}
		if err := s.SetSitePeople(ctx, site, people); err != nil {
			return err
		}
	}
	return nil
}

// writeVisits writes the visits day by day, each day's actions in the order
// of their times, and closes what is left open at the next midnight.
func (sc *scaled) writeVisits(ctx context.Context, s *Store) error {
	size := sc.size
	firstOf := func(day int) int { return (day*size + scaleDays - 1) / scaleDays }
	staff := User{Role: RoleAdministrator}
	sc.plan = make([]planned, size)
	for day := range scaleDays {
		begin, end := firstOf(day), firstOf(day+1)
		count := max(end-begin, 1)
		var acts []action
		for n := begin; n < end; n++ {
			// A day's visits arrive from 3 AM to 3 PM, today's from 1 AM
			// until t0.
			start, span := dayStart(day).Add(3*time.Hour), 12*time.Hour
			if day == scaleDays-1 {
				start, span = dayStart(day).Add(time.Hour), 9*time.Hour
			}
			at := start.Add(time.Duration(n-begin) * span / time.Duration(count)).Truncate(time.Second)
			if r := n % 10; (r == 1 || r == 2) && n-r >= begin {
				at = sc.plan[n-r].at
			}
			sc.plan[n] = planned{n: n, id: storetest.VisitID(n), site: scaledSite(n), name: scaledName(n),
				company: "Acme Corp", host: fmt.Sprintf("Host Number%d", n%2000), at: at, state: StateOpen}
			acts = append(acts, action{at, actCheckIn, n})
			switch o := n * 7 % 20; {
			case o < 14:
				acts = append(acts, action{at.Add(time.Duration(20+n%9*20) * time.Minute), actCheckOut, n})
				if o == 13 {
					acts = append(acts, action{at.Add(time.Second), actRepeat, n})
				}
			case o == 14:
				out := at.Add(30 * time.Minute)
				acts = append(acts, action{out, actCheckOut, n}, action{out.Add(5 * time.Second), actUndo, n})
				if n%2 == 0 {
					acts = append(acts, action{out.Add(time.Hour), actCheckOut, n})
				}
			case o < 17:
				acts = append(acts, action{at.Add(2 * time.Hour), actStaff, n})
			}
		}
		slices.SortStableFunc(acts, func(a, b action) int { return a.at.Compare(b.at) })
		for _, a := range acts {
			if a.at.After(t0) {
				continue
			}
			if err := sc.act(ctx, s, a, dayStart(day), staff); err != nil {
				return fmt.Errorf("day %d, visit %d: %w", day, a.v, err)
			}
		}
		if day >= scaleDays-2-scaleRecent && day < scaleDays-1 {
			if err := sc.closeBefore(ctx, s, dayStart(day+1)); err != nil {
				return err
			}
		}
	}
	return nil
}

// act writes one action and records its result in the plan.
func (sc *scaled) act(ctx context.Context, s *Store, a action, since time.Time, staff User) error {
	v := &sc.plan[a.v]
	k := sc.kiosks[v.site]
	switch a.kind {
	case actCheckIn, actRepeat:
		d := visit.Detail{VisitID: v.id, Name: v.name, Company: v.company, Host: v.host, Purpose: "Meeting", USPerson: v.n%3 == 0}
		repeat, err := s.CheckIn(ctx, k, d, sc.nda.ID, "", true, a.at)
		if err == nil && repeat != (a.kind == actRepeat) {
			err = fmt.Errorf("check-in: repeat %v", repeat)
		}
		return err
	case actCheckOut:
		v.state, v.ended = StateCheckedOut, a.at
		return s.CheckOut(ctx, k, v.id, since, a.at)
	case actUndo:
		v.state, v.ended = StateOpen, time.Time{}
		return s.UndoCheckOut(ctx, k, v.id, a.at)
	default:
		v.state, v.ended = StateClosedByStaff, a.at
		return s.StaffCheckOut(ctx, v.id, staff, a.at)
	}
}

// closeBefore runs the midnight close for every site that has an open visit
// from before the midnight, and checks the number it closed.
func (sc *scaled) closeBefore(ctx context.Context, s *Store, before time.Time) error {
	open := map[string][]int{}
	for i := range sc.plan {
		if v := sc.plan[i]; v.id != "" && v.state == StateOpen && v.at.Before(before) {
			open[v.site] = append(open[v.site], i)
		}
	}
	for _, site := range sortedSites(open) {
		closed, err := s.AutoClose(ctx, site, before, before)
		if err != nil {
			return err
		}
		if closed != len(open[site]) {
			return fmt.Errorf("the close at %s closed %d visits of %s, want %d", before, closed, site, len(open[site]))
		}
		for _, i := range open[site] {
			sc.plan[i].state, sc.plan[i].ended = StateClosedBySystem, before
		}
	}
	return nil
}

// check verifies the chain against its head and compares the stored record
// with the plan.
func (sc *scaled) check(ctx context.Context, s *Store) error {
	report, err := s.Verify(ctx, &sc.top)
	if err != nil {
		return err
	}
	if !report.OK() || report.Recorded == nil || !*report.Recorded || report.Head != sc.top {
		return fmt.Errorf("Verify: %+v", report)
	}
	var checkIns, details int
	if err := s.read.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM event WHERE type = 'check_in'), (SELECT COUNT(*) FROM visitor_detail)").Scan(&checkIns, &details); err != nil {
		return err
	}
	kept := 0
	for _, v := range sc.plan {
		if !v.purged {
			kept++
		}
	}
	if checkIns != sc.size || details != kept {
		return fmt.Errorf("%d check-ins and %d detail rows, want %d and %d", checkIns, details, sc.size, kept)
	}
	all, err := s.Visits(ctx, Filter{})
	if err != nil {
		return err
	}
	if got, want := visitIDs(all), sc.want(Filter{}); !slices.Equal(got, want) {
		return fmt.Errorf("the visits differ from the plan: %d visits, want %d", len(got), len(want))
	}
	for _, v := range all {
		p := sc.plan[scaledIndex(v.ID)]
		if v.State != p.state || !v.Ended.Equal(p.ended) || v.Purged != p.purged || v.Site != p.site || !v.CheckedIn.Equal(p.at) {
			return fmt.Errorf("visit %s is %+v, want %+v", v.ID, v, p)
		}
	}
	return nil
}

// scaledIndex is the number of a visit of the plan from its id.
func scaledIndex(id string) int {
	n, _ := strconv.Atoi(id[len(id)-12:])
	return n
}

// visitIDs lists the ids of visits in their order.
func visitIDs(list []Visit) []string {
	ids := make([]string, len(list))
	for i, v := range list {
		ids[i] = v.ID
	}
	return ids
}

// records lists visits in the order of their check-ins in the record: the
// plan of a fixture, or what a test read from a database's tables. Its
// methods are the references that results are compared with.
type records []planned

// want is the reference for a search of the fixture.
func (sc *scaled) want(f Filter) []string {
	return records(sc.plan).search(f)
}

// search is the reference for a search: the ids of the visits the filter
// selects, the newest check-in first and, of check-ins at the same time, the
// later in the record first.
func (list records) search(f Filter) []string {
	text := strings.ToLower(strings.TrimSpace(f.Query))
	at := map[string]time.Time{}
	var ids []string
	for i := len(list) - 1; i >= 0; i-- {
		v := list[i]
		switch {
		case f.Sites != nil && !slices.Contains(f.Sites, v.site),
			f.Site != "" && v.site != f.Site,
			!f.From.IsZero() && v.at.Before(f.From.Truncate(time.Second)),
			!f.To.IsZero() && !v.at.Before(f.To.Truncate(time.Second)),
			f.Open && v.state != StateOpen,
			f.Ended && v.state == StateOpen,
			text != "" && (v.purged || !strings.Contains(strings.ToLower(v.name+"\x00"+v.company+"\x00"+v.host), text)):
			continue
		}
		ids, at[v.id] = append(ids, v.id), v.at
	}
	slices.SortStableFunc(ids, func(a, b string) int { return at[b].Compare(at[a]) })
	if f.Limit > 0 && len(ids) > f.Limit {
		ids = ids[:f.Limit]
	}
	return ids
}

// today is the reference for Today of every site of the fixture.
func (sc *scaled) today() []Day {
	return records(sc.plan).today(sc.expectedToday)
}

// today is the reference for Today of every site, given the number of
// guests expected today at each.
func (list records) today(expected map[string]int) []Day {
	days := make([]Day, len(everySite))
	for i, site := range everySite {
		for _, v := range list {
			if v.site == site && !v.at.Before(midnight) {
				days[i].Visits++
				if v.state == StateOpen {
					days[i].Open++
				}
			}
		}
		days[i].Expected = expected[site]
	}
	return days
}

// siteDays is the argument of Today for every site.
func siteDays() []SiteDay {
	days := make([]SiteDay, len(everySite))
	for i, site := range everySite {
		days[i] = SiteDay{Site: site, Since: midnight, Day: t0.Format(time.DateOnly)}
	}
	return days
}

// openToday is the reference for OpenVisits at a site of the fixture.
func (sc *scaled) openToday(site string) []string {
	return records(sc.plan).openToday(site)
}

// openToday is the reference for OpenVisits at a site: today's open
// visits, the latest check-in first.
func (list records) openToday(site string) []string {
	var ids []string
	for i := len(list) - 1; i >= 0; i-- {
		if v := list[i]; v.site == site && v.state == StateOpen && !v.at.Before(midnight) {
			ids = append(ids, v.id)
		}
	}
	return ids
}

// countWhere counts the visits of the plan that a condition selects.
func (sc *scaled) countWhere(keep func(planned) bool) int {
	n := 0
	for _, v := range sc.plan {
		if keep(v) {
			n++
		}
	}
	return n
}

// newVisitID returns a visit id that no visit of a fixture has: the fixture
// numbers its visits from zero, and these start at 900,000,000,000.
func newVisitID(n int) string {
	return storetest.VisitID(900_000_000_000 + n)
}

// sortedSites lists the sites with a value in a map, in order.
func sortedSites[V any](m map[string]V) []string {
	sites := make([]string, 0, len(m))
	for site := range m {
		sites = append(sites, site)
	}
	slices.SortFunc(sites, cmp.Compare)
	return sites
}
