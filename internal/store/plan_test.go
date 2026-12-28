package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// The plan checks capture the statements the hot paths run, through a driver
// that wraps SQLite's, and read each one's query plan with its arguments: in
// a new database without statistics (how the service plans until an
// Administrator runs Optimize) and in a populated copy after ANALYZE. They
// check properties: no unneeded full scan, no automatic index, and no sort
// of a result not bounded by a site's day or a small table.

// planSize is the number of visits of the record the plans are read in.
const planSize = 1000

// capture records the statements that reach the driver while it is on.
type capture struct {
	mu   sync.Mutex
	on   bool
	seen []captured
}

type captured struct {
	query string
	args  []any
}

func (c *capture) add(query string, args []driver.NamedValue) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.on {
		return
	}
	values := make([]any, len(args))
	for i, arg := range args {
		values[i] = arg.Value
	}
	c.seen = append(c.seen, captured{query, values})
}

// record runs a function with the capture on and returns the statements it
// ran, each text once.
func (c *capture) record(run func() error) ([]captured, error) {
	c.mu.Lock()
	c.on, c.seen = true, nil
	c.mu.Unlock()
	err := run()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.on = false
	var once []captured
	for _, s := range c.seen {
		if !slices.ContainsFunc(once, func(o captured) bool { return o.query == s.query }) {
			once = append(once, s)
		}
	}
	return once, err
}

// openCaptured opens a database file through the test driver, which shows
// the capture every statement, and closes it when the test ends.
func openCaptured(t *testing.T, file string) (*Store, *capture) {
	t.Helper()
	open, statements := storetest.Faulty(t, OpenWith)
	c := &capture{}
	statements.Watch(c.add)
	s, err := open(t.Context(), file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, c
}

// hotPath is one request or job of the service and what its plans may do.
type hotPath struct {
	name string
	run  func(ctx context.Context, f scaledStore) error
	// before, when set, prepares the path outside the capture.
	before func(ctx context.Context, f scaledStore) error
	// scans are the tables the path reads whole by design. An allowance that
	// no plan uses is an error, so that the list stays as short as it can.
	scans []string
	// sorts is true where the path sorts a result that something other than
	// the record's length bounds.
	sorts bool
}

// hotPaths are the requests and jobs whose plans are checked, with the
// reason for every scan and sort they are allowed.
func hotPaths() []hotPath {
	day := t0.Format(time.DateOnly)
	staff := User{Role: RoleAdministrator}
	// staffUser is the account of the session's path, found by its before.
	var staffUser User
	count := 0
	newDetail := func() visit.Detail {
		count++
		return visit.Detail{VisitID: newVisitID(count), Name: "Plan Guest", Company: "Acme Corp", Host: "Host Number1", Purpose: "Meeting"}
	}
	// checkIn checks a visit in at S10 now and returns its id.
	checkIn := func(ctx context.Context, f scaledStore) (string, error) {
		d := newDetail()
		_, err := f.CheckIn(ctx, f.kiosks["S10"], d, f.nda.SHA256, "", true, t0)
		return d.VisitID, err
	}
	visits := func(filter Filter) func(context.Context, scaledStore) error {
		return func(ctx context.Context, f scaledStore) error {
			_, err := f.Visits(ctx, filter)
			return err
		}
	}
	return []hotPath{
		// The check-out list sorts the open visits of one site's day.
		{name: "the check-out list", sorts: true, run: func(ctx context.Context, f scaledStore) error {
			_, err := f.OpenVisits(ctx, "NYC", midnight)
			return err
		}},
		{name: "a request's tablet", run: func(ctx context.Context, f scaledStore) error {
			_, err := f.KioskByToken(ctx, f.tokens["NYC"])
			return err
		}},
		{name: "a health check", run: func(ctx context.Context, f scaledStore) error {
			_, err := f.CurrentNDADigest(ctx)
			return errors.Join(err, f.Writable(ctx))
		}},
		{name: "a check-in", run: func(ctx context.Context, f scaledStore) error {
			_, err := checkIn(ctx, f)
			return err
		}},
		{name: "a check-out and its undo", run: func(ctx context.Context, f scaledStore) error {
			id, err := checkIn(ctx, f)
			if err == nil {
				err = f.CheckOut(ctx, f.kiosks["S10"], id, midnight, t0)
			}
			if err == nil {
				err = f.UndoCheckOut(ctx, f.kiosks["S10"], id, t0)
			}
			return err
		}},
		{name: "a staff check-out", run: func(ctx context.Context, f scaledStore) error {
			id, err := checkIn(ctx, f)
			if err == nil {
				err = f.StaffCheckOut(ctx, id, staff, t0)
			}
			return err
		}},
		// The expected list sorts one site's guests of one day.
		{name: "the expected list", sorts: true, run: func(ctx context.Context, f scaledStore) error {
			_, err := f.ExpectedOn(ctx, "NYC", day)
			return err
		}},
		// The suggestions sort one site's people and Hosts, at most 1,000
		// of each.
		{name: "the suggestions", sorts: true, run: func(ctx context.Context, f scaledStore) error {
			_, err := f.Suggestions(ctx, "NYC")
			return err
		}},
		// Today sorts the list of sites it was given.
		{name: "the Dashboard's counts", sorts: true, run: func(ctx context.Context, f scaledStore) error {
			_, err := f.Today(ctx, siteDays())
			return err
		}},
		{name: "the Dashboard's open visits", run: visits(Filter{From: midnight, Open: true, Limit: 50})},
		{name: "the Dashboard's open visits of a Host of 50 sites", run: visits(Filter{Sites: everySite, From: midnight, Open: true, Limit: 50})},
		{name: "the Dashboard's fill", run: visits(Filter{Ended: true, Limit: 12})},
		{name: "the Dashboard's fill of a Host of 50 sites", run: visits(Filter{Sites: everySite, Ended: true, Limit: 12})},
		{name: "the Visits page", run: visits(Filter{Limit: 501})},
		{name: "the Visits page of one site", run: visits(Filter{Site: "NYC", Limit: 501})},
		{name: "the Visits page of a Host of two quiet sites", run: visits(Filter{Sites: quietSites, Limit: 501})},
		{name: "a search by date", run: visits(Filter{From: dayStart(200), To: dayStart(201), Limit: 501})},
		{name: "a search by text", run: visits(Filter{Query: "zelda", Limit: 501})},
		{name: "a search by text of a Host of 50 sites", run: visits(Filter{Sites: everySite, Query: "zelda", Limit: 501})},
		{name: "the export of a month", run: visits(Filter{From: dayStart(scaleDays - 30), To: dayStart(scaleDays)})},
		// The expected guests of every site are the whole table, which
		// holds today's and later days' guests only; the page sorts them.
		{name: "the expected guests", scans: []string{"expected_guest"}, sorts: true, run: func(ctx context.Context, f scaledStore) error {
			_, err := f.ExpectedGuests(ctx, nil)
			if err == nil {
				_, err = f.ExpectedGuests(ctx, everySite)
			}
			return err
		}},
		// A search sorts what it finds of one site's people and Hosts.
		{name: "a search of a site's people", sorts: true, run: func(ctx context.Context, f scaledStore) error {
			_, err := f.FindPeople(ctx, "NYC", "number1", 21)
			return err
		}},
		// The account is found before the capture starts: the search is the
		// Users page's, not the request's.
		{name: "a staff request's session", before: func(ctx context.Context, f scaledStore) error {
			users, err := f.Users(ctx, "host1", 1)
			if err == nil && len(users) == 0 {
				err = errors.New("no account")
			}
			if err == nil {
				staffUser = users[0]
			}
			return err
		}, run: func(ctx context.Context, f scaledStore) error {
			id, err := f.CreateSession(ctx, through(staffUser), t0)
			if err == nil {
				_, err = f.Session(ctx, id, t0.Add(2*time.Minute))
			}
			return err
		}},
		// The Users page reads every account and sorts them (a decision:
		// at most a few thousand accounts, searched in the database).
		{name: "the Users page", scans: []string{"user"}, sorts: true, run: func(ctx context.Context, f scaledStore) error {
			_, err := f.Users(ctx, "host1", 101)
			return err
		}},
		// The midnight close sorts the visits of one site that are still
		// open, which every earlier midnight's close bounds to a day's.
		{name: "the midnight close", sorts: true, run: func(ctx context.Context, f scaledStore) error {
			// The first scan after a start, the idle run, a run after a
			// check-in, and a run for the next midnight.
			if _, err := f.AutoClose(ctx, "NYC", midnight, t0); err != nil {
				return err
			}
			if _, err := f.AutoClose(ctx, "NYC", midnight, t0); err != nil {
				return err
			}
			if _, err := checkIn(ctx, f); err != nil {
				return err
			}
			if _, err := f.AutoClose(ctx, "NYC", midnight, t0); err != nil {
				return err
			}
			_, err := f.AutoClose(ctx, "NYC", midnight.Add(24*time.Hour), t0.Add(24*time.Hour))
			return err
		}},
		// The purge reads the check-ins through the check-in index from the
		// oldest one that still has its details, and scans no table.
		{name: "the purge", run: func(ctx context.Context, f scaledStore) error {
			_, err := f.Purge(ctx, t0.Add(-100*24*time.Hour), t0)
			return err
		}},
		// Three per-minute deletes read their small tables whole: sessions
		// expire within hours and the stored recipients within a day.
		{name: "the other per-minute statements", scans: []string{"admin_session", "visit_person"}, run: func(ctx context.Context, f scaledStore) error {
			_, err := f.ExpireExpected(ctx, "NYC", day)
			_, given := f.GivenPasswords(ctx)
			return errors.Join(err, given, f.ExpireSessions(ctx, t0), f.ForgetArrivals(ctx, t0))
		}},
		{name: "the followers", run: func(ctx context.Context, f scaledStore) error {
			_, err := f.Changes(ctx, f.top.Seq-200, 50)
			if err == nil {
				_, err = f.Arrivals(ctx, f.top.Seq-200, 50)
			}
			if err == nil {
				_, err = f.Head(ctx)
			}
			return err
		}},
		{name: "a directory sync", run: func(ctx context.Context, f scaledStore) error {
			_, _, err := f.KnowSourceUsers(ctx, SourceOIDC, scaledListed(SourceOIDC, f.people, true), t0)
			return err
		}},
		// Removing a site reads its whole history once, through its index,
		// and closes and sorts its open visits as the midnight close does.
		// It counts the site's tablets in the kiosk table, which holds one
		// row per tablet ever enrolled.
		{name: "the removal of a site", scans: []string{"kiosk"}, sorts: true, run: func(ctx context.Context, f scaledStore) error {
			if err := f.RevokeKiosk(ctx, f.kiosks["S11"].ID, t0); err != nil {
				return err
			}
			return f.RemoveSite(ctx, "S11", t0)
		}},
	}
}

func tableNames(t *testing.T, s *Store) []string {
	t.Helper()
	rows, err := s.read.QueryContext(t.Context(), "SELECT name FROM sqlite_master WHERE type = 'table'")
	names, err := collect(rows, err, scanText)
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// named finds each table a statement names after FROM, JOIN, UPDATE or
// INTO, with the alias it gives it.
var named = regexp.MustCompile(`(?i)\b(?:FROM|JOIN|UPDATE|INTO)\s+(\w+)(?:\s+(?:AS\s+)?(\w+))?`)

// sqlWords are words that can follow a table's name and are not an alias.
var sqlWords = []string{"WHERE", "JOIN", "LEFT", "CROSS", "INNER", "ON", "ORDER", "GROUP", "LIMIT", "UNION", "SET",
	"VALUES", "USING", "AS", "DEFAULT", "SELECT", "OR", "AND", "NOT", "INDEXED", "WITH"}

// planProblems returns what is wrong with a statement's plan for a path, and
// the allowances of the path that the plan used: the tables it scanned and
// "a sort".
func planProblems(query, plan string, path hotPath, tables []string) (problems, used []string) {
	// aliases maps every name the plan may use for a table to the table.
	aliases := map[string]string{}
	for _, m := range named.FindAllStringSubmatch(query, -1) {
		if !slices.Contains(tables, m[1]) {
			continue
		}
		aliases[m[1]] = m[1]
		if m[2] != "" && !slices.Contains(sqlWords, strings.ToUpper(m[2])) {
			aliases[m[2]] = m[1]
		}
	}
	// A plain scan of one of these tables in the order of its key, for the one
	// newest row, reads one row.
	newest := map[string]string{"event": "ORDER BY seq DESC LIMIT 1", "nda_version": "ORDER BY id DESC LIMIT 1"}
	for line := range strings.Lines(plan) {
		line = strings.TrimSpace(line)
		switch {
		case strings.Contains(line, "AUTOMATIC"):
			problems = append(problems, "an automatic index: "+line)
		case strings.Contains(line, "TEMP B-TREE FOR") && strings.Contains(line, "ORDER BY"):
			if !path.sorts {
				problems = append(problems, "a sort of the result: "+line)
			} else {
				used = append(used, "a sort")
			}
		case strings.HasPrefix(line, "SCAN ") && !strings.Contains(line, " USING "):
			table := aliases[strings.Fields(line)[1]]
			switch {
			case table == "" || newest[table] != "" && strings.Contains(query, newest[table]):
			case slices.Contains(path.scans, table):
				used = append(used, table)
			default:
				problems = append(problems, "a full scan of "+table+": "+line)
			}
		}
	}
	return problems, used
}

// explainable reports whether a statement has a query plan to check.
func explainable(query string) bool {
	word, _, _ := strings.Cut(strings.TrimSpace(query), " ")
	return slices.Contains([]string{"SELECT", "WITH", "INSERT", "UPDATE", "DELETE"}, strings.ToUpper(word))
}

// The plans of every hot path, in a new database and in a populated one
// after ANALYZE. Each path must run at least one statement, so that a path
// that silently stops reaching the database is noticed too.
func TestHotPathPlans(t *testing.T) {
	t.Parallel()
	sc := scaledFixture(t, planSize)
	file := filepath.Join(t.TempDir(), "visitor.db")
	if s, err := sc.open(file); err != nil {
		t.Fatal(err)
	} else if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, c := openCaptured(t, file)
	f := scaledStore{Store: s, scaled: sc, file: file}
	fresh := setup(t)
	tables := tableNames(t, s)
	type statement struct {
		path hotPath
		captured
	}
	var all []statement
	paths := hotPaths()
	for _, path := range paths {
		if path.before != nil {
			if err := path.before(t.Context(), f); err != nil {
				t.Fatalf("%s: %v", path.name, err)
			}
		}
		list, err := c.record(func() error { return path.run(t.Context(), f) })
		if err != nil {
			t.Fatalf("%s: %v", path.name, err)
		}
		n := 0
		for _, s := range list {
			if explainable(s.query) {
				all, n = append(all, statement{path, s}), n+1
			}
		}
		if n == 0 {
			t.Errorf("%s ran no statement that has a query plan", path.name)
		}
	}
	// ANALYZE runs on the writer of this copy only; the copy is removed with
	// the test's folder.
	if _, err := s.write.ExecContext(t.Context(), "ANALYZE"); err != nil {
		t.Fatal(err)
	}
	var usedFresh map[string][]string
	for _, db := range []struct {
		name string
		read *sql.DB
	}{{"a new database", fresh.read}, {"a populated database after ANALYZE", s.read}} {
		used := map[string][]string{}
		for _, st := range all {
			plan := queryPlan(t, db.read, st.query, st.args...)
			problems, allowed := planProblems(st.query, plan, st.path, tables)
			if len(problems) > 0 {
				t.Errorf("%s, in %s: %s\nstatement: %s\nplan:\n%s", st.path.name, db.name, strings.Join(problems, "; "), st.query, plan)
			}
			used[st.path.name] = append(used[st.path.name], allowed...)
		}
		// Statistics may turn a scan into a search, so an allowance need be
		// used in only one of the two databases.
		if db.read != s.read {
			usedFresh = used
			continue
		}
		for _, path := range paths {
			for _, table := range path.scans {
				if !slices.Contains(used[path.name], table) && !slices.Contains(usedFresh[path.name], table) {
					t.Errorf("%s: allowed to scan %s, which no plan does", path.name, table)
				}
			}
			if path.sorts && !slices.Contains(used[path.name], "a sort") && !slices.Contains(usedFresh[path.name], "a sort") {
				t.Errorf("%s: allowed to sort its result, which no plan does", path.name)
			}
		}
	}
}

// The plan check itself: each kind of problem is found, and an allowed scan
// or sort is not reported.
func TestPlanProblems(t *testing.T) {
	t.Parallel()
	tables := []string{"event", "nda_version", "visitor_detail", "user"}
	for _, c := range []struct {
		query, plan string
		path        hotPath
		want        string
	}{
		{"SELECT 1 FROM event c WHERE c.site = ?", "SCAN c\n", hotPath{}, "a full scan of event: SCAN c"},
		{"SELECT 1 FROM event WHERE site = ?", "SCAN event\n", hotPath{}, "a full scan of event: SCAN event"},
		{"SELECT 1 FROM event c", "SCAN c USING INDEX event_check_in_every_site\n", hotPath{}, ""},
		{"SELECT seq, row_hash FROM event ORDER BY seq DESC LIMIT 1", "SCAN event\n", hotPath{}, ""},
		{"SELECT id FROM nda_version ORDER BY id DESC LIMIT 1", "SCAN nda_version\n", hotPath{}, ""},
		{"SELECT id FROM nda_version ORDER BY id DESC", "SCAN nda_version\n", hotPath{}, "a full scan of nda_version: SCAN nda_version"},
		{"SELECT 1 FROM visitor_detail d", "SCAN d\n", hotPath{scans: []string{"visitor_detail"}}, ""},
		{"SELECT 1 FROM user u ORDER BY name", "SCAN u\nUSE TEMP B-TREE FOR ORDER BY\n", hotPath{scans: []string{"user"}}, "a sort of the result: USE TEMP B-TREE FOR ORDER BY"},
		{"SELECT 1 FROM user u ORDER BY name", "SCAN u\nUSE TEMP B-TREE FOR ORDER BY\n", hotPath{scans: []string{"user"}, sorts: true}, ""},
		{"SELECT 1 FROM event c JOIN x ON x.a = c.a", "SCAN c USING INDEX i\nSEARCH x USING AUTOMATIC COVERING INDEX (a=?)\n", hotPath{}, "an automatic index: SEARCH x USING AUTOMATIC COVERING INDEX (a=?)"},
		{"WITH s(n) AS (VALUES (1)) SELECT n FROM s", "SCAN s\n", hotPath{}, ""},
	} {
		problems, _ := planProblems(c.query, c.plan, c.path, tables)
		if got := strings.Join(problems, "; "); got != c.want {
			t.Errorf("planProblems(%q, %q): %q, want %q", c.query, c.plan, got, c.want)
		}
	}
	// An allowed scan and an allowed sort are reported as used.
	_, used := planProblems("SELECT 1 FROM user u ORDER BY name", "SCAN u\nUSE TEMP B-TREE FOR ORDER BY\n", hotPath{scans: []string{"user"}, sorts: true}, tables)
	if got := strings.Join(used, ", "); got != "user, a sort" {
		t.Errorf("the allowances used: %q, want %q", got, "user, a sort")
	}
}

// pinned is one statement whose plan must name the index it reads by: a
// property alone would accept a plan that reads the whole of an index.
type pinned struct {
	name, query string
	args        []any
	// stats is true where the plan must hold with statistics too.
	stats bool
	// The plan begins with starts, contains each of has and none of lacks.
	starts     string
	has, lacks []string
}

// The statements that must stay cheap as the record grows, each read through
// the index named here: in a new database, and where stats is set also after
// ANALYZE, which the Database page's Optimize runs.
func TestPlansReadThroughTheirIndexes(t *testing.T) {
	t.Parallel()
	f := setup(t)
	const day = 24 * time.Hour
	now, sorts := formatTime(t0), []string{"TEMP B-TREE"}
	search := func(name string, filter Filter, oldest, index string, lacks []string) pinned {
		query, args := visitsQuery(filter, oldest)
		return pinned{name: name, query: query, args: args, has: []string{index}, lacks: lacks}
	}
	plans := []pinned{
		// The purge walks the check-ins by time from its cached oldest one.
		{name: "purgeFrom", query: purgeFrom, args: []any{formatTime(t0.Add(-time.Hour)), now, purgeAtOnce}, stats: true,
			has:   []string{"SEARCH c USING INDEX event_check_in_every_site (at>? AND at<?)", "SEARCH d USING PRIMARY KEY (visit_id=?)"},
			lacks: []string{"SCAN", "TEMP B-TREE"}},
		{name: "oldestFrom", query: oldestFrom, args: []any{now}, stats: true,
			has:   []string{"SEARCH c USING INDEX event_check_in_every_site (at>?)", "SEARCH d USING PRIMARY KEY (visit_id=?)"},
			lacks: []string{"SCAN", "TEMP B-TREE"}},
		// The scheduler's per-minute queries must not grow with the record.
		// For a single MIN, SQLite reports the table walk as a SEARCH.
		{name: "oldestKept", query: oldestKept, starts: "SEARCH d USING PRIMARY KEY\n"},
		{name: "openSince", query: openSince, args: []any{"NYC", now, 0},
			has: []string{"SEARCH n USING INTEGER PRIMARY KEY (rowid>?)", "SEARCH c USING INDEX event_check_in (visit_id=?)"}},
		{name: "openNext", query: openNext, args: []any{"NYC", now, formatTime(t0.Add(-day)), "NYC", now, 0},
			has:   []string{"SEARCH c USING INDEX event_check_in_at (site=? AND at>? AND at<?)", "SEARCH n USING INTEGER PRIMARY KEY (rowid>?)"},
			lacks: []string{"SCAN c", "SCAN n"}},
		// A site's Hosts are read through the index of each site's users and
		// matched to its people through their accounts' index: read by user,
		// every user would be looked at for each site.
		{name: "sitePeople", query: sitePeople, args: []any{"NYC", RoleHost},
			has: []string{"USING COVERING INDEX user_site_site (site=?)", "site_person_user (user_id=? AND site=?)"}, lacks: []string{"SCAN"}},
		// A sync finds the accounts of a site's people through the indexes of
		// the identities, and reads no identity it does not ask for.
		{name: "accountsOf", query: accountsOf, args: []any{`[["entra","upn","ldap"]]`},
			has: []string{"user_identity USING PRIMARY KEY (source=? AND subject=?)", "user_identity_upn (upn=?)"}, lacks: []string{"SCAN user_identity"}},
		// A search by date reads only the check-ins in its date range.
		search("by date, one site", Filter{Site: "NYC", From: t0, To: t0.Add(day), Limit: 51}, "",
			"SEARCH c USING COVERING INDEX event_check_in_at (site=? AND at>? AND at<?)", nil),
		search("by date, every site", Filter{From: t0, To: t0.Add(day), Limit: 51}, "",
			"SEARCH c USING INDEX event_check_in_every_site (at>? AND at<?)", nil),
		search("by date, an export", Filter{From: t0, To: t0.Add(day)}, "",
			"SEARCH c USING INDEX event_check_in_every_site (at>? AND at<?)", nil),
		// A search by text reads back only to the oldest visit with details.
		search("by text, every site", Filter{Query: "doe", Limit: 501}, now,
			"SEARCH c USING INDEX event_check_in_every_site (at>?)", sorts),
		search("by text, one site", Filter{Query: "doe", Site: "NYC", Limit: 501}, now,
			"SEARCH c USING INDEX event_check_in_at (site=? AND at>?)", sorts),
		// The newest page is read backward by index with no sort, so a site
		// with few visits need not read the record back to its start.
		search("the newest visits, every site", Filter{Limit: 51}, "",
			"SCAN c USING INDEX event_check_in_every_site", sorts),
		search("the newest visits, one site", Filter{Site: "NYC", Limit: 51}, "",
			"SEARCH c USING COVERING INDEX event_check_in_at (site=?)", sorts),
		search("the newest visits, a Host with one site", Filter{Sites: []string{"NYC"}, Limit: 51}, "",
			"SEARCH c USING COVERING INDEX event_check_in_at (site=?)", sorts),
		search("the newest visits, one site of a Host with two", Filter{Site: "NYC", Sites: []string{"NYC", "LON"}, Limit: 51}, "",
			"SEARCH c USING COVERING INDEX event_check_in_at (site=?)", sorts),
	}
	check := func(when string, all bool) {
		t.Helper()
		for _, c := range plans {
			if !all && !c.stats {
				continue
			}
			got := queryPlan(t, f.read, c.query, c.args...)
			missing := func(part string) bool { return !strings.Contains(got, part) }
			found := func(part string) bool { return strings.Contains(got, part) }
			if !strings.HasPrefix(got, c.starts) || slices.ContainsFunc(c.has, missing) || slices.ContainsFunc(c.lacks, found) {
				t.Errorf("%s, %s: the query plan must begin with %q, contain each of %q and none of %q:\n%s", c.name, when, c.starts, c.has, c.lacks, got)
			}
		}
	}
	check("in a new database", true)
	for n := range 50 {
		f.checkIn(t, n+1, "Guest", t0.Add(-time.Duration(n)*time.Hour))
	}
	if _, err := f.write.ExecContext(t.Context(), "ANALYZE"); err != nil {
		t.Fatal(err)
	}
	check("after ANALYZE", false)
}
