package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// The benchmarks below cover the store's part of every request and job, on
// the scaled fixture (scale_test.go) at the size BELVEDERE_BENCH_VISITS
// gives. Each benchmark checks every result against what the fixture holds,
// so that a workload that fails or returns nothing cannot pass for a fast
// one. A benchmark that writes starts from its own copy of the fixture, and
// one that writes a visit per iteration fails if it wrote more than
// maxWrites, so that the record stays near the size it measures.
//
//	BELVEDERE_BENCH_VISITS=100000 go test -run '^$' -bench . -benchmem ./internal/store
//
// scripts/lab/bench runs them against a base revision and compares.

// maxWrites is the most visits one benchmark may add to its copy.
const maxWrites = 50_000

// steady brings a fresh copy into the state the service is in a minute after
// its start: the midnight close has scanned every site and the purge has
// cached the oldest check-in with details, so that neither reads the whole
// record again.
func steady(tb testing.TB, f scaledStore) {
	tb.Helper()
	ctx := tb.Context()
	for _, site := range everySite {
		if closed, err := f.AutoClose(ctx, site, midnight, t0); err != nil || closed != 0 {
			tb.Fatalf("the first midnight close of %s: closed %d, error %v, want none", site, closed, err)
		}
	}
	if purged, err := f.Purge(ctx, t0.Add(-scaleRetention), t0); err != nil || purged != 0 {
		tb.Fatalf("the first purge: purged %d, error %v, want none", purged, err)
	}
}

// sameIDs reports whether a result lists exactly the wanted visits, in the
// wanted order.
func sameIDs(b *testing.B, what string, got, want []string) {
	if !slices.Equal(got, want) {
		b.Helper()
		b.Fatalf("%s: %d visits, want %d (first %v, want %v)", what, len(got), len(want), got[:min(3, len(got))], want[:min(3, len(want))])
	}
}

// writer makes the visits a benchmark acts on, at a site of the fixture,
// outside the timing: the timer is stopped while it makes a batch. Its clock
// starts at t0 and advances a second for every write.
type writer struct {
	b     *testing.B
	f     scaledStore
	k     Kiosk
	made  int
	clock time.Time
	open  []string
	out   []checkedOut
}

type checkedOut struct {
	id string
	at time.Time
}

func newWriter(b *testing.B, f scaledStore, site string) *writer {
	return &writer{b: b, f: f, k: f.kiosks[site], clock: t0}
}

// tick advances the clock.
func (w *writer) tick() time.Time {
	w.clock = w.clock.Add(time.Second)
	return w.clock
}

// nextID returns the id of the writer's next visit.
func (w *writer) nextID() string {
	w.b.Helper()
	if w.made++; w.made > maxWrites {
		w.b.Fatalf("the benchmark wrote %d visits: use a smaller -benchtime, so that the record stays near the size it measures", w.made)
	}
	return newVisitID(w.made)
}

// checkIn checks a new visit in now and returns its id.
func (w *writer) checkIn() string {
	w.b.Helper()
	id := w.nextID()
	d := visit.Detail{VisitID: id, Name: fmt.Sprintf("Bench Guest%d", w.made), Company: "Acme Corp", Host: "Host Number1", Purpose: "Meeting", USPerson: true}
	if repeat, err := w.f.CheckIn(w.b.Context(), w.k, d, w.f.nda.ID, "", true, w.tick()); err != nil || repeat {
		w.b.Fatalf("check-in: repeat %v, error %v", repeat, err)
	}
	return id
}

// nextOpen returns a visit that is open.
func (w *writer) nextOpen() string {
	if len(w.open) == 0 {
		w.b.StopTimer()
		for range 100 {
			w.open = append(w.open, w.checkIn())
		}
		w.b.StartTimer()
	}
	id := w.open[0]
	w.open = w.open[1:]
	return id
}

// nextOut returns a visit that the writer's kiosk checked out, with the time
// of the check-out.
func (w *writer) nextOut() checkedOut {
	if len(w.out) == 0 {
		w.b.StopTimer()
		for range 100 {
			id := w.checkIn()
			at := w.tick()
			if err := w.f.CheckOut(w.b.Context(), w.k, id, midnight, at); err != nil {
				w.b.Fatal(err)
			}
			w.out = append(w.out, checkedOut{id, at})
		}
		w.b.StartTimer()
	}
	c := w.out[0]
	w.out = w.out[1:]
	return c
}

// countEvents counts the events of a type among the visits the writers made.
func countEvents(b *testing.B, s *Store, kind visit.EventType) int {
	b.Helper()
	var n int
	if err := s.read.QueryRowContext(b.Context(), "SELECT COUNT(*) FROM event WHERE type = ? AND visit_id >= ?", string(kind), newVisitID(0)).Scan(&n); err != nil {
		b.Fatal(err)
	}
	return n
}

// The kiosk's requests: the check-out list, the writes, a repeated
// submission, and simultaneous attempts on one visit.
func BenchmarkKiosk(b *testing.B) {
	size := scaleSize(b)
	b.Run("the check-out list", func(b *testing.B) {
		f := openScaled(b, size)
		logEnv(b, f.Store)
		want := f.openToday("NYC")
		for b.Loop() {
			list, err := f.OpenVisits(b.Context(), "NYC", midnight)
			if err != nil {
				b.Fatal(err)
			}
			ids := make([]string, len(list))
			for i, v := range list {
				ids[i] = v.ID
			}
			sameIDs(b, "OpenVisits", ids, want)
		}
		b.ReportMetric(float64(len(want)), "rows/op")
	})
	// Every kiosk request looks up its tablet by its token first.
	b.Run("a request's tablet", func(b *testing.B) {
		f := openScaled(b, size)
		for b.Loop() {
			if k, err := f.KioskByToken(b.Context(), f.tokens["NYC"]); err != nil || k.ID != f.kiosks["NYC"].ID {
				b.Fatalf("KioskByToken: %+v, error %v, want the kiosk of NYC", k, err)
			}
		}
	})
	// Each tablet polls the health check every 30 seconds: the NDA version
	// and a write transaction that is rolled back.
	b.Run("a health check", func(b *testing.B) {
		f := openScaled(b, size)
		for b.Loop() {
			if id, err := f.CurrentNDAID(b.Context()); err != nil || id != f.nda.ID {
				b.Fatalf("CurrentNDAID: %d, error %v, want %d", id, err, f.nda.ID)
			}
			if err := f.Writable(b.Context()); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("the expected list", func(b *testing.B) {
		f := openScaled(b, size)
		for b.Loop() {
			if list, err := f.ExpectedOn(b.Context(), "NYC", t0.Format(time.DateOnly)); err != nil || len(list) != f.expectedToday["NYC"] {
				b.Fatalf("ExpectedOn: %d, error %v, want %d", len(list), err, f.expectedToday["NYC"])
			}
		}
	})
	b.Run("a check-in", func(b *testing.B) {
		f := openScaled(b, size)
		w := newWriter(b, f, "S10")
		for b.Loop() {
			w.checkIn()
		}
		if got := countEvents(b, f.Store, visit.CheckIn); got != w.made {
			b.Fatalf("%d check-ins stored, want %d", got, w.made)
		}
	})
	b.Run("a check-out", func(b *testing.B) {
		f := openScaled(b, size)
		w := newWriter(b, f, "S10")
		done := 0
		for b.Loop() {
			if err := f.CheckOut(b.Context(), w.k, w.nextOpen(), midnight, w.tick()); err != nil {
				b.Fatal(err)
			}
			done++
		}
		if got := countEvents(b, f.Store, visit.CheckOut); got != done {
			b.Fatalf("%d check-outs stored, want %d", got, done)
		}
	})
	b.Run("an undo", func(b *testing.B) {
		f := openScaled(b, size)
		w := newWriter(b, f, "S10")
		done := 0
		for b.Loop() {
			c := w.nextOut()
			if err := f.UndoCheckOut(b.Context(), w.k, c.id, c.at.Add(time.Second)); err != nil {
				b.Fatal(err)
			}
			done++
		}
		if got := countEvents(b, f.Store, visit.CheckOutUndone); got != done {
			b.Fatalf("%d undos stored, want %d", got, done)
		}
	})
	b.Run("a staff check-out", func(b *testing.B) {
		f := openScaled(b, size)
		w := newWriter(b, f, "S10")
		done := 0
		for b.Loop() {
			if err := f.StaffCheckOut(b.Context(), w.nextOpen(), User{Role: RoleAdministrator}, w.tick()); err != nil {
				b.Fatal(err)
			}
			done++
		}
		if got := countEvents(b, f.Store, visit.StaffCheckOut); got != done {
			b.Fatalf("%d staff check-outs stored, want %d", got, done)
		}
	})
	b.Run("a repeated check-in", func(b *testing.B) {
		f := openScaled(b, size)
		last := f.plan[len(f.plan)-1]
		d := visit.Detail{VisitID: last.id, Name: last.name, Company: last.company, Host: last.host, Purpose: "Meeting"}
		for b.Loop() {
			if repeat, err := f.CheckIn(b.Context(), f.kiosks[last.site], d, f.nda.ID, "", true, t0); err != nil || !repeat {
				b.Fatalf("a repeated check-in: repeat %v, error %v, want true and no error", repeat, err)
			}
		}
		if head, err := f.Head(b.Context()); err != nil || head != f.top {
			b.Fatalf("the repeated check-ins changed the record: head %+v, error %v, want %+v", head, err, f.top)
		}
	})
	// Eight tablets send the same request at once: one check-out of an open
	// visit, and one check-in of a new visit under one id. One attempt
	// succeeds, and the others are refused (ErrNotOpen) or find the visit
	// already stored.
	const attempts = 8
	b.Run("simultaneous check-outs of one visit", func(b *testing.B) {
		f := openScaled(b, size)
		w := newWriter(b, f, "S10")
		var succeeded, refused int
		for b.Loop() {
			id, now := w.nextOpen(), w.tick()
			errs := together(attempts, func(int) error { return f.CheckOut(b.Context(), w.k, id, midnight, now) })
			ok := 0
			// An if chain, not a switch: Go 1.27.5's compiler fails with an
			// internal error on a tagless switch in this loop.
			for _, err := range errs {
				if err == nil {
					ok++
				} else if errors.Is(err, ErrNotOpen) {
					refused++
				} else {
					b.Fatal(err)
				}
			}
			if ok != 1 {
				b.Fatalf("%d of %d simultaneous check-outs of one visit succeeded, want 1", ok, attempts)
			}
			succeeded++
		}
		if got := countEvents(b, f.Store, visit.CheckOut); got != succeeded || refused != succeeded*(attempts-1) {
			b.Fatalf("%d check-outs stored and %d refused, want %d and %d", got, refused, succeeded, succeeded*(attempts-1))
		}
		b.ReportMetric(float64(refused)/float64(succeeded), "refusals/op")
	})
	b.Run("simultaneous check-ins of one visit", func(b *testing.B) {
		f := openScaled(b, size)
		w := newWriter(b, f, "S10")
		stored, repeats := 0, 0
		for b.Loop() {
			id, now := w.nextID(), w.tick()
			d := visit.Detail{VisitID: id, Name: "Twin Guest", Company: "Acme Corp", Host: "Host Number1", Purpose: "Meeting"}
			var mu sync.Mutex
			first := 0
			errs := together(attempts, func(int) error {
				repeat, err := f.CheckIn(b.Context(), w.k, d, f.nda.ID, "", true, now)
				mu.Lock()
				defer mu.Unlock()
				if err == nil && !repeat {
					first++
				} else if err == nil {
					repeats++
				}
				return err
			})
			if err := errors.Join(errs...); err != nil || first != 1 {
				b.Fatalf("%d of %d simultaneous check-ins of one visit stored it, error %v, want 1", first, attempts, err)
			}
			stored++
		}
		if got := countEvents(b, f.Store, visit.CheckIn); got != stored || repeats != stored*(attempts-1) {
			b.Fatalf("%d check-ins stored and %d repeats, want %d and %d", got, repeats, stored, stored*(attempts-1))
		}
	})
}

// together runs a function in several goroutines that start at the same
// moment, and returns their errors.
func together(n int, run func(i int) error) []error {
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			errs[i] = run(i)
		})
	}
	close(start)
	wg.Wait()
	return errs
}

// The Dashboard and the Visits page: the day's counts and every kind of
// search, checked against the reference search of the fixture.
func BenchmarkDashboard(b *testing.B) {
	f := openScaled(b, scaleSize(b))
	logEnv(b, f.Store)
	steady(b, f)
	b.Run("today at 50 sites", func(b *testing.B) {
		days, want := siteDays(), f.today()
		for b.Loop() {
			got, err := f.Today(b.Context(), days)
			if err != nil || !slices.Equal(got, want) {
				b.Fatalf("Today: %v, error %v, want %v", got, err, want)
			}
		}
	})
	for _, c := range []struct {
		name   string
		filter Filter
	}{
		{"the newest, every site", Filter{Limit: 501}},
		{"the newest, one site", Filter{Site: "NYC", Limit: 501}},
		{"the newest, a site with few visits", Filter{Site: "S03", Limit: 501}},
		{"the newest, a Host of two quiet sites", Filter{Sites: quietSites, Limit: 501}},
		{"the newest, a Host of 50 sites", Filter{Sites: everySite, Limit: 501}},
		{"open today, every site", Filter{From: midnight, Open: true, Limit: 50}},
		{"open today, a Host of 50 sites", Filter{Sites: everySite, From: midnight, Open: true, Limit: 50}},
		{"the fill, every site", Filter{Ended: true, Limit: 12}},
		{"the fill, a Host of two quiet sites", Filter{Sites: quietSites, Ended: true, Limit: 12}},
		{"the fill, a Host of 50 sites", Filter{Sites: everySite, Ended: true, Limit: 12}},
		{"a narrow date, every site", Filter{From: dayStart(240), To: dayStart(241), Limit: 501}},
		{"a broad date, one site", Filter{Site: "NYC", From: dayStart(100), To: dayStart(200), Limit: 501}},
		{"a broad date, a Host of 50 sites", Filter{Sites: everySite, From: dayStart(100), To: dayStart(200), Limit: 501}},
		{"purged history, every site", Filter{To: t0.Add(-scaleRetention), Limit: 501}},
		{"a rare text, every site", Filter{Query: "zelda", Limit: 501}},
		{"a rare text, a Host of 50 sites", Filter{Sites: everySite, Query: "zelda", Limit: 501}},
		{"a text that matches nothing, every site", Filter{Query: "nobody at all", Limit: 501}},
		{"a text that matches nothing, a Host of 50 sites", Filter{Sites: everySite, Query: "nobody at all", Limit: 501}},
	} {
		b.Run(c.name, func(b *testing.B) {
			want := f.want(c.filter)
			for b.Loop() {
				list, err := f.Visits(b.Context(), c.filter)
				if err != nil {
					b.Fatal(err)
				}
				sameIDs(b, "Visits", visitIDs(list), want)
			}
			b.ReportMetric(float64(len(want)), "rows/op")
		})
	}
	b.Run("a visit's record", func(b *testing.B) {
		v := f.plan[len(f.plan)/2]
		for b.Loop() {
			r, err := f.Record(b.Context(), v.id)
			if err != nil || r.Visit.ID != v.id || r.Visit.State != v.state || len(r.Events) < 2 {
				b.Fatalf("Record: %+v, error %v, want the visit %s", r.Visit, err, v.id)
			}
		}
	})
}

// The accounts: the Users page and its search, a site's people, the
// suggestions of a tablet, the expected guests and a Host's sites.
func BenchmarkAccounts(b *testing.B) {
	f := openScaled(b, scaleSize(b))
	logEnv(b, f.Store)
	// matching counts the listed people a search finds.
	matching := func(find string) int {
		n := 0
		for _, listed := range f.listed {
			for _, p := range listed {
				if strings.Contains(strings.ToLower(p.Name+"\x00"+p.Mail+"\x00"+p.UPN+"\x00"+p.SignIn), find) {
					n++
				}
			}
		}
		return n
	}
	for _, c := range []struct {
		name, find string
		most       int
	}{
		{"the Users page", "", 101},
		{"a search on the Users page", "host1", 101},
		{"a search that finds nobody", "nobody", 101},
		{"every account", "", 0},
	} {
		b.Run(c.name, func(b *testing.B) {
			want := matching(c.find)
			if c.most > 0 {
				want = min(want, c.most)
			}
			for b.Loop() {
				list, err := f.Users(b.Context(), c.find, c.most)
				if err != nil || len(list) != want {
					b.Fatalf("Users: %d, error %v, want %d", len(list), err, want)
				}
			}
			b.ReportMetric(float64(want), "rows/op")
		})
	}
	b.Run("the people of a site", func(b *testing.B) {
		for b.Loop() {
			people, err := f.People(b.Context(), "NYC")
			// Each Host of the two directories is assigned to one site, and
			// NYC has its group's 1,000 people as well.
			if want := MaxSuggested + 2*f.people/len(everySite); err != nil || len(people) != want {
				b.Fatalf("People: %d at NYC, error %v, want %d", len(people), err, want)
			}
		}
	})
	b.Run("a search of a site's people", func(b *testing.B) {
		for b.Loop() {
			if people, err := f.FindPeople(b.Context(), "NYC", "number1", 21); err != nil || len(people) != 21 {
				b.Fatalf("FindPeople: %d at NYC, error %v, want 21", len(people), err)
			}
		}
	})
	b.Run("the suggestions of a tablet", func(b *testing.B) {
		for b.Loop() {
			if names, err := f.Suggestions(b.Context(), "NYC"); err != nil || len(names) != MaxSuggested {
				b.Fatalf("Suggestions: %d, error %v, want %d", len(names), err, MaxSuggested)
			}
		}
	})
	b.Run("the expected guests of every site", func(b *testing.B) {
		for b.Loop() {
			if list, err := f.ExpectedGuests(b.Context(), nil); err != nil || len(list) != 60 {
				b.Fatalf("ExpectedGuests: %d, error %v, want 60", len(list), err)
			}
		}
	})
	b.Run("the expected guests of a Host of 50 sites", func(b *testing.B) {
		for b.Loop() {
			if list, err := f.ExpectedGuests(b.Context(), everySite); err != nil || len(list) != 60 {
				b.Fatalf("ExpectedGuests: %d, error %v, want 60", len(list), err)
			}
		}
	})
	// Every staff request reads its session and its user. A session used
	// within the minute is not written.
	b.Run("a staff request's session", func(b *testing.B) {
		f := openScaled(b, scaleSize(b))
		users, err := f.Users(b.Context(), "host7", 1)
		if err != nil || len(users) != 1 {
			b.Fatalf("Users: %v, error %v", users, err)
		}
		id, err := f.CreateSession(b.Context(), through(users[0]), t0)
		if err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if u, err := f.Session(b.Context(), id, t0); err != nil || u.ID != users[0].ID {
				b.Fatalf("Session: %+v, error %v, want the user %d", u, err, users[0].ID)
			}
		}
	})
	b.Run("a Host's sites", func(b *testing.B) {
		f := openScaled(b, scaleSize(b))
		users, err := f.Users(b.Context(), "host7", 1)
		if err != nil || len(users) != 1 {
			b.Fatalf("Users: %v, error %v", users, err)
		}
		lists, i := [][]string{{"NYC", "S10"}, quietSites}, 0
		for b.Loop() {
			if err := f.SetUserSites(b.Context(), users[0].ID, lists[i%2]); err != nil {
				b.Fatal(err)
			}
			i++
		}
		if u, err := f.User(b.Context(), users[0].ID); err != nil || !slices.Equal(slices.Sorted(slices.Values(u.Sites)), slices.Sorted(slices.Values(lists[(i+1)%2]))) {
			b.Fatalf("the Host's sites: %v, error %v, want %v", u.Sites, err, lists[(i+1)%2])
		}
	})
}

// A directory's sync: the first sync of a source, a sync that changes
// nothing, one that renames a tenth of the people, and one that removes
// everyone; then a directory whose people are already known through the
// other one, and a check-in that arrives during a sync.
func BenchmarkDirectorySync(b *testing.B) {
	size := scaleSize(b)
	count := func(b *testing.B, s *Store, source string) int {
		var n int
		if err := s.read.QueryRowContext(b.Context(), "SELECT COUNT(*) FROM user_identity WHERE source = ?", source).Scan(&n); err != nil {
			b.Fatal(err)
		}
		return n
	}
	// know runs a sync that joins and unlinks no account, as none of these
	// lists gives a reason to.
	know := func(ctx context.Context, s *Store, source string, people map[string]Listed) error {
		joined, unlinked, err := s.KnowSourceUsers(ctx, source, people, t0)
		if err == nil && (joined != 0 || unlinked != 0) {
			err = fmt.Errorf("KnowSourceUsers: joined %d, unlinked %d, want none", joined, unlinked)
		}
		return err
	}
	mustKnow := func(b *testing.B, s *Store, source string, people map[string]Listed) {
		b.Helper()
		if err := know(b.Context(), s, source, people); err != nil {
			b.Fatal(err)
		}
	}
	people := scaledFixture(b, size).people
	for _, source := range []string{SourceOIDC, SourceLDAP} {
		listed, changed := scaledListed(source, people, false), scaledListed(source, people, true)
		b.Run(source+", the first sync", func(b *testing.B) {
			f := openScaled(b, size)
			for b.Loop() {
				b.StopTimer()
				mustKnow(b, f.Store, source, nil)
				b.StartTimer()
				mustKnow(b, f.Store, source, listed)
			}
			if n := count(b, f.Store, source); n != len(listed) {
				b.Fatalf("%d identities, want %d", n, len(listed))
			}
		})
		b.Run(source+", unchanged", func(b *testing.B) {
			f := openScaled(b, size)
			for b.Loop() {
				mustKnow(b, f.Store, source, listed)
			}
		})
		b.Run(source+", a tenth renamed", func(b *testing.B) {
			f := openScaled(b, size)
			lists, i := []map[string]Listed{changed, listed}, 0
			for b.Loop() {
				mustKnow(b, f.Store, source, lists[i%2])
				i++
			}
		})
		b.Run(source+", everyone removed", func(b *testing.B) {
			f := openScaled(b, size)
			for b.Loop() {
				b.StopTimer()
				mustKnow(b, f.Store, source, listed)
				b.StartTimer()
				mustKnow(b, f.Store, source, nil)
			}
			if n := count(b, f.Store, source); n != 0 {
				b.Fatalf("%d identities, want none", n)
			}
		})
	}
	// Active Directory lists the people of Entra ID under the same user
	// principal names: each joins the account that Entra ID's sync made.
	b.Run("ldap, the first sync of people known through oidc", func(b *testing.B) {
		f := openScaled(b, size)
		same := maps.Clone(scaledListed(SourceLDAP, f.people, false))
		for subject, p := range same {
			p.UPN = strings.Replace(p.UPN, "@ldap.", "@oidc.", 1)
			p.Mail = p.UPN
			same[subject] = p
		}
		for b.Loop() {
			b.StopTimer()
			mustKnow(b, f.Store, SourceLDAP, nil)
			b.StartTimer()
			if _, _, err := f.KnowSourceUsers(b.Context(), SourceLDAP, same, t0); err != nil {
				b.Fatal(err)
			}
		}
		var users int
		if err := f.read.QueryRowContext(b.Context(), "SELECT COUNT(*) FROM user").Scan(&users); err != nil || users != f.people {
			b.Fatalf("%d accounts, error %v, want %d: every Active Directory person joins an Entra ID account", users, err, f.people)
		}
	})
	// The check-in waits for the sync's transaction on the single write
	// connection: its time from submission is reported beside the sync's.
	b.Run("oidc, a tenth renamed, with a check-in during the sync", func(b *testing.B) {
		f := openScaled(b, size)
		w := newWriter(b, f, "NYC")
		lists, i := []map[string]Listed{scaledListed(SourceOIDC, f.people, true), scaledListed(SourceOIDC, f.people, false)}, 0
		var waited, longest time.Duration
		for b.Loop() {
			d := visit.Detail{VisitID: w.nextID(), Name: "Sync Guest", Company: "Acme Corp", Host: "Host Number1", Purpose: "Meeting"}
			now := w.tick()
			var took time.Duration
			errs := together(2, func(j int) error {
				if j == 1 {
					return know(b.Context(), f.Store, SourceOIDC, lists[i%2])
				}
				began := time.Now()
				_, err := f.CheckIn(b.Context(), w.k, d, f.nda.ID, "", true, now)
				took = time.Since(began)
				return err
			})
			if err := errors.Join(errs...); err != nil {
				b.Fatal(err)
			}
			waited += took
			longest = max(longest, took)
			i++
		}
		b.ReportMetric(float64(waited.Nanoseconds())/float64(i), "checkin-ns/op")
		b.ReportMetric(float64(longest.Nanoseconds()), "checkin-max-ns")
	})
}

// idleSizes are the sizes at which the per-minute jobs' idle runs are
// measured: the reference and the scale of the run, to show that their
// cost does not grow with the record.
func idleSizes(b *testing.B) []int {
	if size := scaleSize(b); size != scaleDefault {
		return []int{scaleDefault, size}
	}
	return []int{scaleDefault}
}

// The scheduler's two per-minute jobs, idle and with work to do.
func BenchmarkScheduler(b *testing.B) {
	size := scaleSize(b)
	for _, n := range idleSizes(b) {
		b.Run(fmt.Sprintf("visits=%d", n), func(b *testing.B) {
			b.Run("the close of a site, idle", func(b *testing.B) {
				f := openScaled(b, n)
				logEnv(b, f.Store)
				steady(b, f)
				for b.Loop() {
					if closed, err := f.AutoClose(b.Context(), "NYC", midnight, t0); err != nil || closed != 0 {
						b.Fatalf("AutoClose: closed %d, error %v, want none", closed, err)
					}
				}
			})
			b.Run("the close of 50 sites after a check-in", func(b *testing.B) {
				f := openScaled(b, n)
				steady(b, f)
				w := newWriter(b, f, "S10")
				for b.Loop() {
					b.StopTimer()
					w.checkIn()
					b.StartTimer()
					for _, site := range everySite {
						if closed, err := f.AutoClose(b.Context(), site, midnight, w.clock); err != nil || closed != 0 {
							b.Fatalf("AutoClose of %s: closed %d, error %v, want none", site, closed, err)
						}
					}
				}
			})
			b.Run("the purge, idle", func(b *testing.B) {
				f := openScaled(b, n)
				steady(b, f)
				for b.Loop() {
					if purged, err := f.Purge(b.Context(), t0.Add(-scaleRetention), t0); err != nil || purged != 0 {
						b.Fatalf("Purge: purged %d, error %v, want none", purged, err)
					}
				}
			})
		})
	}
	// The first close of a site after a start reads all its visits.
	b.Run("the first close of a site after a start", func(b *testing.B) {
		f := openScaled(b, size)
		for b.Loop() {
			f.sweeping.Lock()
			f.swept = map[string]swept{}
			f.sweeping.Unlock()
			if closed, err := f.AutoClose(b.Context(), "NYC", midnight, t0); err != nil || closed != 0 {
				b.Fatalf("AutoClose: closed %d, error %v, want none", closed, err)
			}
		}
	})
	// Each iteration is a day later: 20 visits arrive at S11 and stay, and
	// the close at the next midnight closes them.
	b.Run("the close across a midnight", func(b *testing.B) {
		f := openScaled(b, size)
		steady(b, f)
		w := newWriter(b, f, "S11")
		// Today's visits that are still open are closed first, so that each
		// close finds only the 20.
		day := midnight.Add(24 * time.Hour)
		if _, err := f.AutoClose(b.Context(), "S11", day, day); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			b.StopTimer()
			w.clock = day.Add(2 * time.Hour)
			for range 20 {
				w.checkIn()
			}
			day = day.Add(24 * time.Hour)
			b.StartTimer()
			if closed, err := f.AutoClose(b.Context(), "S11", day, day); err != nil || closed != 20 {
				b.Fatalf("AutoClose: closed %d, error %v, want 20", closed, err)
			}
		}
	})
	// A retention period shortened by 50 days makes a fifth of the record
	// due, which takes the purge several runs of 500. Each iteration starts
	// from a fresh copy, so that each finds the same backlog.
	b.Run("the purge of a backlog over 500", func(b *testing.B) {
		sc := scaledFixture(b, size)
		cutoff := t0.Add(-100 * 24 * time.Hour)
		backlog := sc.countWhere(func(v planned) bool { return !v.purged && v.at.Before(cutoff) })
		if backlog <= purgeAtOnce {
			b.Fatalf("a backlog of %d visits, want more than %d", backlog, purgeAtOnce)
		}
		dir := b.TempDir()
		for i := 0; b.Loop(); i++ {
			b.StopTimer()
			s, err := sc.open(filepath.Join(dir, fmt.Sprintf("visitor%d.db", i)))
			if err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			purged, err := s.Purge(b.Context(), cutoff, t0)
			b.StopTimer()
			if err != nil || purged != purgeAtOnce {
				b.Fatalf("Purge: purged %d, error %v, want %d", purged, err, purgeAtOnce)
			}
			if err := s.Close(); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
		}
	})
	// In a minute of the day, the oldest visit or group of visits with
	// details ages out: each iteration moves the retention cutoff past the
	// next one, and the purge takes it and empties the log.
	b.Run("the purge of the visits that aged out", func(b *testing.B) {
		var f scaledStore
		var kept []planned
		next := 0
		// A fast purge reaches the last visits with details within one
		// run: a new copy of the fixture, outside the timer, gives the
		// next iterations visits to age out again.
		fresh := func() {
			f = openScaled(b, size)
			steady(b, f)
			next = 0
		}
		fresh()
		for _, v := range f.plan {
			if !v.purged {
				kept = append(kept, v)
			}
		}
		for b.Loop() {
			if next > len(kept)-100 {
				b.StopTimer()
				fresh()
				b.StartTimer()
			}
			cutoff, due := kept[next].at.Add(time.Second), 0
			for ; next < len(kept) && kept[next].at.Before(cutoff); next++ {
				due++
			}
			if purged, err := f.Purge(b.Context(), cutoff, t0); err != nil || purged != due {
				b.Fatalf("Purge: purged %d, error %v, want %d", purged, err, due)
			}
		}
	})
	// The rest of the scheduler's minute: the expired expected guests of
	// every site, the expired sessions, the arrivals' stored recipients and
	// the alert for an assigned password. They delete nothing here.
	b.Run("the other per-minute statements", func(b *testing.B) {
		f := openScaled(b, size)
		day := t0.Format(time.DateOnly)
		for b.Loop() {
			for _, site := range everySite {
				if n, err := f.ExpireExpected(b.Context(), site, day); err != nil || n != 0 {
					b.Fatalf("ExpireExpected of %s: %d, error %v, want none", site, n, err)
				}
			}
			if err := errors.Join(f.ExpireSessions(b.Context(), t0), f.ForgetArrivals(b.Context(), t0.Add(-24*time.Hour))); err != nil {
				b.Fatal(err)
			}
			if given, err := f.GivenPasswords(b.Context()); err != nil || given {
				b.Fatalf("GivenPasswords: %v, error %v, want false", given, err)
			}
		}
	})
	// The notifier reads the arrivals after its position at every check-in.
	b.Run("the arrivals after a check-in", func(b *testing.B) {
		f := openScaled(b, size)
		w := newWriter(b, f, "NYC")
		for b.Loop() {
			b.StopTimer()
			head, err := f.Head(b.Context())
			if err != nil {
				b.Fatal(err)
			}
			id := w.checkIn()
			b.StartTimer()
			if list, err := f.Arrivals(b.Context(), head.Seq, 50); err != nil || len(list) != 1 || list[0].VisitID != id {
				b.Fatalf("Arrivals: %+v, error %v, want the visit %s", list, err, id)
			}
		}
	})
	// Removing a site closes its open visits, after a read of its whole
	// history, in one write transaction. Each iteration starts from a
	// fresh copy.
	b.Run("the removal of the busiest site", func(b *testing.B) {
		sc := scaledFixture(b, size)
		open := len(sc.openToday("NYC"))
		dir := b.TempDir()
		for i := 0; b.Loop(); i++ {
			b.StopTimer()
			s, err := sc.open(filepath.Join(dir, fmt.Sprintf("visitor%d.db", i)))
			if err == nil {
				err = s.RevokeKiosk(b.Context(), sc.kiosks["NYC"].ID, t0)
			}
			if err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			if err := s.RemoveSite(b.Context(), "NYC", t0); err != nil {
				b.Fatal(err)
			}
			b.StopTimer()
			var closed int
			if err := s.read.QueryRowContext(b.Context(), "SELECT COUNT(*) FROM event WHERE seq > ? AND type = 'auto_close'", sc.top.Seq).Scan(&closed); err != nil || closed != open {
				b.Fatalf("the removal closed %d visits, error %v, want %d", closed, err, open)
			}
			if err := s.Close(); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
		}
	})
	// A reader that holds a snapshot keeps the checkpoint after the purge
	// from emptying the log: the purge waits the busy timeout, reports it,
	// and its next run, after the reader ends, does the checkpoint.
	held := func(b *testing.B, s *Store) (release func()) {
		tx, err := s.read.BeginTx(b.Context(), &sql.TxOptions{ReadOnly: true})
		if err != nil {
			b.Fatal(err)
		}
		rows, err := tx.QueryContext(b.Context(), "SELECT seq FROM event")
		if err != nil || !rows.Next() {
			b.Fatalf("the long reader: error %v", err)
		}
		return func() { rows.Close(); tx.Rollback() }
	}
	// The held-up run waits the busy timeout for the reader, so one
	// iteration takes seconds. The retry is reported as a metric of the
	// same iteration rather than as a benchmark of its own: timed alone,
	// with the wait outside the timer, its few milliseconds would make the
	// benchmark loop grow its count, and every iteration would still wait.
	b.Run("the purge held up by a long reader", func(b *testing.B) {
		sc := scaledFixture(b, size)
		cutoff := t0.Add(-100 * 24 * time.Hour)
		dir := b.TempDir()
		var retries time.Duration
		var n int
		for b.Loop() {
			b.StopTimer()
			s, err := sc.open(filepath.Join(dir, fmt.Sprintf("visitor%d.db", n)))
			if err != nil {
				b.Fatal(err)
			}
			release := held(b, s)
			b.StartTimer()
			purged, err := s.Purge(b.Context(), cutoff, t0)
			b.StopTimer()
			if purged != purgeAtOnce || err == nil || !strings.Contains(err.Error(), "a reader blocked it") {
				b.Fatalf("Purge beside a long reader: purged %d, error %v, want %d and the checkpoint blocked", purged, err, purgeAtOnce)
			}
			release()
			began := time.Now()
			purged, err = s.Purge(b.Context(), t0.Add(-scaleRetention), t0)
			retries += time.Since(began)
			if purged != 0 || err != nil {
				b.Fatalf("the purge's retry: purged %d, error %v, want none", purged, err)
			}
			if err := s.Close(); err != nil {
				b.Fatal(err)
			}
			n++
			b.StartTimer()
		}
		b.ReportMetric(float64(retries.Nanoseconds())/float64(n), "retry-ns/op")
	})
}

// Long reads: a follower's catch-up, the export, the verification and the
// snapshot of the whole record.
func BenchmarkLongReads(b *testing.B) {
	f := openScaled(b, scaleSize(b))
	logEnv(b, f.Store)
	steady(b, f)
	ctx := b.Context()
	var changes int
	if err := f.read.QueryRowContext(ctx, "SELECT COUNT(*) FROM event WHERE visit_id IS NOT NULL").Scan(&changes); err != nil {
		b.Fatal(err)
	}
	// round is one run of the SharePoint follower: 200 changes, read 50 at a
	// time, and each changed visit read once per batch in its current state.
	round := func(b *testing.B, after int64) int {
		read := 0
		for left := 200; left > 0; {
			list, err := f.Changes(b.Context(), after, min(50, left))
			if err != nil {
				b.Fatal(err)
			}
			seen := map[string]bool{}
			for _, c := range list {
				if !seen[c.VisitID] {
					seen[c.VisitID] = true
					if _, err := f.Visit(b.Context(), c.VisitID); err != nil {
						b.Fatal(err)
					}
				}
				after = c.Seq
			}
			read += len(list)
			if left -= len(list); len(list) < 50 {
				break
			}
		}
		return read
	}
	b.Run("a follower's round from the start", func(b *testing.B) {
		for b.Loop() {
			if n := round(b, 0); n != 200 {
				b.Fatalf("the round read %d changes, want 200", n)
			}
		}
	})
	b.Run("a follower's round near the end", func(b *testing.B) {
		var after int64
		if err := f.read.QueryRowContext(ctx, "SELECT seq FROM event WHERE visit_id IS NOT NULL ORDER BY seq DESC LIMIT 1 OFFSET 100").Scan(&after); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if n := round(b, after); n != 100 {
				b.Fatalf("the round read %d changes, want 100", n)
			}
		}
	})
	b.Run("every change, 500 at a time", func(b *testing.B) {
		for b.Loop() {
			read, after := 0, int64(0)
			for {
				list, err := f.Changes(b.Context(), after, 500)
				if err != nil {
					b.Fatal(err)
				}
				if len(list) == 0 {
					break
				}
				read, after = read+len(list), list[len(list)-1].Seq
			}
			if read != changes {
				b.Fatalf("read %d changes, want %d", read, changes)
			}
		}
		b.ReportMetric(float64(changes), "rows/op")
	})
	for _, c := range []struct {
		name   string
		filter Filter
	}{
		{"the export of 30 days", Filter{From: dayStart(scaleDays - 30), To: dayStart(scaleDays)}},
		{"the export of the whole record", Filter{}},
	} {
		b.Run(c.name, func(b *testing.B) {
			want := f.want(c.filter)
			for b.Loop() {
				list, err := f.Visits(b.Context(), c.filter)
				if err != nil {
					b.Fatal(err)
				}
				sameIDs(b, "the export", visitIDs(list), want)
			}
			b.ReportMetric(float64(len(want)), "rows/op")
		})
	}
	b.Run("verify", func(b *testing.B) {
		for b.Loop() {
			report, err := f.Verify(b.Context(), &f.top)
			if err != nil || !report.OK() || report.Events != f.top.Seq {
				b.Fatalf("Verify: %+v, error %v", report, err)
			}
		}
		b.ReportMetric(float64(f.top.Seq), "events/op")
	})
	b.Run("a snapshot", func(b *testing.B) {
		file := filepath.Join(b.TempDir(), "snapshot.db")
		for b.Loop() {
			if err := f.Snapshot(b.Context(), file); err != nil {
				b.Fatal(err)
			}
			b.StopTimer()
			if err := os.Remove(file); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
		}
	})
}

// A restore: staging an uploaded snapshot (its copy, the integrity and
// schema checks and the verification), and applying it at the next start.
func BenchmarkRestore(b *testing.B) {
	sc := scaledFixture(b, scaleSize(b))
	b.Run("staging", func(b *testing.B) {
		f := openScaled(b, sc.size)
		logEnv(b, f.Store)
		for b.Loop() {
			if err := f.StageRestore(b.Context(), bytes.NewReader(sc.snapshot), "admin", t0); err != nil {
				b.Fatal(err)
			}
			b.StopTimer()
			if err := errors.Join(f.Store.dir.Remove(pendingNote), removeDatabase(f.Store.dir, pendingFile)); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
		}
	})
	b.Run("applying at the start", func(b *testing.B) {
		dir := b.TempDir()
		file := filepath.Join(dir, "visitor.db")
		s, err := sc.open(file)
		if err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			b.StopTimer()
			err := errors.Join(s.StageRestore(b.Context(), bytes.NewReader(sc.snapshot), "admin", t0), s.Close())
			if err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			replacement, err := ApplyPending(b.Context(), file, t0)
			if err != nil || replacement == nil || replacement.Head.Seq != sc.top.Seq+1 {
				b.Fatalf("ApplyPending: %+v, error %v, want the snapshot's record and its restore event", replacement, err)
			}
			if s, err = Open(b.Context(), file); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		if err := s.Close(); err != nil {
			b.Fatal(err)
		}
	})
}

// The start: opening a populated database (the migrations' check and the
// read pool's first connection), and the first page after it, against the
// warm searches of BenchmarkDashboard.
func BenchmarkStartup(b *testing.B) {
	sc := scaledFixture(b, scaleSize(b))
	file := filepath.Join(b.TempDir(), "visitor.db")
	if err := os.WriteFile(file, sc.snapshot, 0o600); err != nil {
		b.Fatal(err)
	}
	want := sc.want(Filter{Limit: 501})
	for _, first := range []bool{false, true} {
		name := "open"
		if first {
			name = "open and the first page"
		}
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				s, err := Open(context.Background(), file)
				if err != nil {
					b.Fatal(err)
				}
				if first {
					list, err := s.Visits(b.Context(), Filter{Limit: 501})
					if err != nil {
						b.Fatal(err)
					}
					sameIDs(b, "the first page", visitIDs(list), want)
				}
				b.StopTimer()
				if err := s.Close(); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
			}
		})
	}
}
