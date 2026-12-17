package store

import (
	"testing"
	"time"
)

// The person a Host picked is stored with the visit of a guest who names
// that person, outside the record, and is deleted a day later. A guest who
// names somebody else, or whose host is only a typed name, has no person
// stored with the visit.
func TestThePersonPickedRidesWithTheVisit(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	sam := Person{Name: "Sam Host", Mail: "sam@example.com", UPN: "sam@example.com", Entra: "0b1f"}
	enter := func(name string, person Person) Expected {
		t.Helper()
		e, err := f.Expect(ctx, Expected{Site: f.kiosk.Site, Day: "2026-12-10", Name: name, Host: "Sam Host", Person: person, Purpose: "Meeting", EnteredBy: "Hal Host"}, t0)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	picked, typed, other := enter("Ada Lovelace", sam), enter("Bob Typed", Person{}), enter("Cy Young", sam)

	if _, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.ID, picked.ID, true, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CheckIn(ctx, f.kiosk, detail(2, "Bob Typed"), f.nda.ID, typed.ID, true, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	elsewhere := detail(3, "Cy Young")
	elsewhere.Host = "Somebody Else"
	if _, err := f.CheckIn(ctx, f.kiosk, elsewhere, f.nda.ID, other.ID, true, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.checkIn(t, 4, "Dee Walkin", t0.Add(3*time.Minute))

	head, err := f.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	arrivals, err := f.Arrivals(ctx, 0, 10)
	if err != nil || len(arrivals) != 4 {
		t.Fatalf("the arrivals: %+v, %v", arrivals, err)
	}
	first := arrivals[0]
	if first.VisitID != id(1) || first.Site != f.kiosk.Site || !first.At.Equal(t0) || first.Name != "Ada Lovelace" || first.Company != "Acme" || first.Host != "Sam Host" ||
		first.Person != sam || first.EnteredBy != "Hal Host" {
		t.Errorf("the arrival of a guest whose person was picked: %+v", first)
	}
	for _, a := range arrivals[1:] {
		if a.Person != (Person{}) || a.EnteredBy != "" || a.Name == "" {
			t.Errorf("an arrival nobody was picked for: %+v", a)
		}
	}
	if arrivals[3].Seq != head.Seq || arrivals[2].Host != "Somebody Else" {
		t.Errorf("the last arrival is event %d of %d: %+v", arrivals[3].Seq, head.Seq, arrivals)
	}

	// Arrivals after a given position, up to a maximum count.
	if after, err := f.Arrivals(ctx, arrivals[1].Seq, 1); err != nil || len(after) != 1 || after[0].VisitID != id(3) {
		t.Errorf("after the second, one: %+v, %v", after, err)
	}
	// A check-out is not an arrival.
	if err := f.CheckOut(ctx, f.kiosk, id(4), midnight, t0.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if after, err := f.Arrivals(ctx, head.Seq, 10); err != nil || len(after) != 0 {
		t.Errorf("after the last arrival: %+v, %v", after, err)
	}

	// A day later no person is stored with the visit, and the record is
	// unchanged.
	if err := f.ForgetArrivals(ctx, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if again, err := f.Arrivals(ctx, 0, 10); err != nil || len(again) != 4 || again[0].Person != (Person{}) || again[0].Name != "Ada Lovelace" {
		t.Errorf("after forgetting: %+v, %v", again, err)
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("the record: %+v", report)
	}
}

// The expected guest entry alone determines whether its notification is
// still due. It is due when the person visited has an address, until the
// notification is recorded as done. It is not due when the entry was created
// as already notified, or when it is older than the requested time.
func TestAnEntrySaysWhetherItsMessageIsOwed(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	pat := Person{Name: "Pat Smith", Mail: "pat@example.com"}
	enter := func(name string, person Person, told bool, at time.Time) Expected {
		t.Helper()
		e, err := f.Expect(ctx, Expected{Site: f.kiosk.Site, Day: "2026-12-11", Name: name, Host: "Pat Smith", Person: person, Purpose: "Meeting", EnteredBy: "Hal Host", Told: told, ToldTeams: true}, at)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	old := enter("An Old", pat, false, t0.Add(-2*time.Hour))
	owed := enter("Ada Owed", pat, false, t0)
	enter("Bob Self", pat, true, t0)
	enter("Cy Named", Person{Name: "Pat Smith", UPN: "pat@example.com"}, false, t0)
	later := enter("Dee Later", pat, false, t0.Add(time.Minute))

	names := func(since time.Time) (list []string) {
		t.Helper()
		untold, err := f.Untold(ctx, ByMail, since)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range untold {
			if e.Person != pat || e.EnteredBy != "Hal Host" {
				t.Errorf("an entry that is owed: %+v", e)
			}
			list = append(list, e.Name)
		}
		return list
	}
	if got := names(t0.Add(-time.Hour)); len(got) != 2 || got[0] != "Ada Owed" || got[1] != "Dee Later" {
		t.Errorf("owed within the hour: %v", got)
	}
	if got := names(t0.Add(-3 * time.Hour)); len(got) != 3 || got[0] != "An Old" {
		t.Errorf("owed within three hours: %v", got)
	}
	for _, e := range []Expected{owed, old} {
		if err := f.Told(ctx, ByMail, e.ID, t0); err != nil {
			t.Fatal(err)
		}
	}
	if got := names(t0.Add(-3 * time.Hour)); len(got) != 1 || got[0] != "Dee Later" {
		t.Errorf("owed once two were told: %v", got)
	}
	// An entry that was removed in the meantime needs no notification, and
	// marking it as notified is not an error.
	if err := f.RemoveExpected(ctx, later.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.Told(ctx, ByMail, later.ID, t0); err != nil {
		t.Errorf("telling of an entry that is gone: %v", err)
	}
	// In Teams a person is reached by their Teams identity, with or without
	// an address. Each channel tracks its own notification state for an
	// entry.
	inTeams := func() (list []string) {
		t.Helper()
		untold, err := f.Untold(ctx, ByTeams, t0.Add(-3*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range untold {
			list = append(list, e.Name)
		}
		return list
	}
	if got := inTeams(); len(got) != 0 {
		t.Errorf("owed in Teams, of entries made as told there: %v", got)
	}
	// The entries are created a minute apart, so that the oldest is listed
	// first.
	for i, e := range []Expected{
		{Name: "Eve Entra", Person: Person{Name: "Pat Smith", Entra: "0b1f"}},
		{Name: "Fay Named", Person: Person{Name: "Pat Smith", UPN: "pat@example.com"}},
		{Name: "Guy Nobody", Person: Person{Name: "Pat Smith", Mail: "pat@example.com"}},
	} {
		e.Site, e.Day, e.Host, e.Purpose, e.EnteredBy, e.Told = f.kiosk.Site, "2026-12-11", "Pat Smith", "Meeting", "Hal Host", true
		if _, err := f.Expect(ctx, e, t0.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if got := inTeams(); len(got) != 2 || got[0] != "Eve Entra" || got[1] != "Fay Named" {
		t.Errorf("owed in Teams: %v", got)
	}
	if entries, err := f.Untold(ctx, ByTeams, t0.Add(-3*time.Hour)); err != nil {
		t.Fatal(err)
	} else if err := f.Told(ctx, ByTeams, entries[0].ID, t0); err != nil {
		t.Fatal(err)
	}
	if got := inTeams(); len(got) != 1 || got[0] != "Fay Named" {
		t.Errorf("owed in Teams once one was told: %v", got)
	}
	if got := names(t0.Add(-3 * time.Hour)); len(got) != 0 {
		t.Errorf("owed by email after the entries for Teams: %v", got)
	}
	if _, err := f.Untold(ctx, "pigeon", t0); err == nil {
		t.Error("a way that is none was asked without an error")
	}
	if err := f.Told(ctx, "pigeon", owed.ID, t0); err == nil {
		t.Error("a way that is none was told without an error")
	}
	// Whether notified or not, every entry is still listed.
	if list, err := f.ExpectedGuests(ctx, nil); err != nil || len(list) != 7 {
		t.Errorf("the entries: %+v, %v", list, err)
	}
}

// The service stores its internal state in the setting table, and a site
// stores its front desk's email address.
func TestWhatTheServiceKeepsForItself(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if value, err := s.Kept(ctx, "notify_mail"); err != nil || value != "" {
		t.Errorf("nothing kept: %q, %v", value, err)
	}
	if err := s.Keep(ctx, "notify_mail", "42"); err != nil {
		t.Fatal(err)
	}
	if value, err := s.Kept(ctx, "notify_mail"); err != nil || value != "42" {
		t.Errorf("kept: %q, %v", value, err)
	}
	if err := s.Keep(ctx, "notify_mail", ""); err != nil {
		t.Fatal(err)
	}
	if all, err := s.Settings(ctx); err != nil || len(all) != 0 {
		t.Errorf("after keeping nothing: %v, %v", all, err)
	}

	site := Site{Code: "NYC", Name: "New York", Zone: "America/New_York", DeskMail: "frontdesk@example.com"}
	if err := s.PutSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	if sites, err := s.Sites(ctx); err != nil || len(sites) != 1 || sites[0] != site {
		t.Errorf("the site: %+v, %v", sites, err)
	}
	site.DeskMail = ""
	if err := s.PutSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	if sites, err := s.Sites(ctx); err != nil || len(sites) != 1 || sites[0] != site {
		t.Errorf("the site without its front desk: %+v, %v", sites, err)
	}
}
