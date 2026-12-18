package store

import (
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
)

// The person a Host picked is stored with the visit of a guest who names
// that person, outside the record, and is deleted a day later. A guest who
// names somebody else, or whose host is only a typed name, has no person
// stored with the visit.
func TestArrivalsIncludePickedPersonUntilForgotten(t *testing.T) {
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
		t.Fatalf("Arrivals after four check-ins: %+v, error %v, want 4 arrivals", arrivals, err)
	}
	first := arrivals[0]
	if first.VisitID != storetest.VisitID(1) || first.Site != f.kiosk.Site || !first.At.Equal(t0) || first.Name != "Ada Lovelace" || first.Company != "Acme" || first.Host != "Sam Host" ||
		first.Person != sam || first.EnteredBy != "Hal Host" {
		t.Errorf("arrival of the guest whose host is a picked person: %+v, want the details of the check-in, the person Sam Host and EnteredBy Hal Host", first)
	}
	for _, a := range arrivals[1:] {
		if a.Person != (Person{}) || a.EnteredBy != "" || a.Name == "" {
			t.Errorf("arrival without a picked person: %+v, want a name, no person and no EnteredBy", a)
		}
	}
	if arrivals[3].Seq != head.Seq || arrivals[2].Host != "Somebody Else" {
		t.Errorf("the last arrival is event %d and the chain head is event %d, want the same event, and host Somebody Else on the third arrival: %+v", arrivals[3].Seq, head.Seq, arrivals)
	}

	// Arrivals after a given position, up to a maximum count.
	if after, err := f.Arrivals(ctx, arrivals[1].Seq, 1); err != nil || len(after) != 1 || after[0].VisitID != storetest.VisitID(3) {
		t.Errorf("Arrivals after the second arrival with a limit of 1: %+v, error %v, want only the third visit", after, err)
	}
	// A check-out is not an arrival.
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(4), midnight, t0.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if after, err := f.Arrivals(ctx, head.Seq, 10); err != nil || len(after) != 0 {
		t.Errorf("Arrivals after the last arrival, when only a check-out followed: %+v, error %v, want none", after, err)
	}

	// A day later no person is stored with the visit, and the record is
	// unchanged.
	if err := f.ForgetArrivals(ctx, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if again, err := f.Arrivals(ctx, 0, 10); err != nil || len(again) != 4 || again[0].Person != (Person{}) || again[0].Name != "Ada Lovelace" {
		t.Errorf("Arrivals after ForgetArrivals: %+v, error %v, want 4 arrivals, the first for Ada Lovelace without a person", again, err)
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("Verify of the record: report %+v, want OK", report)
	}
}

// The expected guest entry alone determines whether its notification is
// still due. It is due when the person visited has an address, until the
// notification is recorded as done. It is not due when the entry was created
// as already notified, or when it is older than the requested time.
func TestUntoldListsEntriesDueForNotification(t *testing.T) {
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
				t.Errorf("entry due for an email notification: %+v, want the person Pat Smith with an address and EnteredBy Hal Host", e)
			}
			list = append(list, e.Name)
		}
		return list
	}
	if got := names(t0.Add(-time.Hour)); len(got) != 2 || got[0] != "Ada Owed" || got[1] != "Dee Later" {
		t.Errorf("entries due by email, created in the last hour: %v, want [Ada Owed Dee Later]", got)
	}
	if got := names(t0.Add(-3 * time.Hour)); len(got) != 3 || got[0] != "An Old" {
		t.Errorf("entries due by email, created in the last three hours: %v, want 3 entries with An Old first", got)
	}
	for _, e := range []Expected{owed, old} {
		if err := f.Told(ctx, ByMail, e.ID, t0); err != nil {
			t.Fatal(err)
		}
	}
	if got := names(t0.Add(-3 * time.Hour)); len(got) != 1 || got[0] != "Dee Later" {
		t.Errorf("entries due by email after two were marked as notified: %v, want [Dee Later]", got)
	}
	// An entry that was removed in the meantime needs no notification, and
	// marking it as notified is not an error.
	if err := f.RemoveExpected(ctx, later.ID, User{Role: RoleAdministrator}); err != nil {
		t.Fatal(err)
	}
	if err := f.Told(ctx, ByMail, later.ID, t0); err != nil {
		t.Errorf("marking a removed entry as notified: %v", err)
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
		t.Errorf("entries due in Teams when every entry was created as already notified there: %v, want none", got)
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
		t.Errorf("entries due in Teams: %v, want [Eve Entra Fay Named]", got)
	}
	if entries, err := f.Untold(ctx, ByTeams, t0.Add(-3*time.Hour)); err != nil {
		t.Fatal(err)
	} else if len(entries) == 0 {
		t.Fatal("Untold for Teams returned no entries, want the two that are due there")
	} else if err := f.Told(ctx, ByTeams, entries[0].ID, t0); err != nil {
		t.Fatal(err)
	}
	if got := inTeams(); len(got) != 1 || got[0] != "Fay Named" {
		t.Errorf("entries due in Teams after the first was marked as notified: %v, want [Fay Named]", got)
	}
	if got := names(t0.Add(-3 * time.Hour)); len(got) != 0 {
		t.Errorf("entries due by email after the entries created as already notified by email: %v, want none", got)
	}
	if _, err := f.Untold(ctx, "pigeon", t0); err == nil {
		t.Error("Untold for the unknown channel \"pigeon\" returned no error")
	}
	if err := f.Told(ctx, "pigeon", owed.ID, t0); err == nil {
		t.Error("Told for the unknown channel \"pigeon\" returned no error")
	}
	// Whether notified or not, every entry is still listed.
	if list, err := f.ExpectedGuests(ctx, nil); err != nil || len(list) != 7 {
		t.Errorf("ExpectedGuests after the notifications: %+v, error %v, want 7 entries", list, err)
	}
}

// The service stores its internal state in the setting table, and a site
// stores its front desk's email address.
func TestKeepStoresStateAndPutSiteStoresDeskMail(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if value, err := s.Kept(ctx, "notify_mail"); err != nil || value != "" {
		t.Errorf("Kept for notify_mail before any Keep: %q, error %v, want empty", value, err)
	}
	if err := s.Keep(ctx, "notify_mail", "42"); err != nil {
		t.Fatal(err)
	}
	if value, err := s.Kept(ctx, "notify_mail"); err != nil || value != "42" {
		t.Errorf("Kept for notify_mail after Keep with 42: %q, error %v, want \"42\"", value, err)
	}
	if err := s.Keep(ctx, "notify_mail", ""); err != nil {
		t.Fatal(err)
	}
	if all, err := s.Settings(ctx); err != nil || len(all) != 0 {
		t.Errorf("Settings after Keep with an empty value: %v, error %v, want no settings", all, err)
	}

	site := Site{Code: "NYC", Name: "New York", Zone: "America/New_York", DeskMail: "frontdesk@example.com"}
	if err := s.PutSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	if sites, err := s.Sites(ctx); err != nil || len(sites) != 1 || sites[0] != site {
		t.Errorf("Sites after PutSite with a front desk address: %+v, error %v, want the one site as saved", sites, err)
	}
	site.DeskMail = ""
	if err := s.PutSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	if sites, err := s.Sites(ctx); err != nil || len(sites) != 1 || sites[0] != site {
		t.Errorf("Sites after PutSite without a front desk address: %+v, error %v, want the one site as saved", sites, err)
	}
}
