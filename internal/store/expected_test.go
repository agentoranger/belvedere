package store

import (
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// A host's answer to the US person question is kept with the entry, and is
// the answer of the guest who was not asked.
func TestAnExpectedGuestsAnswerAhead(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	yes, no := true, false
	enter := func(name string, answer *bool) Expected {
		t.Helper()
		e, err := f.Expect(ctx, Expected{Site: f.kiosk.Site, Day: "2026-12-10", Name: name, Host: "Sam Host", Purpose: "Meeting", EnteredBy: "The here", USPerson: answer}, t0)
		if err != nil {
			t.Fatal(err)
		}
		got, err := f.ExpectedGuest(ctx, e.ID)
		if err != nil || (got.USPerson == nil) != (answer == nil) || answer != nil && *got.USPerson != *answer {
			t.Fatalf("%s as stored: %+v, %v", name, got, err)
		}
		return e
	}
	ada, bob, cy, dee := enter("Ada Lovelace", &no), enter("Bob Asked", nil), enter("Cy Young", &yes), enter("Dee Dee", &yes)

	// The detail says a US person. A guest who was not asked has the entry's
	// answer in its place, and one who answered keeps their own.
	if _, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.ID, ada.ID, false, t0); err != nil {
		t.Fatal(err)
	}
	own := detail(2, "Cy Young")
	own.USPerson = false
	if _, err := f.CheckIn(ctx, f.kiosk, own, f.nda.ID, cy.ID, true, t0); err != nil {
		t.Fatal(err)
	}
	visits, err := f.Visits(ctx, Filter{})
	if err != nil || len(visits) != 2 || visits[0].Detail.USPerson || visits[1].Detail.USPerson {
		t.Errorf("stored: %+v, %v", visits, err)
	}

	// Without an answer in the entry, without the entry, or with the entry of
	// another name, a guest who was not asked is refused, and nothing is
	// stored or removed.
	for why, entry := range map[string]string{"an entry without an answer": bob.ID, "an entry that is used up": ada.ID, "another guest's entry": dee.ID, "no entry": ""} {
		if _, err := f.CheckIn(ctx, f.kiosk, detail(3, "Bob Asked"), f.nda.ID, entry, false, t0); !errors.Is(err, ErrUnanswered) {
			t.Errorf("%s: %v", why, err)
		}
	}
	for _, kept := range []Expected{bob, dee} {
		if _, err := f.ExpectedGuest(ctx, kept.ID); err != nil {
			t.Errorf("the entry of a refused check-in: %v", err)
		}
	}
	if visits, err := f.Visits(ctx, Filter{}); err != nil || len(visits) != 2 {
		t.Errorf("after the refusals: %+v, %v", visits, err)
	}
	// The retry of a check-in that is stored is a retry, though its entry is
	// gone.
	if again, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.ID, ada.ID, false, t0); err != nil || !again {
		t.Errorf("the retry: %v, %v", again, err)
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("the record: %+v", report)
	}
}

// An email address a host entered is the visit's where the guest gave
// none. A guest's own stands, and an entry that is gone, another site's or
// another name's gives nothing.
func TestAnExpectedGuestsEmailAhead(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	enter := func(name string) Expected {
		t.Helper()
		e, err := f.Expect(ctx, Expected{Site: f.kiosk.Site, Day: "2026-12-10", Name: name, Email: "ahead@example.org", Host: "Sam Host", Purpose: "Meeting", EnteredBy: "The here"}, t0)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := f.ExpectedGuest(ctx, e.ID); err != nil || got.Email != "ahead@example.org" || got.USPerson != nil {
			t.Fatalf("%s as stored: %+v, %v", name, got, err)
		}
		return e
	}
	ada, cy, bea := enter("Ada Lovelace"), enter("Cy Young"), enter("Bea Arthur")
	away, err := f.Expect(ctx, Expected{Site: "PIT", Day: "2026-12-10", Name: "Gil Away", Email: "ahead@example.org", Host: "Sam Host", Purpose: "Meeting", EnteredBy: "The here"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	own := detail(2, "Cy Young")
	own.Email = "cy@example.org"
	for _, in := range []struct {
		detail visit.Detail
		entry  string
	}{{detail(1, "Ada Lovelace"), ada.ID}, {own, cy.ID}, {detail(3, "Di Lane"), ada.ID}, {detail(4, "Ed Moses"), ""},
		{detail(5, "Flo Other"), bea.ID}, {detail(6, "Gil Away"), away.ID}} {
		if _, err := f.CheckIn(ctx, f.kiosk, in.detail, f.nda.ID, in.entry, true, t0); err != nil {
			t.Fatalf("%s: %v", in.detail.Name, err)
		}
	}
	visits, err := f.Visits(ctx, Filter{})
	emails := map[string]string{}
	for _, v := range visits {
		emails[v.Detail.Name] = v.Detail.Email
	}
	want := map[string]string{"Ada Lovelace": "ahead@example.org", "Cy Young": "cy@example.org", "Di Lane": "", "Ed Moses": "", "Flo Other": "", "Gil Away": ""}
	if err != nil || !maps.Equal(emails, want) {
		t.Errorf("stored: %v, %v", emails, err)
	}
	// A check-in uses up the entry it names at its own site, and no other.
	if left, err := f.ExpectedGuests(ctx, nil); err != nil || len(left) != 1 || left[0].ID != away.ID {
		t.Errorf("entries left: %+v, %v", left, err)
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("the record: %+v", report)
	}
}

func TestExpectedGuests(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	const today, tomorrow, yesterday = "2026-12-10", "2026-12-11", "2026-12-09"
	expect := func(site, day, name string) Expected {
		t.Helper()
		e, err := f.Expect(ctx, Expected{Site: site, Day: day, Name: name, Company: "Acme", Host: "Sam Host", Purpose: "Meeting", EnteredBy: "The here"}, t0)
		if err != nil || !ValidExpectedID(e.ID) {
			t.Fatalf("expect %s: %+v, %v", name, e, err)
		}
		return e
	}
	names := func(list []Expected, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		text := ""
		for _, e := range list {
			text += e.Name + "; "
		}
		return text
	}
	ada := expect("NYC", today, "Ada Lovelace")
	expect("NYC", tomorrow, "Tom Morrow")
	expect("NYC", yesterday, "Yes Terday")
	other := expect("STL", today, "Other Site")
	zed := expect("NYC", today, "aaron Zed")

	// The tablet's list is its site's and its day's, by name whatever the case.
	if got := names(f.ExpectedOn(ctx, "NYC", today)); got != "aaron Zed; Ada Lovelace; " {
		t.Errorf("expected at NYC today: %s", got)
	}
	// The staff list is every site's, a Host's sites', or nobody's.
	if got := names(f.ExpectedGuests(ctx, nil)); got != "Yes Terday; aaron Zed; Ada Lovelace; Other Site; Tom Morrow; " {
		t.Errorf("everyone expected: %s", got)
	}
	if got := names(f.ExpectedGuests(ctx, []string{"STL"})); got != "Other Site; " {
		t.Errorf("expected at STL: %s", got)
	}
	if got := names(f.ExpectedGuests(ctx, []string{})); got != "" {
		t.Errorf("expected at no site: %s", got)
	}
	if got, err := f.ExpectedGuest(ctx, ada.ID); err != nil || got.Name != "Ada Lovelace" || got.Site != "NYC" || got.Day != today || got.EnteredBy != "The here" || !got.EnteredAt.Equal(t0) {
		t.Errorf("one guest: %+v, %v, want %+v", got, err, ada)
	}

	// The check-in that names an expected guest removes it.
	if _, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.ID, ada.ID, true, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ExpectedGuest(ctx, ada.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("the guest who checked in is still expected: %v", err)
	}
	// A tablet removes no guest of another site, a refused check-in removes
	// none, and neither does the retry of a check-in that is stored.
	if _, err := f.CheckIn(ctx, f.kiosk, detail(2, "Mallory"), f.nda.ID, other.ID, true, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CheckIn(ctx, f.kiosk, detail(3, "Aaron Zed"), f.nda.ID+1, zed.ID, true, t0); !errors.Is(err, ErrStaleNDA) {
		t.Fatalf("a check-in under another text: %v", err)
	}
	if again, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.ID, zed.ID, true, t0); err != nil || !again {
		t.Fatalf("the retry: %+v, %v", again, err)
	}
	if got := names(f.ExpectedGuests(ctx, nil)); got != "Yes Terday; aaron Zed; Other Site; Tom Morrow; " {
		t.Errorf("still expected: %s", got)
	}

	if err := f.RemoveExpected(ctx, zed.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveExpected(ctx, zed.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a guest removed twice: %v", err)
	}

	// After midnight the guests of the days before are gone, at that site,
	// and the job run again finds nothing.
	if n, err := f.ExpireExpected(ctx, "NYC", today); err != nil || n != 1 {
		t.Errorf("expired: %d, %v", n, err)
	}
	if n, err := f.ExpireExpected(ctx, "NYC", today); err != nil || n != 0 {
		t.Errorf("expired again: %d, %v", n, err)
	}
	if got := names(f.ExpectedGuests(ctx, nil)); got != "Other Site; Tom Morrow; " {
		t.Errorf("after midnight: %s", got)
	}

	// None of it is in the chain: the record holds the published text and the two check-ins.
	if report := f.verify(t, nil); !report.OK() || report.Events != 3 {
		t.Errorf("the record: %+v", report)
	}
}

func TestValidExpectedID(t *testing.T) {
	for id, want := range map[string]bool{
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ": true,
		"22334455667722334455667722": true,
		"":                           false,
		"ABCDEFGHIJKLMNOPQRSTUVWXY":  false,
		"abcdefghijklmnopqrstuvwxyz": false,
		"ABCDEFGHIJKLMNOPQRSTUVWXY1": false,
		"ABCDEFGHIJKLMNOPQRSTUVWX/.": false,
	} {
		if ValidExpectedID(id) != want {
			t.Errorf("%q: %v", id, !want)
		}
	}
}

func TestStaffCheckOut(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Jane Doe", t0)
	left := t0.Add(time.Hour)

	staff, elsewhere := User{Role: RoleAdministrator}, User{Role: RoleHost, Sites: []string{"STL"}}
	if err := f.StaffCheckOut(ctx, id(2), staff, left); !errors.Is(err, ErrNotFound) {
		t.Errorf("a visit that never was: %v", err)
	}
	if err := f.StaffCheckOut(ctx, id(1), elsewhere, left); !errors.Is(err, ErrNotFound) {
		t.Errorf("a visit of a site the Host does not reach: %v", err)
	}
	if err := f.StaffCheckOut(ctx, id(1), User{Role: RoleHost, Sites: []string{"NYC"}}, left); err != nil {
		t.Fatal(err)
	}
	if err := f.StaffCheckOut(ctx, id(1), staff, left); !errors.Is(err, ErrNotOpen) {
		t.Errorf("a visit closed twice: %v", err)
	}
	if err := f.StaffCheckOut(ctx, id(1), elsewhere, left); !errors.Is(err, ErrNotFound) {
		t.Errorf("a closed visit of a site the Host does not reach: %v", err)
	}

	rec, err := f.Record(ctx, id(1))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Visit.State != StateClosedByStaff || !rec.Visit.Ended.Equal(left) {
		t.Errorf("the visit: %s, ended %s", rec.Visit.State, rec.Visit.Ended)
	}
	if last := rec.Events[len(rec.Events)-1]; len(rec.Events) != 2 || last.Type != visit.StaffCheckOut || last.KioskID != 0 || last.Site != "NYC" {
		t.Errorf("the events: %+v", rec.Events)
	}
	// It is closed for the tablet too: not on its list, and not to be undone
	// there. Midnight finds nothing left to close.
	if list, err := f.OpenVisits(ctx, "NYC", midnight); err != nil || len(list) != 0 {
		t.Errorf("the open list: %+v, %v", list, err)
	}
	if err := f.UndoCheckOut(ctx, f.kiosk, id(1), left.Add(time.Second)); !errors.Is(err, ErrUndo) {
		t.Errorf("the tablet undid a staff check-out: %v", err)
	}
	if closed, err := f.AutoClose(ctx, "NYC", midnight.Add(24*time.Hour), midnight.Add(24*time.Hour)); err != nil || closed != 0 {
		t.Errorf("closed at midnight: %d, %v", closed, err)
	}
	if report := f.verify(t, nil); !report.OK() || report.Events != 3 {
		t.Errorf("the record: %+v", report)
	}
}

// The one of the site's people a Host picked is kept with the entry, as
// they were then. An entry whose host is a name alone has nobody.
func TestAnExpectedGuestsPerson(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	picked := Person{Name: "Sam Host", Mail: "sam@example.com", UPN: "sam.host@example.com", Entra: "oid-sam"}
	with, err := f.Expect(ctx, Expected{Site: f.kiosk.Site, Day: "2026-12-10", Name: "Ada Lovelace", Host: "Sam Host", Person: picked, Purpose: "Meeting", EnteredBy: "The here"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	without, err := f.Expect(ctx, Expected{Site: f.kiosk.Site, Day: "2026-12-10", Name: "Bob Asked", Host: "Somebody Typed", Purpose: "Meeting", EnteredBy: "The here"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.ExpectedGuest(ctx, with.ID); err != nil || got.Person != picked || got.Host != "Sam Host" {
		t.Errorf("the entry with a person: %+v, %v", got, err)
	}
	if got, err := f.ExpectedGuest(ctx, without.ID); err != nil || got.Person != (Person{}) || got.Host != "Somebody Typed" {
		t.Errorf("the entry with a name: %+v, %v", got, err)
	}
}
