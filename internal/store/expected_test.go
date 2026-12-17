package store

import (
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// A host's answer to the US person question is stored with the expected
// guest entry, and it becomes the answer of a guest who was not asked.
func TestAnExpectedGuestsAnswerAhead(t *testing.T) {
	t.Parallel()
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

	// The detail says the guest is a US person. A guest who was not asked
	// gets the entry's answer instead, and a guest who answered keeps their
	// own answer.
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

	// A guest who was not asked is rejected when the entry has no answer,
	// when there is no entry, or when the entry is for another name. Nothing
	// is stored or removed.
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
	// A retry of a check-in that is already stored is still treated as a
	// retry, even though its entry has been removed.
	if again, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.ID, ada.ID, false, t0); err != nil || !again {
		t.Errorf("the retry: %v, %v", again, err)
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("the record: %+v", report)
	}
}

// An email address that a host entered is used for the visit when the guest
// gives none. An address the guest gives takes precedence. An entry that has
// been removed, or that belongs to another site or another name, supplies no
// address.
func TestAnExpectedGuestsEmailAhead(t *testing.T) {
	t.Parallel()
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
	// A check-in removes the entry it names at its own site, and no other
	// entry.
	if left, err := f.ExpectedGuests(ctx, nil); err != nil || len(left) != 1 || left[0].ID != away.ID {
		t.Errorf("entries left: %+v, %v", left, err)
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("the record: %+v", report)
	}
}

func TestExpectedGuests(t *testing.T) {
	t.Parallel()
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

	// The tablet's list holds its site's guests for the day, sorted by name
	// without regard to case.
	if got := names(f.ExpectedOn(ctx, "NYC", today)); got != "aaron Zed; Ada Lovelace; " {
		t.Errorf("expected at NYC today: %s", got)
	}
	// The staff list covers every site (nil), a Host's sites, or no site (an
	// empty list).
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

	// A check-in that names an expected guest removes that entry.
	if _, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.ID, ada.ID, true, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ExpectedGuest(ctx, ada.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("the guest who checked in is still expected: %v", err)
	}
	// A tablet does not remove an expected guest of another site. A rejected
	// check-in removes no entry, and neither does a retry of a check-in that
	// is already stored.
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

	// After midnight the expected guests of earlier days at that site are
	// removed, and running the job again removes nothing.
	if n, err := f.ExpireExpected(ctx, "NYC", today); err != nil || n != 1 {
		t.Errorf("expired: %d, %v", n, err)
	}
	if n, err := f.ExpireExpected(ctx, "NYC", today); err != nil || n != 0 {
		t.Errorf("expired again: %d, %v", n, err)
	}
	if got := names(f.ExpectedGuests(ctx, nil)); got != "Other Site; Tom Morrow; " {
		t.Errorf("after midnight: %s", got)
	}

	// Expected guests are not in the hash chain: the record holds only the
	// published text and the two check-ins.
	if report := f.verify(t, nil); !report.OK() || report.Events != 3 {
		t.Errorf("the record: %+v", report)
	}
}

func TestValidExpectedID(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	// The visit is closed for the tablet too: it is not on the tablet's
	// list, and the tablet cannot undo the check-out. The midnight close
	// finds nothing left to close.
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

// When a Host picks one of the site's people, that person is stored with
// the entry as they were at that time. An entry whose host is only a typed
// name has no person.
func TestAnExpectedGuestsPerson(t *testing.T) {
	t.Parallel()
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
