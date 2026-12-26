package store

import (
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// A host's answer to the US person question is stored with the expected
// guest entry, and it becomes the answer of a guest who was not asked.
func TestCheckInUsesExpectedGuestUSPersonAnswer(t *testing.T) {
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
			t.Fatalf("expected guest %s read back as %+v, error %v, want the US person answer as entered", name, got, err)
		}
		return e
	}
	ada, bob, cy, dee := enter("Ada Lovelace", &no), enter("Bob Asked", nil), enter("Cy Young", &yes), enter("Dee Dee", &yes)

	// detail says US person: a guest not asked gets the entry's answer, and
	// a guest who answered keeps their own.
	if _, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.SHA256, ada.ID, false, t0); err != nil {
		t.Fatal(err)
	}
	own := detail(2, "Cy Young")
	own.USPerson = false
	if _, err := f.CheckIn(ctx, f.kiosk, own, f.nda.SHA256, cy.ID, true, t0); err != nil {
		t.Fatal(err)
	}
	visits, err := f.Visits(ctx, Filter{})
	if err != nil || len(visits) != 2 || visits[0].Detail.USPerson || visits[1].Detail.USPerson {
		t.Errorf("visits after two check-ins: %+v, error %v, want 2 visits with USPerson false", visits, err)
	}

	// Without an answer from a usable entry, a guest not asked is rejected,
	// and nothing is stored or removed.
	for why, entry := range map[string]string{"an entry without an answer": bob.ID, "an entry already used by a check-in": ada.ID, "another guest's entry": dee.ID, "no entry": ""} {
		if _, err := f.CheckIn(ctx, f.kiosk, detail(3, "Bob Asked"), f.nda.SHA256, entry, false, t0); !errors.Is(err, ErrUnanswered) {
			t.Errorf("check-in of a guest who was not asked, with %s: error %v, want ErrUnanswered", why, err)
		}
	}
	for _, kept := range []Expected{bob, dee} {
		if _, err := f.ExpectedGuest(ctx, kept.ID); err != nil {
			t.Errorf("reading an entry after the rejected check-ins: error %v, want the entry kept", err)
		}
	}
	if visits, err := f.Visits(ctx, Filter{}); err != nil || len(visits) != 2 {
		t.Errorf("visits after the rejected check-ins: %+v, error %v, want 2 visits", visits, err)
	}
	// A retry is still a retry after its entry is removed.
	if again, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.SHA256, ada.ID, false, t0); err != nil || !again {
		t.Errorf("retry of a stored check-in whose entry was removed: repeat %v, error %v, want true and no error", again, err)
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("Verify of the record: report %+v, want OK", report)
	}
}

// A host-entered email is used when the guest gives none; the guest's own
// wins, and an entry that is removed or of another site or name gives none.
func TestCheckInUsesExpectedGuestEmail(t *testing.T) {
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
			t.Fatalf("expected guest %s read back as %+v, error %v, want email ahead@example.org and no US person answer", name, got, err)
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
		if _, err := f.CheckIn(ctx, f.kiosk, in.detail, f.nda.SHA256, in.entry, true, t0); err != nil {
			t.Fatalf("check-in of %s: %v", in.detail.Name, err)
		}
	}
	visits, err := f.Visits(ctx, Filter{})
	emails := map[string]string{}
	for _, v := range visits {
		emails[v.Detail.Name] = v.Detail.Email
	}
	want := map[string]string{"Ada Lovelace": "ahead@example.org", "Cy Young": "cy@example.org", "Di Lane": "", "Ed Moses": "", "Flo Other": "", "Gil Away": ""}
	if err != nil || !maps.Equal(emails, want) {
		t.Errorf("emails of the stored visits by guest name: %v, error %v, want ahead@example.org for Ada Lovelace, cy@example.org for Cy Young and none for the others", emails, err)
	}
	// A check-in removes only the entry it names at its own site.
	if left, err := f.ExpectedGuests(ctx, nil); err != nil || len(left) != 1 || left[0].ID != away.ID {
		t.Errorf("expected guests left after the check-ins: %+v, error %v, want only the entry at PIT", left, err)
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("Verify of the record: report %+v, want OK", report)
	}
}

// Several guests of one name are expected. A check-in uses the entry that it
// names and no other, and one that names none uses none: found by its name, an
// entry would give one guest the US person answer, the email address and the
// host of another, and take the other off the list.
func TestCheckInUsesOnlyTheEntryItNamesAmongNamesakes(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	sam, pat := Person{Name: "Sam Host", Mail: "sam@example.com"}, Person{Name: "Pat Host", Mail: "pat@example.com"}
	enter := func(day string, host Person, email string, answer bool) Expected {
		t.Helper()
		e, err := f.Expect(ctx, Expected{Site: f.kiosk.Site, Day: day, Name: "Ada Lovelace", Company: "Analytical Engines", Email: email,
			Host: host.Name, Person: host, Purpose: "Meeting", EnteredBy: "The here", USPerson: &answer}, t0)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	sams := enter("2026-12-10", sam, "one@example.org", true)
	pats := enter("2026-12-10", pat, "two@example.org", false)
	later := enter("2026-12-11", sam, "one@example.org", true)

	// The first guest typed the form, for the host of an entry. The second
	// comes from Pat's entry and has deleted its company from the form. The
	// third names that entry too, and is asked for the answer it held.
	second := detail(2, "Ada Lovelace")
	second.Host, second.Company = pat.Name, ""
	for _, in := range []struct {
		detail   visit.Detail
		entry    string
		answered bool
		want     error
	}{
		{detail(1, "Ada Lovelace"), "", true, nil},
		{second, pats.ID, false, nil},
		{detail(3, "Ada Lovelace"), pats.ID, false, ErrUnanswered},
		{detail(3, "Ada Lovelace"), pats.ID, true, nil},
	} {
		if repeat, err := f.CheckIn(ctx, f.kiosk, in.detail, f.nda.SHA256, in.entry, in.answered, t0); !errors.Is(err, in.want) || repeat {
			t.Fatalf("check-in %s that names the entry %q, answered %v: repeat %v, error %v, want false and %v", in.detail.VisitID, in.entry, in.answered, repeat, err, in.want)
		}
	}

	arrivals, err := f.Arrivals(ctx, 0, 10)
	if err != nil || len(arrivals) != 3 {
		t.Fatalf("Arrivals after three check-ins: %+v, error %v, want 3 arrivals", arrivals, err)
	}
	for i, want := range []struct {
		company, email string
		usPerson       bool
		person         Person
	}{{"Acme", "", true, Person{}}, {"", "two@example.org", false, pat}, {"Acme", "", true, Person{}}} {
		v, err := f.Visit(ctx, arrivals[i].VisitID)
		if d := v.Detail; err != nil || d.Company != want.company || d.Email != want.email || d.USPerson != want.usPerson || arrivals[i].Person != want.person {
			t.Errorf("visit %d: details %+v, person to notify %+v, error %v, want %+v", i+1, d, arrivals[i].Person, err, want)
		}
	}
	if left, err := f.ExpectedGuests(ctx, nil); err != nil || len(left) != 2 || left[0].ID != sams.ID || left[1].ID != later.ID {
		t.Errorf("expected guests after the check-ins: %+v, error %v, want Sam's entries of both days", left, err)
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
			t.Fatalf("Expect for %s: entry %+v, error %v, want an entry with a valid id", name, e, err)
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

	// The tablet's list is its site's day, sorted by name ignoring case.
	if got := names(f.ExpectedOn(ctx, "NYC", today)); got != "aaron Zed; Ada Lovelace; " {
		t.Errorf("expected guests at NYC today: %s, want \"aaron Zed; Ada Lovelace; \"", got)
	}
	// The staff list covers every site (nil), a Host's sites, or no site (an
	// empty list).
	if got := names(f.ExpectedGuests(ctx, nil)); got != "Yes Terday; aaron Zed; Ada Lovelace; Other Site; Tom Morrow; " {
		t.Errorf("expected guests at every site: %s, want \"Yes Terday; aaron Zed; Ada Lovelace; Other Site; Tom Morrow; \"", got)
	}
	if got := names(f.ExpectedGuests(ctx, []string{"STL"})); got != "Other Site; " {
		t.Errorf("expected guests at STL: %s, want \"Other Site; \"", got)
	}
	if got := names(f.ExpectedGuests(ctx, []string{})); got != "" {
		t.Errorf("expected guests for an empty list of sites: %s, want none", got)
	}
	if got, err := f.ExpectedGuest(ctx, ada.ID); err != nil || got.Name != "Ada Lovelace" || got.Site != "NYC" || got.Day != today || got.EnteredBy != "The here" || !got.EnteredAt.Equal(t0) {
		t.Errorf("ExpectedGuest for Ada Lovelace: %+v, error %v, want %+v", got, err, ada)
	}

	// A check-in that names an expected guest removes that entry.
	if _, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.SHA256, ada.ID, true, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ExpectedGuest(ctx, ada.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("reading the entry of the guest who checked in: error %v, want ErrNotFound", err)
	}
	// No entry is removed by a check-in at another site, a rejected
	// check-in, or a retry.
	if _, err := f.CheckIn(ctx, f.kiosk, detail(2, "Mallory"), f.nda.SHA256, other.ID, true, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CheckIn(ctx, f.kiosk, detail(3, "Aaron Zed"), "another text's digest", zed.ID, true, t0); !errors.Is(err, ErrStaleNDA) {
		t.Fatalf("check-in that names an NDA text other than the current one: error %v, want ErrStaleNDA", err)
	}
	if again, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.SHA256, zed.ID, true, t0); err != nil || !again {
		t.Fatalf("retry of a stored check-in that names another entry: repeat %+v, error %v, want true and no error", again, err)
	}
	if got := names(f.ExpectedGuests(ctx, nil)); got != "Yes Terday; aaron Zed; Other Site; Tom Morrow; " {
		t.Errorf("expected guests after the check-ins: %s, want \"Yes Terday; aaron Zed; Other Site; Tom Morrow; \"", got)
	}

	// To a Host, an entry at a site not assigned to them does not exist.
	for _, sites := range [][]string{nil, {"STL"}, {"STL", "PIT"}} {
		if err := f.RemoveExpected(ctx, zed.ID, User{Role: RoleHost, Sites: sites}); !errors.Is(err, ErrNotFound) {
			t.Errorf("a Host of the sites %v removing an expected guest at NYC: error %v, want ErrNotFound", sites, err)
		}
	}
	if got := names(f.ExpectedGuests(ctx, nil)); got != "Yes Terday; aaron Zed; Other Site; Tom Morrow; " {
		t.Fatalf("expected guests after Hosts of other sites removed one at NYC: %s, want the same four as before", got)
	}
	if err := f.RemoveExpected(ctx, zed.ID, User{Role: RoleHost, Sites: []string{"STL", "NYC"}}); err != nil {
		t.Fatalf("a Host of STL and NYC removing an expected guest at NYC: %v", err)
	}
	if err := f.RemoveExpected(ctx, zed.ID, User{Role: RoleAdministrator}); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing an expected guest a second time: error %v, want ErrNotFound", err)
	}

	// ExpireExpected removes the site's earlier days, once.
	if n, err := f.ExpireExpected(ctx, "NYC", today); err != nil || n != 1 {
		t.Errorf("ExpireExpected for NYC: removed %d, error %v, want 1", n, err)
	}
	if n, err := f.ExpireExpected(ctx, "NYC", today); err != nil || n != 0 {
		t.Errorf("second ExpireExpected for NYC: removed %d, error %v, want 0", n, err)
	}
	if got := names(f.ExpectedGuests(ctx, nil)); got != "Other Site; Tom Morrow; " {
		t.Errorf("expected guests after ExpireExpected: %s, want \"Other Site; Tom Morrow; \"", got)
	}

	// Expected guests are not in the hash chain: the record holds only the
	// published text and the two check-ins.
	if report := f.verify(t, nil); !report.OK() || report.Events != 3 {
		t.Errorf("Verify of the record: report %+v, want OK with 3 events", report)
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
		if got := ValidExpectedID(id); got != want {
			t.Errorf("ValidExpectedID(%q) = %v, want %v", id, got, want)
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
	if err := f.StaffCheckOut(ctx, storetest.VisitID(2), staff, left); !errors.Is(err, ErrNotFound) {
		t.Errorf("staff check-out of a visit that does not exist: error %v, want ErrNotFound", err)
	}
	if err := f.StaffCheckOut(ctx, storetest.VisitID(1), elsewhere, left); !errors.Is(err, ErrNotFound) {
		t.Errorf("staff check-out by a Host without access to the visit's site: error %v, want ErrNotFound", err)
	}
	if err := f.StaffCheckOut(ctx, storetest.VisitID(1), User{Role: RoleHost, Sites: []string{"NYC"}}, left); err != nil {
		t.Fatal(err)
	}
	if err := f.StaffCheckOut(ctx, storetest.VisitID(1), staff, left); !errors.Is(err, ErrNotOpen) {
		t.Errorf("staff check-out of a visit that is already closed: error %v, want ErrNotOpen", err)
	}
	if err := f.StaffCheckOut(ctx, storetest.VisitID(1), elsewhere, left); !errors.Is(err, ErrNotFound) {
		t.Errorf("staff check-out of a closed visit by a Host without access to its site: error %v, want ErrNotFound", err)
	}

	rec, err := f.Record(ctx, storetest.VisitID(1))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Visit.State != StateClosedByStaff || !rec.Visit.Ended.Equal(left) {
		t.Errorf("visit after the staff check-out: state %s, ended %s, want closed by staff at the time of the check-out", rec.Visit.State, rec.Visit.Ended)
	}
	if last := rec.Events[len(rec.Events)-1]; len(rec.Events) != 2 || last.Type != visit.StaffCheckOut || last.KioskID != 0 || last.Site != "NYC" {
		t.Errorf("events of the visit: %+v, want 2, the last one a staff check-out at NYC without a kiosk", rec.Events)
	}
	// The tablet cannot list or undo it, and the midnight close skips it.
	if list, err := f.OpenVisits(ctx, "NYC", midnight); err != nil || len(list) != 0 {
		t.Errorf("open visits at NYC after the staff check-out: %+v, error %v, want none", list, err)
	}
	if err := f.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(1), left.Add(time.Second)); !errors.Is(err, ErrUndo) {
		t.Errorf("undo of a staff check-out from the kiosk: error %v, want ErrUndo", err)
	}
	if closed, err := f.AutoClose(ctx, "NYC", midnight.Add(24*time.Hour), midnight.Add(24*time.Hour)); err != nil || closed != 0 {
		t.Errorf("AutoClose at the next midnight: closed %d, error %v, want 0", closed, err)
	}
	if report := f.verify(t, nil); !report.OK() || report.Events != 3 {
		t.Errorf("Verify of the record: report %+v, want OK with 3 events", report)
	}
}

// A picked person is stored with the entry as they were then; a typed host
// name has no person.
func TestExpectStoresPickedPerson(t *testing.T) {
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
		t.Errorf("entry with a picked person read back: %+v, error %v, want the person as entered and host Sam Host", got, err)
	}
	if got, err := f.ExpectedGuest(ctx, without.ID); err != nil || got.Person != (Person{}) || got.Host != "Somebody Typed" {
		t.Errorf("entry with a typed host name read back: %+v, error %v, want no person and host Somebody Typed", got, err)
	}
}
