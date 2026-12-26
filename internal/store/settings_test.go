package store

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
)

func TestSitesKeepOrderAndRemoveSiteRequiresNoKiosk(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t) // one kiosk, enrolled at NYC
	nyc := Site{Code: "NYC", Name: "New York", Zone: "America/New_York"}
	stl := Site{Code: "STL", Name: "Saint Louis", Zone: "America/Chicago"}
	for _, site := range []Site{nyc, stl, {Code: "ANX", Name: "Annex", Zone: "UTC"}} {
		if err := f.PutSite(ctx, site); err != nil {
			t.Fatal(err)
		}
	}
	// Saving an existing site again keeps its position.
	nyc.Name, nyc.Zone = "New York office", "America/Detroit"
	if err := f.PutSite(ctx, nyc); err != nil {
		t.Fatal(err)
	}
	sites, err := f.Sites(ctx)
	if err != nil || len(sites) != 3 || sites[0] != nyc || sites[1] != stl || sites[2].Code != "ANX" {
		t.Fatalf("Sites after NYC was saved a second time: %v, error %v, want the changed NYC, then STL, then ANX", sites, err)
	}

	// Removing a site also removes the data that concerned only its future.
	if err := f.SetSitePeople(ctx, "STL", byName("Grace Hopper")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Expect(ctx, Expected{Site: "STL", Day: "2026-12-11", Name: "Ada Lovelace", Host: "Sam Host", Purpose: "A visit", EnteredBy: "admin"}, t0); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveSite(ctx, "STL", t0); err != nil {
		t.Fatal(err)
	}
	if names, err := f.Suggestions(ctx, "STL"); err != nil || len(names) != 0 {
		t.Errorf("suggestions for the removed site STL: %v, error %v, want none", names, err)
	}
	if guests, err := f.ExpectedGuests(ctx, []string{"STL"}); err != nil || len(guests) != 0 {
		t.Errorf("expected guests at the removed site STL: %v, error %v, want none", guests, err)
	}

	// A site with a tablet cannot be removed until it is revoked. Its visits
	// stay in the record, and open ones are closed by the system at removal,
	// since the midnight close would never reach them.
	f.checkIn(t, 1, "Jane Doe", t0)
	f.checkIn(t, 2, "John Roe", t0)
	if err := f.RemoveSite(ctx, "NYC", t0); !errors.Is(err, ErrInUse) {
		t.Errorf("removing a site with an enrolled kiosk: error %v, want ErrInUse", err)
	}
	if err := f.RevokeKiosk(ctx, f.kiosk.ID, t0); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveSite(ctx, "NYC", t0.Add(time.Hour)); err != nil {
		t.Errorf("removing a site whose kiosk is revoked: %v", err)
	}
	if err := f.RemoveSite(ctx, "NYC", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing a site that was already removed: error %v, want ErrNotFound", err)
	}
	visits, err := f.Visits(ctx, Filter{Site: "NYC"})
	if err != nil || len(visits) != 2 {
		t.Errorf("visits of the removed site NYC: %v, error %v, want 2 visits", visits, err)
	}
	for _, v := range visits {
		if v.State != StateClosedBySystem || !v.Ended.Equal(t0.Add(time.Hour)) {
			t.Errorf("visit %s of the removed site NYC: state %s, ended %s, want it closed by the system at the time of the removal", v.ID, v.State, v.Ended)
		}
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("Verify of the record after a site was removed: report %+v, want OK", report)
	}
	sites, err = f.Sites(ctx)
	if err != nil {
		t.Fatalf("Sites after STL and NYC were removed: %v", err)
	}
	if !slices.EqualFunc(sites, []string{"ANX"}, func(s Site, code string) bool { return s.Code == code }) {
		t.Errorf("sites left after STL and NYC were removed: %v, want only ANX", sites)
	}
}

// Only its visits outlive a site, each with the name of its tablet. A site
// added again under the same code has them and comes last. The people,
// expected guests and Hosts stored for it are gone, so nobody is told of its
// guests or sees them by an earlier assignment. The other site keeps all of
// its own. A tablet that waits for its code keeps a site from being removed,
// too.
func TestSiteAddedAgainHasItsVisitsAndNothingElse(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t) // one kiosk, "Lobby", enrolled at NYC
	dock, _ := enrolled(t, f.Store, "STL", "Dock", nil, t0)
	host, err := f.CreateLocalUser(ctx, "hal", "Hal Host", RoleHost, "", "hash", t0)
	if err != nil {
		t.Fatal(err)
	}
	stl := Site{Code: "STL", Name: "Saint Louis", Zone: "America/Chicago"}
	for _, site := range []Site{{Code: "NYC", Name: "New York", Zone: "America/New_York"}, stl} {
		if err := f.PutSite(ctx, site); err != nil {
			t.Fatal(err)
		}
		if err := f.SetSitePeople(ctx, site.Code, byName("Person at "+site.Code)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Expect(ctx, Expected{Site: site.Code, Day: "2026-12-11", Name: "Ada Lovelace", Host: "Sam Host", Purpose: "A visit", EnteredBy: "admin"}, t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.SetUserSites(ctx, host, []string{"NYC", "STL"}); err != nil {
		t.Fatal(err)
	}
	f.checkIn(t, 1, "Jane Doe", t0)
	if _, err := f.CheckIn(ctx, dock, detail(2, "John Roe"), f.nda.SHA256, "", true, t0); err != nil {
		t.Fatal(err)
	}

	side, _, err := f.CreateKiosk(ctx, "NYC", "Side door", t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RevokeKiosk(ctx, f.kiosk.ID, t0); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveSite(ctx, "NYC", t0); !errors.Is(err, ErrInUse) {
		t.Errorf("removing a site with a kiosk that waits for its code: error %v, want ErrInUse", err)
	}
	if err := f.RevokeKiosk(ctx, side.ID, t0); err != nil {
		t.Fatal(err)
	}
	removed := t0.Add(time.Hour)
	if err := f.RemoveSite(ctx, "NYC", removed); err != nil {
		t.Fatal(err)
	}
	again := Site{Code: "NYC", Name: "Another office", Zone: "America/New_York"}
	if err := f.PutSite(ctx, again); err != nil {
		t.Fatal(err)
	}

	if sites, err := f.Sites(ctx); err != nil || !slices.Equal(sites, []Site{stl, again}) {
		t.Errorf("sites after NYC was removed and added again: %+v, error %v, want STL, then NYC as it was added", sites, err)
	}
	for site, want := range map[string][]string{"NYC": nil, "STL": {"Hal Host", "Person at STL"}} {
		if names, err := f.Suggestions(ctx, site); err != nil || !slices.Equal(names, want) {
			t.Errorf("names suggested at %s after NYC was added again: %v, error %v, want %v", site, names, err, want)
		}
	}
	if guests, err := f.ExpectedGuests(ctx, nil); err != nil || len(guests) != 1 || guests[0].Site != "STL" {
		t.Errorf("expected guests after NYC was added again: %+v, error %v, want only the one at STL", guests, err)
	}
	if hal, err := f.User(ctx, host); err != nil || !slices.Equal(hal.Sites, []string{"STL"}) {
		t.Errorf("sites of the Host of both after NYC was added again: %v, error %v, want only STL", hal.Sites, err)
	}
	for id, want := range map[string]struct {
		kiosk string
		state State
		ended time.Time
	}{
		storetest.VisitID(1): {"Lobby", StateClosedBySystem, removed},
		storetest.VisitID(2): {"Dock", StateOpen, time.Time{}},
	} {
		if r, err := f.Record(ctx, id); err != nil || r.Kiosk != want.kiosk || r.Visit.State != want.state || !r.Visit.Ended.Equal(want.ended) {
			t.Errorf("record of the visit %s: kiosk %q, state %s, ended %s, error %v, want %+v", id, r.Kiosk, r.Visit.State, r.Visit.Ended, err, want)
		}
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("Verify after a site was removed and added again: %+v, want no problems", report)
	}
}

func TestPutSettingsMergesAndRemovesEmptyValues(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := open(t)
	if settings, err := s.Settings(ctx); err != nil || len(settings) != 0 {
		t.Fatalf("Settings of a new database: %v, error %v, want none", settings, err)
	}
	if err := s.PutSettings(ctx, map[string]string{"organization": "Example Aerospace", "retention_days": "90"}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSettings(ctx, map[string]string{"organization": "", "retention_days": "30", "address": "https://visitor.example.com"}); err != nil {
		t.Fatal(err)
	}
	settings, err := s.Settings(ctx)
	if err != nil || len(settings) != 2 || settings["retention_days"] != "30" || settings["address"] != "https://visitor.example.com" {
		t.Errorf("Settings after the second PutSettings: %v, error %v, want retention_days 30, the address and no organization", settings, err)
	}
}
