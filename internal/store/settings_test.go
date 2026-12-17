package store

import (
	"errors"
	"slices"
	"testing"
	"time"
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
	// Saving an existing site again keeps its position: the first site stays
	// first.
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

	// A site with a tablet cannot be removed until the tablet is revoked. Its
	// visits stay in the record after the removal. Every visit that was still
	// open is closed by the system at the time of the removal, because the
	// midnight close would never reach it.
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
