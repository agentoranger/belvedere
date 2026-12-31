package settings

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/png"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/web"
)

// A site's times are written in its own zone. Those of a site that was
// removed since are written in the installation's zone, which is the first
// site's, or UTC for an installation without a site.
func TestZoneOfASiteAndOfOneThatWasRemoved(t *testing.T) {
	t.Parallel()
	east, west := time.FixedZone("East", 9*3600), time.FixedZone("West", -6*3600)
	now := &Current{Sites: []Site{{Code: "east", Zone: east}, {Code: "west", Zone: west}}}
	for code, want := range map[string]*time.Location{"east": east, "west": west, "gone": east, "": east} {
		if got := now.ZoneOf(code); got != want {
			t.Errorf("the zone of the site %q is %v, want %v", code, got, want)
		}
	}
	if got := (&Current{}).ZoneOf("east"); got != time.UTC {
		t.Errorf("without a site, the zone of a site's times is %v, want UTC", got)
	}
}

// library opens a media library in a temporary data directory.
func library(t *testing.T) *media.Library {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	library, err := media.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	return library
}

func load(t *testing.T) (*Live, *store.Store) {
	t.Helper()
	db := storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open)
	live, err := Load(t.Context(), db, "v1.2.3", library(t))
	if err != nil {
		t.Fatal(err)
	}
	return live, db
}

func TestNewInstallationUsesDefaults(t *testing.T) {
	t.Parallel()
	live, _ := load(t)
	now := live.Get()
	if len(now.Sites) != 0 || now.Organization != "" || now.Address != nil || now.Retention != 0 || now.Mode != web.ModeLight || now.Theme != web.DefaultTheme() {
		t.Errorf("settings of a new installation: %+v, want no sites, no organization, no address, no retention, light mode and the default theme", now)
	}
	if now.Zone() != time.UTC || now.Headline() != "Belvedere" || now.Callback() != "" || now.RetentionDays() != 0 || now.Look == "" {
		t.Errorf("defaults of a new installation: zone %v, headline %q, callback %q, retention days %d, stylesheet name (Look) %q, want UTC, \"Belvedere\", \"\", 0 and a name that is not empty", now.Zone(), now.Headline(), now.Callback(), now.RetentionDays(), now.Look)
	}
}

func TestSavedSettingsAreReadBack(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	live, db := load(t)
	before := live.Get()

	if err := live.SaveSite(ctx, "NYC", "", "America/New_York", ""); err != nil {
		t.Fatal(err)
	}
	if err := live.SaveSite(ctx, "STL", " Saint   Louis ", " America/Chicago ", ""); err != nil {
		t.Fatal(err)
	}
	if err := live.SaveGeneral(ctx, General{Organization: "Example Aerospace", Address: "https://visitor.example.com/", Retention: "90"}); err != nil {
		t.Fatal(err)
	}
	now := live.Get()
	// A settings snapshot never changes: a reader that holds one keeps
	// using it unchanged.
	if len(before.Sites) != 0 || before.Organization != "" {
		t.Errorf("the settings snapshot taken before the saves has changed: %+v", before)
	}
	nyc, _ := now.Site("NYC")
	stl, _ := now.Site("STL")
	if nyc.Label() != "NYC" || stl.Label() != "Saint Louis (STL)" || stl.Zone.String() != "America/Chicago" || now.Zone().String() != "America/New_York" {
		t.Errorf("sites after SaveSite: NYC %+v, STL %+v, want the labels \"NYC\" and \"Saint Louis (STL)\", the zone America/Chicago for STL and America/New_York from Zone()", nyc, stl)
	}
	if now.Headline() != "Example Aerospace" || now.Callback() != "https://visitor.example.com/admin/callback" || now.Retention != 90*24*time.Hour {
		t.Errorf("settings after SaveGeneral: %+v, want the headline Example Aerospace, the callback https://visitor.example.com/admin/callback and a retention of 90 days", now)
	}
	// A site's day starts at its own midnight.
	noon := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if got := stl.Midnight(noon).UTC(); got != time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC) {
		t.Errorf("Midnight at STL for 2026-12-10 17:00 UTC: %v, want 2026-12-10 06:00 UTC", got)
	}
	// Havana's clock jumps from midnight to 1:00 on the day daylight saving
	// time starts. The date is still that day, and the day starts at 1:00.
	havana, err := time.LoadLocation("America/Havana")
	if err != nil {
		t.Fatal(err)
	}
	skipped := Site{Code: "HAV", Zone: havana}
	if got := skipped.Day(time.Date(2026, 3, 8, 12, 0, 0, 0, time.UTC)); got != "2026-03-08" {
		t.Errorf("Day at a site whose clock skips midnight (America/Havana on 2026-03-08): %s, want 2026-03-08", got)
	}
	if got := skipped.Midnight(time.Date(2026, 3, 8, 12, 0, 0, 0, time.UTC)).UTC(); got != time.Date(2026, 3, 8, 5, 0, 0, 0, time.UTC) {
		t.Errorf("Midnight at a site whose clock skips midnight (America/Havana on 2026-03-08): %v, want 2026-03-08 05:00 UTC", got)
	}
	if got := skipped.Midnight(time.Date(2026, 3, 9, 12, 0, 0, 0, time.UTC)).UTC(); got != time.Date(2026, 3, 9, 4, 0, 0, 0, time.UTC) {
		t.Errorf("Midnight at the same site on the next day, 2026-03-09: %v, want 2026-03-09 04:00 UTC", got)
	}
	if got := stl.Day(noon); got != "2026-12-10" {
		t.Errorf("Day at STL for 2026-12-10 17:00 UTC: %s, want 2026-12-10", got)
	}

	// The stylesheets' name changes when something a page shows changes,
	// and only then.
	look := now.Look
	if err := live.SaveGeneral(ctx, General{Organization: "Example Aerospace", Address: "https://visitor.example.com", Retention: "30"}); err != nil {
		t.Fatal(err)
	}
	if live.Get().Look != look {
		t.Error("the stylesheet name (Look) changed when only the retention period changed")
	}
	if err := live.SaveTheme(ctx, web.Presets[2].Theme); err != nil {
		t.Fatal(err)
	}
	if live.Get().Look == look || live.Get().Theme != web.Presets[2].Theme {
		t.Error("after SaveTheme the stylesheet name (Look) is unchanged, or the theme was not saved")
	}
	// The mode is a separate setting: saving the mode leaves the theme
	// unchanged, and saving the theme leaves the mode unchanged.
	look = live.Get().Look
	if err := errors.Join(live.SaveMode(ctx, web.ModeDark), live.SaveTheme(ctx, web.Presets[1].Theme)); err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Mode != web.ModeDark || now.Theme != web.Presets[1].Theme || now.Look == look || !strings.HasPrefix(now.Sheets().Rules, ":root{color-scheme:dark;") {
		t.Errorf("after SaveMode and SaveTheme: mode %q, theme %+v, want dark mode, the saved theme, a new stylesheet name (Look) and CSS that starts with :root{color-scheme:dark;", now.Mode, now.Theme)
	}

	// A restart reads the same settings.
	again, err := Load(ctx, db, "v1.2.3", library(t))
	if err != nil {
		t.Fatal(err)
	}
	if a, b := again.Get(), live.Get(); a.Look != b.Look || a.Organization != b.Organization || len(a.Sites) != 2 || a.Address.String() != b.Address.String() || a.Retention != b.Retention {
		t.Errorf("settings loaded again from the database: %+v, want the same values as the live settings and 2 sites", a)
	}
	if other, err := Load(ctx, db, "v1.2.4", library(t)); err != nil || other.Get().Look == live.Get().Look {
		t.Errorf("Load with the version v1.2.4: error %v, want no error and a stylesheet name (Look) that differs from the one of v1.2.3", err)
	}
}

func TestInvalidSettingsReturnProblem(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	live, db := load(t)
	problems := map[string]error{
		"a site code in lower case":                    live.SaveSite(ctx, "nyc", "", "America/New_York", ""),
		"a site code of one letter":                    live.SaveSite(ctx, "P", "", "America/New_York", ""),
		"a site code of nine letters":                  live.SaveSite(ctx, "NEWYORKNY", "", "America/New_York", ""),
		"a site code with a quotation mark":            live.SaveSite(ctx, `P"H`, "", "America/New_York", ""),
		"an empty time zone":                           live.SaveSite(ctx, "NYC", "", "", ""),
		"the time zone Local":                          live.SaveSite(ctx, "NYC", "", "Local", ""),
		"an unknown time zone":                         live.SaveSite(ctx, "NYC", "", "America/Gotham", ""),
		"a site name longer than maxName":              live.SaveSite(ctx, "NYC", strings.Repeat("n", maxName+1), "UTC", ""),
		"a site name with a control character":         live.SaveSite(ctx, "NYC", "New\aYork", "UTC", ""),
		"a front desk address that is not ASCII":       live.SaveSite(ctx, "NYC", "", "UTC", "zo\u00eb@example.com"),
		"an organization name that is not valid UTF-8": live.SaveGeneral(ctx, General{Organization: "Example\xff"}),
		"a welcome message with a control character":   live.SaveWelcome(ctx, "Wel\acome"),
		"a heading with a control character":           live.SaveHeading(ctx, "Agree\ament"),
		"a public address with the http scheme":        live.SaveGeneral(ctx, General{Address: "http://visitor.example.com"}),
		"a public address with a path":                 live.SaveGeneral(ctx, General{Address: "https://visitor.example.com/desk"}),
		"a public address with a user name":            live.SaveGeneral(ctx, General{Address: "https://admin@visitor.example.com"}),
		"a public address with a query":                live.SaveGeneral(ctx, General{Address: "https://visitor.example.com?x=1"}),
		"a retention period of 0 days":                 live.SaveGeneral(ctx, General{Retention: "0"}),
		"a retention period that is not a number":      live.SaveGeneral(ctx, General{Retention: "a year"}),
		"a retention period of 36501 days":             live.SaveGeneral(ctx, General{Retention: "36501"}),
		"an unknown mode":                              live.SaveMode(ctx, "sepia"),
		"a theme with ink and surface of one color":    live.SaveTheme(ctx, web.Theme{Light: web.Palette{Ink: "#FFFFFF", Accent: "#265DFA", Surface: "#FFFFFF"}, Dark: web.DefaultTheme().Dark, Tint: 15, Corners: "soft", Icons: "duotone"}),
	}
	for name, err := range problems {
		var problem web.Problem
		if !errors.As(err, &problem) || !strings.HasSuffix(string(problem), ".") {
			t.Errorf("saving %s: error %v, want a Problem whose text ends with a period", name, err)
		}
	}
	// A front desk address is refused in the words of the Notifications page
	// for its own addresses.
	const ascii = "Front desk email must be ASCII. Enter an internationalized domain in its xn-- form."
	if err := live.SaveSite(ctx, "NYC", "", "UTC", "desk@b\u00fccher.example"); err == nil || err.Error() != ascii {
		t.Errorf("saving a front desk address with a domain that is not ASCII: error %v, want the Problem %q", err, ascii)
	}
	if sites, _ := db.Sites(ctx); len(sites) != 0 {
		t.Errorf("sites stored after the rejected saves: %v, want none", sites)
	}
	if stored, _ := db.Settings(ctx); len(stored) != 0 {
		t.Errorf("settings stored after the rejected saves: %v, want none", stored)
	}

	for i := range MaxSites {
		if err := live.SaveSite(ctx, fmt.Sprintf("S%02d", i), "", "UTC", ""); err != nil {
			t.Fatal(err)
		}
	}
	var problem web.Problem
	if err := live.SaveSite(ctx, "ONEMORE", "", "UTC", ""); !errors.As(err, &problem) {
		t.Errorf("saving a new site when MaxSites sites exist: error %v, want a Problem", err)
	}
	if err := live.SaveSite(ctx, "S00", "Renamed", "UTC", ""); err != nil {
		t.Errorf("renaming an existing site when MaxSites sites exist: %v", err)
	}
}

func TestSiteLimitHoldsForSavesThatArriveTogether(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	live, _ := load(t)
	for i := range MaxSites - 1 {
		if err := live.SaveSite(ctx, fmt.Sprintf("S%02d", i), "", "UTC", ""); err != nil {
			t.Fatal(err)
		}
	}
	start := make(chan struct{})
	saved := make(chan error)
	for _, code := range []string{"LEFT", "RIGHT"} {
		go func() {
			<-start
			saved <- live.SaveSite(ctx, code, "", "UTC", "")
		}()
	}
	close(start)
	refused := 0
	for range 2 {
		var problem web.Problem
		if err := <-saved; errors.As(err, &problem) {
			refused++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if refused != 1 || len(live.Get().Sites) != MaxSites {
		t.Errorf("two saves of new sites that arrive together when one site is left: %d refused, %d sites; want 1 refused and MaxSites sites", refused, len(live.Get().Sites))
	}
}

func TestSeededListHoldsWholeNames(t *testing.T) {
	t.Parallel()
	c := &Current{seeded: "sites retention"}
	if c.ever("site") || c.ever("tent") || !c.ever("sites") || !c.ever("retention") {
		t.Errorf("of the list %q, ever reports site %v, tent %v, sites %v and retention %v; want false, false, true and true", c.seeded, c.ever("site"), c.ever("tent"), c.ever("sites"), c.ever("retention"))
	}
	if got := c.everSet("site", "retention", "address"); got != "sites retention site address" {
		t.Errorf("the list %q with site, retention and address added: %q, want \"sites retention site address\"", c.seeded, got)
	}
}

func TestSiteCodeLimits(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	live, _ := load(t)
	for code, want := range map[string]bool{
		"A": false, "AZ": true, "09": true, "AZ09AZ09": true, "AZ09AZ09A": false,
		"A@": false, "A[": false, "A/": false, "A:": false,
	} {
		err := live.SaveSite(ctx, code, "", "UTC", "")
		var problem web.Problem
		if got := validCode(code); got != want || (err == nil) != want || err != nil && !errors.As(err, &problem) {
			t.Errorf("the site code %q: validCode returned %v and SaveSite the error %v; want %v, and from SaveSite no error for a valid code and a Problem for any other", code, got, err, want)
		}
	}
}

func TestRetentionPeriodLimits(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	live, _ := load(t)
	for _, days := range []int{1, maxRetention} {
		if err := live.SaveGeneral(ctx, General{Retention: fmt.Sprint(days)}); err != nil || live.Get().RetentionDays() != days {
			t.Errorf("SaveGeneral with a retention period of %d days: error %v, stored period %d days; want no error and %d days", days, err, live.Get().RetentionDays(), days)
		}
	}
	for _, days := range []int{0, maxRetention + 1} {
		var problem web.Problem
		if err := live.SaveGeneral(ctx, General{Retention: fmt.Sprint(days)}); !errors.As(err, &problem) || live.Get().RetentionDays() != maxRetention {
			t.Errorf("SaveGeneral with a retention period of %d days: error %v, stored period %d days; want a Problem and the period unchanged at %d days", days, err, live.Get().RetentionDays(), maxRetention)
		}
	}
}

func TestLoadReplacesInvalidStoredValuesWithDefaults(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fresh, db := load(t)
	if err := fresh.Fault(); err != nil {
		t.Errorf("Fault of a new installation's settings: %v, want nil", err)
	}
	if err := db.PutSite(ctx, store.Site{Code: "NYC", Name: "New York", Zone: "America/New_York"}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutSite(ctx, store.Site{Code: "OLD", Name: "Old", Zone: "Mars/Olympus"}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutSettings(ctx, map[string]string{"theme": `{"mode":"sepia"}`, "address": "ftp://x", "retention_days": "soon"}); err != nil {
		t.Fatal(err)
	}
	again, err := Load(ctx, db, "v1.2.3", library(t))
	if err != nil {
		t.Fatal(err)
	}
	now := again.Get()
	if site, ok := now.Site("OLD"); !ok || site.Zone != time.UTC {
		t.Errorf("site stored with the unknown time zone Mars/Olympus: %+v, want the site loaded with the zone UTC", site)
	}
	// The site's day then follows UTC, and the settings say which site and
	// which zone, for the log, until a zone this build knows is entered.
	if err := again.Fault(); err == nil || !strings.Contains(err.Error(), "site OLD") || !strings.Contains(err.Error(), "Mars/Olympus") || strings.Contains(err.Error(), "NYC") {
		t.Errorf("Fault after a site was loaded with the unknown time zone Mars/Olympus: %v, want an error that names the site OLD and the zone, and not the site NYC", err)
	}
	if err := again.SaveSite(ctx, "OLD", "Old", "America/Chicago", ""); err != nil {
		t.Fatal(err)
	}
	if err := again.Fault(); err != nil {
		t.Errorf("Fault after the site got a time zone that this build knows: %v, want nil", err)
	}
	if now.Theme != web.DefaultTheme() || now.Address != nil || now.Retention != 0 {
		t.Errorf("settings loaded from invalid stored values: %+v, want the default theme, no address and no retention", now)
	}
	// A stored retention period that is not a positive number of days counts
	// as none. A negative period would put the purge's cutoff in the future,
	// and every visit would be purged.
	for _, stored := range []string{"0", "-30", "99999999999999999999"} {
		if err := db.PutSettings(ctx, map[string]string{"retention_days": stored}); err != nil {
			t.Fatal(err)
		}
		again, err := Load(ctx, db, "v1.2.3", library(t))
		if err != nil {
			t.Fatal(err)
		}
		if got := again.Get().Retention; got != 0 {
			t.Errorf("settings loaded with the stored retention period %q: a retention of %v, want none", stored, got)
		}
	}
}

func TestSeedSetsOnlyUnsetValues(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	live, _ := load(t)
	env := func(values map[string]string) func(string) string {
		return func(key string) string { return values[key] }
	}
	if took, wrong := live.Seed(ctx, env(nil)); len(took) != 0 || len(wrong) != 0 || live.Get().RetentionDays() != newRetention {
		t.Errorf("Seed of a new installation without any values: applied %v, errors %v, a retention of %d days; want neither and %d days", took, wrong, live.Get().RetentionDays(), newRetention)
	}

	took, wrong := live.Seed(ctx, env(map[string]string{
		"VISITOR_SITES":          "NYC=America/New_York, bad=America/Chicago,STL=America/Gotham,ANX=UTC",
		"VISITOR_BASE_URL":       "http://visitor.example.com",
		"VISITOR_RETENTION_DAYS": " 365 ",
	}))
	if strings.Join(took, ", ") != "site NYC, site ANX, the retention period" || len(wrong) != 3 {
		t.Errorf("Seed: applied %v, errors %v, want site NYC, site ANX and the retention period applied, and 3 errors", took, wrong)
	}
	for i, want := range []string{"VISITOR_SITES", "VISITOR_SITES", "VISITOR_BASE_URL"} {
		if i < len(wrong) && !strings.Contains(wrong[i].Error(), want) {
			t.Errorf("the Seed error %v does not name the variable %s", wrong[i], want)
		}
	}
	now := live.Get()
	if len(now.Sites) != 2 || now.Address != nil || now.RetentionDays() != 365 {
		t.Errorf("settings after Seed: %+v, want 2 sites, no address and a retention of 365 days", now)
	}

	// A value that is already set belongs to the Administrator: the file
	// never changes it.
	if err := live.SaveGeneral(ctx, General{Organization: "Example Aerospace", Retention: "90"}); err != nil {
		t.Fatal(err)
	}
	took, wrong = live.Seed(ctx, env(map[string]string{
		"VISITOR_SITES":          "LAX=America/Los_Angeles",
		"VISITOR_BASE_URL":       "https://visitor.example.com",
		"VISITOR_RETENTION_DAYS": "30",
	}))
	now = live.Get()
	if strings.Join(took, ", ") != "the public address" || len(wrong) != 0 || len(now.Sites) != 2 || now.RetentionDays() != 90 ||
		now.Organization != "Example Aerospace" || now.Address == nil || now.Address.String() != "https://visitor.example.com" {
		t.Errorf("second Seed: applied %v, errors %v, settings %+v, want only the public address applied and the saved values unchanged", took, wrong, now)
	}

	// A value an Administrator cleared stays empty: the file does not act
	// as a default.
	if err := live.SaveGeneral(ctx, General{Organization: "Example Aerospace"}); err != nil {
		t.Fatal(err)
	}
	took, wrong = live.Seed(ctx, env(map[string]string{
		"VISITOR_BASE_URL":       "https://visitor.example.com",
		"VISITOR_RETENTION_DAYS": "30",
	}))
	if now = live.Get(); len(took) != 0 || len(wrong) != 0 || now.Address != nil || now.RetentionDays() != 0 {
		t.Errorf("Seed after the address and the retention were cleared: applied %v, errors %v, settings %+v, want nothing applied and both still empty", took, wrong, now)
	}
}

// A new installation starts with a period for guest details. Whatever names
// another one or none keeps its own: an Administrator, a settings file, also
// a later one, and an installation that is in use without a period.
func TestNewInstallationStartsWithARetentionPeriod(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	file := func(days string) func(string) string {
		return func(key string) string {
			return map[string]string{"VISITOR_SITES": "NYC=America/New_York", "VISITOR_RETENTION_DAYS": days}[key]
		}
	}
	none := func(string) string { return "" }
	// start is a start of the service with a settings file.
	start := func(db *store.Store, env func(string) string, refused, want int) *Live {
		t.Helper()
		live, err := Load(ctx, db, "v1.2.3", library(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, wrong := live.Seed(ctx, env); len(wrong) != refused || live.Get().RetentionDays() != want {
			t.Errorf("a start: errors %v, a retention of %d days; want %d errors and %d days", wrong, live.Get().RetentionDays(), refused, want)
		}
		return live
	}
	_, db := load(t)
	start(db, none, 0, 730)
	start(db, none, 0, 730)
	start(db, file("a year"), 1, 730)
	start(db, file("365"), 0, 365)
	start(db, file("30"), 0, 365)

	// A file that names a period from the first start, or a wrong one.
	_, db = load(t)
	start(db, file("30"), 0, 30)
	_, db = load(t)
	start(db, file("a year"), 1, 730)

	// An Administrator who saves the page keeps the period or clears it.
	for typed, want := range map[string]int{"730": 730, "": 0} {
		_, db = load(t)
		if err := start(db, none, 0, 730).SaveGeneral(ctx, General{Retention: typed}); err != nil {
			t.Fatal(err)
		}
		start(db, file("30"), 0, want)
	}

	// An installation in use keeps every visit until a period is chosen.
	live, db := load(t)
	if err := live.SaveSite(ctx, "NYC", "", "America/New_York", ""); err != nil {
		t.Fatal(err)
	}
	start(db, none, 0, 0)
	live, db = load(t)
	if err := live.SaveGeneral(ctx, General{Organization: "Example Aerospace"}); err != nil {
		t.Fatal(err)
	}
	start(db, none, 0, 0)
}

// A value counts as set before it can be cleared, so the settings file
// does not bring back a cleared retention period, and with it a purge
// that cannot be undone; likewise the address and the sites.
func TestValueSetAndClearedBetweenStartsIsNotSeeded(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	file := func(key string) string {
		return map[string]string{
			"VISITOR_SITES":          "LAX=America/Los_Angeles",
			"VISITOR_BASE_URL":       "https://visitor.example.com",
			"VISITOR_RETENTION_DAYS": "30",
		}[key]
	}
	live, db := load(t)
	// The start before the settings file had any of the three values.
	if took, wrong := live.Seed(ctx, func(string) string { return "" }); len(took) != 0 || len(wrong) != 0 {
		t.Fatalf("Seed without any values: applied %v, errors %v, want neither", took, wrong)
	}
	if err := live.SaveGeneral(ctx, General{Address: "https://kiosk.example.com", Retention: "90"}); err != nil {
		t.Fatal(err)
	}
	if err := live.SaveGeneral(ctx, General{}); err != nil {
		t.Fatal(err)
	}
	if err := live.SaveSite(ctx, "NYC", "", "America/New_York", ""); err != nil {
		t.Fatal(err)
	}
	if err := live.RemoveSite(ctx, "NYC", time.Now()); err != nil {
		t.Fatal(err)
	}
	// The next start reads the same database, and a settings file that has
	// all three values.
	next, err := Load(ctx, db, "v1.2.3", library(t))
	if err != nil {
		t.Fatal(err)
	}
	took, wrong := next.Seed(ctx, file)
	if now := next.Get(); len(took) != 0 || len(wrong) != 0 || len(now.Sites) != 0 || now.Address != nil || now.Retention != 0 {
		t.Errorf("Seed at the start after each value was set and cleared: applied %v, errors %v, settings %+v; want nothing applied, and no site, no address and no retention period", took, wrong, now)
	}

	// A save that is rejected sets nothing, and neither does a save that
	// leaves a value empty or the removal of a site that does not exist, so
	// the file's value still applies at the next start.
	live, db = load(t)
	var problem web.Problem
	if err := live.SaveGeneral(ctx, General{Retention: "0"}); !errors.As(err, &problem) {
		t.Fatalf("SaveGeneral with a retention period of 0 days: error %v, want a Problem", err)
	}
	if err := live.SaveGeneral(ctx, General{Organization: "Example Aerospace"}); err != nil {
		t.Fatal(err)
	}
	if err := live.RemoveSite(ctx, "NYC", time.Now()); err == nil {
		t.Fatal("RemoveSite removed a site that does not exist")
	}
	if next, err = Load(ctx, db, "v1.2.3", library(t)); err != nil {
		t.Fatal(err)
	}
	took, wrong = next.Seed(ctx, file)
	if now := next.Get(); len(took) != 3 || len(wrong) != 0 || len(now.Sites) != 1 || now.Address == nil || now.RetentionDays() != 30 {
		t.Errorf("Seed at the start after a rejected save, a save of empty values and a removal of no site: applied %v, errors %v, settings %+v; want the site, the public address and the retention period of the file applied", took, wrong, now)
	}

	// A database can hold a value without the record that it was set. A
	// start adds the record, so the value stays cleared once cleared.
	live, db = load(t)
	if err := live.SaveGeneral(ctx, General{Retention: "90"}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutSettings(ctx, map[string]string{keySeeded: ""}); err != nil {
		t.Fatal(err)
	}
	if next, err = Load(ctx, db, "v1.2.3", library(t)); err != nil {
		t.Fatal(err)
	}
	if took, wrong := next.Seed(ctx, func(string) string { return "" }); len(took) != 0 || len(wrong) != 0 {
		t.Fatalf("Seed without any values: applied %v, errors %v, want neither", took, wrong)
	}
	if err := next.SaveGeneral(ctx, General{}); err != nil {
		t.Fatal(err)
	}
	if next, err = Load(ctx, db, "v1.2.3", library(t)); err != nil {
		t.Fatal(err)
	}
	took, wrong = next.Seed(ctx, func(key string) string {
		return map[string]string{"VISITOR_RETENTION_DAYS": "30"}[key]
	})
	if now := next.Get(); len(took) != 0 || len(wrong) != 0 || now.Retention != 0 {
		t.Errorf("Seed after a retention period of an earlier release's database was cleared: applied %v, errors %v, settings %+v; want nothing applied and no retention period", took, wrong, now)
	}
}

// counted is a store that keeps every write of settings it is asked for,
// and refuses them all while broken is set.
type counted struct {
	Store
	writes []map[string]string
	broken error
}

func (c *counted) PutSettings(ctx context.Context, settings map[string]string) error {
	if c.broken != nil {
		return c.broken
	}
	c.writes = append(c.writes, settings)
	return c.Store.PutSettings(ctx, settings)
}

// Seed writes nothing else, not even the organization's name, which a
// database may hold in a form the Settings page now refuses and which must
// not keep the file's values out.
func TestSeedStoresValuesAndTheirRecordInOneWrite(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open)
	long := strings.Repeat("x", maxName+1)
	if err := db.PutSettings(ctx, map[string]string{keyOrganization: long}); err != nil {
		t.Fatal(err)
	}
	kept := &counted{Store: db}
	live, err := Load(ctx, kept, "v1.2.3", library(t))
	if err != nil {
		t.Fatal(err)
	}
	file := func(key string) string {
		return map[string]string{
			"VISITOR_SITES":          "LAX=America/Los_Angeles",
			"VISITOR_BASE_URL":       " https://visitor.example.com/ ",
			"VISITOR_RETENTION_DAYS": "030",
		}[key]
	}
	// A retention period that is no number of days is refused, and nothing
	// is written.
	took, wrong := live.Seed(ctx, func(key string) string { return map[string]string{"VISITOR_RETENTION_DAYS": "a year"}[key] })
	if len(took) != 0 || len(wrong) != 1 || !strings.Contains(wrong[0].Error(), "VISITOR_RETENTION_DAYS") || len(kept.writes) != 0 {
		t.Errorf("Seed with a retention period of \"a year\": applied %v, errors %v, %d writes of settings; want nothing applied, one error that names VISITOR_RETENTION_DAYS and no write", took, wrong, len(kept.writes))
	}
	// While the write fails, the start reports the error and only what was
	// stored, and the next start takes the values.
	kept.broken = errors.New("disk I/O error")
	took, wrong = live.Seed(ctx, file)
	if now := live.Get(); strings.Join(took, ", ") != "site LAX" || len(wrong) != 1 || !errors.Is(wrong[0], kept.broken) || now.Address != nil || now.Retention != 0 {
		t.Errorf("Seed while the settings cannot be written: applied %v, errors %v, settings %+v; want only the site applied, the write's error, and neither address nor retention period", took, wrong, now)
	}
	kept.broken = nil
	took, wrong = live.Seed(ctx, file)
	if strings.Join(took, ", ") != "the public address, the retention period" || len(wrong) != 0 {
		t.Errorf("Seed once the settings can be written: applied %v, errors %v; want the public address and the retention period, and no error", took, wrong)
	}
	want := map[string]string{keyAddress: "https://visitor.example.com", keyRetention: "30", keySeeded: "sites address retention"}
	if len(kept.writes) != 1 || !maps.Equal(kept.writes[0], want) {
		t.Errorf("the writes of settings during Seed: %v, want the one write %v", kept.writes, want)
	}
	if now := live.Get(); now.Organization != long || now.Callback() != "https://visitor.example.com/admin/callback" || now.RetentionDays() != 30 {
		t.Errorf("settings after Seed: %+v, want the stored organization unchanged, the file's address and a retention of 30 days", now)
	}
	// A start that finds everything set and recorded writes nothing.
	if took, wrong := live.Seed(ctx, file); len(took) != 0 || len(wrong) != 0 || len(kept.writes) != 1 {
		t.Errorf("second Seed: applied %v, errors %v, %d writes of settings in all; want nothing applied, no error and still 1 write", took, wrong, len(kept.writes))
	}
}

func TestSaveHeadingNormalizesAndRestoresDefault(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	live, _ := load(t)
	first := live.Get()
	if first.Heading != DefaultHeading {
		t.Errorf("heading of a new installation: %q, want DefaultHeading", first.Heading)
	}
	var problem web.Problem
	if err := live.SaveHeading(ctx, strings.Repeat("\u00e9", maxHeading+1)); !errors.As(err, &problem) {
		t.Errorf("SaveHeading with more than maxHeading characters: error %v, want a Problem", err)
	}
	if err := live.SaveHeading(ctx, "  Site\taccess   agreement "); err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Heading != "Site access agreement" || now.Look == first.Look {
		t.Errorf("after SaveHeading: heading %q, stylesheet name (Look) unchanged: %v, want \"Site access agreement\" and false", now.Heading, now.Look == first.Look)
	}
	if err := live.SaveHeading(ctx, " "); err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Heading != DefaultHeading || now.Look != first.Look {
		t.Errorf("after SaveHeading with a blank value: heading %q, stylesheet name (Look) %q; want DefaultHeading (%q) and the first stylesheet name, %q", now.Heading, now.Look, DefaultHeading, first.Look)
	}
}

// The welcome message and the uploaded files are part of what the tablets
// show, so each change to them gives the look a new name.
func TestWelcomeMediaAndBackgroundChangeLook(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	live, _ := load(t)
	const logo = `<svg xmlns="http://www.w3.org/2000/svg"/>`
	var problem web.Problem
	looks := map[string]bool{live.Get().Look: true}
	for i, change := range []func() error{
		func() error { return live.SaveWelcome(ctx, "  Good to\tsee you. ") },
		func() error { return live.PutMedia(ctx, media.Logo, strings.NewReader(logo)) },
		func() error { return live.PutMedia(ctx, media.LogoDark, strings.NewReader(logo+"\n")) },
		func() error { return live.RemoveMedia(ctx, media.Logo) },
		func() error { return live.SaveWelcome(ctx, "") },
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		if look := live.Get().Look; looks[look] {
			t.Errorf("after change %d the stylesheet name (Look) is one that was used before", i)
		} else {
			looks[look] = true
		}
		if i == 0 && live.Get().Welcome != "Good to see you." {
			t.Errorf("welcome message after SaveWelcome: %q, want \"Good to see you.\"", live.Get().Welcome)
		}
	}
	if now := live.Get(); now.Welcome != "" || now.Media.Logo.URL() != "" || now.Media.LogoDark.URL() == "" {
		t.Errorf("settings after the five changes: %+v, want no welcome message, no logo and a dark logo", now)
	}
	// The background is none, a color (which reaches the stylesheet only as
	// validated data), or the uploaded file, which must exist. An uploaded
	// background is shown immediately.
	var photo bytes.Buffer
	if err := png.Encode(&photo, image.NewGray(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Background != BackgroundNone || strings.Contains(now.Sheets().Rules, "--backdrop") {
		t.Errorf("background of a new installation: %q, want BackgroundNone and no --backdrop in the CSS", now.Background)
	}
	for _, refused := range [][2]string{{BackgroundMedia, ""}, {BackgroundColor, "red"}, {BackgroundColor, "#12345"}, {BackgroundColor, "#12345G;}body{display:none"}, {"stripes", "#123456"}, {"", ""}} {
		if err := live.SaveBackground(ctx, refused[0], refused[1]); !errors.As(err, &problem) {
			t.Errorf("SaveBackground with the kind %q and the color %q: error %v, want a Problem", refused[0], refused[1], err)
		}
	}
	look := live.Get().Look
	if err := live.SaveBackground(ctx, BackgroundColor, " #aa3300 "); err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Background != BackgroundColor || now.Look == look || !strings.HasSuffix(now.Sheets().Rules, ":root{--backdrop:#AA3300}\n") {
		t.Errorf("after SaveBackground with a color: background %q, backdrop %q, want BackgroundColor, a new stylesheet name (Look) and CSS that ends with :root{--backdrop:#AA3300}", now.Background, now.Backdrop)
	}
	if err := live.PutMedia(ctx, media.Background, &photo); err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Background != BackgroundMedia || strings.Contains(now.Sheets().Rules, "--backdrop") || now.Backdrop != "#AA3300" {
		t.Errorf("background after a background file was uploaded: %q, want BackgroundMedia, the backdrop #AA3300 kept and no --backdrop in the CSS", now.Background)
	}
	if err := live.SaveBackground(ctx, BackgroundNone, ""); err != nil || live.Get().Background != BackgroundNone || live.Get().Media.Background.Name == "" {
		t.Errorf("SaveBackground with BackgroundNone: error %v, background %q, name of the uploaded file %q; want no error, BackgroundNone and the uploaded file kept", err, live.Get().Background, live.Get().Media.Background.Name)
	}
	if err := live.SaveBackground(ctx, BackgroundMedia, ""); err != nil || live.Get().Background != BackgroundMedia {
		t.Errorf("SaveBackground with BackgroundMedia while the uploaded file exists: error %v, background %q; want no error and BackgroundMedia", err, live.Get().Background)
	}
	if err := live.RemoveMedia(ctx, media.Background); err != nil || live.Get().Background != BackgroundNone {
		t.Errorf("RemoveMedia for the background file: error %v, background %q; want no error and the background changed to BackgroundNone", err, live.Get().Background)
	}
	if err := live.SaveWelcome(ctx, strings.Repeat("é", maxWelcome+1)); !errors.As(err, &problem) {
		t.Errorf("SaveWelcome with more than maxWelcome characters: error %v, want a Problem", err)
	}
	if err := live.SaveWelcome(ctx, strings.Repeat("é", maxWelcome)); err != nil {
		t.Errorf("SaveWelcome with exactly maxWelcome characters: %v", err)
	}
	if err := live.PutMedia(ctx, media.Logo, strings.NewReader("words")); !errors.As(err, &problem) || live.Get().Media.Logo.URL() != "" {
		t.Errorf("PutMedia with a logo file that is not an image: error %v, logo URL %q; want a Problem and no logo stored", err, live.Get().Media.Logo.URL())
	}
}

// A database restored from before the first background upload stores no
// choice while the file is in the library: the file is shown.
func TestBackgroundFileWithoutStoredChoiceIsShown(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	files := library(t)
	var photo bytes.Buffer
	if err := png.Encode(&photo, image.NewGray(image.Rect(0, 0, 4, 4))); err != nil {
		t.Fatal(err)
	}
	if _, err := files.Put(media.Background, &photo); err != nil {
		t.Fatal(err)
	}
	db := storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open)
	live, err := Load(ctx, db, "v1.2.3", files)
	if err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Background != BackgroundMedia || now.Media.Background.Name == "" {
		t.Errorf("background of a database without a stored choice, beside a background file: %q, want BackgroundMedia", now.Background)
	}
	if err := live.SaveBackground(ctx, BackgroundNone, ""); err != nil || live.Get().Background != BackgroundNone {
		t.Errorf("SaveBackground with BackgroundNone: error %v, background %q; want no error and BackgroundNone", err, live.Get().Background)
	}
}

// Not parallel: it counts the allocations of the whole process.
func TestLookRulesAreKeptWithSettings(t *testing.T) {
	live, _ := load(t)
	now := live.Get()
	kept := now.Sheets()
	if want := (web.Sheets{Look: now.Look, Rules: now.Theme.CSS(now.Mode), Staff: now.Theme.Samples()}); kept != want {
		t.Errorf("the kept sheets are %+v, want the look's name, the rules of the theme and the rules of its two palette classes", kept)
	}
	if made := testing.AllocsPerRun(100, func() { _ = now.Sheets() }); made != 0 {
		t.Errorf("reading the look's rules allocated %v times, want 0: the rules are kept, not made for each request", made)
	}
	// A change of the theme makes the rules anew.
	if err := live.SaveTheme(t.Context(), web.Presets[1].Theme); err != nil {
		t.Fatal(err)
	}
	if next := live.Get(); next.Sheets().Rules == kept.Rules || next.Sheets().Staff == kept.Staff || next.Sheets().Rules != next.Theme.CSS(next.Mode) {
		t.Error("after another theme was saved, the settings still hold the rules of the theme before it")
	}
}

// A browser that disconnects after its upload leaves the page and the
// library agreeing: the upload has replaced the file by then.
func TestDisconnectedBrowserLeavesSettingsCurrent(t *testing.T) {
	t.Parallel()
	live, _ := load(t)
	ctx, disconnect := context.WithCancel(t.Context())
	disconnect()
	const logo = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>`
	if err := live.PutMedia(ctx, media.Logo, strings.NewReader(logo)); err != nil {
		t.Fatal(err)
	}
	if live.Get().Media.Logo.URL() == "" {
		t.Error("the logo in use after an upload whose browser disconnected: none, want the uploaded one")
	}
}
