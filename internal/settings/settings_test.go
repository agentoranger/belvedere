package settings

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/png"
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

func load(t *testing.T) (*Live, *store.Store) {
	t.Helper()
	db := storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open)
	live, err := Load(t.Context(), db, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	return live, db
}

func TestANewInstallationHasNothingSetAndSaysSo(t *testing.T) {
	t.Parallel()
	live, _ := load(t)
	now := live.Get()
	if len(now.Sites) != 0 || now.Organization != "" || now.Address != nil || now.Retention != 0 || now.Mode != web.ModeLight || now.Theme != web.DefaultTheme() {
		t.Errorf("a new installation: %+v", now)
	}
	if now.Zone() != time.UTC || now.Headline() != "Belvedere" || now.Callback() != "" || now.RetentionDays() != 0 || now.Look == "" {
		t.Errorf("what stands in for what is not set: %v %q %q %d %q", now.Zone(), now.Headline(), now.Callback(), now.RetentionDays(), now.Look)
	}
}

func TestAChangeIsReadBack(t *testing.T) {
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
	if err := live.SaveGeneral(ctx, "Example Aerospace", "https://visitor.example.com/", "90"); err != nil {
		t.Fatal(err)
	}
	now := live.Get()
	// A settings snapshot never changes: a reader that holds one keeps
	// using it unchanged.
	if len(before.Sites) != 0 || before.Organization != "" {
		t.Errorf("the settings a reader held were changed under it: %+v", before)
	}
	nyc, _ := now.Site("NYC")
	stl, _ := now.Site("STL")
	if nyc.Label() != "NYC" || stl.Label() != "Saint Louis (STL)" || stl.Zone.String() != "America/Chicago" || now.Zone().String() != "America/New_York" {
		t.Errorf("the sites: %+v %+v", nyc, stl)
	}
	if now.Headline() != "Example Aerospace" || now.Callback() != "https://visitor.example.com/admin/callback" || now.Retention != 90*24*time.Hour {
		t.Errorf("the settings: %+v", now)
	}
	// A site's day starts at its own midnight.
	noon := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if got := stl.Midnight(noon).UTC(); got != time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC) {
		t.Errorf("midnight at STL: %v", got)
	}
	// Havana's clock jumps from midnight to 1:00 on the day daylight saving
	// time starts. The date is still that day, and the day starts at 1:00.
	havana, err := time.LoadLocation("America/Havana")
	if err != nil {
		t.Fatal(err)
	}
	skipped := Site{Code: "HAV", Zone: havana}
	if got := skipped.Day(time.Date(2026, 3, 8, 12, 0, 0, 0, time.UTC)); got != "2026-03-08" {
		t.Errorf("the day at a site whose clock skipped midnight: %s", got)
	}
	if got := skipped.Midnight(time.Date(2026, 3, 8, 12, 0, 0, 0, time.UTC)).UTC(); got != time.Date(2026, 3, 8, 5, 0, 0, 0, time.UTC) {
		t.Errorf("the start of the day at a site whose clock skipped midnight: %v", got)
	}
	if got := skipped.Midnight(time.Date(2026, 3, 9, 12, 0, 0, 0, time.UTC)).UTC(); got != time.Date(2026, 3, 9, 4, 0, 0, 0, time.UTC) {
		t.Errorf("the start of the day after: %v", got)
	}
	if got := stl.Day(noon); got != "2026-12-10" {
		t.Errorf("the day at STL: %s", got)
	}

	// The stylesheets' name changes when something a page shows changes,
	// and only then.
	look := now.Look
	if err := live.SaveGeneral(ctx, "Example Aerospace", "https://visitor.example.com", "30"); err != nil {
		t.Fatal(err)
	}
	if live.Get().Look != look {
		t.Error("the look's name changed with the retention period")
	}
	if err := live.SaveTheme(ctx, web.Presets[2].Theme); err != nil {
		t.Fatal(err)
	}
	if live.Get().Look == look || live.Get().Theme != web.Presets[2].Theme {
		t.Error("the look's name did not change with the theme")
	}
	// The mode is a separate setting: saving the mode leaves the theme
	// unchanged, and saving the theme leaves the mode unchanged.
	look = live.Get().Look
	if err := errors.Join(live.SaveMode(ctx, web.ModeDark), live.SaveTheme(ctx, web.Presets[1].Theme)); err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Mode != web.ModeDark || now.Theme != web.Presets[1].Theme || now.Look == look || !strings.HasPrefix(now.CSS(), ":root{color-scheme:dark;") {
		t.Errorf("the mode is %q and the theme %+v", now.Mode, now.Theme)
	}

	// A restart reads the same settings.
	again, err := Load(ctx, db, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if a, b := again.Get(), live.Get(); a.Look != b.Look || a.Organization != b.Organization || len(a.Sites) != 2 || a.Address.String() != b.Address.String() || a.Retention != b.Retention {
		t.Errorf("read again: %+v", a)
	}
	if other, err := Load(ctx, db, "v1.2.4"); err != nil || other.Get().Look == live.Get().Look {
		t.Errorf("another build has the same name for its stylesheets: %v", err)
	}
}

func TestWhatCannotBeASettingIsAProblemInWords(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	live, db := load(t)
	problems := map[string]error{
		"a code in small letters": live.SaveSite(ctx, "nyc", "", "America/New_York", ""),
		"a code of one letter":    live.SaveSite(ctx, "P", "", "America/New_York", ""),
		"a code of nine":          live.SaveSite(ctx, "NEWYORKNY", "", "America/New_York", ""),
		"a code with a quote":     live.SaveSite(ctx, `P"H`, "", "America/New_York", ""),
		"no zone":                 live.SaveSite(ctx, "NYC", "", "", ""),
		"the server's own zone":   live.SaveSite(ctx, "NYC", "", "Local", ""),
		"a zone that is none":     live.SaveSite(ctx, "NYC", "", "America/Gotham", ""),
		"a long name":             live.SaveSite(ctx, "NYC", strings.Repeat("n", MaxName+1), "UTC", ""),
		"a name with a bell":      live.SaveSite(ctx, "NYC", "New\aYork", "UTC", ""),
		"a name that is no text":  live.SaveGeneral(ctx, "Example\xff", "", ""),
		"a welcome with a bell":   live.SaveWelcome(ctx, "Wel\acome"),
		"a heading with a bell":   live.SaveHeading(ctx, "Agree\ament"),
		"an address over http":    live.SaveGeneral(ctx, "", "http://visitor.example.com", ""),
		"an address with a path":  live.SaveGeneral(ctx, "", "https://visitor.example.com/desk", ""),
		"an address with a user":  live.SaveGeneral(ctx, "", "https://admin@visitor.example.com", ""),
		"an address with a query": live.SaveGeneral(ctx, "", "https://visitor.example.com?x=1", ""),
		"no days":                 live.SaveGeneral(ctx, "", "", "0"),
		"days in words":           live.SaveGeneral(ctx, "", "", "a year"),
		"too many days":           live.SaveGeneral(ctx, "", "", "36501"),
		"a mode that is none":     live.SaveMode(ctx, "sepia"),
		"a theme nobody can read": live.SaveTheme(ctx, web.Theme{Light: web.Palette{Ink: "#FFFFFF", Accent: "#265DFA", Surface: "#FFFFFF"}, Dark: web.DefaultTheme().Dark, Tint: 15, Corners: "soft", Icons: "duotone"}),
	}
	for name, err := range problems {
		var problem Problem
		if !errors.As(err, &problem) || !strings.HasSuffix(string(problem), ".") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if sites, _ := db.Sites(ctx); len(sites) != 0 {
		t.Errorf("a refused site was stored: %v", sites)
	}
	if stored, _ := db.Settings(ctx); len(stored) != 0 {
		t.Errorf("a refused setting was stored: %v", stored)
	}

	// The limit is fifty sites.
	for i := range MaxSites {
		if err := live.SaveSite(ctx, fmt.Sprintf("S%02d", i), "", "UTC", ""); err != nil {
			t.Fatal(err)
		}
	}
	var problem Problem
	if err := live.SaveSite(ctx, "ONEMORE", "", "UTC", ""); !errors.As(err, &problem) {
		t.Errorf("a site past the limit: %v", err)
	}
	if err := live.SaveSite(ctx, "S00", "Renamed", "UTC", ""); err != nil {
		t.Errorf("renaming a site at the limit: %v", err)
	}
}

func TestAStoredValueThatIsNoLongerValidGivesWay(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	_, db := load(t)
	if err := db.PutSite(ctx, store.Site{Code: "OLD", Name: "Old", Zone: "Mars/Olympus"}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutSettings(ctx, map[string]string{"theme": `{"mode":"sepia"}`, "address": "ftp://x", "retention_days": "soon"}); err != nil {
		t.Fatal(err)
	}
	again, err := Load(ctx, db, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	now := again.Get()
	if site, ok := now.Site("OLD"); !ok || site.Zone != time.UTC {
		t.Errorf("a site whose zone is not known: %+v", site)
	}
	if now.Theme != web.DefaultTheme() || now.Address != nil || now.Retention != 0 {
		t.Errorf("stored values that are not valid were taken: %+v", now)
	}
}

func TestTheSettingsFileSeedsWhatIsNotSet(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	live, _ := load(t)
	env := func(values map[string]string) func(string) string {
		return func(key string) string { return values[key] }
	}
	if took, wrong := live.Seed(ctx, env(nil)); len(took) != 0 || len(wrong) != 0 {
		t.Errorf("no file: took %v, %v", took, wrong)
	}

	took, wrong := live.Seed(ctx, env(map[string]string{
		"VISITOR_SITES":          "NYC=America/New_York, bad=America/Chicago,STL=America/Gotham,ANX=UTC",
		"VISITOR_BASE_URL":       "http://visitor.example.com",
		"VISITOR_RETENTION_DAYS": " 365 ",
	}))
	if strings.Join(took, ", ") != "site NYC, site ANX, the retention period" || len(wrong) != 3 {
		t.Errorf("took %v, and not %v", took, wrong)
	}
	for i, want := range []string{"VISITOR_SITES", "VISITOR_SITES", "VISITOR_BASE_URL"} {
		if i < len(wrong) && !strings.Contains(wrong[i].Error(), want) {
			t.Errorf("the error %v does not name %s", wrong[i], want)
		}
	}
	now := live.Get()
	if len(now.Sites) != 2 || now.Address != nil || now.RetentionDays() != 365 {
		t.Errorf("after the seed: %+v", now)
	}

	// A value that is already set belongs to the Administrator: the file
	// never changes it.
	if err := live.SaveGeneral(ctx, "Example Aerospace", "", "90"); err != nil {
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
		t.Errorf("a second file: took %v, %v, and left %+v", took, wrong, now)
	}

	// A value an Administrator cleared stays empty: the file does not act
	// as a default.
	if err := live.SaveGeneral(ctx, "Example Aerospace", "", ""); err != nil {
		t.Fatal(err)
	}
	took, wrong = live.Seed(ctx, env(map[string]string{
		"VISITOR_BASE_URL":       "https://visitor.example.com",
		"VISITOR_RETENTION_DAYS": "30",
	}))
	if now = live.Get(); len(took) != 0 || len(wrong) != 0 || now.Address != nil || now.RetentionDays() != 0 {
		t.Errorf("after both were emptied: took %v, %v, and left %+v", took, wrong, now)
	}
}

// The heading above the agreement is the default until an Administrator
// enters another, and an empty value restores the default. The heading is
// part of what the tablets show.
func TestTheAgreementsHeading(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	live, _ := load(t)
	first := live.Get()
	if first.Heading != DefaultHeading {
		t.Errorf("a new installation's heading: %q", first.Heading)
	}
	var problem Problem
	if err := live.SaveHeading(ctx, strings.Repeat("\u00e9", MaxHeading+1)); !errors.As(err, &problem) {
		t.Errorf("a heading that is too long: %v", err)
	}
	if err := live.SaveHeading(ctx, "  Site\taccess   agreement "); err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Heading != "Site access agreement" || now.Look == first.Look {
		t.Errorf("the heading %q, and the look's name as it was: %v", now.Heading, now.Look == first.Look)
	}
	if err := live.SaveHeading(ctx, " "); err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Heading != DefaultHeading || now.Look != first.Look {
		t.Errorf("after the heading was emptied: %q", now.Heading)
	}
}

// The welcome message and the uploaded files are part of what the tablets
// show, so each change to them gives the look a new name.
func TestTheWelcomeAndTheMediaAreShownAndRenameTheLook(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	live, _ := load(t)
	const logo = `<svg xmlns="http://www.w3.org/2000/svg"/>`
	// Without a library, there is nowhere to store a file, and PutMedia
	// returns a Problem.
	var problem Problem
	if err := live.PutMedia(ctx, media.Logo, strings.NewReader(logo)); !errors.As(err, &problem) {
		t.Errorf("a file without a library: %v", err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	library, err := media.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := live.UseMedia(ctx, library); err != nil {
		t.Fatal(err)
	}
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
			t.Errorf("change %d left the look's name as it was before", i)
		} else {
			looks[look] = true
		}
		if i == 0 && live.Get().Welcome != "Good to see you." {
			t.Errorf("the welcome message: %q", live.Get().Welcome)
		}
	}
	if now := live.Get(); now.Welcome != "" || now.Media.Logo.URL() != "" || now.Media.LogoDark.URL() == "" {
		t.Errorf("after the changes: %+v", now)
	}
	// The background is none, a color (which reaches the stylesheet only as
	// validated data), or the uploaded file, which must exist. An uploaded
	// background is shown immediately.
	var photo bytes.Buffer
	if err := png.Encode(&photo, image.NewGray(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Background != BackgroundNone || strings.Contains(now.CSS(), "--backdrop") {
		t.Errorf("the background of a new installation: %q", now.Background)
	}
	for _, refused := range [][2]string{{BackgroundMedia, ""}, {BackgroundColor, "red"}, {BackgroundColor, "#12345"}, {BackgroundColor, "#12345G;}body{display:none"}, {"stripes", "#123456"}, {"", ""}} {
		if err := live.SaveBackground(ctx, refused[0], refused[1]); !errors.As(err, &problem) {
			t.Errorf("the background %q %q: %v", refused[0], refused[1], err)
		}
	}
	look := live.Get().Look
	if err := live.SaveBackground(ctx, BackgroundColor, " #aa3300 "); err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Background != BackgroundColor || now.Look == look || !strings.HasSuffix(now.CSS(), ":root{--backdrop:#AA3300}\n") {
		t.Errorf("a color behind the screens: %q %q", now.Background, now.Backdrop)
	}
	if err := live.PutMedia(ctx, media.Background, &photo); err != nil {
		t.Fatal(err)
	}
	if now := live.Get(); now.Background != BackgroundMedia || strings.Contains(now.CSS(), "--backdrop") || now.Backdrop != "#AA3300" {
		t.Errorf("after an upload the background is %q", now.Background)
	}
	if err := live.SaveBackground(ctx, BackgroundNone, ""); err != nil || live.Get().Background != BackgroundNone || live.Get().Media.Background.Name == "" {
		t.Errorf("no background, with the file kept: %v", err)
	}
	if err := live.SaveBackground(ctx, BackgroundMedia, ""); err != nil || live.Get().Background != BackgroundMedia {
		t.Errorf("the file again: %v", err)
	}
	if err := live.RemoveMedia(ctx, media.Background); err != nil || live.Get().Background != BackgroundNone {
		t.Errorf("a removed file still shows: %v", err)
	}
	if err := live.SaveWelcome(ctx, strings.Repeat("é", MaxWelcome+1)); !errors.As(err, &problem) {
		t.Errorf("a welcome message that is too long: %v", err)
	}
	if err := live.SaveWelcome(ctx, strings.Repeat("é", MaxWelcome)); err != nil {
		t.Errorf("a welcome message of the most characters: %v", err)
	}
	if err := live.PutMedia(ctx, media.Logo, strings.NewReader("words")); !errors.As(err, &problem) || live.Get().Media.Logo.URL() != "" {
		t.Errorf("a file that is no logo: %v", err)
	}
}
