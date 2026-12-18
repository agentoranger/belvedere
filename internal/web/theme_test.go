package web

import (
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

// A custom palette from an Administrator may have a surface between the
// lightest and the darkest, where the status colors chosen for those two
// lack contrast. The danger color, and the other two status colors, still
// meet the contrast minimum there.
func TestStatusColorsMeetContrastOnMidToneSurface(t *testing.T) {
	t.Parallel()
	for _, p := range []Palette{
		{Ink: "#102027", Accent: "#0B3954", Surface: "#B0BEC5"},
		{Ink: "#F5F8FB", Accent: "#B3D4ED", Surface: "#37474F"},
	} {
		if err := (Theme{Light: p, Dark: p, Corners: "soft", Icons: "duotone"}).Valid(); err != nil {
			t.Fatalf("the palette with the surface %s is not a valid theme: %v", p.Surface, err)
		}
		css := Theme{}.tokens(p)
		token := func(name string) rgb {
			found := regexp.MustCompile(`--` + name + `:(#[0-9A-F]{6});`).FindStringSubmatch(css)
			if found == nil {
				t.Fatalf("no --%s token in %s", name, css)
			}
			c, _ := parseColor(found[1])
			return c
		}
		for _, state := range []string{"danger", "ok", "warn"} {
			for _, on := range []string{"surface", state + "-soft"} {
				if c := contrast(token(state), token(on)); c < inkContrast-0.01 {
					t.Errorf("with the surface %s, --%s on --%s has a contrast of %.2f, want at least 4.5", p.Surface, state, on, c)
				}
			}
		}
	}
}

// A palette's accent needs a contrast of only 3 with its surface. Where the
// accent is the color of text (a link, a tag, the current entry of the
// navigation), it still meets the minimum for text on every background such
// text appears on. An accent on which neither white nor near-black text
// reads gets black text on a filled button.
func TestAccentAsTextMeetsContrastWithALowContrastAccent(t *testing.T) {
	t.Parallel()
	for _, p := range []Palette{
		{Ink: "#102027", Accent: "#909090", Surface: "#FFFFFF"},
		{Ink: "#102027", Accent: "#7C7C7C", Surface: "#FFFFFF"},
		{Ink: "#F5F8FB", Accent: "#787878", Surface: "#19293A"},
	} {
		if err := (Theme{Light: p, Dark: p, Corners: "soft", Icons: "duotone"}).Valid(); err != nil {
			t.Fatalf("the palette with the accent %s is not a valid theme: %v", p.Accent, err)
		}
		css := Theme{}.tokens(p)
		token := func(name string) rgb {
			found := regexp.MustCompile(`--` + name + `:(#[0-9A-F]{6});`).FindStringSubmatch(css)
			if found == nil {
				t.Fatalf("no --%s token in %s", name, css)
			}
			c, _ := parseColor(found[1])
			return c
		}
		if c := contrast(token("accent"), token("surface")); c >= inkContrast {
			t.Fatalf("the accent %s on the surface %s has a contrast of %.2f, want one under 4.5 for this test", p.Accent, p.Surface, c)
		}
		for _, text := range []string{"accent-text", "accent-strong"} {
			for _, on := range []string{"surface", "page", "field", "accent-soft", "warn-soft"} {
				if c := contrast(token(text), token(on)); c < inkContrast-0.01 {
					t.Errorf("with the accent %s on the surface %s, --%s on --%s has a contrast of %.2f, want at least 4.5", p.Accent, p.Surface, text, on, c)
				}
			}
		}
		if c := contrast(token("on-accent"), token("accent")); c < inkContrast-0.01 {
			t.Errorf("with the accent %s on the surface %s, --on-accent on --accent has a contrast of %.2f, want at least 4.5", p.Accent, p.Surface, c)
		}
	}
}

// Every preset the Appearance page offers meets the contrast minimums in
// both of its palettes, and survives a round trip through storage.
func TestPresetsMeetContrastAndRoundTrip(t *testing.T) {
	t.Parallel()
	if DefaultTheme() != Presets[0].Theme {
		t.Error("DefaultTheme is not the theme of the first preset")
	}
	// The mode and the theme are stored as one JSON value, with the mode
	// first, so that every release can read the value it stored.
	if text := DefaultTheme().Stored(ModeAuto); !strings.HasPrefix(text, `{"mode":"auto","light":{"ink":"#122B49",`) {
		t.Errorf("the default theme is stored as %s, want JSON that starts with the mode auto, then the light palette", text)
	}
	names := map[string]bool{}
	for _, preset := range Presets {
		if err := preset.Theme.Valid(); err != nil {
			t.Errorf("the preset %s is not a valid theme: %v", preset.Name, err)
		}
		if names[preset.Name] {
			t.Errorf("two presets are named %s", preset.Name)
		}
		names[preset.Name] = true
		mode, back, err := ParseLook(preset.Theme.Stored(ModeDark))
		if err != nil || mode != ModeDark || back != preset.Theme {
			t.Errorf("the preset %s after a round trip through storage: %+v, error %v, want the same theme in dark mode", preset.Name, back, err)
		}
		// The colors mixed from the three base colors also meet the
		// contrast minimums: button text on the accent, the accent as
		// text and muted text on every background they appear on, the
		// status colors, and a field's border next to it. Colors are
		// written rounded, which the tolerance of 0.01 allows for.
		for _, palette := range []Palette{preset.Theme.Light, preset.Theme.Dark} {
			css := preset.Theme.tokens(palette)
			token := func(name string) rgb {
				found := regexp.MustCompile(`--` + name + `:(#[0-9A-F]{6});`).FindStringSubmatch(css)
				if found == nil {
					t.Fatalf("the preset %s: no --%s token in %s", preset.Name, name, css)
				}
				c, _ := parseColor(found[1])
				return c
			}
			for _, pair := range []struct {
				text, on string
				least    float64
			}{
				{"on-accent", "accent", inkContrast}, {"on-accent", "accent-strong", inkContrast},
				{"accent-text", "surface", inkContrast}, {"accent-text", "page", inkContrast}, {"accent-text", "field", inkContrast},
				{"accent-text", "accent-soft", inkContrast}, {"accent-text", "warn-soft", inkContrast},
				{"accent-strong", "surface", inkContrast}, {"accent-strong", "page", inkContrast}, {"accent-strong", "field", inkContrast},
				{"accent-strong", "accent-soft", inkContrast}, {"accent-strong", "warn-soft", inkContrast},
				{"muted", "surface", inkContrast}, {"muted", "page", inkContrast}, {"muted", "field", inkContrast},
				{"danger", "surface", inkContrast}, {"danger", "danger-soft", inkContrast},
				{"ok", "surface", inkContrast}, {"ok", "ok-soft", inkContrast},
				{"warn", "surface", inkContrast}, {"warn", "warn-soft", inkContrast},
				{"on-danger", "danger", inkContrast}, {"on-danger", "danger-strong", inkContrast},
				{"edge", "surface", accentContrast}, {"edge", "page", accentContrast},
				{"on-console", "console", inkContrast},
			} {
				if c := contrast(token(pair.text), token(pair.on)); c < pair.least-0.01 {
					t.Errorf("the preset %s: --%s on --%s has a contrast of %.2f, want at least %.1f", preset.Name, pair.text, pair.on, c, pair.least)
				}
			}
		}
	}
}

func TestThemeValidRejectsBadChoicesAndLowContrast(t *testing.T) {
	t.Parallel()
	edit := func(change func(*Theme)) Theme {
		theme := DefaultTheme()
		change(&theme)
		return theme
	}
	tests := []struct {
		name  string
		theme Theme
		want  string
	}{
		{"a corners value that injects a CSS rule", edit(func(t *Theme) { t.Corners = "0}body{display:none" }), "Corners must be Square, Soft, or Round"},
		{"an unknown icons value", edit(func(t *Theme) { t.Icons = "outline" }), "Icons must be Two colors or One color"},
		{"a tint below 0", edit(func(t *Theme) { t.Tint = -1 }), "Icon fill opacity must be between 0 and 40 percent"},
		{"a tint above 40", edit(func(t *Theme) { t.Tint = 41 }), "Icon fill opacity must be between 0 and 40 percent"},
		{"a color given by name", edit(func(t *Theme) { t.Light.Ink = "black" }), "Light colors must be in the format #RRGGBB"},
		{"a three-digit color", edit(func(t *Theme) { t.Dark.Accent = "#FFF" }), "Dark colors must be in the format #RRGGBB"},
		{"a color value that closes the CSS rule", edit(func(t *Theme) { t.Light.Surface = "#FFF;}*{" }), "Light colors must be in the format #RRGGBB"},
		{"low-contrast ink", edit(func(t *Theme) { t.Light.Ink = "#BBBBBB" }), "Light ink has insufficient contrast with the surface"},
		{"a low-contrast accent", edit(func(t *Theme) { t.Dark.Accent = "#1F2B3D" }), "Dark accent has insufficient contrast with the surface"},
	}
	for _, test := range tests {
		if err := test.theme.Valid(); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("a theme with %s: Valid returned the error %v, want an error that contains %q", test.name, err, test.want)
		}
	}
	// The two ends of the icon fill opacity's range are valid.
	for _, tint := range []int{0, 40} {
		if err := edit(func(t *Theme) { t.Tint = tint }).Valid(); err != nil {
			t.Errorf("a theme with a tint of %d: Valid returned the error %v, want none", tint, err)
		}
	}
	for _, text := range []string{"", "{", `{"mode":"auto"}`, `[1]`, DefaultTheme().Stored(""), DefaultTheme().Stored("sepia")} {
		if _, _, err := ParseLook(text); err == nil {
			t.Errorf("ParseLook accepted %q, want an error", text)
		}
	}
	// Black on white is the maximum contrast, and a color against itself
	// the minimum.
	if c := contrast(black, white); c < 20.9 || c > 21.1 {
		t.Errorf("contrast of black on white: %.2f, want 21", c)
	}
	if c := contrast(white, white); c != 1 {
		t.Errorf("contrast of white on white: %.2f, want 1", c)
	}
}

func TestThemeCSS(t *testing.T) {
	t.Parallel()
	theme := DefaultTheme()
	auto := theme.CSS(ModeAuto)
	for _, want := range []string{
		":root{color-scheme:light;--ink:#122B49;--accent:#265DFA;--surface:#FFFFFF;",
		"@media (prefers-color-scheme:dark){:root{color-scheme:dark;--ink:#F4F7FB;--accent:#7EA2FF;--surface:#0F1B2D;",
		"--corner:10px;", "--desk-ink:currentColor;--desk-accent:var(--accent);--desk-tint:0.15;",
		// A field's border and muted text are mixed no further than their
		// contrast minimums require. On white, the border is the surface
		// with 54 percent ink and muted text the ink with 32 percent
		// surface. On the dark surface, the first mixes already meet the
		// minimums: 38 percent ink and 36 percent surface.
		"--edge:#7F8D9D;--muted:#5E6F83;", "--edge:#666F7B;--muted:#A2A8B1;",
	} {
		if !strings.Contains(auto, want) {
			t.Errorf("the stylesheet lacks %s:\n%s", want, auto)
		}
	}
	// The two classes that apply one palette to a box, whatever the mode,
	// are rules of their own: only the staff pages' stylesheet gets them.
	if samples := theme.Samples(); !strings.HasPrefix(samples, ".look-light{color-scheme:light;--ink:#122B49;") || !strings.Contains(samples, "}.look-dark{color-scheme:dark;--ink:#F4F7FB;") || strings.Contains(auto, ".look-") {
		t.Errorf("Samples returned %s, want the light palette for .look-light and the dark palette for .look-dark; and the theme's own rules must not contain either class:\n%s", samples, auto)
	}
	// A fixed mode forces every device to one palette.
	if dark := theme.CSS(ModeDark); !strings.HasPrefix(dark, ":root{color-scheme:dark;") || strings.Contains(dark, "@media") {
		t.Errorf("the stylesheet for dark mode does not start with the dark palette, or contains a media query: %s", dark)
	}
	if light := theme.CSS(ModeLight); !strings.HasPrefix(light, ":root{color-scheme:light;") || strings.Contains(light, "@media") {
		t.Errorf("the stylesheet for light mode does not start with the light palette, or contains a media query: %s", light)
	}
	// One color and square corners: the icons are drawn in the ink only.
	theme.Icons, theme.Corners = "mono", "square"
	if mono := theme.CSS(ModeAuto); !strings.Contains(mono, "--desk-accent:currentColor;--desk-tint:0;") || !strings.Contains(mono, "--corner:2px;") {
		t.Errorf("the stylesheet for one-color icons and square corners lacks --desk-accent:currentColor;--desk-tint:0; or --corner:2px;: %s", mono)
	}
	theme.Corners = "round"
	if round := theme.CSS(ModeAuto); !strings.Contains(round, "--corner:18px;") {
		t.Errorf("the stylesheet for round corners lacks --corner:18px;: %s", round)
	}
	// The pages around the sign-in use the application's own colors under
	// every theme, in the theme's mode and with its corners, and those
	// colors form a valid theme.
	if err := own.Valid(); err != nil || luminance(rgb{0x19, 0x29, 0x3A}) >= 0.2 {
		t.Errorf("the application's own colors are not a valid theme (error %v), or the color #19293A has a luminance of 0.2 or more", err)
	}
	for _, preset := range Presets {
		corner := regexp.MustCompile(`--corner:[^;]+;`).FindString(preset.Theme.CSS(ModeLight))
		for mode, want := range map[string]string{
			ModeLight: ":root:has(.door){color-scheme:light;--ink:#142B40;--accent:#15364F;--surface:#FFFFFF;",
			ModeDark:  ":root:has(.door){color-scheme:dark;--ink:#F5F8FB;--accent:#B3D4ED;--surface:#19293A;",
			ModeAuto:  "@media (prefers-color-scheme:dark){:root:has(.door){color-scheme:dark;--ink:#F5F8FB;",
		} {
			css := preset.Theme.CSS(mode)
			_, door, _ := strings.Cut(css, want)
			door, _, _ = strings.Cut(door, "}")
			if !strings.Contains(css, want) || !strings.Contains(door, corner) {
				t.Errorf("the preset %s in the mode %s: the rules for .door lack %s or the corners %s:\n%s", preset.Name, mode, want, corner, css)
			}
		}
	}
	// Only colors and numbers from a theme reach the stylesheet.
	for _, preset := range Presets {
		if css := preset.Theme.CSS(ModeAuto); regexp.MustCompile(`[<>\\@]|url\(|expression`).MatchString(strings.ReplaceAll(css, "@media (prefers-color-scheme:dark)", "")) {
			t.Errorf("the stylesheet of the preset %s contains a character or a function that a theme must not produce: %s", preset.Name, css)
		}
	}
}

func TestLookNameChangesWithVersionAndContent(t *testing.T) {
	t.Parallel()
	name := Look("v1.2.3", "theme", "Example")
	if len(name) != 16 || name != Look("v1.2.3", "theme", "Example") {
		t.Errorf("Look returned %q, want a name of 16 characters that is the same on every call", name)
	}
	for _, other := range []string{Look("v1.2.4", "theme", "Example"), Look("v1.2.3", "other", "Example"), Look("v1.2.3", "theme", "Other"), Look("v1.2.3", "themeExample"), Look("v1.2.3", "them", "eExample")} {
		if other == name {
			t.Error("Look returned the same name for two different inputs")
		}
	}
}

// opened is a file system that counts how often a file of it is opened.
type opened struct {
	fs.FS
	times *int
}

func (o opened) Open(name string) (fs.File, error) {
	*o.times++
	return o.FS.Open(name)
}

func TestStylesPrependsThemeAndSetsCacheHeaders(t *testing.T) {
	t.Parallel()
	reads := 0
	files := opened{fstest.MapFS{
		"admin.css": {Data: []byte("body{color:var(--ink)}")},
		"kiosk.css": {Data: []byte("main{color:var(--ink)}")},
		"kiosk.js":  {Data: []byte("export {}")},
	}, &reads}
	theme := DefaultTheme()
	mux := http.NewServeMux()
	mux.Handle(LookPattern, Styles(files, func() (string, string, string) { return "0123456789abcdef", theme.CSS(ModeAuto), theme.Samples() }))
	handler := Stack(slog.New(slog.DiscardHandler), nil, mux)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}

	w := get("/look/0123456789abcdef/admin.css")
	if w.Code != 200 || w.Body.String() != theme.CSS(ModeAuto)+theme.Samples()+"body{color:var(--ink)}" ||
		w.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || w.Header().Get("Content-Type") != "text/css; charset=utf-8" {
		t.Errorf("GET /look/0123456789abcdef/admin.css: status %d, headers %v, want 200, the theme and the two palette classes followed by the file, an immutable Cache-Control and a text/css Content-Type", w.Code, w.Header())
	}
	// The tablet's stylesheet has no use for the two palette classes.
	if w := get("/look/0123456789abcdef/kiosk.css"); w.Code != 200 || w.Body.String() != theme.CSS(ModeAuto)+"main{color:var(--ink)}" {
		t.Errorf("GET /look/0123456789abcdef/kiosk.css: status %d, body %s; want 200 and the theme followed by the file, without the two palette classes", w.Code, w.Body)
	}
	// The current theme is served under any requested name, but is not
	// cacheable under a name other than its own.
	theme = Presets[1].Theme
	if w := get("/look/another/admin.css"); w.Code != 200 || !strings.Contains(w.Body.String(), "--accent:#008477;") || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("GET /look/another/admin.css after a theme change: status %d, want 200, the new theme and Cache-Control no-store", w.Code)
	}
	// The handler sets that header itself, whatever is in front of it.
	bare := httptest.NewRecorder()
	mux.ServeHTTP(bare, httptest.NewRequest("GET", "/look/another/admin.css", nil))
	if got := bare.Header().Get("Cache-Control"); bare.Code != 200 || got != "no-store" {
		t.Errorf("GET /look/another/admin.css without the middleware: status %d, Cache-Control %q; want 200 and no-store", bare.Code, got)
	}
	// This route serves only the two stylesheets.
	for _, path := range []string{"/look/x/kiosk.js", "/look/x/other.css", "/look/x/", "/look/admin.css", "/look/x/..%2Fadmin.css"} {
		if w := get(path); w.Code != 404 {
			t.Errorf("GET %s: status %d, want 404", path, w.Code)
		}
	}
	// The two stylesheets were read when the route was made, and none of
	// the requests above read a file.
	if reads != 2 {
		t.Errorf("the stylesheets were read %d times for one route and its requests, want 2: each file once", reads)
	}
}

// The stylesheets define no colors of their own, so an Administrator's
// palette applies to every rule. Only the QR code is black on white, for
// the camera.
func TestStylesheetsUseOnlyThemeColors(t *testing.T) {
	t.Parallel()
	color := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|\b(?:rgb|rgba|hsl|hsla|oklch|oklab|lab|lch)\(`)
	for _, name := range []string{"../../web/static/admin.css", "../../web/static/kiosk.css"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if found := color.FindAllString(text, -1); len(found) != 0 {
			t.Errorf("%s defines colors of its own: %v", name, found)
		}
		for _, token := range regexp.MustCompile(`var\(--([a-z-]+)`).FindAllStringSubmatch(text, -1) {
			if !strings.Contains(DefaultTheme().CSS(ModeAuto), "--"+token[1]+":") && !strings.Contains(text, "--"+token[1]+":") {
				t.Errorf("%s uses --%s, which neither the theme nor the file defines", name, token[1])
			}
		}
	}
}
