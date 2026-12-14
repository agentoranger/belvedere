package web

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

// A palette of an Administrator's own may have a surface between the lightest
// and the darkest, where the colors chosen for those two do not read. The
// words of a refusal, and of the other two states, read there all the same.
func TestTheColorsOfAStateReadOnASurfaceInBetween(t *testing.T) {
	for _, p := range []Palette{
		{Ink: "#102027", Accent: "#0B3954", Surface: "#B0BEC5"},
		{Ink: "#F5F8FB", Accent: "#B3D4ED", Surface: "#37474F"},
	} {
		if err := (Theme{Light: p, Dark: p, Corners: "soft", Icons: "duotone"}).Valid(); err != nil {
			t.Fatalf("%s: %v", p.Surface, err)
		}
		css := Theme{}.tokens(p)
		token := func(name string) rgb {
			found := regexp.MustCompile(`--` + name + `:(#[0-9A-F]{6});`).FindStringSubmatch(css)
			if found == nil {
				t.Fatalf("no --%s in %s", name, css)
			}
			c, _ := parseColor(found[1])
			return c
		}
		for _, state := range []string{"danger", "ok", "warn"} {
			for _, on := range []string{"surface", state + "-soft"} {
				if c := contrast(token(state), token(on)); c < inkContrast-0.01 {
					t.Errorf("on %s, --%s on --%s has a contrast of %.2f", p.Surface, state, on, c)
				}
			}
		}
	}
}

// Every look the Appearance page offers can be read, in both of its
// palettes, and is stored and read back as it is.
func TestEveryPresetIsAThemeThatCanBeRead(t *testing.T) {
	if DefaultTheme() != Presets[0].Theme {
		t.Error("the default is not the first look")
	}
	// The mode and the theme are kept as one text, in which the mode comes
	// first: an installation of any release reads its own again.
	if text := DefaultTheme().Stored(ModeAuto); !strings.HasPrefix(text, `{"mode":"auto","light":{"ink":"#122B49",`) {
		t.Errorf("the look is stored as %s", text)
	}
	names := map[string]bool{}
	for _, preset := range Presets {
		if err := preset.Theme.Valid(); err != nil {
			t.Errorf("%s: %v", preset.Name, err)
		}
		if names[preset.Name] {
			t.Errorf("two looks are named %s", preset.Name)
		}
		names[preset.Name] = true
		mode, back, err := ParseLook(preset.Theme.Stored(ModeDark))
		if err != nil || mode != ModeDark || back != preset.Theme {
			t.Errorf("%s read back: %+v, %v", preset.Name, back, err)
		}
		// What is mixed from the three colors can be read and seen too: a
		// button's words on the accent, quiet words on all they lie on, the
		// words of a refusal, and the edge of a field beside it. A color is
		// written rounded, which the hundredth allows for.
		for _, palette := range []Palette{preset.Theme.Light, preset.Theme.Dark} {
			css := preset.Theme.tokens(palette)
			token := func(name string) rgb {
				found := regexp.MustCompile(`--` + name + `:(#[0-9A-F]{6});`).FindStringSubmatch(css)
				if found == nil {
					t.Fatalf("%s: no --%s in %s", preset.Name, name, css)
				}
				c, _ := parseColor(found[1])
				return c
			}
			for _, pair := range []struct {
				text, on string
				least    float64
			}{
				{"on-accent", "accent", inkContrast},
				{"muted", "surface", inkContrast}, {"muted", "page", inkContrast}, {"muted", "field", inkContrast},
				{"danger", "surface", inkContrast}, {"danger", "danger-soft", inkContrast},
				{"ok", "surface", inkContrast}, {"ok", "ok-soft", inkContrast},
				{"warn", "surface", inkContrast}, {"warn", "warn-soft", inkContrast},
				{"on-danger", "danger", inkContrast}, {"on-danger", "danger-strong", inkContrast},
				{"edge", "surface", accentContrast}, {"edge", "page", accentContrast},
				{"on-console", "console", inkContrast},
			} {
				if c := contrast(token(pair.text), token(pair.on)); c < pair.least-0.01 {
					t.Errorf("%s: --%s on --%s has a contrast of %.2f, where it needs %.1f", preset.Name, pair.text, pair.on, c, pair.least)
				}
			}
		}
	}
}

func TestAThemeIsHeldToItsChoicesAndToContrast(t *testing.T) {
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
		{"corners that are a rule", edit(func(t *Theme) { t.Corners = "0}body{display:none" }), "the corners must be square, soft or round"},
		{"icons that are none", edit(func(t *Theme) { t.Icons = "outline" }), "the icons must be duotone or mono"},
		{"a tint below nothing", edit(func(t *Theme) { t.Tint = -1 }), "the tint must be 0 to 40 percent"},
		{"a tint that hides the drawing", edit(func(t *Theme) { t.Tint = 41 }), "the tint must be 0 to 40 percent"},
		{"a color by name", edit(func(t *Theme) { t.Light.Ink = "black" }), "every color of the light palette must be written as #RRGGBB"},
		{"a color of three digits", edit(func(t *Theme) { t.Dark.Accent = "#FFF" }), "every color of the dark palette must be written as #RRGGBB"},
		{"a color that closes the rule", edit(func(t *Theme) { t.Light.Surface = "#FFF;}*{" }), "every color of the light palette must be written as #RRGGBB"},
		{"ink nobody can read", edit(func(t *Theme) { t.Light.Ink = "#BBBBBB" }), "in the light palette the ink is too close to the surface"},
		{"an accent nobody can see", edit(func(t *Theme) { t.Dark.Accent = "#1F2B3D" }), "in the dark palette the accent is too close to the surface"},
	}
	for _, test := range tests {
		if err := test.theme.Valid(); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", test.name, err)
		}
	}
	for _, text := range []string{"", "{", `{"mode":"auto"}`, `[1]`, DefaultTheme().Stored(""), DefaultTheme().Stored("sepia")} {
		if _, _, err := ParseLook(text); err == nil {
			t.Errorf("%q was read as a mode and a theme", text)
		}
	}
	// Black on white is the most contrast there is, and a color against
	// itself the least.
	if c := contrast(black, white); c < 20.9 || c > 21.1 {
		t.Errorf("black on white: %.2f", c)
	}
	if c := contrast(white, white); c != 1 {
		t.Errorf("white on white: %.2f", c)
	}
}

func TestTheThemeAsAStylesheet(t *testing.T) {
	theme := DefaultTheme()
	auto := theme.CSS(ModeAuto)
	for _, want := range []string{
		":root{color-scheme:light;--ink:#122B49;--accent:#265DFA;--surface:#FFFFFF;",
		"@media (prefers-color-scheme:dark){:root{color-scheme:dark;--ink:#F4F7FB;--accent:#7EA2FF;--surface:#0F1B2D;",
		".look-light{color-scheme:light;", ".look-dark{color-scheme:dark;",
		"--corner:10px;", "--desk-ink:currentColor;--desk-accent:var(--accent);--desk-tint:0.15;",
	} {
		if !strings.Contains(auto, want) {
			t.Errorf("the stylesheet lacks %s:\n%s", want, auto)
		}
	}
	// A device is held to one palette where the Administrator said so.
	if dark := theme.CSS(ModeDark); !strings.HasPrefix(dark, ":root{color-scheme:dark;") || strings.Contains(dark, "@media") {
		t.Errorf("always dark: %s", dark)
	}
	if light := theme.CSS(ModeLight); !strings.HasPrefix(light, ":root{color-scheme:light;") || strings.Contains(light, "@media") {
		t.Errorf("always light: %s", light)
	}
	// One color, square: the icons are drawn in the ink alone.
	theme.Icons, theme.Corners = "mono", "square"
	if mono := theme.CSS(ModeAuto); !strings.Contains(mono, "--desk-accent:currentColor;--desk-tint:0;") || !strings.Contains(mono, "--corner:2px;") {
		t.Errorf("mono and square: %s", mono)
	}
	theme.Corners = "round"
	if round := theme.CSS(ModeAuto); !strings.Contains(round, "--corner:18px;") {
		t.Errorf("round: %s", round)
	}
	// The pages around the sign-in wear the application's own colors under
	// every theme, in the theme's mode and with its corners, and those
	// colors are a palette that a theme could be.
	if err := own.Valid(); err != nil || luminance(rgb{0x19, 0x29, 0x3A}) >= 0.2 {
		t.Errorf("the application's own colors: %v", err)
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
				t.Errorf("%s, %s: the door's rules lack %s or the corners %s:\n%s", preset.Name, mode, want, corner, css)
			}
		}
	}
	// Nothing a theme holds reaches the stylesheet but colors and numbers.
	for _, preset := range Presets {
		if css := preset.Theme.CSS(ModeAuto); regexp.MustCompile(`[<>\\@]|url\(|expression`).MatchString(strings.ReplaceAll(css, "@media (prefers-color-scheme:dark)", "")) {
			t.Errorf("%s: %s", preset.Name, css)
		}
	}
}

func TestTheLooksNameFollowsTheBuildAndWhatIsShown(t *testing.T) {
	name := Look("v1.2.3", "theme", "Example")
	if len(name) != 16 || name != Look("v1.2.3", "theme", "Example") {
		t.Errorf("the name %q", name)
	}
	for _, other := range []string{Look("v1.2.4", "theme", "Example"), Look("v1.2.3", "other", "Example"), Look("v1.2.3", "theme", "Other"), Look("v1.2.3", "themeExample"), Look("v1.2.3", "them", "eExample")} {
		if other == name {
			t.Error("two different looks have one name")
		}
	}
}

func TestTheStylesheetsCarryTheThemeAndAreKeptForGood(t *testing.T) {
	files := fstest.MapFS{
		"admin.css": {Data: []byte("body{color:var(--ink)}")},
		"kiosk.css": {Data: []byte("main{color:var(--ink)}")},
		"kiosk.js":  {Data: []byte("export {}")},
	}
	theme := DefaultTheme()
	mux := http.NewServeMux()
	mux.Handle(LookPattern, Styles(files, func() (string, string) { return "0123456789abcdef", theme.CSS(ModeAuto) }))
	handler := Stack(slog.New(slog.DiscardHandler), nil, mux)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}

	w := get("/look/0123456789abcdef/admin.css")
	if w.Code != 200 || w.Body.String() != theme.CSS(ModeAuto)+"body{color:var(--ink)}" ||
		w.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" || w.Header().Get("Content-Type") != "text/css; charset=utf-8" {
		t.Errorf("the staff stylesheet: %d %v", w.Code, w.Header())
	}
	if w := get("/look/0123456789abcdef/kiosk.css"); w.Code != 200 || !strings.HasSuffix(w.Body.String(), "main{color:var(--ink)}") {
		t.Errorf("the tablet's stylesheet: %d", w.Code)
	}
	// The theme of this moment is served, under whatever name is asked for,
	// and kept by nobody under a name that is not its own.
	theme = Presets[1].Theme
	if w := get("/look/another/admin.css"); w.Code != 200 || !strings.Contains(w.Body.String(), "--accent:#008477;") || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("after a change of the theme: %d", w.Code)
	}
	// Nothing but the two stylesheets is served here.
	for _, path := range []string{"/look/x/kiosk.js", "/look/x/other.css", "/look/x/", "/look/admin.css", "/look/x/..%2Fadmin.css"} {
		if w := get(path); w.Code != 404 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

// The stylesheets name no color of their own: an Administrator's palette
// reaches every rule. The QR code alone is black on white, for the camera.
func TestTheStylesheetsDrawOnlyFromTheTheme(t *testing.T) {
	color := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|\b(?:rgb|rgba|hsl|hsla|oklch|oklab|lab|lch)\(`)
	for _, name := range []string{"../../web/static/admin.css", "../../web/static/kiosk.css"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if found := color.FindAllString(text, -1); len(found) != 0 {
			t.Errorf("%s names colors of its own: %v", name, found)
		}
		for _, token := range regexp.MustCompile(`var\(--([a-z-]+)`).FindAllStringSubmatch(text, -1) {
			if !strings.Contains(DefaultTheme().CSS(ModeAuto), "--"+token[1]+":") && !strings.Contains(text, "--"+token[1]+":") {
				t.Errorf("%s uses --%s, which neither the theme nor the file sets", name, token[1])
			}
		}
	}
}
