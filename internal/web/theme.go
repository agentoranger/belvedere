package web

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/http"
	"strings"
)

// Palette is the three colors a look is made of, each as #RRGGBB: the ink
// that text and outlines are drawn in, the accent of everything that can be
// pressed, and the surface both sit on. Every other color of a page is
// mixed from these three.
type Palette struct {
	Ink     string `json:"ink"`
	Accent  string `json:"accent"`
	Surface string `json:"surface"`
}

// Theme is the look of every page, the staff's and the tablet's: one
// palette for light and one for dark, and the few choices of style. Which
// of the two palettes a page uses is the mode, a choice of its own.
type Theme struct {
	Light Palette `json:"light"`
	Dark  Palette `json:"dark"`
	// Tint is how strong the accent's fill inside an icon is, in percent.
	Tint int `json:"tint"`
	// Corners is how round boxes and buttons are: "square", "soft" or "round".
	Corners string `json:"corners"`
	// Icons is "duotone", ink with the accent, or "mono", ink alone.
	Icons string `json:"icons"`
}

// Preset is a theme with a name, for the Appearance page to offer.
type Preset struct {
	Name  string
	Theme Theme
}

// Presets are the looks the Appearance page offers. The first six are the
// ones the icon library was drawn with, each with a palette for its other
// mode.
var Presets = []Preset{
	{"Original", Theme{Palette{"#122B49", "#265DFA", "#FFFFFF"}, Palette{"#F4F7FB", "#7EA2FF", "#0F1B2D"}, 15, "soft", "duotone"}},
	{"Teal", Theme{Palette{"#142D35", "#008477", "#F8FFFC"}, Palette{"#EFFBF8", "#69E5D0", "#0F2328"}, 15, "soft", "duotone"}},
	{"Ember", Theme{Palette{"#272936", "#CC480F", "#FFFAF3"}, Palette{"#FFF6EC", "#FF9A62", "#1E1F29"}, 15, "soft", "duotone"}},
	{"Violet", Theme{Palette{"#281E46", "#7441D5", "#FAF8FF"}, Palette{"#F6F2FF", "#B79BFF", "#1B1530"}, 15, "round", "duotone"}},
	{"Midnight", Theme{Palette{"#122B49", "#008477", "#FFFFFF"}, Palette{"#FFFFFF", "#69E5D0", "#122B49"}, 15, "soft", "duotone"}},
	{"Mono", Theme{Palette{"#202D3A", "#202D3A", "#FFFFFF"}, Palette{"#F2F4F7", "#F2F4F7", "#16191D"}, 0, "square", "mono"}},
	{"Forest", Theme{Palette{"#1B2E22", "#2E7D32", "#FBFDF9"}, Palette{"#EEF7EE", "#81C784", "#132019"}, 15, "soft", "duotone"}},
	{"Ocean", Theme{Palette{"#0F2A3D", "#0277BD", "#F7FBFF"}, Palette{"#EAF5FC", "#4FC3F7", "#0B1E2B"}, 15, "soft", "duotone"}},
	{"Crimson", Theme{Palette{"#2B1A1D", "#C62828", "#FFFAFA"}, Palette{"#FCEFEF", "#FF8A80", "#241416"}, 15, "soft", "duotone"}},
	{"Amber", Theme{Palette{"#2E2413", "#8F5400", "#FFFCF5"}, Palette{"#FFF7E6", "#FFC14D", "#231C10"}, 15, "round", "duotone"}},
	{"Rose", Theme{Palette{"#33202B", "#C2185B", "#FFF8FB"}, Palette{"#FFEFF5", "#F48FB1", "#26161E"}, 15, "round", "duotone"}},
	{"Slate", Theme{Palette{"#1F2933", "#475569", "#FAFBFC"}, Palette{"#EEF1F4", "#A8B4C4", "#161B22"}, 10, "square", "duotone"}},
}

// DefaultTheme is the look of an installation whose Administrator chose
// none: the first.
func DefaultTheme() Theme {
	return Presets[0].Theme
}

// The modes: which palette a page uses. Light and dark hold every device to
// one, and auto follows the device. A new installation is light.
const (
	ModeLight = "light"
	ModeDark  = "dark"
	ModeAuto  = "auto"
)

// refusal is what keeps a look from being used, in the words of the
// Appearance page, which name a field as its label does.
type refusal string

func (r refusal) Error() string { return string(r) }

// ValidMode reports what keeps a mode from being used.
func ValidMode(mode string) error {
	if mode != ModeLight && mode != ModeDark && mode != ModeAuto {
		return refusal("Mode must be Auto, Light, or Dark")
	}
	return nil
}

// stored is a mode and a theme as one text, which is how they are kept.
type stored struct {
	Mode string `json:"mode"`
	Theme
}

// ParseLook reads a stored mode and theme. Text that is not both, whole and
// valid, is an error, and the caller goes on with the defaults.
func ParseLook(text string) (string, Theme, error) {
	var s stored
	if err := json.Unmarshal([]byte(text), &s); err != nil {
		return "", Theme{}, err
	}
	return s.Mode, s.Theme, errors.Join(ValidMode(s.Mode), s.Theme.Valid())
}

// Stored is the theme and a mode as they are stored.
func (t Theme) Stored(mode string) string {
	text, _ := json.Marshal(stored{mode, t})
	return string(text)
}

// The least contrast a palette may have: body text against its surface, as
// WCAG asks of it, and the accent, which is drawn as links, outlines and
// large shapes, against the same surface.
const (
	inkContrast    = 4.5
	accentContrast = 3
)

// Valid reports what keeps a theme from being used, in words for the
// Appearance page: a value that is no choice, a color that is not one, or
// a palette nobody could read.
func (t Theme) Valid() error {
	var errs []error
	if t.Corners != "square" && t.Corners != "soft" && t.Corners != "round" {
		errs = append(errs, refusal("Corners must be Square, Soft, or Round"))
	}
	if t.Icons != "duotone" && t.Icons != "mono" {
		errs = append(errs, refusal("Icons must be Two colors or One color"))
	}
	if t.Tint < 0 || t.Tint > 40 {
		errs = append(errs, refusal("Icon fill opacity must be between 0 and 40 percent"))
	}
	for _, p := range []struct {
		name string
		Palette
	}{{"Light", t.Light}, {"Dark", t.Dark}} {
		ink, ok1 := parseColor(p.Ink)
		accent, ok2 := parseColor(p.Accent)
		surface, ok3 := parseColor(p.Surface)
		if !ok1 || !ok2 || !ok3 {
			errs = append(errs, fmt.Errorf("%s colors must be in the format #RRGGBB", p.name))
			continue
		}
		if c := contrast(ink, surface); c < inkContrast {
			errs = append(errs, fmt.Errorf("%s ink has insufficient contrast with the surface (%.1f, minimum %.1f)", p.name, c, inkContrast))
		}
		if c := contrast(accent, surface); c < accentContrast {
			errs = append(errs, fmt.Errorf("%s accent has insufficient contrast with the surface (%.1f, minimum %.0f)", p.name, c, float64(accentContrast)))
		}
	}
	return errors.Join(errs...)
}

// rgb is a color in sRGB, each part 0 to 255.
type rgb [3]float64

func parseColor(text string) (rgb, bool) {
	if len(text) != 7 || text[0] != '#' {
		return rgb{}, false
	}
	raw, err := hex.DecodeString(text[1:])
	if err != nil {
		return rgb{}, false
	}
	return rgb{float64(raw[0]), float64(raw[1]), float64(raw[2])}, true
}

func (c rgb) String() string {
	return fmt.Sprintf("#%02X%02X%02X", int(math.Round(c[0])), int(math.Round(c[1])), int(math.Round(c[2])))
}

// mix returns a with the given share of b in it.
func mix(a, b rgb, share float64) rgb {
	return rgb{a[0] + (b[0]-a[0])*share, a[1] + (b[1]-a[1])*share, a[2] + (b[2]-a[2])*share}
}

// luminance and contrast are WCAG 2's.
func luminance(c rgb) float64 {
	part := func(v float64) float64 {
		v /= 255
		if v <= 0.03928 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*part(c[0]) + 0.7152*part(c[1]) + 0.0722*part(c[2])
}

func contrast(a, b rgb) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

var (
	white = rgb{255, 255, 255}
	black = rgb{0, 0, 0}
)

// softShare and warnShare are how much of a state's color its soft ground
// holds, the rest being the surface.
const softShare, warnShare = 0.12, 0.14

// tokens writes the custom properties of one palette: the three colors and
// everything mixed from them. The stylesheets use these names and no color
// of their own. A palette is dark when its surface is, whatever it is
// called, so the mixes are right for a dark surface in the light slot too.
func (t Theme) tokens(p Palette) string {
	ink, _ := parseColor(p.Ink)
	accent, _ := parseColor(p.Accent)
	surface, _ := parseColor(p.Surface)
	dark := luminance(surface) < 0.2

	scheme, page := "light", mix(surface, ink, 0.045)
	// What a run wrote is shown as a terminal shows it, light on dark: the
	// ink as the ground in a light palette, and in a dark one the page, which
	// is darker than the card the box lies in.
	console, onConsole := ink, surface
	danger, ok, warn := rgb{180, 35, 24}, rgb{6, 118, 71}, rgb{181, 71, 8}
	shadow := "0 1px 2px rgb(0 0 0 / .06), 0 4px 16px rgb(0 0 0 / .05)"
	if dark {
		// On a dark surface a card is lighter than the page it lies on.
		scheme, page = "dark", mix(surface, black, 0.3)
		console, onConsole = page, ink
		danger, ok, warn = rgb{255, 138, 128}, rgb{108, 233, 166}, rgb{253, 176, 34}
		shadow = "0 1px 2px rgb(0 0 0 / .4), 0 4px 16px rgb(0 0 0 / .3)"
	}
	// A red, a green and an amber are chosen for the lightest and the darkest
	// of surfaces, and a palette's own may lie between. Each takes as much of
	// the ink as it needs to read on the surface and on its own soft ground.
	// A color is written rounded, which the twentieth over the rule allows for.
	reads := func(c rgb, soft float64) rgb {
		for share := 0.0; share < 1; share += 0.04 {
			mixed := mix(c, ink, share)
			if min(contrast(mixed, surface), contrast(mixed, mix(surface, mixed, soft))) >= inkContrast+0.05 {
				return mixed
			}
		}
		return ink
	}
	danger, ok, warn = reads(danger, softShare), reads(ok, softShare), reads(warn, warnShare)
	// What is written on a filled button is white or near black, whichever
	// reads better on its color: white on the red of a light palette, dark
	// on the lighter red of a dark one.
	on := func(fill rgb) rgb {
		if contrast(white, fill) < contrast(rgb{16, 24, 40}, fill) {
			return rgb{16, 24, 40}
		}
		return white
	}
	onAccent := on(accent)
	tint := float64(t.Tint) / 100
	deskAccent := "var(--accent)"
	if t.Icons == "mono" {
		deskAccent, tint = "currentColor", 0
	}
	corner, small := "10px", "7px"
	switch t.Corners {
	case "square":
		corner, small = "2px", "2px"
	case "round":
		corner, small = "18px", "12px"
	}

	// Quiet words are the ink with as much of the surface in it as still
	// reads on everything they lie on. The edge of a field that has no other
	// boundary is the surface with as much ink in it as shows beside it.
	field := mix(surface, ink, 0.055)
	muted, edge := mix(ink, surface, 0.36), mix(surface, ink, 0.38)
	for share := 0.34; share > 0 && min(contrast(muted, surface), contrast(muted, page), contrast(muted, field)) < inkContrast; share -= 0.02 {
		muted = mix(ink, surface, share)
	}
	for share := 0.4; share < 1 && min(contrast(edge, surface), contrast(edge, page)) < accentContrast; share += 0.02 {
		edge = mix(surface, ink, share)
	}

	var b strings.Builder
	set := func(name string, value any) { fmt.Fprintf(&b, "--%s:%v;", name, value) }
	fmt.Fprintf(&b, "color-scheme:%s;", scheme)
	set("ink", ink)
	set("accent", accent)
	set("surface", surface)
	set("page", page)
	set("field", field)
	set("console", console)
	set("on-console", onConsole)
	set("line", mix(surface, ink, 0.14))
	set("edge", edge)
	set("muted", muted)
	// What lies over the page while the one question is asked.
	set("scrim", fmt.Sprintf("rgb(%.0f %.0f %.0f / .45)", ink[0], ink[1], ink[2]))
	set("on-accent", onAccent)
	set("accent-soft", mix(surface, accent, 0.12))
	set("accent-strong", mix(accent, ink, 0.18))
	set("danger", danger)
	set("on-danger", on(danger))
	set("danger-soft", mix(surface, danger, softShare))
	set("danger-strong", mix(danger, ink, 0.18))
	set("ok", ok)
	set("ok-soft", mix(surface, ok, softShare))
	set("warn", warn)
	set("warn-soft", mix(surface, warn, warnShare))
	set("shadow", shadow)
	set("corner", corner)
	set("corner-small", small)
	// What the icons are drawn with. Ink is the color of the text they
	// stand in, so an icon in a button or a link is that button's color.
	set("desk-ink", "currentColor")
	set("desk-accent", deskAccent)
	set("desk-tint", tint)
	return b.String()
}

// own is the application's own colors: the navy and the pale blue of its
// picture. The pages around the sign-in, where that picture stands, wear
// them on every installation.
var own = Theme{Palette{"#142B40", "#15364F", "#FFFFFF"}, Palette{"#F5F8FB", "#B3D4ED", "#19293A"}, 15, "soft", "duotone"}

// CSS is the theme in a mode as a stylesheet's first rules. A page that
// holds the door, which is what the pages around the sign-in are, gets the
// application's own colors after them, in the same mode and with the
// theme's corners. The classes look-light and look-dark give any box one
// palette, whatever the page's own is, which is how the Appearance page
// shows both side by side.
func (t Theme) CSS(mode string) string {
	light, dark := t.tokens(t.Light), t.tokens(t.Dark)
	door := own
	door.Corners = t.Corners
	var b strings.Builder
	rules := func(of, light, dark string) {
		switch mode {
		case ModeDark:
			fmt.Fprintf(&b, "%s{%s}", of, dark)
		case ModeLight:
			fmt.Fprintf(&b, "%s{%s}", of, light)
		default:
			fmt.Fprintf(&b, "%s{%s}@media (prefers-color-scheme:dark){%s{%s}}", of, light, of, dark)
		}
	}
	rules(":root", light, dark)
	rules(":root:has(.door)", door.tokens(door.Light), door.tokens(door.Dark))
	fmt.Fprintf(&b, ".look-light{%s}.look-dark{%s}\n", light, dark)
	return b.String()
}

// LookPattern is the pattern of the two stylesheets as the pages link them:
// under a name made from the build and the theme, so that a browser keeps
// one for good and asks again as soon as either changes.
const LookPattern = "GET /look/{look}/{file}"

// Look is the name the stylesheets are linked under for a build and a
// theme, with whatever else the pages show that an Administrator can change.
func Look(build string, shown ...string) string {
	sum := sha256.New()
	sum.Write([]byte(build))
	for _, part := range shown {
		sum.Write([]byte{0})
		sum.Write([]byte(part))
	}
	return hex.EncodeToString(sum.Sum(nil))[:16]
}

// ValidColor reports whether text is a color as a theme writes one: #RRGGBB.
func ValidColor(text string) bool {
	_, ok := parseColor(text)
	return ok
}

// Styles serves a stylesheet of the static files with rules in front of it:
// the theme's, and whatever else of the look is set as data, so that the
// look costs a page no request of its own. look returns the look of this
// moment: its name and its rules. The answer is the same under every look's
// name, so a page that was rendered a moment before a change still gets a
// stylesheet.
func Styles(files fs.FS, look func() (name, rules string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("file")
		if name != "admin.css" && name != "kiosk.css" {
			http.NotFound(w, r)
			return
		}
		body, err := fs.ReadFile(files, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		// Kept for good only under the name of the look it is: under any
		// other name, what a page gets is not the look it asked for.
		name, rules := look()
		if r.PathValue("look") == name {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-store")
		}
		// The writer's own error is the client's connection, which is gone.
		_, _ = w.Write(append([]byte(rules), body...))
	})
}
