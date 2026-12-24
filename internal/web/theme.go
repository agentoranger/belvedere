package web

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"strings"
)

// Palette is the three colors of a look, each #RRGGBB: ink for text and
// outlines, accent for what can be pressed, surface behind both. Every other
// color of a page is mixed from these.
type Palette struct {
	Ink     string `json:"ink"`
	Accent  string `json:"accent"`
	Surface string `json:"surface"`
}

// Theme is the look of every page, staff and tablet: a palette per mode and a
// few style options. The mode, a separate setting, picks the palette.
type Theme struct {
	Light Palette `json:"light"`
	Dark  Palette `json:"dark"`
	// Tint is the opacity of the accent fill inside an icon, in percent.
	Tint int `json:"tint"`
	// Corners is the rounding of boxes and buttons: "square", "soft" or
	// "round".
	Corners string `json:"corners"`
	// Icons is "duotone" (ink with the accent) or "mono" (ink only).
	Icons string `json:"icons"`
}

// Preset is a named theme that the Appearance page offers.
type Preset struct {
	Name  string
	Theme Theme
}

// Presets are the themes the Appearance page offers. The first six are the
// icon library's own color schemes, each given a palette for the other mode.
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

// DefaultTheme returns the first preset, used until one is chosen.
func DefaultTheme() Theme {
	return Presets[0].Theme
}

// The modes pick a page's palette: light and dark force it, auto follows the
// device. A new installation uses light.
const (
	ModeLight = "light"
	ModeDark  = "dark"
	ModeAuto  = "auto"
)

// refusal is a reason ValidMode or Valid gives, a sentence for the
// Appearance page (capitalized, naming fields by label), unlike a code error.
type refusal string

func (r refusal) Error() string { return string(r) }

// ValidMode returns an error if mode is not a valid mode.
func ValidMode(mode string) error {
	if mode != ModeLight && mode != ModeDark && mode != ModeAuto {
		return refusal("Mode must be Light mode, Dark mode, or Follow device")
	}
	return nil
}

// stored is the storage format: a mode and a theme in one JSON value.
type stored struct {
	Mode string `json:"mode"`
	Theme
}

// ParseLook reads a stored mode and theme. It returns an error unless the
// text holds both, complete and valid; the caller then uses the defaults.
func ParseLook(text string) (string, Theme, error) {
	var s stored
	if err := json.Unmarshal([]byte(text), &s); err != nil {
		return "", Theme{}, err
	}
	return s.Mode, s.Theme, errors.Join(ValidMode(s.Mode), s.Theme.Valid())
}

// Stored returns the theme and a mode in their storage format.
func (t Theme) Stored(mode string) string {
	text, _ := json.Marshal(stored{mode, t})
	return string(text)
}

// The minimum contrast ratios against the surface: WCAG's for body text, and
// 3 for the accent's fills, outlines and icons. Accent used as text is mixed
// with ink until it meets the text minimum.
const (
	inkContrast    = 4.5
	accentContrast = 3
)

// Valid returns the reasons a theme cannot be used: an unknown option, an
// invalid color, or insufficient contrast.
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
			errs = append(errs, refusal(p.name+" colors must be in the format #RRGGBB"))
			continue
		}
		if c := contrast(ink, surface); c < inkContrast {
			errs = append(errs, refusal(fmt.Sprintf("%s ink has insufficient contrast with the surface (%.1f, minimum %.1f)", p.name, c, inkContrast)))
		}
		if c := contrast(accent, surface); c < accentContrast {
			errs = append(errs, refusal(fmt.Sprintf("%s accent has insufficient contrast with the surface (%.1f, minimum %.0f)", p.name, c, float64(accentContrast))))
		}
	}
	return errors.Join(errs...)
}

// rgb is a color in sRGB, each channel 0 to 255.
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

// mix returns a blended with b, where share is the proportion of b.
func mix(a, b rgb, share float64) rgb {
	return rgb{a[0] + (b[0]-a[0])*share, a[1] + (b[1]-a[1])*share, a[2] + (b[2]-a[2])*share}
}

// luminance and contrast follow the WCAG 2 definitions.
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

// softShare and warnShare are the proportions of a status color in its soft
// background; the rest is the surface.
const softShare, warnShare = 0.12, 0.14

// A shade is one color of a palette, under the name of its custom property.
type shade struct {
	name  string
	color rgb
}

// derive returns a palette's three colors and every color mixed from them,
// in written order. A palette is dark when its ink is lighter than its
// surface, whichever slot it is in: a middle gray reads with black ink or
// with white, and its page must move away from the one it has.
func derive(p Palette) (colors []shade, dark bool) {
	ink, _ := parseColor(p.Ink)
	accent, _ := parseColor(p.Accent)
	surface, _ := parseColor(p.Surface)
	dark = luminance(ink) > luminance(surface)

	// tint mixes a share of c into the surface, and less of it where ink
	// would no longer meet the text minimum on the result: an ink near the
	// minimum leaves the surface little room.
	tint := func(c rgb, share float64) rgb {
		for share > 0 && contrast(ink, mix(surface, c, share)) < inkContrast {
			share -= 0.005
		}
		return mix(surface, c, max(share, 0))
	}
	page := tint(ink, 0.045)
	// An update run's output is light on dark, like a terminal: on the ink
	// in a light palette, on the page (darker than its card) in a dark one.
	console, onConsole := ink, surface
	danger, ok, warn := rgb{180, 35, 24}, rgb{6, 118, 71}, rgb{181, 71, 8}
	if dark {
		// With a dark surface, a card is lighter than the page behind it.
		page = mix(surface, black, 0.3)
		console, onConsole = page, ink
		danger, ok, warn = rgb{255, 138, 128}, rgb{108, 233, 166}, rgb{253, 176, 34}
	}
	// reads mixes c with ink until it meets the text minimum on every
	// background behind returns. The 0.05 margin covers rounding.
	reads := func(c rgb, behind func(rgb) []rgb) rgb {
		for share := 0.0; share < 1; share += 0.04 {
			mixed := mix(c, ink, share)
			lowest := math.Inf(1)
			for _, back := range behind(mixed) {
				lowest = min(lowest, contrast(mixed, back))
			}
			if lowest >= inkContrast+0.05 {
				return mixed
			}
		}
		return ink
	}
	// The red, green and amber suit the lightest and darkest surfaces; for
	// one between, each is made to read on it and on its soft background.
	state := func(c rgb, soft float64) rgb {
		return reads(c, func(mixed rgb) []rgb { return []rgb{surface, tint(mixed, soft)} })
	}
	danger, ok, warn = state(danger, softShare), state(ok, softShare), state(warn, warnShare)
	// Text on a fill is white or near-black, whichever contrasts more, or
	// black on a middle fill where neither meets the minimum.
	on := func(fill rgb) rgb {
		text := white
		if dark := (rgb{16, 24, 40}); contrast(white, fill) < contrast(dark, fill) {
			text = dark
		}
		if contrast(text, fill) < inkContrast {
			text = black
		}
		return text
	}
	// On hover the fill moves away from its text, so the text reads at least
	// as well as at rest.
	hover := func(fill rgb) rgb {
		if on(fill) == white {
			return mix(fill, black, 0.18)
		}
		return mix(fill, white, 0.18)
	}

	// Muted text takes as much surface as still meets the text minimum on
	// the surface, page and field, and none where ink itself is at the
	// minimum; a field's edge as much ink as meets the accent minimum
	// against the same three.
	field := tint(ink, 0.055)
	muted, edge := mix(ink, surface, 0.36), mix(surface, ink, 0.38)
	for share := 0.34; share > -0.01 && min(contrast(muted, surface), contrast(muted, page), contrast(muted, field)) < inkContrast; share -= 0.02 {
		muted = mix(ink, surface, max(share, 0))
	}
	for share := 0.4; share < 1 && min(contrast(edge, surface), contrast(edge, page), contrast(edge, field)) < accentContrast; share += 0.02 {
		edge = mix(surface, ink, share)
	}
	// Accent text (links, tags, the current navigation entry) is mixed with
	// ink until it reads on every background it appears on, since the
	// accent itself needs only a contrast of 3.
	accentSoft, warnSoft := tint(accent, softShare), tint(warn, warnShare)
	text := func(c rgb) rgb {
		return reads(c, func(rgb) []rgb { return []rgb{surface, page, field, accentSoft, warnSoft} })
	}

	return []shade{
		{"ink", ink}, {"accent", accent}, {"surface", surface}, {"page", page}, {"field", field},
		{"console", console}, {"on-console", onConsole},
		{"line", mix(surface, ink, 0.14)}, {"edge", edge}, {"muted", muted},
		{"on-accent", on(accent)}, {"accent-hover", hover(accent)}, {"accent-soft", accentSoft},
		{"accent-text", text(accent)}, {"accent-strong", text(mix(accent, ink, 0.18))},
		{"danger", danger}, {"on-danger", on(danger)}, {"danger-hover", hover(danger)},
		{"danger-soft", tint(danger, softShare)},
		{"ok", ok}, {"ok-soft", tint(ok, softShare)},
		{"warn", warn}, {"warn-soft", warnSoft},
	}, dark
}

// tokens writes one palette's custom properties: colors, shadow, corners
// and icon style. The stylesheets use only these, never colors of their own.
func (t Theme) tokens(p Palette) string {
	colors, dark := derive(p)
	scheme, shadow := "light", "0 1px 2px rgb(0 0 0 / .06), 0 4px 16px rgb(0 0 0 / .05)"
	if dark {
		scheme, shadow = "dark", "0 1px 2px rgb(0 0 0 / .4), 0 4px 16px rgb(0 0 0 / .3)"
	}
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

	var b strings.Builder
	set := func(name string, value any) { fmt.Fprintf(&b, "--%s:%v;", name, value) }
	fmt.Fprintf(&b, "color-scheme:%s;", scheme)
	for _, c := range colors {
		set(c.name, c.color)
	}
	// The backdrop over the page while a modal dialog is open.
	ink, _ := parseColor(p.Ink)
	set("scrim", fmt.Sprintf("rgb(%.0f %.0f %.0f / .45)", ink[0], ink[1], ink[2]))
	set("shadow", shadow)
	set("corner", corner)
	set("corner-small", small)
	// An icon's ink is the surrounding text's color.
	set("desk-ink", "currentColor")
	set("desk-accent", deskAccent)
	set("desk-tint", tint)
	return b.String()
}

// own is the application's theme, its logo's navy and pale blue, used by the
// pages around the sign-in on every installation.
var own = Theme{Palette{"#142B40", "#15364F", "#FFFFFF"}, Palette{"#F5F8FB", "#B3D4ED", "#19293A"}, 15, "soft", "duotone"}

// CSS returns the theme in a mode as a stylesheet's first rules. A page with
// a .door element (around the sign-in) gets the application's own colors,
// with the theme's corners.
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
	b.WriteString("\n")
	return b.String()
}

// Samples returns the rules only the staff stylesheet has: the classes
// look-light and look-dark, which apply one palette to any box, for the
// Appearance page's side-by-side preview; and the light palette for paper,
// where the dark one would print pale ink on white.
func (t Theme) Samples() string {
	light := t.tokens(t.Light)
	return fmt.Sprintf(".look-light{%s}.look-dark{%s}@media print{:root{%s}}\n", light, t.tokens(t.Dark), light)
}

// LookPattern is the route of the two stylesheets, linked under the look's
// name so a browser caches them for good and refetches on a change.
const LookPattern = "GET /look/{look}/{file}"

// LookPath returns the path a page links a look's stylesheets under.
func LookPath(look string) string {
	return "/look/" + look
}

// Look returns the stylesheets' name: a hash of the build and of every
// displayed value an Administrator can change.
func Look(build string, shown ...string) string {
	sum := sha256.New()
	sum.Write([]byte(build))
	for _, part := range shown {
		sum.Write([]byte{0})
		sum.Write([]byte(part))
	}
	return hex.EncodeToString(sum.Sum(nil))[:16]
}

// ValidColor reports whether text is a color in a theme's format: #RRGGBB.
func ValidColor(text string) bool {
	_, ok := parseColor(text)
	return ok
}

// Sheets is what a look's stylesheets start with: Rules in both, Staff only
// in the staff pages'.
type Sheets struct{ Look, Rules, Staff string }

// Styles serves a static stylesheet with the current look's rules in front,
// saving a request. Every look name gets the body, so a page rendered just
// before a change still gets a stylesheet. The files are read once.
func Styles(files fs.FS, now func() Sheets) http.Handler {
	bodies := map[string]string{}
	for _, name := range []string{"admin.css", "kiosk.css"} {
		if body, err := fs.ReadFile(files, name); err == nil {
			bodies[name] = string(body)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("file")
		body, ok := bodies[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		// Under any other name the content is not the look requested.
		sheets := now()
		if r.PathValue("look") == sheets.Look {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-store")
		}
		// A write error means the client's connection is gone.
		_, _ = io.WriteString(w, sheets.Rules)
		if name == "admin.css" {
			_, _ = io.WriteString(w, sheets.Staff)
		}
		_, _ = io.WriteString(w, body)
	})
}
