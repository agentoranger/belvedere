package admin

import (
	"net/http"
	"slices"
	"strconv"

	"github.com/agentoranger/visitor-kiosk/internal/store"
	"github.com/agentoranger/visitor-kiosk/internal/web"
)

// The Appearance page.

type appearancePage struct {
	// Mode is which of the theme's palettes the pages use.
	Mode    string
	Theme   web.Theme
	Presets []presetChoice
	// Icons are a few of the library's, drawn in each palette.
	Icons []string
	// Welcome is the line under the logo on the tablet's first page.
	Welcome string
	// Background is what lies behind the tablet's screens, and Backdrop
	// the color of one that is a color.
	Background, Backdrop string
	// Media are the places a file can be uploaded to.
	Media []mediaPlace
	notice
}

type presetChoice struct {
	Name string
	web.Theme
	On bool
}

// The icons the page shows a look with: some of a lobby, some of an office.
var sampleIcons = []string{"sign-in", "visitor", "badge", "expected", "kiosk", "agreement", "verified", "backup", "location", "branding"}

func (h *Handler) appearanceData(theme web.Theme) appearancePage {
	now := h.settings.Get()
	page := appearancePage{Mode: now.Mode, Theme: theme, Icons: sampleIcons, Welcome: now.Welcome, Media: mediaPlaces(now.Media), Background: now.Background, Backdrop: now.Backdrop}
	for _, preset := range web.Presets {
		page.Presets = append(page.Presets, presetChoice{Name: preset.Name, Theme: preset.Theme, On: preset.Theme == theme})
	}
	return page
}

func (h *Handler) appearancePage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, http.StatusOK, "appearance", user, h.appearanceData(h.settings.Get().Theme))
}

// saveAppearance takes one of three things: a mode, a ready-made look, or
// the form's own choices. A mode is a choice of its own: it changes nothing
// of the look, and no look changes it.
func (h *Handler) saveAppearance(w http.ResponseWriter, r *http.Request, user store.User) {
	theme := h.settings.Get().Theme
	save := func() error { return h.settings.SaveTheme(r.Context(), theme) }
	switch mode, name := r.PostFormValue("mode"), r.PostFormValue("preset"); {
	case mode != "":
		save = func() error { return h.settings.SaveMode(r.Context(), mode) }
	case name != "":
		i := slices.IndexFunc(web.Presets, func(p web.Preset) bool { return p.Name == name })
		if i < 0 {
			h.say(w, r, http.StatusBadRequest, user, "No such look", message{Text: "That look is not one of the ready-made ones.", Link: "/admin/appearance", LinkText: "Back to Appearance"})
			return
		}
		theme = web.Presets[i].Theme
	default:
		palette := func(mode string) web.Palette {
			return web.Palette{Ink: r.PostFormValue(mode + "_ink"), Accent: r.PostFormValue(mode + "_accent"), Surface: r.PostFormValue(mode + "_surface")}
		}
		tint, err := strconv.Atoi(r.PostFormValue("tint"))
		if err != nil {
			tint = -1
		}
		theme = web.Theme{
			Light: palette("light"), Dark: palette("dark"),
			Tint: tint, Corners: r.PostFormValue("corners"), Icons: r.PostFormValue("icons"),
		}
	}
	err := save()
	if problem, ok := problemOf(err); ok {
		page := h.appearanceData(theme)
		page.Problem = problem
		h.render(w, r, http.StatusBadRequest, "appearance", user, page)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "appearance")
	// The page that answers is already drawn in the new look.
	page := h.appearanceData(h.settings.Get().Theme)
	page.Done = "The look was saved. Every staff page has it from now on, and each tablet within a minute."
	h.render(w, r, http.StatusOK, "appearance", user, page)
}
