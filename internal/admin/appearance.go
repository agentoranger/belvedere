package admin

import (
	"net/http"
	"slices"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// The Appearance page.

type appearancePage struct {
	// Mode selects which of the theme's palettes the pages use.
	Mode    string
	Theme   web.Theme
	Presets []presetChoice
	// Icons are a sample of the icon library, drawn in each palette.
	Icons []string
	// Welcome is the line under the logo on the tablet's first screen.
	Welcome string
	// Background is the background of the tablet's screens. Backdrop is
	// its color when the background is a plain color.
	Background, Backdrop string
	// Media are the slots a file can be uploaded to.
	Media []mediaPlace
}

type presetChoice struct {
	Name string
	web.Theme
	On bool
}

// sampleIcons are the icons used to preview a look: some for a lobby, some
// for an office.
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
	h.render(w, r, "appearance", user, h.appearanceData(h.settings.Get().Theme))
}

// saveAppearance saves one of three things: a mode, a preset look, or the
// form's custom values. The mode is a separate setting: saving it does not
// change the look, and saving a look does not change the mode.
func (h *Handler) saveAppearance(w http.ResponseWriter, r *http.Request, user store.User) {
	theme, saved := h.settings.Get().Theme, "Theme saved."
	save := func() error { return h.settings.SaveTheme(r.Context(), theme) }
	switch mode, name := r.PostFormValue("mode"), r.PostFormValue("preset"); {
	case mode != "":
		saved = "Mode saved."
		save = func() error { return h.settings.SaveMode(r.Context(), mode) }
	case name != "":
		i := slices.IndexFunc(web.Presets, func(p web.Preset) bool { return p.Name == name })
		if i < 0 {
			h.reply(w, r, http.StatusBadRequest, "appearance", user, h.appearanceData(theme), "Unknown theme.")
			return
		}
		theme = web.Presets[i].Theme
	default:
		palette := func(mode string) web.Palette {
			return web.Palette{Ink: r.PostFormValue(mode + "_ink"), Accent: r.PostFormValue(mode + "_accent"), Surface: r.PostFormValue(mode + "_surface")}
		}
		theme = web.Theme{
			Light: palette("light"), Dark: palette("dark"),
			Tint: number(r, "tint"), Corners: r.PostFormValue("corners"), Icons: r.PostFormValue("icons"),
		}
	}
	err := save()
	if problem, ok := problemOf(err); ok {
		h.reply(w, r, http.StatusBadRequest, "appearance", user, h.appearanceData(theme), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "appearance")
	// The response page is already rendered in the new look.
	h.reply(w, r, http.StatusOK, "appearance", user, h.appearanceData(h.settings.Get().Theme),
		saved+" Kiosks update within one minute.")
}
