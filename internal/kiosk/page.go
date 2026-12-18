package kiosk

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// kioskPage is the template data of the kiosk page. The page later compares
// Version, NDA and Look with the health route's response to decide when to
// reload itself.
type kioskPage struct {
	Static string
	// Styles is the URL of the stylesheet, named after the look.
	Styles string
	Look   string
	// Headline is the heading of the first screen: a welcome that names the
	// organization whose lobby this is. A logo, if there is one, replaces
	// this text.
	Headline string
	// Welcome is the line under the headline; empty for none.
	Welcome string
	// Heading is the heading above the agreement.
	Heading string
	// Logo is the URL of the logo, and LogoDark the URL of the logo that a
	// device in dark mode shows instead. Background is the URL of the
	// picture, or of the video when Video is true, behind every screen.
	// Each is empty when there is none. Backed is true when the screens
	// are drawn as cards, over that file or over a color.
	Logo, LogoDark, Background string
	Video, Backed              bool
	Version                    string
	NDA                        int64
	Text                       []string // the NDA text's paragraphs
	Site                       string
	// Hosts are the names the page suggests for the person the guest is
	// visiting.
	Hosts []string
}

// attentionPage is the template data of the two pages shown instead of the
// kiosk page: the attention page of an enrolled kiosk that has no NDA text
// to show, and the enrollment page.
type attentionPage struct {
	Static string
	Styles string
	// Mode is the color mode the look is fixed to. It selects which version
	// of the application's logo the enrollment page shows.
	Mode string
	// Challenge is what the browser of a device that is not enrolled signs,
	// if it holds a tablet's key, to get the cookie back. Message is the
	// text the page shows for a code that did not work.
	Challenge string
	Message   string
}

// enrollMessages holds the enrollment page's messages for a failed
// enrollment. Every invalid code gets the same message, whatever the reason.
var enrollMessages = map[string]string{
	"failed": "Invalid enrollment code. Request a new code and try again.",
	"wait":   fmt.Sprintf("Too many attempts. Try again in %d minutes.", enrollmentWindow/time.Minute),
}

// render writes a whole page or, when the template fails, none of it.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, name string, data any) {
	err := h.pages.Write(w, http.StatusOK, func(out io.Writer) error {
		return h.templates.ExecuteTemplate(out, name, data)
	})
	if err != nil {
		broken(w, r, err)
	}
}

// page serves GET /. An enrolled tablet gets the kiosk page once an NDA text
// is published, and until then a neutral page that only says the kiosk
// needs attention. A device that is not enrolled gets the enrollment page,
// which carries the application's branding, not the organization's.
func (h *Handler) page(w http.ResponseWriter, r *http.Request) {
	now := h.settings.Get()
	attention := attentionPage{Static: h.static, Mode: now.Mode, Styles: web.LookPath(now.Look)}
	d, err := h.device(r)
	switch {
	case errors.Is(err, store.ErrNotFound):
		attention.Challenge = h.challenge(h.now())
		attention.Message = enrollMessages[r.URL.Query().Get("enroll")]
		h.render(w, r, "enroll.html", attention)
		return
	case err != nil:
		broken(w, r, err)
		return
	}
	// Each load restarts the cookie's 400-day lifetime, whichever page the
	// tablet then gets.
	web.SetCookie(w, cookieName, web.Cookie(r, cookieName), cookieLife)
	nda, err := h.store.CurrentNDA(r.Context())
	switch {
	case errors.Is(err, store.ErrNotFound):
		h.render(w, r, "attention.html", attention)
		return
	case err != nil:
		broken(w, r, err)
		return
	}
	hosts, err := h.store.Suggestions(r.Context(), d.Site)
	if err != nil {
		broken(w, r, err)
		return
	}
	var backdrop media.File
	if now.Background == settings.BackgroundMedia {
		backdrop = now.Media.Background
	}
	headline := "Welcome"
	if now.Organization != "" {
		headline += " to " + now.Organization
	}
	// If there is only one logo, every page uses it. If there are two, a
	// look fixed to one mode picks the logo for that mode, and a look that
	// follows the device's mode leaves the choice to the device.
	logo, dark := now.Media.Logo.URL(), now.Media.LogoDark.URL()
	switch {
	case logo == "", dark != "" && now.Mode == web.ModeDark:
		logo, dark = dark, ""
	case now.Mode == web.ModeLight:
		dark = ""
	}
	h.render(w, r, "kiosk.html", kioskPage{
		Static:     h.static,
		Styles:     attention.Styles,
		Look:       now.Look,
		Headline:   headline,
		Welcome:    now.Welcome,
		Heading:    now.Heading,
		Logo:       logo,
		LogoDark:   dark,
		Background: backdrop.URL(),
		Video:      backdrop.Video,
		Backed:     now.Background != settings.BackgroundNone,
		Version:    h.version,
		NDA:        nda.ID,
		Text:       visit.Paragraphs(nda.Body),
		Site:       d.Site,
		Hosts:      hosts,
	})
}
