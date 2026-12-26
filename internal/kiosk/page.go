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

// kioskPage is the template data of the kiosk page. The page compares
// Version, NDA and Look with the health route's to decide when to reload.
type kioskPage struct {
	Static string
	// Styles is the URL of the stylesheet, named after the look.
	Styles string
	Look   string
	// Headline is the first screen's welcome; a logo replaces it.
	Headline string
	// Welcome is the line under the headline; empty for none.
	Welcome string
	// Heading is the heading above the agreement.
	Heading string
	// LogoDark is the logo a device in dark mode shows instead. Background
	// is a picture, or a video when Video is true; each URL is empty for
	// none. Backed draws the screens as cards, over that file or a color.
	Logo, LogoDark, Background string
	Video, Backed              bool
	Version                    string
	NDA                        string   // the SHA-256 of the NDA text
	Text                       []string // its paragraphs
	Site                       string
	// Hosts are the names the page suggests for the host.
	Hosts []string
}

// attentionPage is the template data of the attention page (an enrolled
// kiosk with no NDA text yet) and of the enrollment page.
type attentionPage struct {
	Static string
	Styles string
	// Mode is the color mode the look is fixed to; it picks the
	// application's logo on the enrollment page.
	Mode string
	// Challenge is what an unenrolled browser holding a tablet's key signs to
	// get its cookie back. Message is shown for a code that did not work.
	Challenge string
	Message   string
}

// enrollMessages are the failed-enrollment messages. Every invalid code gets
// the same one, whatever the reason.
var enrollMessages = map[string]string{
	"failed": "Invalid enrollment code. Check the code and try again, or generate a new one on the Kiosks page.",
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

// page serves GET /: the kiosk page once an NDA text is published, the
// attention page before, and to a device not enrolled the enrollment page,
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
	// Each load restarts the cookie's 400-day lifetime.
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
	// With two logos, a look fixed to one mode picks that mode's logo, and a
	// look that follows the device leaves the choice to the device.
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
		NDA:        nda.SHA256,
		Text:       visit.Paragraphs(nda.Body),
		Site:       d.Site,
		Hosts:      hosts,
	})
}
