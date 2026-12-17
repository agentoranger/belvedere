package admin

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
)

// The logo, the welcome message and the background of the tablet's first
// screen. The Appearance page manages them alongside the look.

// MediaPath is the route to which a logo or a background is uploaded.
// MaxMedia is its request body limit, which is larger than any form's
// because a video is larger.
const (
	MediaPath = "/admin/appearance/media"
	MaxMedia  = media.MaxUpload
)

// mediaPlace is one upload slot, as the page shows it.
type mediaPlace struct {
	Slot  string
	Title string
	// Notes describe what the slot accepts, one line each.
	Notes []string
	// Accept lists the file types the file field offers.
	Accept string
	// Dark is true when the file is shown on the dark palette.
	Dark bool
	File media.File
	Size string
}

func mediaPlaces(shown media.Shown) []mediaPlace {
	places := []mediaPlace{
		{Slot: media.Logo, Title: "Logo (Light Mode)", Accept: ".png,.svg,.gif", File: shown.Logo,
			Notes: []string{"Replaces the heading on the start page.", "PNG, SVG, or GIF. Maximum 1 MB.", "Theme colors are not applied."}},
		{Slot: media.LogoDark, Title: "Logo (Dark Mode)", Accept: ".png,.svg,.gif", Dark: true, File: shown.LogoDark,
			Notes: []string{"Optional. Used in dark mode.", "Default: the light mode logo."}},
		{Slot: media.Background, Title: "Background", Accept: ".png,.jpg,.jpeg,.gif,.mp4,.webm", File: shown.Background,
			Notes: []string{"Optional. Behind every kiosk screen.", "PNG or JPEG: maximum 8 MB.", "GIF, MP4, or WebM: maximum 64 MB.", "A video plays muted and loops."}},
	}
	for i, place := range places {
		if size := place.File.Size; size >= 1<<20 {
			places[i].Size = fmt.Sprintf("%.1f MB", float64(size)/(1<<20))
		} else if size > 0 {
			places[i].Size = fmt.Sprintf("%d KB", (size+1023)/1024)
		}
	}
	return places
}

// appearanceChanged responds to a change to the Appearance page's settings
// other than the look: it shows the page again, with the problem or with
// what was done.
func (h *Handler) appearanceChanged(w http.ResponseWriter, r *http.Request, user store.User, err error, what, done string) {
	var tooLarge *http.MaxBytesError
	code, problem := http.StatusBadRequest, ""
	switch words, refused := problemOf(err); {
	case refused:
		problem = words
	case errors.As(err, &tooLarge):
		code, problem = http.StatusRequestEntityTooLarge, "The file exceeds the maximum size of 64 MB."
	case errors.Is(err, io.ErrUnexpectedEOF):
		// The file ended before the form did, which is a browser error.
		problem = incomplete
	case err != nil:
		h.fail(w, r, err)
		return
	}
	page := h.appearanceData(h.settings.Get().Theme)
	if problem != "" {
		declined(r, problem)
		h.reply(w, r, code, "appearance", user, page, problem)
		return
	}
	changed(r, what)
	h.reply(w, r, http.StatusOK, "appearance", user, page, done)
}

func (h *Handler) saveWelcome(w http.ResponseWriter, r *http.Request, user store.User) {
	err := h.settings.SaveWelcome(r.Context(), r.PostFormValue("welcome"))
	done := "Welcome message saved. Kiosks update within one minute."
	if err == nil && h.settings.Get().Welcome == "" {
		done = "Welcome message removed. Kiosks update within one minute."
	}
	h.appearanceChanged(w, r, user, err, "welcome message", done)
}

// uploadMedia accepts a logo or a background. The form sends the slot
// before the file. The file is streamed directly into the media library,
// which checks its type before it stores it.
func (h *Handler) uploadMedia(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	form, err := newUpload(r)
	if err != nil {
		h.appearanceChanged(w, r, user, settings.Problem("Unable to read the upload. Try again."), "", "")
		return
	}
	switch file, err := form.file(); {
	case errors.Is(err, io.EOF):
		h.appearanceChanged(w, r, user, settings.Problem("Select a file to upload."), "", "")
	case err != nil:
		h.unread(w, r, user, err)
	default:
		slot := form.fields["slot"]
		err = h.settings.PutMedia(r.Context(), slot, file)
		h.appearanceChanged(w, r, user, err, "media "+slot, "File uploaded. Kiosks update within one minute.")
	}
}

// unread responds to an upload whose form could not be read up to the
// file.
func (h *Handler) unread(w http.ResponseWriter, r *http.Request, user store.User, err error) {
	code, problem := uploadProblem(err)
	declined(r, problem)
	h.reply(w, r, code, "appearance", user, h.appearanceData(h.settings.Get().Theme), problem)
}

// BackgroundPath is the route of the single background form. The form can
// carry an image or a video, so it has the same body limit as an upload.
const BackgroundPath = "/admin/appearance/background"

// saveBackground sets the background of the tablet's screens. The form
// holds the choice, followed by a file field. If a file was selected, it
// is stored and becomes the background. Otherwise the choice is saved.
func (h *Handler) saveBackground(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
		// The same form, submitted without its file field.
		err := h.settings.SaveBackground(r.Context(), r.PostFormValue("background"), r.PostFormValue("color"))
		h.appearanceChanged(w, r, user, err, "background", "Background saved. Kiosks update within one minute.")
		return
	}
	form, err := newUpload(r)
	if err != nil {
		h.appearanceChanged(w, r, user, settings.Problem("Unable to read the upload. Try again."), "", "")
		return
	}
	switch file, err := form.file(); {
	case errors.Is(err, io.EOF):
		err = h.settings.SaveBackground(r.Context(), form.fields["background"], form.fields["color"])
		h.appearanceChanged(w, r, user, err, "background", "Background saved. Kiosks update within one minute.")
	case err != nil:
		h.unread(w, r, user, err)
	default:
		err = h.settings.PutMedia(r.Context(), media.Background, file)
		h.appearanceChanged(w, r, user, err, "media background", "Background uploaded. Kiosks update within one minute.")
	}
}

func (h *Handler) removeMedia(w http.ResponseWriter, r *http.Request, user store.User) {
	slot := r.PostFormValue("slot")
	err := h.settings.RemoveMedia(r.Context(), slot)
	h.appearanceChanged(w, r, user, err, "media "+slot+" removed", "File removed. Kiosks update within one minute.")
}
