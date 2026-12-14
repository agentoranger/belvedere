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
// page, which the Appearance page holds beside the look.

// MediaPath is the route a logo or a background is uploaded to, and
// MaxMedia the body it lets through: a video is larger than any form.
const (
	MediaPath = "/admin/appearance/media"
	MaxMedia  = media.MaxUpload
)

// mediaPlace is one place a file can be uploaded to, as the page shows it.
type mediaPlace struct {
	Slot  string
	Title string
	Note  string
	// Accept is what the file field offers to choose from.
	Accept string
	// Dark is true where the file is shown on the dark palette.
	Dark bool
	File media.File
	Size string
}

func mediaPlaces(shown media.Shown) []mediaPlace {
	places := []mediaPlace{
		{Slot: media.Logo, Title: "Logo (Light Mode)", Accept: ".png,.svg,.gif", File: shown.Logo,
			Note: "A PNG, an SVG or a GIF of 1 MB at most, shown at the top of the kiosk's first page in place of the words. It is shown exactly as it is: the look colors nothing in it."},
		{Slot: media.LogoDark, Title: "Logo (Dark Mode)", Accept: ".png,.svg,.gif", Dark: true, File: shown.LogoDark,
			Note: "Optional. The logo for a page that is dark, where one drawn for a light page would not show. Without it the one logo is used on both."},
		{Slot: media.Background, Title: "Background", Accept: ".png,.jpg,.jpeg,.gif,.mp4,.webm", File: shown.Background,
			Note: "Optional. A PNG or JPEG picture of 8 MB at most, or a GIF, which may be animated, or an MP4 or WebM video, of 64 MB at most, behind every screen of the kiosk, with each screen as a card on it. A video plays without sound and starts again when it ends. A file chosen below becomes the background."},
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

// appearanceChanged answers a change to what the Appearance page holds
// beside the look: the page again, with the problem or with what was done.
func (h *Handler) appearanceChanged(w http.ResponseWriter, r *http.Request, user store.User, err error, what, done string) {
	var tooLarge *http.MaxBytesError
	code, problem := http.StatusBadRequest, ""
	switch words, refused := problemOf(err); {
	case refused:
		problem = words
	case errors.As(err, &tooLarge):
		code, problem = http.StatusRequestEntityTooLarge, "The file is larger than 64 MB."
	case errors.Is(err, io.ErrUnexpectedEOF):
		// The file ended before its form did: the browser's doing.
		problem = incomplete
	case err != nil:
		h.fail(w, r, err)
		return
	}
	page := h.appearanceData(h.settings.Get().Theme)
	if problem != "" {
		h.reply(w, r, code, "appearance", user, page, problem)
		return
	}
	changed(r, what)
	h.reply(w, r, http.StatusOK, "appearance", user, page, done)
}

func (h *Handler) saveWelcome(w http.ResponseWriter, r *http.Request, user store.User) {
	err := h.settings.SaveWelcome(r.Context(), r.PostFormValue("welcome"))
	done := "Welcome message saved. Kiosks update within a minute."
	if err == nil && h.settings.Get().Welcome == "" {
		done = "Welcome message removed. Kiosks update within a minute."
	}
	h.appearanceChanged(w, r, user, err, "welcome message", done)
}

// uploadMedia takes a logo or a background. The form sends the place
// before the file, and the file is read straight into the library, which
// looks at what it is before it keeps it.
func (h *Handler) uploadMedia(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	form, err := newUpload(r)
	if err != nil {
		h.appearanceChanged(w, r, user, settings.Problem("The upload could not be read. Try again."), "", "")
		return
	}
	switch file, err := form.file(); {
	case errors.Is(err, io.EOF):
		h.appearanceChanged(w, r, user, settings.Problem("Choose a file to upload."), "", "")
	case err != nil:
		h.unread(w, r, user, err)
	default:
		slot := form.fields["slot"]
		err = h.settings.PutMedia(r.Context(), slot, file)
		h.appearanceChanged(w, r, user, err, "media "+slot, "File uploaded. Kiosks update within a minute.")
	}
}

// unread answers an upload whose form could not be read as far as its file.
func (h *Handler) unread(w http.ResponseWriter, r *http.Request, user store.User, err error) {
	code, problem := uploadProblem(err)
	h.reply(w, r, code, "appearance", user, h.appearanceData(h.settings.Get().Theme), problem)
}

// BackgroundPath is the route of the background's one form, which may
// carry a picture or a video and so lets through what an upload does.
const BackgroundPath = "/admin/appearance/background"

// saveBackground chooses what lies behind the tablet's screens. The form
// holds the choice and, after it, a file field: a file that was chosen is
// kept and becomes the background, and without one the choice is saved.
func (h *Handler) saveBackground(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
		// The same form without its file field.
		err := h.settings.SaveBackground(r.Context(), r.PostFormValue("background"), r.PostFormValue("color"))
		h.appearanceChanged(w, r, user, err, "background", "Background saved. Kiosks update within a minute.")
		return
	}
	form, err := newUpload(r)
	if err != nil {
		h.appearanceChanged(w, r, user, settings.Problem("The upload could not be read. Try again."), "", "")
		return
	}
	switch file, err := form.file(); {
	case errors.Is(err, io.EOF):
		err = h.settings.SaveBackground(r.Context(), form.fields["background"], form.fields["color"])
		h.appearanceChanged(w, r, user, err, "background", "Background saved. Kiosks update within a minute.")
	case err != nil:
		h.unread(w, r, user, err)
	default:
		err = h.settings.PutMedia(r.Context(), media.Background, file)
		h.appearanceChanged(w, r, user, err, "media background", "Background uploaded. Kiosks update within a minute.")
	}
}

func (h *Handler) removeMedia(w http.ResponseWriter, r *http.Request, user store.User) {
	slot := r.PostFormValue("slot")
	err := h.settings.RemoveMedia(r.Context(), slot)
	h.appearanceChanged(w, r, user, err, "media "+slot+" removed", "File removed. Kiosks update within a minute.")
}
