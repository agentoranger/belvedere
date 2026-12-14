package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/agentoranger/visitor-kiosk/internal/store"
	"github.com/agentoranger/visitor-kiosk/internal/visit"
	"github.com/agentoranger/visitor-kiosk/internal/web"
)

// ndaRow is one published NDA text in the list of all of them.
type ndaRow struct {
	ID        int64
	Published string
	By        string
	SHA256    string
}

type ndaPage struct {
	// Current is nil until a text is published: the kiosks then show the
	// attention page.
	Current *ndaRow
	Text    []string
	History []ndaRow
	// Draft brings a refused text back to the form.
	Draft string
	// Heading stands over the text on the kiosk.
	Heading string
}

func (h *Handler) ndaData(r *http.Request) (ndaPage, error) {
	page := ndaPage{Heading: h.settings.Get().Heading}
	list, err := h.store.NDAs(r.Context())
	if err != nil {
		return page, err
	}
	for i, n := range list {
		// The NDA has no site: its times are shown in the first site's zone.
		row := ndaRow{ID: n.ID, Published: h.when("", n.PublishedAt), By: n.PublishedBy, SHA256: n.SHA256}
		if i == 0 {
			page.Current, page.Text = &row, visit.Paragraphs(n.Body)
		}
		page.History = append(page.History, row)
	}
	return page, nil
}

func (h *Handler) nda(w http.ResponseWriter, r *http.Request, user store.User) {
	page, err := h.ndaData(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.render(w, r, http.StatusOK, "nda", user, page)
}

// publishNDA makes a new text the current one. Earlier visits keep pointing
// at the text they agreed to, and every idle kiosk loads the new one within
// a minute.
func (h *Handler) publishNDA(w http.ResponseWriter, r *http.Request, user store.User) {
	text := strings.TrimSpace(strings.ReplaceAll(r.PostFormValue("text"), "\r\n", "\n"))
	problem := ""
	current, err := h.store.CurrentNDA(r.Context())
	switch {
	case err != nil && !errors.Is(err, store.ErrNotFound):
		h.fail(w, r, err)
		return
	case text == "":
		problem = "The text cannot be empty."
	case !utf8.ValidString(text):
		problem = "The text contains invalid characters."
	case err == nil && current.Body == text:
		problem = "This text is already published."
	}
	// A refused text comes back to the form; a published one leaves it empty.
	status, said, draft := http.StatusBadRequest, problem, text
	if problem == "" {
		published, err := h.store.PublishNDA(r.Context(), text, user.Name, h.now())
		if err != nil {
			h.fail(w, r, err)
			return
		}
		web.Note(r.Context(), slog.Int64("nda", published.ID))
		status, said, draft = http.StatusOK, "Version "+strconv.FormatInt(published.ID, 10)+" published. Kiosks update within a minute.", ""
	}
	page, err := h.ndaData(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	page.Draft = draft
	h.reply(w, r, status, "nda", user, page, said)
}

// saveHeading stores what stands over the agreement on the kiosk. An empty
// one brings the default back.
func (h *Handler) saveHeading(w http.ResponseWriter, r *http.Request, user store.User) {
	err := h.settings.SaveHeading(r.Context(), r.PostFormValue("heading"))
	problem, refused := problemOf(err)
	if err != nil && !refused {
		h.fail(w, r, err)
		return
	}
	page, err := h.ndaData(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if refused {
		h.reply(w, r, http.StatusBadRequest, "nda", user, page, problem)
		return
	}
	changed(r, "agreement heading")
	h.reply(w, r, http.StatusOK, "nda", user, page, "Heading saved. Kiosks update within a minute.")
}
