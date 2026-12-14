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

// showNDA answers with the page as it is now and, after an action, what the
// action came to.
func (h *Handler) showNDA(w http.ResponseWriter, r *http.Request, user store.User, code int, said string, fill func(*ndaPage)) {
	page, err := h.ndaData(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if fill != nil {
		fill(&page)
	}
	h.reply(w, r, code, "nda", user, page, said)
}

func (h *Handler) nda(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showNDA(w, r, user, http.StatusOK, "", nil)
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
	if problem != "" {
		// A refused text comes back to the form; a published one leaves it empty.
		h.showNDA(w, r, user, http.StatusBadRequest, problem, func(p *ndaPage) { p.Draft = text })
		return
	}
	published, err := h.store.PublishNDA(r.Context(), text, user.Name, h.now())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	web.Note(r.Context(), slog.Int64("nda", published.ID))
	h.showNDA(w, r, user, http.StatusOK, "Version "+strconv.FormatInt(published.ID, 10)+" published. Kiosks update within a minute.", nil)
}

// saveHeading stores what stands over the agreement on the kiosk. An empty
// one brings the default back, and a refused one comes back to its field.
func (h *Handler) saveHeading(w http.ResponseWriter, r *http.Request, user store.User) {
	heading := r.PostFormValue("heading")
	err := h.settings.SaveHeading(r.Context(), heading)
	if problem, refused := problemOf(err); refused {
		h.showNDA(w, r, user, http.StatusBadRequest, problem, func(p *ndaPage) { p.Heading = heading })
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "agreement heading")
	h.showNDA(w, r, user, http.StatusOK, "Heading saved. Kiosks update within a minute.", nil)
}
