package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

type ndaRow struct {
	ID        int64
	Published string
	By        string
	SHA256    string
}

type ndaPage struct {
	// Current is nil until a text is published; until then the kiosks show
	// the attention page.
	Current *ndaRow
	Text    []string
	History []ndaRow
	// Draft returns a rejected text to the form.
	Draft   string
	Heading string
}

func (h *Handler) ndaData(r *http.Request) (ndaPage, error) {
	page := ndaPage{Heading: h.settings.Get().Heading}
	list, err := h.store.NDAs(r.Context())
	if err != nil {
		return page, err
	}
	for i, n := range list {
		// The NDA has no site, so its times use the first site's zone.
		row := ndaRow{ID: n.ID, Published: h.when("", n.PublishedAt), By: n.PublishedBy, SHA256: n.SHA256}
		if i == 0 {
			page.Current, page.Text = &row, visit.Paragraphs(n.Body)
		}
		page.History = append(page.History, row)
	}
	return page, nil
}

func (h *Handler) showNDA(w http.ResponseWriter, r *http.Request, user store.User, code int, said string, fill func(*ndaPage)) {
	page, err := h.ndaData(r)
	reloaded(h, w, r, user, code, page, err, said, fill)
}

func (h *Handler) nda(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showNDA(w, r, user, http.StatusOK, "", nil)
}

// unseen returns the first line of an agreement that holds an invisible
// character (a control character other than line feed and tab, a format
// character such as a zero-width space or bidirectional control, or a line
// or paragraph separator), or 0. Text pasted from a word processor can
// carry one, and a published version stays in the record for good. The
// typed-line rule does not fit: it replaces white space, and an agreement
// is published as written.
func unseen(text string) int {
	line := 1
	for _, r := range text {
		switch {
		case r == '\n':
			line++
		case r != '\t' && !unicode.IsGraphic(r):
			return line
		}
	}
	return 0
}

// publishNDA makes a new text the current NDA; earlier visits keep the text
// they agreed to, and idle kiosks load the new one within a minute.
func (h *Handler) publishNDA(w http.ResponseWriter, r *http.Request, user store.User) {
	text := strings.TrimSpace(strings.ReplaceAll(r.PostFormValue("text"), "\r\n", "\n"))
	problem := ""
	current, err := h.store.CurrentNDA(r.Context())
	switch line := unseen(text); {
	case err != nil && !errors.Is(err, store.ErrNotFound):
		h.fail(w, r, user, err)
		return
	case text == "":
		problem = "Text is required."
	case !utf8.ValidString(text):
		problem = "Text contains invalid characters."
	case line > 0:
		problem = "Text contains a non-printing character on line " + strconv.Itoa(line) + "."
	case err == nil && current.Body == text:
		problem = "This text is already the current NDA version."
	}
	if problem != "" {
		h.showNDA(w, r, user, http.StatusBadRequest, problem, func(p *ndaPage) { p.Draft = text })
		return
	}
	published, err := h.store.PublishNDA(r.Context(), text, user.Name, h.now())
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	web.Note(r.Context(), slog.Int64("nda", published.ID))
	h.showNDA(w, r, user, http.StatusOK, "Successfully published NDA version "+strconv.FormatInt(published.ID, 10)+". Kiosks update within one minute.", nil)
}

// saveHeading saves the heading shown above the agreement on the kiosk; an
// empty one restores the default.
func (h *Handler) saveHeading(w http.ResponseWriter, r *http.Request, user store.User) {
	heading := r.PostFormValue("heading")
	err := h.settings.SaveHeading(r.Context(), heading)
	if problem, refused := problemOf(err); refused {
		h.showNDA(w, r, user, http.StatusBadRequest, problem, func(p *ndaPage) { p.Heading = heading })
		return
	}
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	changed(r, "agreement heading")
	h.showNDA(w, r, user, http.StatusOK, "Successfully saved the heading. Kiosks update within one minute.", nil)
}
