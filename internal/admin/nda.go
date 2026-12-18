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

// ndaRow is one published NDA text in the list of all of them.
type ndaRow struct {
	ID        int64
	Published string
	By        string
	SHA256    string
}

type ndaPage struct {
	// Current is nil until a text is published. Until then the kiosks show
	// the attention page.
	Current *ndaRow
	Text    []string
	History []ndaRow
	// Draft returns a rejected text to the form.
	Draft string
	// Heading is shown above the text on the kiosk.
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

// showNDA responds with the current page and, after an action, the
// action's result.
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

// unseen returns the number of the first line of an agreement's text that
// holds a character a reader cannot see, or 0 when no line does: a control
// character other than the line feed and the tab, a format character such
// as a zero-width space or a bidirectional control, or a line or paragraph
// separator. A text pasted from a word processor can carry one, and a
// published version is part of the record for good: of its hash and of
// every printed visit. Every other character is allowed, typographic quotes
// and a non-breaking space among them. The rule for a typed line does not
// fit here: it replaces white space, and an agreement is published as it
// was written.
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

// publishNDA makes a new text the current NDA. Earlier visits keep
// referring to the text that was agreed to, and every idle kiosk loads the
// new text within a minute.
func (h *Handler) publishNDA(w http.ResponseWriter, r *http.Request, user store.User) {
	text := strings.TrimSpace(strings.ReplaceAll(r.PostFormValue("text"), "\r\n", "\n"))
	problem := ""
	current, err := h.store.CurrentNDA(r.Context())
	switch {
	case err != nil && !errors.Is(err, store.ErrNotFound):
		h.fail(w, r, err)
		return
	case text == "":
		problem = "Text is required."
	case !utf8.ValidString(text):
		problem = "Text contains invalid characters."
	case unseen(text) > 0:
		problem = "Text contains a non-printing character on line " + strconv.Itoa(unseen(text)) + "."
	case err == nil && current.Body == text:
		problem = "This text is already the current NDA version."
	}
	if problem != "" {
		// A rejected text is returned to the form. After a publish the form
		// is empty.
		declined(r, problem)
		h.showNDA(w, r, user, http.StatusBadRequest, problem, func(p *ndaPage) { p.Draft = text })
		return
	}
	published, err := h.store.PublishNDA(r.Context(), text, user.Name, h.now())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	web.Note(r.Context(), slog.Int64("nda", published.ID))
	h.showNDA(w, r, user, http.StatusOK, "Successfully published NDA version "+strconv.FormatInt(published.ID, 10)+". Kiosks update within one minute.", nil)
}

// saveHeading saves the heading shown above the agreement on the kiosk. An
// empty heading restores the default. A rejected heading is returned to
// its field.
func (h *Handler) saveHeading(w http.ResponseWriter, r *http.Request, user store.User) {
	heading := r.PostFormValue("heading")
	err := h.settings.SaveHeading(r.Context(), heading)
	if problem, refused := problemOf(err); refused {
		declined(r, problem)
		h.showNDA(w, r, user, http.StatusBadRequest, problem, func(p *ndaPage) { p.Heading = heading })
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "agreement heading")
	h.showNDA(w, r, user, http.StatusOK, "Successfully saved the heading. Kiosks update within one minute.", nil)
}
