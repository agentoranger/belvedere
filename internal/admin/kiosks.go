package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"unicode/utf8"

	"github.com/agentoranger/visitor-kiosk/internal/store"
	"github.com/agentoranger/visitor-kiosk/internal/visit"
	"github.com/agentoranger/visitor-kiosk/internal/web"
)

// kioskRow is one tablet in the list.
type kioskRow struct {
	ID    int64
	Site  string
	Label string
	State string
	// Active is true while the tablet can still be revoked.
	Active bool
}

type kiosksPage struct {
	Sites []Site
	Rows  []kioskRow
	// Code is the one-time code of the tablet just registered. It is shown
	// on this one answer and never again: only its hash is stored.
	Code      string
	CodeSite  string
	CodeLabel string
	// Waiting is a tablet that has yet to enter its code: the list then
	// renews itself, and shows the tablet as enrolled when it is.
	Waiting bool
}

func (h *Handler) kiosksData(r *http.Request) (kiosksPage, error) {
	page := kiosksPage{Sites: h.settings.Get().Sites}
	list, err := h.store.Kiosks(r.Context())
	if err != nil {
		return page, err
	}
	now := h.now()
	for _, k := range list {
		row := kioskRow{ID: k.ID, Site: k.Site, Label: k.Label, Active: true}
		switch {
		case !k.RevokedAt.IsZero():
			row.State, row.Active = "Revoked "+h.when(k.Site, k.RevokedAt), false
		case !k.EnrolledAt.IsZero():
			row.State = "Enrolled " + h.when(k.Site, k.EnrolledAt)
		case k.CodeExpiresAt.After(now):
			row.State = "Waiting for its code until " + h.when(k.Site, k.CodeExpiresAt)
			page.Waiting = true
		default:
			row.State = "Its code expired unused"
		}
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

// showKiosks answers with the page as it is now and, after an action, what
// the action came to.
func (h *Handler) showKiosks(w http.ResponseWriter, r *http.Request, user store.User, code int, said string, fill func(*kiosksPage)) {
	page, err := h.kiosksData(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if fill != nil {
		fill(&page)
	}
	h.reply(w, r, code, "kiosks", user, page, said)
}

func (h *Handler) kiosks(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showKiosks(w, r, user, http.StatusOK, "", nil)
}

// maxLabel is the longest label a tablet can have.
const maxLabel = 50

// createKiosk registers a tablet and shows its one-time code, once, on the
// answer itself: a redirect would put the code in a URL.
func (h *Handler) createKiosk(w http.ResponseWriter, r *http.Request, user store.User) {
	site, known := h.site(r.PostFormValue("site"))
	name, ok := visit.Line(r.PostFormValue("label"))
	switch {
	case !known:
		h.showKiosks(w, r, user, http.StatusBadRequest, "Choose a site.", nil)
		return
	case !ok || name == "" || utf8.RuneCountInString(name) > maxLabel:
		h.showKiosks(w, r, user, http.StatusBadRequest, "The label must be 1 to 50 characters.", nil)
		return
	}
	k, code, err := h.store.CreateKiosk(r.Context(), site.Code, name, h.now())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	web.Note(r.Context(), slog.Int64("kiosk", k.ID))
	h.showKiosks(w, r, user, http.StatusOK, "Kiosk registered. Its enrollment code is below.", func(p *kiosksPage) {
		p.Code, p.CodeSite, p.CodeLabel = code, site.Code, name
	})
}

// revokeKiosk ends a tablet's access at once.
func (h *Handler) revokeKiosk(w http.ResponseWriter, r *http.Request, user store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err == nil {
		web.Note(r.Context(), slog.Int64("kiosk", id))
		err = h.store.RevokeKiosk(r.Context(), id, h.now())
	}
	status, said := http.StatusOK, "Kiosk revoked. Its device can no longer connect."
	switch {
	case errors.Is(err, store.ErrNotFound) || errors.Is(err, strconv.ErrSyntax) || errors.Is(err, strconv.ErrRange):
		status, said = http.StatusNotFound, "That kiosk does not exist or is already revoked."
	case err != nil:
		h.fail(w, r, err)
		return
	}
	h.showKiosks(w, r, user, status, said, nil)
}
