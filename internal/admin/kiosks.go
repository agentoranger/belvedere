package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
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
	// Code is the one-time code of the tablet that was just registered. It
	// is shown in this response only and never again, because only its
	// hash is stored.
	Code      string
	CodeSite  string
	CodeLabel string
	// Waiting is true when a tablet has not entered its code yet. The list
	// then refreshes itself and shows the tablet as enrolled once it is.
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
			row.State = "Pending enrollment (code expires " + h.when(k.Site, k.CodeExpiresAt) + ")"
			page.Waiting = true
		default:
			row.State = "Enrollment code expired"
		}
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

// showKiosks responds with the current page and, after an action, the
// action's result.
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

// maxLabel is the maximum length of a tablet's label.
const maxLabel = 50

// createKiosk registers a tablet and shows its one-time code once, in the
// response itself. A redirect would put the code in a URL.
func (h *Handler) createKiosk(w http.ResponseWriter, r *http.Request, user store.User) {
	site, known := h.site(r.PostFormValue("site"))
	name, ok := visit.Line(r.PostFormValue("label"))
	switch {
	case !known:
		declined(r, "Select a site.")
		h.showKiosks(w, r, user, http.StatusBadRequest, "Select a site.", nil)
		return
	case !ok || name == "" || utf8.RuneCountInString(name) > maxLabel:
		declined(r, "Label must be 1 to 50 characters.")
		h.showKiosks(w, r, user, http.StatusBadRequest, "Label must be 1 to 50 characters.", nil)
		return
	}
	k, code, err := h.store.CreateKiosk(r.Context(), site.Code, name, h.now())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	web.Note(r.Context(), slog.Int64("kiosk", k.ID))
	h.showKiosks(w, r, user, http.StatusOK, "Successfully registered the kiosk. The enrollment code is displayed below.", func(p *kiosksPage) {
		p.Code, p.CodeSite, p.CodeLabel = code, site.Code, name
	})
}

// revokeKiosk revokes a tablet's access immediately.
func (h *Handler) revokeKiosk(w http.ResponseWriter, r *http.Request, user store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err == nil {
		web.Note(r.Context(), slog.Int64("kiosk", id))
		err = h.store.RevokeKiosk(r.Context(), id, h.now())
	}
	status, said := http.StatusOK, "Successfully revoked the kiosk. The device can no longer connect."
	switch {
	case errors.Is(err, store.ErrNotFound) || errors.Is(err, strconv.ErrSyntax) || errors.Is(err, strconv.ErrRange):
		status, said = http.StatusNotFound, "Kiosk not found or already revoked."
	case err != nil:
		h.fail(w, r, err)
		return
	}
	h.showKiosks(w, r, user, status, said, nil)
}
