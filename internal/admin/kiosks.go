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
	// Site and Label are the form as it was sent, after a rejection.
	Site, Label string
	Rows        []kioskRow
	// Code is a just-registered tablet's one-time code, shown in this
	// response only, because only its hash is stored.
	Code      string
	CodeSite  string
	CodeLabel string
	// Address is where the device opens the kiosk page. An enrollment holds
	// for one address, so it is the public one as soon as that is set.
	Address string
	// Waiting is true while a tablet can still enter its code; the list
	// then refreshes until it shows the tablet enrolled.
	Waiting bool
}

func (h *Handler) kiosksData(r *http.Request) (kiosksPage, error) {
	page := kiosksPage{Sites: h.settings.Get().Sites}
	list, err := h.store.Kiosks(r.Context())
	if err != nil {
		return page, err
	}
	now, zone := h.now(), h.viewer(r)
	for _, k := range list {
		row := kioskRow{ID: k.ID, Site: k.Site, Label: k.Label, Active: true}
		switch {
		case !k.RevokedAt.IsZero():
			row.State, row.Active = "Revoked "+timeIn(zone, k.RevokedAt), false
		case !k.EnrolledAt.IsZero():
			row.State = "Enrolled " + timeIn(zone, k.EnrolledAt)
		case k.CodeExpiresAt.After(now):
			row.State = "Pending enrollment (code expires " + timeIn(zone, k.CodeExpiresAt) + ")"
			page.Waiting = true
		default:
			row.State = "Enrollment code expired"
		}
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

func (h *Handler) showKiosks(w http.ResponseWriter, r *http.Request, user store.User, code int, said string, fill func(*kiosksPage)) {
	page, err := h.kiosksData(r)
	reloaded(h, w, r, user, code, page, err, said, fill)
}

func (h *Handler) kiosks(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showKiosks(w, r, user, http.StatusOK, "", nil)
}

const maxLabel = 50

// createKiosk registers a tablet and shows its one-time code in the
// response itself: a redirect would put the code in a URL.
func (h *Handler) createKiosk(w http.ResponseWriter, r *http.Request, user store.User) {
	site, known := h.site(r.PostFormValue("site"))
	name, ok := visit.Line(r.PostFormValue("label"))
	typed := func(p *kiosksPage) { p.Site, p.Label = r.PostFormValue("site"), r.PostFormValue("label") }
	switch {
	case !known:
		h.showKiosks(w, r, user, http.StatusBadRequest, "Select a site.", typed)
		return
	case !ok || name == "" || utf8.RuneCountInString(name) > maxLabel:
		h.showKiosks(w, r, user, http.StatusBadRequest, lengthRule("Label", maxLabel), typed)
		return
	}
	k, code, err := h.store.CreateKiosk(r.Context(), site.Code, name, h.now())
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	web.Note(r.Context(), slog.Int64("kiosk", k.ID))
	address := "https://" + r.Host
	if public := h.settings.Get().Address; public != nil {
		address = public.String()
	}
	// While the hostnames are separate, the public address is the staff
	// pages', and the kiosk's page is found under a hostname of its own.
	if active := h.system.Status().Web.Active; active != nil && active.Split {
		address = "https://" + active.KioskNames[0]
	}
	h.showKiosks(w, r, user, http.StatusOK, "Successfully registered the kiosk. The enrollment code is displayed below.", func(p *kiosksPage) {
		p.Code, p.CodeSite, p.CodeLabel, p.Address = code, site.Code, name, address
	})
}

func (h *Handler) revokeKiosk(w http.ResponseWriter, r *http.Request, user store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err == nil {
		web.Note(r.Context(), slog.Int64("kiosk", id))
		err = h.store.RevokeKiosk(r.Context(), id, h.now())
	}
	status, said := http.StatusOK, "Successfully revoked the kiosk. The device can no longer connect."
	switch {
	case errors.Is(err, store.ErrNotFound) || errors.Is(err, strconv.ErrSyntax) || errors.Is(err, strconv.ErrRange):
		status, said = http.StatusNotFound, "Failed to revoke the kiosk: it was not found or is already revoked."
	case err != nil:
		h.fail(w, r, user, err)
		return
	}
	h.showKiosks(w, r, user, status, said, nil)
}
