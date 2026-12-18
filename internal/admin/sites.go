package admin

import (
	"errors"
	"net/http"
	"strings"

	"github.com/agentoranger/belvedere/internal/store"
)

// The Sites page.

type siteRow struct {
	Site
	ZoneName string
	Clock    string // the current time at the site
	Tablets  int
	First    bool
}

type sitesPage struct {
	Rows  []siteRow
	Zones []string
	// The values of the add-site form, as submitted, when it was rejected.
	Code, Name, Zone, Desk string
}

// zones are the time zones the page lists. Any other zone in the time zone
// database can be typed.
var zones = []string{
	"America/New_York", "America/Chicago", "America/Denver", "America/Phoenix", "America/Los_Angeles", "America/Anchorage",
	"Pacific/Honolulu", "America/Toronto", "America/Vancouver", "America/Mexico_City", "America/Sao_Paulo", "America/Bogota",
	"Europe/London", "Europe/Dublin", "Europe/Lisbon", "Europe/Paris", "Europe/Berlin", "Europe/Madrid", "Europe/Rome",
	"Europe/Amsterdam", "Europe/Zurich", "Europe/Stockholm", "Europe/Warsaw", "Europe/Athens", "Europe/Helsinki", "Europe/Istanbul",
	"Africa/Cairo", "Africa/Johannesburg", "Africa/Lagos", "Africa/Nairobi", "Asia/Dubai", "Asia/Riyadh", "Asia/Jerusalem",
	"Asia/Karachi", "Asia/Kolkata", "Asia/Dhaka", "Asia/Bangkok", "Asia/Singapore", "Asia/Hong_Kong", "Asia/Shanghai",
	"Asia/Manila", "Asia/Seoul", "Asia/Tokyo", "Australia/Perth", "Australia/Adelaide", "Australia/Brisbane", "Australia/Sydney",
	"Pacific/Auckland", "UTC",
}

func (h *Handler) sitesData(r *http.Request) (sitesPage, error) {
	page := sitesPage{Zones: zones}
	tablets, err := h.store.Kiosks(r.Context())
	if err != nil {
		return page, err
	}
	for i, site := range h.settings.Get().Sites {
		row := siteRow{Site: site, ZoneName: site.Zone.String(), Clock: h.now().In(site.Zone).Format("Mon 3:04 PM MST"), First: i == 0}
		for _, k := range tablets {
			if k.Site == site.Code && k.RevokedAt.IsZero() {
				row.Tablets++
			}
		}
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

// showSites responds with the current page and, after an action, the
// action's result.
func (h *Handler) showSites(w http.ResponseWriter, r *http.Request, user store.User, code int, said string, fill func(*sitesPage)) {
	page, err := h.sitesData(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if fill != nil {
		fill(&page)
	}
	h.reply(w, r, code, "sites", user, page, said)
}

func (h *Handler) sitesPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showSites(w, r, user, http.StatusOK, "", nil)
}

// saveSite adds a site, or renames an existing site and sets its time zone
// and its front desk's address. The form of an existing site carries its
// code, and the add-site form marks itself as an add. Adding a code that
// already exists therefore does not change that site, and saving the row
// of a site that was removed since the page was loaded does not add the
// site again, without the Host assignments and expected guests it had.
func (h *Handler) saveSite(w http.ResponseWriter, r *http.Request, user store.User) {
	code, name, zone := strings.ToUpper(strings.TrimSpace(r.PostFormValue("code"))), r.PostFormValue("name"), r.PostFormValue("zone")
	desk := r.PostFormValue("desk")
	_, known := h.site(code)
	adding := r.PostFormValue("add") != ""
	if !adding && !known {
		h.showSites(w, r, user, http.StatusNotFound, "Site not found.", nil)
		return
	}
	problem, refused := "Site "+code+" already exists. Edit it in the list.", adding && known
	var err error
	if !refused {
		err = h.settings.SaveSite(r.Context(), code, name, zone, desk)
		problem, refused = problemOf(err)
	}
	if refused {
		declined(r, problem)
		h.showSites(w, r, user, http.StatusBadRequest, problem, func(p *sitesPage) {
			if adding {
				p.Code, p.Name, p.Zone, p.Desk = code, name, zone, desk
			}
		})
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "site "+code)
	said := "Successfully added site " + code + "."
	if known {
		said = "Successfully saved site " + code + "."
	}
	h.showSites(w, r, user, http.StatusOK, said, nil)
}

func (h *Handler) removeSite(w http.ResponseWriter, r *http.Request, user store.User) {
	code := r.PathValue("code")
	err := h.settings.RemoveSite(r.Context(), code, h.now())
	switch problem, ok := problemOf(err); {
	case ok:
		declined(r, problem)
		h.showSites(w, r, user, http.StatusConflict, problem, nil)
	case errors.Is(err, store.ErrNotFound):
		h.showSites(w, r, user, http.StatusNotFound, "Site not found.", nil)
	case err != nil:
		h.fail(w, r, err)
	default:
		changed(r, "site "+code+" removed")
		h.showSites(w, r, user, http.StatusOK, "Successfully removed site "+code+". Its visits remain in the visit log.", nil)
	}
}
