package admin

import (
	"net/http"
	"strconv"

	"github.com/agentoranger/visitor-kiosk/internal/store"
)

// The Settings page.

type settingsPage struct {
	Organization string
	Address      string
	Retention    string
	// Here is the address this request came to, which the page offers while
	// none is set.
	Here     string
	Callback string
}

func (h *Handler) settingsData(r *http.Request) settingsPage {
	now := h.settings.Get()
	page := settingsPage{Organization: now.Organization, Here: "https://" + r.Host, Callback: now.Callback()}
	if now.Address != nil {
		page.Address = now.Address.String()
	}
	if now.Retention > 0 {
		page.Retention = strconv.Itoa(now.RetentionDays())
	}
	return page
}

func (h *Handler) settingsPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, http.StatusOK, "settings", user, h.settingsData(r))
}

func (h *Handler) saveSettings(w http.ResponseWriter, r *http.Request, user store.User) {
	organization, address, retention := r.PostFormValue("organization"), r.PostFormValue("address"), r.PostFormValue("retention")
	err := h.settings.SaveGeneral(r.Context(), organization, address, retention)
	if problem, ok := problemOf(err); ok {
		page := h.settingsData(r)
		page.Organization, page.Address, page.Retention = organization, address, retention
		h.reply(w, r, http.StatusBadRequest, "settings", user, page, problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "settings")
	h.reply(w, r, http.StatusOK, "settings", user, h.settingsData(r), "The settings were saved.")
}
