package admin

import (
	"net/http"
	"strconv"

	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
)

// The Settings page.

type settingsPage struct {
	Organization string
	Address      string
	Retention    string
	// Here is the address this request was sent to. The page suggests it
	// while no address is set.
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
	h.render(w, r, user, h.settingsData(r))
}

func (h *Handler) saveSettings(w http.ResponseWriter, r *http.Request, user store.User) {
	organization, address, retention := r.PostFormValue("organization"), r.PostFormValue("address"), r.PostFormValue("retention")
	err := h.settings.SaveGeneral(r.Context(), organization, address, retention)
	if unsaved[settings.Problem](h, w, r, user, err, func() content {
		page := h.settingsData(r)
		page.Organization, page.Address, page.Retention = organization, address, retention
		return page
	}) {
		return
	}
	changed(r, "settings")
	h.reply(w, r, user, http.StatusOK, h.settingsData(r), "Successfully saved the settings.")
}
