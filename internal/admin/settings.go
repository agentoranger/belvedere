package admin

import (
	"log/slog"
	"net/http"
	"strconv"

	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// The Settings page.

type settingsPage struct {
	Organization string
	Address      string
	Retention    string
	// LogDays is the logs' retention period in the form. Reported is false
	// before the root job's first report of the period: the form then has no
	// field, so that no save shortens a period the page did not show.
	LogDays  string
	Reported bool
	// Here is the request's address, which the page suggests while no
	// address is set.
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
	if days := h.system.Look().LogDays(); days > 0 {
		page.LogDays, page.Reported = strconv.Itoa(days), true
	}
	return page
}

func (h *Handler) settingsPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.settingsData(r))
}

func (h *Handler) saveSettings(w http.ResponseWriter, r *http.Request, user store.User) {
	organization, address, retention := r.PostFormValue("organization"), r.PostFormValue("address"), r.PostFormValue("retention")
	// The logs belong to root, so their period is a request to the root job.
	// Both parts of the form are checked before either is stored, and the
	// request goes first, since only it can still be refused.
	kept := h.system.Look().LogDays()
	days := kept
	err := settings.CheckGeneral(organization, address, retention)
	if r.PostForm.Has("log_days") && err == nil {
		days = number(r, "log_days")
		err = system.CheckLogDays(days)
	}
	if days != kept && err == nil {
		web.Note(r.Context(), slog.Int("log_days", days))
		err = h.system.SaveLogDays(days)
	}
	if err == nil {
		err = h.settings.SaveGeneral(r.Context(), organization, address, retention)
	}
	if h.unsaved(w, r, user, err, func() content {
		page := h.settingsData(r)
		page.Organization, page.Address, page.Retention = organization, address, retention
		if r.PostForm.Has("log_days") {
			page.LogDays = r.PostFormValue("log_days")
		}
		return page
	}) {
		return
	}
	changed(r, "settings")
	h.reply(w, r, user, http.StatusOK, h.settingsData(r), "Successfully saved the settings.")
}
