package admin

import (
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// The Settings page.

type settingsPage struct {
	settings.General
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
	page := settingsPage{General: now.General(), Here: "https://" + r.Host, Callback: now.Callback()}
	if days := h.system.Look().LogDays(); days > 0 {
		page.LogDays, page.Reported = strconv.Itoa(days), true
	}
	return page
}

func (h *Handler) settingsPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.settingsData(r))
}

func (h *Handler) saveSettings(w http.ResponseWriter, r *http.Request, user store.User) {
	sent := settings.General{Organization: r.PostFormValue("organization"), Address: r.PostFormValue("address"), Retention: r.PostFormValue("retention")}
	// The logs belong to root, so their period is a request to the root job.
	// Both parts of the form are checked before either is stored, and the
	// request goes first, since only it can still be refused.
	state := h.system.Look()
	kept := state.LogDays()
	days := kept
	err := settings.CheckGeneral(sent)
	// The sign-in with Microsoft returns to the public address, which is a
	// staff page: no hostname of the kiosk alone may be saved as it.
	if address, _ := url.Parse(strings.TrimSpace(sent.Address)); err == nil {
		if problem := staffAddress(state.Request.Web, address); problem != "" {
			err = web.Problem("Failed to save the settings: " + problem + " Enter an Administration hostname, or add " +
				address.Hostname() + " to the Administration hostnames on the Web Server page first.")
		}
	}
	if r.PostForm.Has("log_days") && err == nil {
		days = number(r, "log_days")
		err = system.CheckLogDays(days)
	}
	if days != kept && err == nil {
		web.Note(r.Context(), slog.Int("log_days", days))
		err = h.system.SaveLogDays(days)
	}
	if err == nil {
		err = h.settings.SaveGeneral(r.Context(), sent)
	}
	if h.unsaved(w, r, user, err, func() content {
		page := h.settingsData(r)
		page.General = sent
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
