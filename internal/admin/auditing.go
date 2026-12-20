package admin

import (
	"log/slog"
	"net/http"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// auditingPage is the Auditing page, for where the audit log goes.
type auditingPage struct {
	audit.Settings
	// Port is empty when it is the default for the transport.
	Port string
	// trust is for the collector's certificate.
	trust
	// Away is when the collector last stopped accepting lines, empty while
	// it accepts them.
	Forwarding audit.Status
	Away       string
	// Most is the most lines queued while the collector is unreachable.
	Most int
	// Held is when SharePoint last stopped accepting visits, empty while it
	// accepts them.
	Listing audit.Listing
	Held    string
	// Columns are the list's required columns: internal name, SharePoint
	// type, and content.
	Columns []listColumn
	// Unread is why the stored settings did not load at startup, until
	// this page is saved. Nothing is forwarded or written meanwhile.
	Unread string
}

type listColumn struct{ Name, Kind, Holds string }

func (h *Handler) auditingData(r *http.Request, settings audit.Settings) auditingPage {
	page := auditingPage{Settings: settings, Forwarding: h.audit.Forwarding(), Most: audit.Waiting, Listing: h.audit.Listing(), trust: h.authorities(settings.Syslog.CA)}
	page.Away, page.Held = h.when(r, page.Forwarding.Away), h.when(r, page.Listing.Since)
	page.Unread = unloaded(h.audit.Fault())
	page.Port = shownPort(settings.Syslog.Port, audit.Usual(settings.Syslog.Way))
	for _, column := range audit.Columns() {
		page.Columns = append(page.Columns, listColumn{Name: column.Name, Kind: audit.KindWords(column.Kind), Holds: audit.Holds(column.Name)})
	}
	return page
}

func (h *Handler) auditingPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.auditingData(r, h.audit.Settings()))
}

// saveAuditing saves where the log is forwarded, starting with this save's
// own log line, and where visits are written, starting with the next.
func (h *Handler) saveAuditing(w http.ResponseWriter, r *http.Request, user store.User) {
	// A new list is looked up in Microsoft 365 before anything is saved.
	bePatient(w, r)
	was := h.audit.Settings()
	settings := audit.Settings{
		Syslog:     audit.Syslog{Way: formValue(r, "syslog_way"), Host: formValue(r, "syslog_host"), CA: formValue(r, "syslog_ca")},
		SharePoint: audit.SharePoint{On: ticked(r, "sharepoint"), Site: formValue(r, "sharepoint_site"), List: formValue(r, "sharepoint_list")},
	}
	settings.Syslog.Port = port(r, "syslog_port")
	web.Note(r.Context(), slog.String("auditing", "save"), slog.String("syslog", settings.Syslog.Way),
		slog.Bool("plain_syslog", settings.Syslog.Way == audit.TCP || settings.Syslog.Way == audit.UDP), slog.Bool("sharepoint", settings.SharePoint.On))
	err := h.audit.Save(r.Context(), settings)
	if h.unsaved(w, r, user, err, func() content { return h.auditingData(r, settings) }) {
		return
	}
	changed(r, "auditing")
	now := h.audit.Settings()
	done := "Successfully saved the settings."
	if now.Syslog.Way != audit.Off {
		done += " Forwarding starts with the next log line. Reload this page to check the connection."
	}
	if now.SharePoint.On && now.SharePoint != was.SharePoint {
		done += "\nSuccessfully verified the list. New visits are written to the list."
	}
	h.reply(w, r, user, http.StatusOK, h.auditingData(r, now), done)
}

// findList looks up the visitor log's list in Microsoft 365 again.
func (h *Handler) findList(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w, r)
	web.Note(r.Context(), slog.String("auditing", "find the list"))
	err := h.audit.Find(r.Context())
	if h.unsaved(w, r, user, err, func() content { return h.auditingData(r, h.audit.Settings()) }) {
		return
	}
	h.reply(w, r, user, http.StatusOK, h.auditingData(r, h.audit.Settings()),
		"Successfully verified the list. The write status is updated at the next visit, or within one minute if visits are pending.")
}
