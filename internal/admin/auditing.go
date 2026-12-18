package admin

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// auditingPage is the Auditing page, which configures where this
// installation sends its audit log.
type auditingPage struct {
	audit.Settings
	// Port is the collector's port as entered, or empty when it is the
	// default port for the transport.
	Port string
	// Authorities are the stored CA certificates against which the
	// collector's certificate is checked.
	Authorities []trusted
	// Untrusted is the reason why the CA certificates cannot be used, as
	// when one has expired, and empty otherwise.
	Untrusted string
	// Forwarding is the status of log forwarding. Away is the time since
	// which the collector has accepted no line, in the first site's time
	// zone, or empty while it accepts lines.
	Forwarding audit.Status
	Away       string
	// Most is the maximum number of lines queued while the collector is
	// unreachable.
	Most int
	// Listing is the status of the visitor log in SharePoint. Held is the
	// time since which SharePoint has accepted no visit, in the same time
	// zone, or empty while it accepts visits.
	Listing audit.Listing
	Held    string
	// Columns are the columns the list must have: each column's internal
	// name in SharePoint, its type as SharePoint names it, and its content.
	Columns []listColumn
	// Unread is why the stored settings did not load at startup, until
	// this page is saved. Nothing is forwarded or written meanwhile.
	Unread string
}

type listColumn struct{ Name, Kind, Holds string }

func (h *Handler) auditingData(settings audit.Settings) auditingPage {
	page := auditingPage{Settings: settings, Forwarding: h.audit.Forwarding(), Most: audit.Waiting, Listing: h.audit.Listing()}
	zone := h.settings.Get().Zone()
	if !page.Forwarding.Away.IsZero() {
		page.Away = page.Forwarding.Away.In(zone).Format(timeLayout)
	}
	if !page.Listing.Since.IsZero() {
		page.Held = page.Listing.Since.In(zone).Format(timeLayout)
	}
	if fault := h.audit.Fault(); fault != nil {
		page.Unread = strings.TrimSuffix(fault.Error(), ".")
	}
	page.Authorities, page.Untrusted = h.authorities(settings.Syslog.CA)
	page.Port = shownPort(settings.Syslog.Port, audit.Usual(settings.Syslog.Way))
	for _, column := range audit.Columns() {
		page.Columns = append(page.Columns, listColumn{Name: column.Name, Kind: audit.KindWords(column.Kind), Holds: audit.Holds(column.Name)})
	}
	return page
}

func (h *Handler) auditingPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, "auditing", user, h.auditingData(h.audit.Settings()))
}

// saveAuditing saves where the log is forwarded and where visits are
// written. Forwarding starts with the next log line, which is the line for
// this save. Visits are written starting with the next visit.
func (h *Handler) saveAuditing(w http.ResponseWriter, r *http.Request, user store.User) {
	// A list that is new to this installation is looked up in Microsoft 365
	// before anything is saved.
	bePatient(w, r)
	was := h.audit.Settings()
	settings := audit.Settings{
		Syslog:     audit.Syslog{Way: formValue(r, "syslog_way"), Host: formValue(r, "syslog_host"), CA: formValue(r, "syslog_ca")},
		SharePoint: audit.SharePoint{On: r.PostFormValue("sharepoint") != "", Site: formValue(r, "sharepoint_site"), List: formValue(r, "sharepoint_list")},
	}
	settings.Syslog.Port = port(r, "syslog_port")
	web.Note(r.Context(), slog.String("auditing", "save"), slog.String("syslog", settings.Syslog.Way),
		slog.Bool("plain_syslog", settings.Syslog.Way == audit.TCP || settings.Syslog.Way == audit.UDP), slog.Bool("sharepoint", settings.SharePoint.On))
	err := h.audit.Save(r.Context(), settings)
	if problem, ok := wordsOf[audit.Problem](err); ok {
		h.reject(w, r, "auditing", user, h.auditingData(settings), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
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
	h.reply(w, r, http.StatusOK, "auditing", user, h.auditingData(now), done)
}

// findList looks up the visitor log's list in Microsoft 365 again and
// reports the result.
func (h *Handler) findList(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w, r)
	web.Note(r.Context(), slog.String("auditing", "find the list"))
	err := h.audit.Find(r.Context())
	if problem, ok := wordsOf[audit.Problem](err); ok {
		h.reject(w, r, "auditing", user, h.auditingData(h.audit.Settings()), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.reply(w, r, http.StatusOK, "auditing", user, h.auditingData(h.audit.Settings()),
		"Successfully verified the list. The write status is updated at the next visit, or within one minute if visits are pending.")
}
