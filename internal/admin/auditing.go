package admin

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// auditingPage is the page of where this installation's account of itself
// goes.
type auditingPage struct {
	audit.Settings
	// Port is the collector's port as it was typed, and empty where it is
	// the usual one of the way.
	Port string
	// Authorities are the certificates the collector's own is checked
	// against, as they are stored.
	Authorities []trusted
	// Forwarding is how the log's forwarding stands, and Away since when
	// the collector takes no line, on the clock of the first site: empty
	// while it does.
	Forwarding audit.Status
	Away       string
	// Most is how many lines wait for a collector that is away.
	Most int
	// Listing is how the visitor log stands, and Held since when SharePoint
	// takes no visit, on the same clock: empty while it does.
	Listing audit.Listing
	Held    string
	// Columns are the columns the list has to have: the name SharePoint
	// keeps for each, and its kind in SharePoint's words.
	Columns []listColumn
}

type listColumn struct{ Name, Kind string }

func (h *Handler) auditingData(settings audit.Settings) auditingPage {
	page := auditingPage{Settings: settings, Forwarding: h.audit.Forwarding(), Most: audit.Waiting, Listing: h.audit.Listing()}
	zone := h.settings.Get().Zone()
	if !page.Forwarding.Away.IsZero() {
		page.Away = page.Forwarding.Away.In(zone).Format(timeLayout)
	}
	if !page.Listing.Since.IsZero() {
		page.Held = page.Listing.Since.In(zone).Format(timeLayout)
	}
	if _, list, err := certs.Authorities([]byte(settings.Syslog.CA), h.now()); err == nil {
		for _, authority := range list {
			info := certs.Describe(authority, nil)
			page.Authorities = append(page.Authorities, trusted{Subject: info.Subject, Until: info.Until.In(zone).Format(dateLayout)})
		}
	}
	if port := settings.Syslog.Port; port != 0 && port != audit.Usual(settings.Syslog.Way) {
		page.Port = strconv.Itoa(port)
	}
	for _, column := range audit.Columns() {
		page.Columns = append(page.Columns, listColumn{Name: column.Name, Kind: audit.KindWords(column.Kind)})
	}
	return page
}

func (h *Handler) auditingPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, "auditing", user, h.auditingData(h.audit.Settings()))
}

// saveAuditing stores where the log is forwarded to and where the visits
// are written to. The log goes there from its next line on, which is the
// line of this save, and the visits from the next one on.
func (h *Handler) saveAuditing(w http.ResponseWriter, r *http.Request, user store.User) {
	// A list that is new to this installation is found at Microsoft 365
	// before anything is stored.
	bePatient(w)
	field := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	was := h.audit.Settings()
	settings := audit.Settings{
		Syslog:     audit.Syslog{Way: field("syslog_way"), Host: field("syslog_host"), CA: field("syslog_ca")},
		SharePoint: audit.SharePoint{On: r.PostFormValue("sharepoint") != "", Site: field("sharepoint_site"), List: field("sharepoint_list")},
	}
	// No port is the usual one of the way; one that is no number is refused
	// as out of range.
	if port := field("syslog_port"); port != "" {
		if settings.Syslog.Port, _ = strconv.Atoi(port); settings.Syslog.Port == 0 {
			settings.Syslog.Port = -1
		}
	}
	web.Note(r.Context(), slog.String("auditing", "save"), slog.String("syslog", settings.Syslog.Way),
		slog.Bool("plain_syslog", settings.Syslog.Way == audit.TCP || settings.Syslog.Way == audit.UDP), slog.Bool("sharepoint", settings.SharePoint.On))
	err := h.audit.Save(r.Context(), settings)
	if problem, ok := wordsOf[audit.Problem](err); ok {
		web.Note(r.Context(), slog.String("refused", problem))
		h.reply(w, r, http.StatusBadRequest, "auditing", user, h.auditingData(settings), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	now := h.audit.Settings()
	done := "Settings saved."
	if now.Syslog.Way != audit.Off {
		done += " The log is forwarded from its next line on. Reload this page to see whether the collector takes it."
	}
	if now.SharePoint.On && now.SharePoint != was.SharePoint {
		done += " The list was found and has every column. Every visit from now on is written to it."
	}
	h.reply(w, r, http.StatusOK, "auditing", user, h.auditingData(now), done)
}

// findList asks Microsoft 365 for the visitor log's list once more, and
// says how it stands.
func (h *Handler) findList(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	web.Note(r.Context(), slog.String("auditing", "find the list"))
	err := h.audit.Find(r.Context())
	if problem, ok := wordsOf[audit.Problem](err); ok {
		web.Note(r.Context(), slog.String("refused", problem))
		h.reply(w, r, http.StatusBadRequest, "auditing", user, h.auditingData(h.audit.Settings()), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.reply(w, r, http.StatusOK, "auditing", user, h.auditingData(h.audit.Settings()),
		"The list was found and has every column. Whether it takes a visit shows at the next one, or within a minute for one that waits.")
}
