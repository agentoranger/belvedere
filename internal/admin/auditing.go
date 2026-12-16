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
}

func (h *Handler) auditingData(settings audit.Settings) auditingPage {
	page := auditingPage{Settings: settings, Forwarding: h.audit.Forwarding(), Most: audit.Waiting}
	if !page.Forwarding.Away.IsZero() {
		page.Away = page.Forwarding.Away.In(h.settings.Get().Zone()).Format(timeLayout)
	}
	if _, list, err := certs.Authorities([]byte(settings.Syslog.CA), h.now()); err == nil {
		for _, authority := range list {
			info := certs.Describe(authority, nil)
			page.Authorities = append(page.Authorities, trusted{Subject: info.Subject, Until: info.Until.In(h.settings.Get().Zone()).Format(dateLayout)})
		}
	}
	if port := settings.Syslog.Port; port != 0 && port != audit.Usual(settings.Syslog.Way) {
		page.Port = strconv.Itoa(port)
	}
	return page
}

func (h *Handler) auditingPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, "auditing", user, h.auditingData(h.audit.Settings()))
}

// saveAuditing stores where the log is forwarded to. The log goes there
// from its next line on, which is the line of this save.
func (h *Handler) saveAuditing(w http.ResponseWriter, r *http.Request, user store.User) {
	field := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	settings := h.audit.Settings()
	settings.Syslog = audit.Syslog{Way: field("syslog_way"), Host: field("syslog_host"), CA: field("syslog_ca")}
	// No port is the usual one of the way; one that is no number is refused
	// as out of range.
	if port := field("syslog_port"); port != "" {
		if settings.Syslog.Port, _ = strconv.Atoi(port); settings.Syslog.Port == 0 {
			settings.Syslog.Port = -1
		}
	}
	web.Note(r.Context(), slog.String("auditing", "save"), slog.String("syslog", settings.Syslog.Way),
		slog.Bool("plain_syslog", settings.Syslog.Way == audit.TCP || settings.Syslog.Way == audit.UDP))
	err := h.audit.Save(settings)
	if problem, ok := wordsOf[audit.Problem](err); ok {
		web.Note(r.Context(), slog.String("refused", problem))
		h.reply(w, r, http.StatusBadRequest, "auditing", user, h.auditingData(settings), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	done := "Settings saved."
	if h.audit.Settings().Syslog.Way != audit.Off {
		done += " The log is forwarded from its next line on. Reload this page to see whether the collector takes it."
	}
	h.reply(w, r, http.StatusOK, "auditing", user, h.auditingData(h.audit.Settings()), done)
}
