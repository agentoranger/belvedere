package admin

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/certs"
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
	// Forwarding is the state under the saved settings, whatever a rejected
	// form holds.
	Forwarding forwarding
	// Client is the certificate presented to the collector, nil if there is
	// none. Unusable is why the stored one cannot be read.
	Client   *clientCertificate
	Unusable string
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

// forwarding is the state of log forwarding.
type forwarding struct {
	audit.Status
	// Datagrams reports UDP, which acknowledges nothing.
	Datagrams bool
	// Away is when the collector last stopped accepting lines, empty while
	// it accepts them. Last is the time of the last line sent.
	Away, Last string
	// Waiting is the number of lines not sent yet, Since the time of the
	// first, and Unread reports a log in which they cannot be counted.
	Waiting int
	Since   string
	Unread  bool
}

type clientCertificate struct {
	Subject, Issuer, Fingerprint string
	validity
}

func (h *Handler) forwarding(r *http.Request) forwarding {
	state := forwarding{Status: h.audit.Forwarding(), Datagrams: h.audit.Settings().Syslog.Way == audit.UDP}
	lines, since, err := h.audit.Waiting(r.Context())
	if err != nil {
		web.Note(r.Context(), slog.String("log_error", err.Error()))
	}
	state.Away, state.Last = h.when(r, state.Status.Away), h.when(r, state.Status.Last)
	state.Waiting, state.Since, state.Unread = lines, h.when(r, since), err != nil
	return state
}

func (h *Handler) auditingData(r *http.Request, settings audit.Settings) auditingPage {
	page := auditingPage{Settings: settings, Forwarding: h.forwarding(r), Listing: h.audit.Listing(), trust: h.authorities(settings.Syslog.CA)}
	page.Held = h.when(r, page.Listing.Since)
	page.Unread = unloaded(h.audit.Fault())
	client, err := h.audit.Client()
	if page.Unusable = unloaded(err); client != nil {
		info := certs.Describe(client, nil)
		page.Client = &clientCertificate{Subject: info.Subject, Issuer: info.Issuer, Fingerprint: info.Fingerprint, validity: h.validity(client)}
		if info.SelfSigned {
			page.Client.Issuer = "Self-signed"
		}
	}
	page.Port = shownPort(settings.Syslog.Port, audit.Usual(settings.Syslog.Way))
	for _, column := range audit.Columns() {
		page.Columns = append(page.Columns, listColumn{Name: column.Name, Kind: audit.KindWords(column.Kind), Holds: audit.Holds(column.Name)})
	}
	return page
}

// auditingNow is the page with the saved settings.
func (h *Handler) auditingNow(r *http.Request) auditingPage {
	return h.auditingData(r, h.audit.Settings())
}

func (h *Handler) auditingPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.auditingNow(r))
}

// saveAuditing saves where the log is forwarded and where visits are written.
// Turned on, forwarding begins with this save's own log line, and the visitor
// log with the next visit.
func (h *Handler) saveAuditing(w http.ResponseWriter, r *http.Request, user store.User) {
	// A new list is looked up in Microsoft 365 before anything is saved.
	bePatient(w, r)
	was, halted := h.audit.Settings(), h.audit.Forwarding().Halted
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
	// Only forwarding over TLS presents the client certificate.
	h.alerts.Set(web.SyslogCertificateExpiring, h.audit.Expiring())
	now := h.audit.Settings()
	done := "Successfully saved the settings."
	switch {
	case now.Syslog == was.Syslog, now.Syslog.Way == audit.Off:
	case was.Syslog.Way == audit.Off && !halted:
		done += " Forwarding starts with the next log line. Reload this page to check the connection."
	default:
		done += " Forwarding continues with the first line not sent yet. Reload this page to check the connection."
	}
	if now.SharePoint.On && now.SharePoint != was.SharePoint {
		done += "\nSuccessfully verified the list. New visits are written to the list."
	}
	h.reply(w, r, user, http.StatusOK, h.auditingData(r, now), done)
}

// testSyslog sends the collector a message with the saved settings.
func (h *Handler) testSyslog(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w, r)
	web.Note(r.Context(), slog.String("auditing", "test message"))
	err := h.audit.Test(r.Context(), user.Name)
	if problem, off := problemOf(err); off {
		h.reject(w, r, user, h.auditingNow(r), problem)
		return
	}
	if err != nil {
		web.Note(r.Context(), slog.String("syslog_error", err.Error()))
		h.reply(w, r, user, http.StatusBadGateway, h.auditingNow(r), "Failed to send the test message: "+audit.Why(err)+".")
		return
	}
	h.reply(w, r, user, http.StatusOK, h.auditingNow(r), "Successfully sent the test message. Confirm that it arrived on the syslog server.")
}

// importClient stores the certificate presented to a collector that asks for
// one.
func (h *Handler) importClient(w http.ResponseWriter, r *http.Request, user store.User) {
	bundle, notes := h.importCertificate(w, r, user, func() content { return h.auditingNow(r) }, func(files [][]byte, password string) (*certs.Bundle, []string, error) {
		return certs.Parse(files, password, certs.Client, h.here())
	})
	if bundle == nil {
		return
	}
	h.setClient(w, r, user, bundle, append([]string{"Successfully imported the client certificate."}, notes...)...)
}

func (h *Handler) dropClient(w http.ResponseWriter, r *http.Request, user store.User) {
	h.setClient(w, r, user, nil, "Successfully removed the client certificate and its private key.")
}

// setClient replaces the client certificate, or removes it if there is no
// other, and says so.
func (h *Handler) setClient(w http.ResponseWriter, r *http.Request, user store.User, bundle *certs.Bundle, said ...string) {
	if err := h.audit.SetClient(bundle); err != nil {
		h.fail(w, r, user, err)
		return
	}
	// The alert is about this certificate, so the answer does not show it as
	// the last check found it.
	h.alerts.Set(web.SyslogCertificateExpiring, h.audit.Expiring())
	what := "syslog client certificate removed"
	if bundle != nil {
		what = "syslog client certificate " + certs.Describe(bundle.Leaf, nil).Fingerprint
	}
	changed(r, what)
	h.reply(w, r, user, http.StatusOK, h.auditingNow(r), strings.Join(said, "\n"))
}

// findList looks up the visitor log's list in Microsoft 365 again.
func (h *Handler) findList(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w, r)
	web.Note(r.Context(), slog.String("auditing", "find the list"))
	err := h.audit.Find(r.Context())
	if h.unsaved(w, r, user, err, func() content { return h.auditingNow(r) }) {
		return
	}
	h.reply(w, r, user, http.StatusOK, h.auditingNow(r),
		"Successfully verified the list. The write status is updated at the next visit, or within one minute if visits are pending.")
}
