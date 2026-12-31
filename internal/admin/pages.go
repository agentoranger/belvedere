package admin

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// page is one staff page. Adding a page takes a row here, a template, its
// template() line and its routes; titles and navigation come from here.
type page struct {
	// name selects the template admin_<name>.html.
	name string
	// title is the heading; the message page has none fixed.
	title string
	// path and icon define the navigation entry, if any; label is its text
	// when it differs from the title.
	path, icon, label string
	// group is the navigation heading. Entries without one are for all
	// staff, the others for Administrators.
	group string
	// under is the entry highlighted for this page, when not its own.
	under string
	// live marks a page with a data-live element, which its script asks for
	// again. New reads it from the template.
	live bool
}

// pages lists the pages in navigation order.
var pages = []page{
	{name: "home", title: "Dashboard", path: "/admin/", icon: "home"},
	{name: "visits", title: "Visits", path: "/admin/visits", icon: "visitor-log"},
	{name: "record", title: "Visit Record", under: "visits"},
	{name: "expected", title: "Expected Guests", path: "/admin/expected", icon: "expected", label: "Expected"},
	{name: "sites", title: "Sites", path: "/admin/sites", icon: "location", group: "Check-in"},
	{name: "kiosks", title: "Kiosks", path: "/admin/kiosks", icon: "kiosk", group: "Check-in"},
	{name: "nda", title: "Agreements", path: "/admin/nda", icon: "agreement", group: "Check-in"},
	{name: "verify", title: "Visit Log Integrity", path: "/admin/verify", icon: "verified", label: "Integrity", group: "Data"},
	{name: "backup", title: "Backups", path: "/admin/backup", icon: "backup", group: "Data"},
	{name: "users", title: "Users", path: "/admin/users", icon: "roles", group: "Access"},
	{name: "sources", title: "Authentication", path: "/admin/sources", icon: "sso", group: "Access"},
	{name: "m365", title: "Microsoft 365", path: "/admin/m365", icon: "integrations", group: "Integrations"},
	{name: "notifications", title: "Notifications", path: "/admin/notifications", icon: "notify", group: "Integrations"},
	{name: "auditing", title: "Auditing", path: "/admin/auditing", icon: "audit-log", group: "Integrations"},
	{name: "settings", title: "Settings", path: "/admin/settings", icon: "settings", group: "General"},
	{name: "appearance", title: "Appearance", path: "/admin/appearance", icon: "branding", group: "General"},
	{name: "web", title: "Web Server", path: "/admin/web", icon: "api", group: "System"},
	{name: "certificate", title: "TLS Certificate", path: "/admin/certificate", icon: "lock", group: "System"},
	{name: "updates", title: "Updates", path: "/admin/updates", icon: "sync", group: "System"},
	{name: "database", title: "Database", path: "/admin/database", icon: "storage", group: "System"},
	{name: "log", title: "Service Log", path: "/admin/log", icon: "history", group: "System"},
	{name: "account", title: "Account"},
	{name: "login", title: "Staff Sign-in"},
	{name: "setup", title: "Set Password"},
	{name: "message"},
}

// content is the data of one page. Its type names the page, so no response
// can pair one page's data with another's template.
type content interface{ template() string }

func (homePage) template() string          { return "home" }
func (visitsPage) template() string        { return "visits" }
func (recordPage) template() string        { return "record" }
func (expectedPage) template() string      { return "expected" }
func (sitesPage) template() string         { return "sites" }
func (kiosksPage) template() string        { return "kiosks" }
func (ndaPage) template() string           { return "nda" }
func (verifyPage) template() string        { return "verify" }
func (backupPage) template() string        { return "backup" }
func (usersPage) template() string         { return "users" }
func (sourcesPage) template() string       { return "sources" }
func (registrationPage) template() string  { return "m365" }
func (notificationsPage) template() string { return "notifications" }
func (auditingPage) template() string      { return "auditing" }
func (settingsPage) template() string      { return "settings" }
func (appearancePage) template() string    { return "appearance" }
func (webPage) template() string           { return "web" }
func (certificatePage) template() string   { return "certificate" }
func (updatesPage) template() string       { return "updates" }
func (databasePage) template() string      { return "database" }
func (logPage) template() string           { return "log" }
func (accountPage) template() string       { return "account" }
func (loginPage) template() string         { return "login" }
func (setupPage) template() string         { return "setup" }
func (message) template() string           { return "message" }

type navGroup struct {
	Heading string
	Links   []navLink
}

// navLink is one navigation entry. Section is the page it links to.
type navLink struct {
	Section, Path, Icon, Label string
}

func navigation() []navGroup {
	var groups []navGroup
	for _, p := range pages {
		if p.path == "" {
			continue
		}
		if len(groups) == 0 || groups[len(groups)-1].Heading != p.group {
			groups = append(groups, navGroup{Heading: p.group})
		}
		link := navLink{Section: p.name, Path: p.path, Icon: p.icon, Label: p.label}
		if link.Label == "" {
			link.Label = p.title
		}
		last := &groups[len(groups)-1]
		last.Links = append(last.Links, link)
	}
	return groups
}

// notice is the result of the action a page responds to, which the layout
// shows the same way on every page.
type notice struct {
	Problem string
	Done    string
}

// todo is one outstanding task, with the page where it is done.
type todo struct {
	Text     string
	Link     string
	LinkText string
	Done     bool
}

// undecided returns the reminders shown on every Administrator page for the
// two settings without which the installation does less than it appears to.
func undecided(now *settings.Current) []todo {
	var list []todo
	if len(now.Sites) == 0 {
		list = append(list, todo{Text: "No sites configured. A site is required to register a kiosk and to check in guests.", Link: "/admin/sites", LinkText: "Add site"})
	}
	if now.Retention == 0 {
		list = append(list, todo{Text: "No retention period configured. Guest details are not deleted automatically.", Link: "/admin/settings", LinkText: "Configure retention"})
	}
	return list
}

// hostName returns the name a restore or reset asks the Administrator to
// type: the public address's host, or until that is set the request's host.
func (h *Handler) hostName(r *http.Request) string {
	if address := h.settings.Get().Address; address != nil {
		return address.Hostname()
	}
	return hostOf(r)
}

// microsoft reports whether the sign-in page offers Entra ID: it needs the
// source, a registration, and a public address to redirect back to.
func (h *Handler) microsoft() bool {
	return h.sources.Settings().OIDC.On && h.sources.Registered() && h.sources.RedirectURL() != ""
}

// acts names the account in the request's log line, which makes the request
// log the log of staff actions: every line of a member of staff names the
// account the same way.
func acts(ctx context.Context, user store.User) {
	web.Note(ctx, slog.String("admin", user.Name), slog.Int64("user", user.ID))
}

// changed adds a settings change to the request's log line.
func changed(r *http.Request, what string) {
	web.Note(r.Context(), slog.String("changed", what))
}

// problemOf returns a rejected form's message, if err is one; no other
// error is shown on a page.
func problemOf(err error) (string, bool) {
	problem, ok := errors.AsType[web.Problem](err)
	return string(problem), ok
}

// unsaved answers a save that failed and reports whether it did. A rejected
// form shows the page again as submitted, built only then; any other error
// is a failure.
func (h *Handler) unsaved(w http.ResponseWriter, r *http.Request, user store.User, err error, submitted func() content) bool {
	switch problem, ok := problemOf(err); {
	case ok:
		h.reject(w, r, user, submitted(), problem)
	case err != nil:
		h.fail(w, r, user, err)
	}
	return err != nil
}

func formValue(r *http.Request, name string) string {
	return strings.TrimSpace(r.PostFormValue(name))
}

// ticked relies on a browser sending a checkbox only when it is ticked.
func ticked(r *http.Request, name string) bool {
	return r.PostFormValue(name) != ""
}

// port returns a form's port field: empty is zero, the connection's default;
// a non-number or a typed zero is -1, which validation rejects.
func port(r *http.Request, name string) int {
	text := formValue(r, name)
	if text == "" {
		return 0
	}
	if n, _ := strconv.Atoi(text); n != 0 {
		return n
	}
	return -1
}

// shownPort leaves the field empty for an unset or usual port, so that it
// holds a port only where an Administrator chose one.
func shownPort(port, usual int) string {
	if port == 0 || port == usual {
		return ""
	}
	return strconv.Itoa(port)
}

// unloaded returns why stored settings did not load at startup, as one
// line without the final period, which the page adds; "" if they loaded.
func unloaded(fault error) string {
	if fault == nil {
		return ""
	}
	return strings.ReplaceAll(strings.TrimSuffix(fault.Error(), "."), "\n", "; ")
}

// trusted is one CA certificate and the last day of its validity.
type trusted struct{ Subject, Until string }

// trust is a setting's stored CA certificates, or why none can be used. A
// page that holds such a setting embeds it.
type trust struct {
	Authorities []trusted
	Untrusted   string
}

// authorities formats a setting's CA certificates for a page. A stored one
// passed its check when saved, so the only reason none can be used is an
// expiry since, which makes the connection fail; the page shows the cause.
func (h *Handler) authorities(ca string) trust {
	_, list, err := certs.Authorities([]byte(ca), h.here())
	if err != nil {
		problem, _ := problemOf(err)
		return trust{Untrusted: problem}
	}
	var all []trusted
	for _, authority := range list {
		all = append(all, trusted{Subject: certs.Describe(authority, nil).Subject, Until: h.day(authority.NotAfter)})
	}
	return trust{Authorities: all}
}

// number returns a form field as a number, or -1, which no field accepts.
func number(r *http.Request, name string) int {
	n, err := strconv.Atoi(formValue(r, name))
	if err != nil {
		return -1
	}
	return n
}
