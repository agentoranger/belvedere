package admin

import (
	"cmp"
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

// page is one staff page. Adding a page takes a row here, a template, the
// line that names it for its data, and its routes: page titles and the
// navigation are built from this table.
type page struct {
	// name selects the page's template, admin_<name>.html.
	name string
	// title is the page's heading. The message page has no fixed title.
	title string
	// path and icon define the page's navigation entry, if it has one.
	// label is the entry's text when it differs from the title.
	path, icon, label string
	// group is the navigation heading the entry belongs to. Entries
	// without a group are for all staff; the others are for
	// Administrators.
	group string
	// under is the page whose navigation entry is highlighted while this
	// page is shown, when that is not this page's own entry.
	under string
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
	{name: "account", title: "Account"},
	{name: "login", title: "Staff Sign-in"},
	{name: "message"},
}

// content is the data of one page. Its type names the page in the table
// above, so no response can pair the data of one page with the template of
// another.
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
func (accountPage) template() string       { return "account" }
func (loginPage) template() string         { return "login" }
func (message) template() string           { return "message" }

// navGroup holds the navigation entries under one heading.
type navGroup struct {
	Heading string
	Links   []navLink
}

// navLink is one navigation entry. Section is the page it links to.
type navLink struct {
	Section, Path, Icon, Label string
}

// navigation returns the pages' navigation entries, grouped in table
// order.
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

// notice is the result of the action a page responds to: the problem, or
// what was done. The layout shows it the same way on every page.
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

// undecided returns the reminders shown on every Administrator page until
// the settings are made: the two settings without which the installation
// does less than it appears to.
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

// hostName returns the name that a restore or a reset asks the
// Administrator to type: the host name of the public address or, until
// that is set, the host this request was sent to.
func (h *Handler) hostName(r *http.Request) string {
	if address := h.settings.Get().Address; address != nil {
		return address.Hostname()
	}
	return hostOf(r)
}

// microsoft reports whether the sign-in page offers Entra ID: the source
// is enabled, a registration exists to reach it through, and a public
// address exists for Entra ID to redirect the browser back to.
func (h *Handler) microsoft() bool {
	return h.sources.Settings().OIDC.On && h.sources.Registered() && h.sources.RedirectURL() != ""
}

// changed adds a settings change to the request's log line.
func changed(r *http.Request, what string) {
	web.Note(r.Context(), slog.String("changed", what))
}

// problemOf returns the message of a form that was rejected, and whether
// err is one. Any other error is not shown on the page.
func problemOf(err error) (string, bool) {
	problem, ok := errors.AsType[web.Problem](err)
	return string(problem), ok
}

// unsaved answers a save that did not happen, and reports whether it did
// so. A rejected form shows the page again as submitted, which is built
// only then, and any other error is a failure.
func (h *Handler) unsaved(w http.ResponseWriter, r *http.Request, user store.User, err error, submitted func() content) bool {
	switch problem, ok := problemOf(err); {
	case ok:
		h.reject(w, r, user, submitted(), problem)
	case err != nil:
		h.fail(w, r, user, err)
	}
	return err != nil
}

// formValue returns a form field with surrounding white space removed.
func formValue(r *http.Request, name string) string {
	return strings.TrimSpace(r.PostFormValue(name))
}

// ticked reports whether a form's checkbox is ticked. A browser sends a
// box only when it is ticked, whatever its value.
func ticked(r *http.Request, name string) bool {
	return r.PostFormValue(name) != ""
}

// port returns a form's port field. An empty field is zero, which means
// the default port for the connection. A value that is not a number, or
// a typed zero, is -1, which validation rejects as out of range.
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

// shownPort returns a port for its form field: empty for the usual port
// of the connection and for a port that is not set, so that the field
// holds a port only where an Administrator chose one.
func shownPort(port, usual int) string {
	if port == 0 || port == usual {
		return ""
	}
	return strconv.Itoa(port)
}

// unloaded returns why stored settings did not load at startup, for the
// line that their page shows until it is saved, or "" if they loaded. The
// line ends the reason with a period, and a reason for each of several
// files is one line there too.
func unloaded(fault error) string {
	if fault == nil {
		return ""
	}
	return strings.ReplaceAll(strings.TrimSuffix(fault.Error(), "."), "\n", "; ")
}

// trusted is one CA certificate against which a server's certificate is
// checked, and the last day of its validity.
type trusted struct{ Subject, Until string }

// trust is the stored CA certificates against which a server's certificate
// is checked, or the reason why none of them can be used, as when one has
// expired. A page that holds such a setting embeds it.
type trust struct {
	Authorities []trusted
	Untrusted   string
}

// authorities returns the CA certificates of a setting, formatted for a
// page. A stored certificate passed its check when it was saved, so the
// reason why none can be used is that one has expired since. The
// connection then fails with a certificate error, and the page shows the
// cause.
func (h *Handler) authorities(ca string) trust {
	_, list, err := certs.Authorities([]byte(ca), h.here())
	if err != nil {
		problem, _ := problemOf(err)
		return trust{Untrusted: cmp.Or(problem, "The CA certificate cannot be read.")}
	}
	var all []trusted
	for _, authority := range list {
		all = append(all, trusted{Subject: certs.Describe(authority, nil).Subject, Until: h.day(authority.NotAfter)})
	}
	return trust{Authorities: all}
}

// number returns a form field as a number, or -1 if it is not a number.
// No field here accepts -1.
func number(r *http.Request, name string) int {
	n, err := strconv.Atoi(formValue(r, name))
	if err != nil {
		return -1
	}
	return n
}
