package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/web"
)

// page is one staff page. A new page is a row here, a template and its
// routes: the title and the navigation are made from this table.
type page struct {
	// name is the page's template, admin_<name>.html.
	name string
	// title is the page's heading. The message page has none of its own.
	title string
	// path and icon are the page's entry in the navigation, when it has
	// one, and label its words there where they are not the title.
	path, icon, label string
	// group is the heading the entry stands under. An entry without one is
	// every staff member's; the others are an Administrator's.
	group string
	// under is the page whose entry is marked while this one shows, where
	// that is not its own.
	under string
}

// The pages, in the order of the navigation.
var pages = []page{
	{name: "home", title: "Dashboard", path: "/admin/", icon: "home"},
	{name: "visits", title: "Visits", path: "/admin/visits", icon: "visitor-log"},
	{name: "record", title: "Visit Record", under: "visits"},
	{name: "expected", title: "Expected Guests", path: "/admin/expected", icon: "expected", label: "Expected"},
	{name: "sites", title: "Sites", path: "/admin/sites", icon: "location", group: "Check-in"},
	{name: "kiosks", title: "Kiosks", path: "/admin/kiosks", icon: "kiosk", group: "Check-in"},
	{name: "nda", title: "Agreements", path: "/admin/nda", icon: "agreement", group: "Check-in"},
	{name: "verify", title: "Visit Log Integrity", path: "/admin/verify", icon: "verified", label: "Log Integrity", group: "Data"},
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

// navGroup is the entries of the navigation under one heading.
type navGroup struct {
	Heading string
	Links   []navLink
}

// navLink is one entry: Section is the page it leads to.
type navLink struct {
	Section, Path, Icon, Label string
}

// navigation is the pages' entries, grouped as the table orders them.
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

// notice is what a page says of the action it answers: what is wrong with
// it, or what was done. The layout shows it, the same on every page.
type notice struct {
	Problem string
	Done    string
}

// todo is one thing that is still to be done, with the page it is done on.
type todo struct {
	Text     string
	Link     string
	LinkText string
	Done     bool
}

// undecided is what every Administrator's page says until it is set: the
// two settings without which the installation does less than it seems to.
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

// hostName is the name a restore and a reset ask the Administrator to
// type: the public address's, and until that is set the one this request
// was sent to.
func (h *Handler) hostName(r *http.Request) string {
	if address := h.settings.Get().Address; address != nil {
		return address.Hostname()
	}
	return hostOf(r)
}

// microsoft reports whether the sign-in page offers Entra ID: the source is
// on, there is a registration to reach it through, and there is a public
// address for Entra ID to send the browser back to.
func (h *Handler) microsoft() bool {
	return h.sources.Settings().OIDC.On && h.sources.Registered() && h.sources.RedirectURL() != ""
}

// changed puts a change of the settings on the request's log line.
func changed(r *http.Request, what string) {
	web.Note(r.Context(), slog.String("changed", what))
}

// wordsOf returns the words of a refusal of the kind asked for, and whether
// the error was one: anything else is not the page's to say.
func wordsOf[P interface {
	~string
	error
}](err error) (string, bool) {
	problem, ok := errors.AsType[P](err)
	return string(problem), ok
}

// problemOf returns the words of a change the settings refused.
func problemOf(err error) (string, bool) { return wordsOf[settings.Problem](err) }

// formValue is a form's field without the spaces around it.
func formValue(r *http.Request, name string) string {
	return strings.TrimSpace(r.PostFormValue(name))
}

// port is a form's port. None is zero, which stands for the usual one of
// the connection, and one that is no number is -1, which is refused as out
// of range.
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

// trusted is one CA certificate a server's own is held to, and the last day
// of its validity.
type trusted struct{ Subject, Until string }

// authorities are the CA certificates of a setting as a page names them.
func (h *Handler) authorities(ca string) []trusted {
	_, list, err := certs.Authorities([]byte(ca), h.now())
	if err != nil {
		return nil
	}
	zone := h.settings.Get().Zone()
	var all []trusted
	for _, authority := range list {
		all = append(all, trusted{Subject: certs.Describe(authority, nil).Subject, Until: authority.NotAfter.In(zone).Format(dateLayout)})
	}
	return all
}

// number is a form's field as a number, or -1, which no field here takes.
func number(r *http.Request, name string) int {
	n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(name)))
	if err != nil {
		return -1
	}
	return n
}
