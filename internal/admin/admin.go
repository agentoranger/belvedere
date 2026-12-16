// Package admin serves the staff pages under /admin: the sign-in, the
// Dashboard, the search and the record view, the export, the expected
// guests and one's own account, and for an Administrator every page that
// sets the installation up and keeps it: the table in pages.go lists them.
//
// Every page is a server-rendered form or table that works with JavaScript
// turned off. Every route names the role it needs, and the request log
// names the user on every line, which is the log of staff actions.
package admin

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/backup"
	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// Store is the part of the record the staff routes may use.
type Store interface {
	CreateSession(ctx context.Context, user store.User, now time.Time) (string, error)
	Session(ctx context.Context, id string, now time.Time) (store.User, error)
	Watching(ctx context.Context, id string, now time.Time) (store.User, error)
	DeleteSession(ctx context.Context, id string) error

	User(ctx context.Context, id int64) (store.User, error)
	UserBySubject(ctx context.Context, source, subject string) (store.User, error)
	Users(ctx context.Context) ([]store.User, error)
	CreateLocalUser(ctx context.Context, subject, name, role, password string, now time.Time) (store.User, error)
	SeeSourceUser(ctx context.Context, source, subject string, said store.Listed, now time.Time) (user store.User, joined int64, err error)
	SetUserRole(ctx context.Context, id int64, role string) error
	SetUserDisabled(ctx context.Context, id int64, disabled bool) error
	SetUserPassword(ctx context.Context, id int64, password string, given bool, keepSession string) error
	SetUserTOTP(ctx context.Context, id int64, key []byte, step int64) error
	UseTOTPStep(ctx context.Context, id, step int64) (bool, error)
	SetUserSites(ctx context.Context, id int64, sites []string) error
	SetUserMail(ctx context.Context, id int64, mail string) error
	GivenPasswords(ctx context.Context) (bool, error)
	KnowSourceUsers(ctx context.Context, source string, people map[string]store.Listed, now time.Time) (joined int, err error)
	SetSitePeople(ctx context.Context, site string, people []store.Person) error
	People(ctx context.Context, site string) ([]store.Person, error)

	Visits(ctx context.Context, f store.Filter) ([]store.Visit, error)
	Record(ctx context.Context, id string) (store.Record, error)
	StaffCheckOut(ctx context.Context, id string, by store.User, now time.Time) error

	Expect(ctx context.Context, e store.Expected, now time.Time) (store.Expected, error)
	ExpectedGuests(ctx context.Context, sites []string) ([]store.Expected, error)
	Today(ctx context.Context, site string, since time.Time, day string) (store.Day, error)
	ExpectedGuest(ctx context.Context, id string) (store.Expected, error)
	RemoveExpected(ctx context.Context, id string) error

	CurrentNDA(ctx context.Context) (store.NDA, error)
	CurrentNDAID(ctx context.Context) (int64, error)
	NDAs(ctx context.Context) ([]store.NDA, error)
	PublishNDA(ctx context.Context, body, by string, now time.Time) (store.NDA, error)

	Kiosks(ctx context.Context) ([]store.Kiosk, error)
	CreateKiosk(ctx context.Context, site, label string, now time.Time) (store.Kiosk, string, error)
	RevokeKiosk(ctx context.Context, id int64, now time.Time) error

	Head(ctx context.Context) (store.Head, error)
	Verify(ctx context.Context, recorded *store.Head) (store.Report, error)

	StageRestore(ctx context.Context, upload io.Reader, by string, now time.Time) error
	StageReset(ctx context.Context, by string, now time.Time) error

	Database(ctx context.Context) (store.Facts, error)
	Tuning() (open, next store.Tuning)
	SaveTuning(tuning store.Tuning) error
	Maintain(ctx context.Context, action string) (string, error)
}

// Site is one building, as the settings hold it.
type Site = settings.Site

// Options is what the staff routes are made of.
type Options struct {
	Store Store
	// Sources are the sign-in sources an Administrator sets up.
	Sources *auth.Sources
	// M365 is the one registration with Microsoft 365, which Entra ID is
	// reached through.
	M365 *m365.Service
	// Mail is how this installation's messages leave.
	Mail *email.Service
	// Audit is where this installation's account of itself goes.
	Audit *audit.Service
	// Told wakes whoever tells people: once a guest is entered whose person
	// visited is owed a message, and once how messages leave is saved. None
	// is nothing to wake.
	Told func()
	// Teams reports whether people are told in Teams, and Missed for how
	// many of them Teams refused a notification within the last week. None
	// is no Teams.
	Teams  func() bool
	Missed func(context.Context) int
	// Passwords hashes and checks the local accounts' passwords.
	Passwords auth.Passwords
	// Settings are what an Administrator set on the staff pages: the sites,
	// the organization's name, the public address, the retention period
	// and the look.
	Settings *settings.Live
	// System is what is asked of root's own run: the web server's choices,
	// its certificate and the update schedule.
	System *system.Desk
	// Backup is the backups of the data directory.
	Backup *backup.Service
	// Restart shuts the service down gracefully, for its supervisor to start
	// it again: a staged restore or reset is put in place at startup.
	Restart func()
	// Alerts is the set the banner on every page shows.
	Alerts *web.Alerts
	// Now is the clock.
	Now func() time.Time
	// Version is the build's version, under which the static files are.
	Version string
	// Templates holds the admin_*.html files.
	Templates fs.FS
	// Icon draws an icon of the library into a page.
	Icon func(name string) (template.HTML, error)
}

// Handler holds the staff routes.
type Handler struct {
	store     Store
	backup    *backup.Service
	system    *system.Desk
	restart   func()
	sources   *auth.Sources
	m365      *m365.Service
	mail      *email.Service
	audit     *audit.Service
	told      func()
	teams     func() bool
	missed    func(context.Context) int
	passwords auth.Passwords
	// faulty names the directories the last read failed for, in the words
	// of the alert that says so.
	faulty atomic.Value
	// byName and byAddress count the sign-ins with a password.
	byName, byAddress *web.Limiter
	// byAccount counts how often a signed-in account has its password or a
	// verification code checked again on the Account page.
	byAccount       *web.Limiter
	settings        *settings.Live
	alerts          *web.Alerts
	now             func() time.Time
	version, static string
	// templates are the pages, each parsed together with the layout they
	// share; info is each page's row of the table, and nav the navigation
	// made from it.
	templates map[string]*template.Template
	info      map[string]page
	nav       []navGroup
	pages     web.Pages
}

// New returns the staff routes.
func New(o Options) (*Handler, error) {
	if o.System == nil {
		return nil, errors.New("admin: nothing to ask root's run with")
	}
	if o.Sources == nil {
		return nil, errors.New("admin: no sign-in sources")
	}
	if o.M365 == nil {
		return nil, errors.New("admin: no registration with Microsoft 365")
	}
	if o.Mail == nil {
		return nil, errors.New("admin: no way for a message to leave")
	}
	if o.Audit == nil {
		return nil, errors.New("admin: nowhere for the log to go")
	}
	if o.Told == nil {
		o.Told = func() {}
	}
	if o.Teams == nil {
		o.Teams = func() bool { return false }
	}
	if o.Missed == nil {
		o.Missed = func(context.Context) int { return 0 }
	}
	h := &Handler{
		store:     o.Store,
		backup:    o.Backup,
		system:    o.System,
		restart:   o.Restart,
		sources:   o.Sources,
		m365:      o.M365,
		mail:      o.Mail,
		audit:     o.Audit,
		told:      o.Told,
		teams:     o.Teams,
		missed:    o.Missed,
		passwords: o.Passwords,
		byName:    web.NewLimiter(signInsPerName, signInWindow),
		byAddress: web.NewLimiter(signInsPerAddress, signInWindow),
		byAccount: web.NewLimiter(signInsPerName, signInWindow),
		settings:  o.Settings,
		alerts:    o.Alerts,
		now:       o.Now,
		version:   o.Version,
		static:    "/static/" + o.Version,
		templates: map[string]*template.Template{},
		info:      map[string]page{},
		nav:       navigation(),
	}
	for _, p := range pages {
		parsed, err := template.New("").Funcs(template.FuncMap{"icon": o.Icon, "application": application}).ParseFS(o.Templates, "brand.html", "admin_layout.html", "admin_"+p.name+".html")
		if err != nil {
			return nil, fmt.Errorf("admin templates: %w", err)
		}
		h.templates[p.name], h.info[p.name] = parsed, p
	}
	return h, nil
}

// Who a route answers.
const (
	// anyone: the routes around the sign-in, which need no session.
	anyone = iota
	// self: whoever is signed in, also while a change of password is owed.
	self
	// staff: a Host or an Administrator. A Host is answered for the sites
	// assigned to them, which each such route sees to.
	staff
	// admin: an Administrator alone.
	admin
)

// route is one route and who it answers. open is the handler of a route
// for anyone, run that of every other.
type route struct {
	pattern string
	needs   int
	open    http.HandlerFunc
	run     func(http.ResponseWriter, *http.Request, store.User)
}

// routes lists every staff route. The role test walks this list.
func (h *Handler) routes() []route {
	return []route{
		{pattern: "GET /admin/login", open: h.loginPage},
		{pattern: "POST /admin/login", open: h.signIn},
		{pattern: "GET /admin/login/oidc", open: h.login},
		{pattern: "GET /admin/callback", open: h.callback},
		{pattern: "POST /admin/logout", open: h.logout},

		{pattern: "GET /admin/account", needs: self, run: h.account},
		{pattern: "POST /admin/account", needs: self, run: h.changeAccount},

		{pattern: "GET /admin/{$}", needs: staff, run: h.home},
		{pattern: "POST /admin/setup/dismiss", needs: admin, run: h.dismissSetup},
		{pattern: "GET /admin/visits", needs: staff, run: h.visits},
		{pattern: "GET /admin/visits/{id}", needs: staff, run: h.record},
		{pattern: "POST /admin/visits/{id}/checkout", needs: staff, run: h.checkOut},
		{pattern: "GET /admin/export.csv", needs: staff, run: h.export},
		{pattern: "GET /admin/expected", needs: staff, run: h.expected},
		{pattern: "POST /admin/expected", needs: staff, run: h.expect},
		{pattern: "POST /admin/expected/{id}/remove", needs: staff, run: h.removeExpected},

		{pattern: "GET /admin/nda", needs: admin, run: h.nda},
		{pattern: "POST /admin/nda", needs: admin, run: h.publishNDA},
		{pattern: "POST /admin/nda/heading", needs: admin, run: h.saveHeading},
		{pattern: "GET /admin/kiosks", needs: admin, run: h.kiosks},
		{pattern: "POST /admin/kiosks", needs: admin, run: h.createKiosk},
		{pattern: "POST /admin/kiosks/{id}/revoke", needs: admin, run: h.revokeKiosk},
		{pattern: "GET /admin/verify", needs: admin, run: h.verifyPage},
		{pattern: "POST /admin/verify", needs: admin, run: h.verify},
		{pattern: "GET /admin/backup", needs: admin, run: h.backupPage},
		{pattern: "POST /admin/backup", needs: admin, run: h.saveBackup},
		{pattern: "POST /admin/backup/run", needs: admin, run: h.runBackup},
		{pattern: "GET /admin/backup/download", needs: admin, run: h.downloadBackup},
		{pattern: "POST " + RestorePath, needs: admin, run: h.restore},
		{pattern: "POST /admin/backup/reset", needs: admin, run: h.reset},
		{pattern: "GET /admin/users", needs: admin, run: h.users},
		{pattern: "POST /admin/users", needs: admin, run: h.changeUsers},
		{pattern: "POST /admin/users/{id}", needs: admin, run: h.changeUser},
		{pattern: "GET /admin/sources", needs: admin, run: h.sourcesPage},
		{pattern: "POST /admin/sources", needs: admin, run: h.saveSources},
		{pattern: "GET /admin/m365", needs: admin, run: h.registrationPage},
		{pattern: "POST /admin/m365", needs: admin, run: h.saveRegistration},
		{pattern: "POST /admin/m365/check", needs: admin, run: h.checkRegistration},
		{pattern: "POST /admin/m365/certificate", needs: admin, run: h.makeProof},
		{pattern: "POST /admin/m365/certificate/remove", needs: admin, run: h.dropProof},
		{pattern: "GET /admin/m365/certificate.cer", needs: admin, run: h.downloadProof},
		{pattern: "GET /admin/m365/teams.zip", needs: admin, run: h.downloadTeamsApp},
		{pattern: "GET /admin/notifications", needs: admin, run: h.notificationsPage},
		{pattern: "POST /admin/notifications", needs: admin, run: h.saveNotifications},
		{pattern: "POST /admin/notifications/test", needs: admin, run: h.testNotifications},
		{pattern: "POST /admin/notifications/teams", needs: admin, run: h.testTeams},
		{pattern: "GET /admin/auditing", needs: admin, run: h.auditingPage},
		{pattern: "POST /admin/auditing", needs: admin, run: h.saveAuditing},
		{pattern: "POST /admin/auditing/list", needs: admin, run: h.findList},
		{pattern: "GET /admin/sites", needs: admin, run: h.sitesPage},
		{pattern: "POST /admin/sites", needs: admin, run: h.saveSite},
		{pattern: "POST /admin/sites/{code}/remove", needs: admin, run: h.removeSite},
		{pattern: "GET /admin/settings", needs: admin, run: h.settingsPage},
		{pattern: "POST /admin/settings", needs: admin, run: h.saveSettings},
		{pattern: "GET /admin/appearance", needs: admin, run: h.appearancePage},
		{pattern: "POST /admin/appearance", needs: admin, run: h.saveAppearance},
		{pattern: "POST /admin/appearance/welcome", needs: admin, run: h.saveWelcome},
		{pattern: "POST " + BackgroundPath, needs: admin, run: h.saveBackground},
		{pattern: "POST " + MediaPath, needs: admin, run: h.uploadMedia},
		{pattern: "POST /admin/appearance/media/remove", needs: admin, run: h.removeMedia},
		{pattern: "GET /admin/web", needs: admin, run: h.webPage},
		{pattern: "POST /admin/web", needs: admin, run: h.saveWeb},
		{pattern: "GET " + CertificatePath, needs: admin, run: h.certificatePage},
		{pattern: "POST " + CertificatePath, needs: admin, run: h.uploadCertificate},
		{pattern: "POST /admin/certificate/self", needs: admin, run: h.selfSign},
		{pattern: "POST /admin/certificate/request", needs: admin, run: h.requestCertificate},
		{pattern: "GET /admin/certificate/request.csr", needs: admin, run: h.downloadRequest},
		{pattern: "POST /admin/certificate/request/remove", needs: admin, run: h.dropRequest},
		{pattern: "GET /admin/updates", needs: admin, run: h.updatesPage},
		{pattern: "POST /admin/updates", needs: admin, run: h.saveUpdates},
		{pattern: "POST /admin/updates/run", needs: admin, run: h.updateNow},
		{pattern: "POST /admin/updates/check", needs: admin, run: h.checkForUpdates},
		{pattern: "GET /admin/database", needs: admin, run: h.databasePage},
		{pattern: "POST /admin/database", needs: admin, run: h.saveDatabase},
		{pattern: "POST /admin/database/run", needs: admin, run: h.maintainDatabase},
		{pattern: "POST /admin/database/restart", needs: admin, run: h.restartService},
	}
}

// Register adds the staff routes to the mux.
func (h *Handler) Register(mux *http.ServeMux) {
	for _, route := range h.routes() {
		if route.needs == anyone {
			mux.HandleFunc(route.pattern, route.open)
		} else {
			mux.HandleFunc(route.pattern, h.signedIn(route.needs, route.run))
		}
	}
}

// signedIn wraps a route that needs a session. Without one the browser is
// sent to sign in, whatever it asked for: no staff route answers a
// stranger. The user is read anew for every request, so what an
// Administrator changed about them holds from the next one on. A request
// the page's script makes by itself, to renew what the page shows, is
// answered and is no use of the session, so that a page left open signs
// out as any idle one does. The browser says which request is which, in a
// header no script can set.
func (h *Handler) signedIn(needs int, run func(http.ResponseWriter, *http.Request, store.User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := h.store.Session
		if r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Dest") == "empty" {
			session = h.store.Watching
		}
		user, err := session(r.Context(), web.Cookie(r, sessionCookie), h.now())
		if err == nil {
			// This is what makes the request log the log of staff actions.
			web.Note(r.Context(), slog.String("admin", user.Name), slog.Int64("user", user.ID))
		}
		switch {
		case errors.Is(err, store.ErrNotFound):
			http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
		case err != nil:
			h.fail(w, r, err)
		case needs != self && h.owes(user):
			// A password the account was given, or a second factor that is
			// required and not set up, opens one page: the account's own.
			http.Redirect(w, r, "/admin/account", http.StatusSeeOther)
		case needs == admin && !user.Administrator():
			web.Note(r.Context(), slog.String("refused", "not an Administrator"))
			h.say(w, r, http.StatusForbidden, user, "Access Denied", message{Text: "This page requires the Administrator role.", Link: "/admin/visits", LinkText: "Back to Visits"})
		case r.Method == http.MethodPost && !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") && r.ParseForm() != nil:
			// A form that is cut short or larger than a form gets would read as
			// one with every box empty and every switch off, and be saved as that.
			web.Note(r.Context(), slog.String("refused", "the form did not arrive whole"))
			h.say(w, r, http.StatusRequestEntityTooLarge, user, "No Changes Saved", message{Text: "The form submission was incomplete or exceeded the maximum size. Go back and try again.", Link: "/admin/", LinkText: "Back to Dashboard"})
		default:
			run(w, r, user)
		}
	}
}

// owes reports whether something keeps an account on its own page: a
// password it was given and has yet to change, or a second factor that an
// Administrator requires and the account has yet to set up.
func (h *Handler) owes(user store.User) bool {
	return user.MustChange || h.factorOwed(user)
}

func (h *Handler) factorOwed(user store.User) bool {
	return h.sources.Settings().RequireFactor && user.SignsInWithAPassword() && len(user.TOTPKey) == 0
}

// application is the application's name, for a template to write.
func application() string { return brand.Name }

// view is what every page is rendered with: what the layout shows, and the
// page's own data.
type view struct {
	Title  string
	Static string
	// Styles is where the stylesheet is, under the name of the look.
	Styles string
	// Organization is whose installation this is, or what stands in for it.
	// Place is the name alone, empty where none is set: it stands under the
	// application's logo, whose variant Mode chooses.
	Organization string
	Place        string
	Mode         string
	// Nav is the navigation, and Section the entry that is marked: the
	// page's own, or the one it stands under.
	Nav     []navGroup
	Section string
	// User is the name of whoever is signed in; empty on the pages around
	// the sign-in.
	User string
	// Administrator shows the pages a Host does not reach, and the alerts.
	Administrator bool
	// Account shows the link to the account page, which an account that
	// signs in with a password has.
	Account bool
	// Held is an account that owes a change of its password or a second
	// factor: it gets no navigation, since every other page would send it
	// back.
	Held bool
	// Alerts are the raised alerts, in an Administrator's words.
	Alerts []string
	// Notice is the plain statement that no backup leaves the container,
	// while that is so.
	Notice string
	// Undecided is what an Administrator has yet to set, each with the
	// page it is set on.
	Undecided []todo
	// Reload is after how many seconds the page loads itself anew where no
	// script renews it: zero for a page that stays as it is. Path is where
	// it does, since an action's answer stands at the action's address.
	Reload int
	Path   string
	// The notice is what the action this page answers came to.
	notice
	Page any
}

// The banner's words for each alert code but the directories', which names
// the directory.
var alertWords = map[string]string{
	web.ChainBroken:             "The visit log failed verification. See the Visit Log Integrity page.",
	web.UpdateFailed:            "The last update failed. See the Updates page.",
	web.CertificateExpiring:     "The TLS certificate expires within 30 days. Replace it on the TLS Certificate page.",
	web.BackupFailed:            "The last backup failed. See the Backups page.",
	web.DefaultPassword:         "An Administrator account still has its initial password. It must be changed at the next sign-in.",
	web.M365CertificateExpiring: "The Microsoft 365 certificate expires within 30 days. Generate a new certificate on the Microsoft 365 page.",
	web.MailFailed:              "Email delivery failed. No email is sent until delivery succeeds. Send a test email on the Notifications page for details.",
	web.TeamsFailed:             "Teams notification delivery failed. No Teams notifications are sent until delivery succeeds. Send a test notification on the Notifications page for details.",
	web.SyslogFailed:            "The syslog server has not accepted messages for five minutes. See the Auditing page.",
	web.SharePointFailed:        "A visit could not be written to the SharePoint list. No visits are written to the list until the error is resolved. See the Auditing page.",
}

// AlertSays returns the banner's words for an alert, which are also the
// words a message of the alerts has for it.
func (h *Handler) AlertSays(code string) string {
	if code != web.DirectoryFailed {
		return alertWords[code]
	}
	which, _ := h.faulty.Load().(string)
	if which == "" {
		which = "a directory"
	}
	return "The last synchronization of " + which + " failed, or a server did not respond. Select Sync directories on the Authentication page to retry."
}

// render writes a page that was asked for, under the title the table of
// pages gives it.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, name string, user store.User, page any) {
	h.reply(w, r, http.StatusOK, name, user, page, "")
}

// reply writes a page as the answer to an action, with what the action came
// to: what is wrong with it where the code is a refusal's, else what was
// done. Every action that has a page is answered here, and the layout says
// it, so no page has a way of its own.
func (h *Handler) reply(w http.ResponseWriter, r *http.Request, code int, name string, user store.User, page any, said string) {
	h.show(w, r, code, name, h.info[name].title, user, page, said)
}

// show writes a whole page or, when the template fails, none of it.
func (h *Handler) show(w http.ResponseWriter, r *http.Request, code int, name, title string, user store.User, page any, said string) {
	now := h.settings.Get()
	section := h.info[name].under
	if section == "" {
		section = name
	}
	held := h.owes(user)
	v := view{
		Title: title, Static: h.static, Styles: "/look/" + now.Look, Organization: now.Headline(), Place: now.Organization, Mode: now.Mode, Nav: h.nav, Section: section, Page: page,
		User: user.Name, Administrator: user.Administrator(), Account: user.SignsInWithAPassword(), Held: held, Path: h.info[name].path,
	}
	if code >= http.StatusBadRequest {
		v.Problem = said
	} else {
		v.Done = said
	}
	if p, ok := page.(interface{ reload() int }); ok {
		v.Reload = p.reload()
	}
	// The backups and the alerts are an Administrator's to act on.
	if user.Administrator() && !held {
		v.Notice = h.unkept()
		v.Undecided = undecided(now)
		for _, alert := range h.alerts.List() {
			v.Alerts = append(v.Alerts, h.AlertSays(alert))
		}
	}
	err := h.pages.Write(w, code, func(out io.Writer) error {
		return h.templates[name].ExecuteTemplate(out, "layout", v)
	})
	if err != nil {
		web.Note(r.Context(), slog.String("error", err.Error()))
		http.Error(w, "The page could not be displayed.", http.StatusInternalServerError)
	}
}

// message is the page for everything that is one statement: not allowed, not
// found, something failed.
type message struct {
	Text string
	// Link and LinkText offer the one thing to do next, when there is one.
	Link     string
	LinkText string
}

func (h *Handler) say(w http.ResponseWriter, r *http.Request, code int, user store.User, title string, m message) {
	h.show(w, r, code, "message", title, user, m, "")
}

// elsewhere refuses a download that another site sent the browser for. The
// session's cookie comes with a link from anywhere, so that a link to a
// page works, and a snapshot of the database is not to land in a folder
// because a page somewhere said so. A browser that does not say where a
// request comes from is not refused.
func (h *Handler) elsewhere(w http.ResponseWriter, r *http.Request, user store.User) bool {
	if r.Header.Get("Sec-Fetch-Site") != "cross-site" {
		return false
	}
	web.Note(r.Context(), slog.String("refused", "a download asked for by another site"))
	h.say(w, r, http.StatusForbidden, user, "Access Denied",
		message{Text: "Downloads must be started from the staff pages. Links from other sites are not accepted.", Link: "/admin/", LinkText: "Back to Dashboard"})
	return true
}

// fail answers 500 and puts the error on the request's log line. The errors
// that reach it are the service's own, the database's first of all.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	web.Note(r.Context(), slog.String("error", err.Error()))
	h.say(w, r, http.StatusInternalServerError, store.User{}, "Error",
		message{Text: "The request could not be completed. See the service log for details.", Link: "/admin/", LinkText: "Back to Dashboard"})
}

// site returns the site with the given code.
func (h *Handler) site(code string) (Site, bool) {
	return h.settings.Get().Site(code)
}

// zone returns the time zone a site's times are shown in. A site that is no
// longer configured still has records; they are shown in the first site's.
func (h *Handler) zone(code string) *time.Location {
	if s, ok := h.site(code); ok {
		return s.Zone
	}
	return h.settings.Get().Zone()
}

// The staff pages write a day one way and a moment one way, the moment
// with its zone, since the sites need not share one.
const (
	dateLayout = "Jan 2, 2006"
	timeLayout = dateLayout + ", 3:04:05 PM MST"
)

// date writes a stored day, which is YYYY-MM-DD, as the pages write a day.
func date(day string) string {
	if at, err := time.Parse(time.DateOnly, day); err == nil {
		return at.Format(dateLayout)
	}
	return day
}

func (h *Handler) when(site string, t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.In(h.zone(site)).Format(timeLayout)
}

// day is the day of a moment on the installation's clock, for a list that
// has no room for the moment.
func (h *Handler) day(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.In(h.zone("")).Format(dateLayout)
}

// sitesOf returns the sites a user reaches, in their configured order.
func (h *Handler) sitesOf(user store.User) []Site {
	var list []Site
	for _, s := range h.settings.Get().Sites {
		if user.Allows(s.Code) {
			list = append(list, s)
		}
	}
	return list
}
