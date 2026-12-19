// Package admin serves the staff pages under /admin: sign-in, the
// Dashboard, visit search and the record view, the export, expected guests
// and the user's own account. For an Administrator it also serves every
// configuration and maintenance page. The table in pages.go lists them.
//
// Every page is a server-rendered form or table that works with JavaScript
// turned off. Every route declares the role it requires. Every line of the
// request log names the user, so the request log is the log of staff
// actions.
package admin

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"mime"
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

// Store is the subset of the store that the staff routes use.
type Store interface {
	CreateSession(ctx context.Context, user store.User, now time.Time) (string, error)
	Session(ctx context.Context, id string, now time.Time) (store.User, error)
	Watching(ctx context.Context, id string, now time.Time) (store.User, error)
	DeleteSession(ctx context.Context, id string) error

	User(ctx context.Context, id int64) (store.User, error)
	UserBySubject(ctx context.Context, source, subject string) (store.User, error)
	Users(ctx context.Context, find string, most int) ([]store.User, error)
	CreateLocalUser(ctx context.Context, subject, name, role, mail, password string, now time.Time) (int64, error)
	SeeSourceUser(ctx context.Context, source, subject string, said store.Listed, now time.Time) (user store.User, moved store.Moved, err error)
	SetUserRole(ctx context.Context, id int64, role string) error
	SetUserDisabled(ctx context.Context, id int64, disabled bool) error
	SetUserPassword(ctx context.Context, id int64, password string, given bool, keepSession string) error
	SetUserTOTP(ctx context.Context, id int64, key []byte, step int64) error
	UseTOTPStep(ctx context.Context, id, step int64) (bool, error)
	SetUserSites(ctx context.Context, id int64, sites []string) error
	SetUserMail(ctx context.Context, id int64, mail string) error
	GivenPasswords(ctx context.Context) (bool, error)
	KnowSourceUsers(ctx context.Context, source string, people map[string]store.Listed, now time.Time) (joined, unlinked int, err error)
	SetSitePeople(ctx context.Context, site string, people []store.Person) error
	FindPeople(ctx context.Context, site, find string, most int) ([]store.Person, error)

	Visits(ctx context.Context, f store.Filter) ([]store.Visit, error)
	EachVisit(ctx context.Context, f store.Filter, fn func(store.Visit) error) error
	Record(ctx context.Context, id string) (store.Record, error)
	StaffCheckOut(ctx context.Context, id string, by store.User, now time.Time) error

	Expect(ctx context.Context, e store.Expected, now time.Time) (store.Expected, error)
	ExpectedGuests(ctx context.Context, sites []string) ([]store.Expected, error)
	Today(ctx context.Context, sites []store.SiteDay) ([]store.Day, error)
	RemoveExpected(ctx context.Context, id string, by store.User) error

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
	Maintain(ctx context.Context, action string) (store.Maintained, error)
}

// Site is one building, as stored in the settings.
type Site = settings.Site

// Options holds the dependencies of the staff routes.
type Options struct {
	Store Store
	// Sources are the sign-in sources that an Administrator configures.
	Sources *auth.Sources
	// M365 is the single Microsoft 365 app registration, used to reach
	// Entra ID.
	M365 *m365.Service
	// Mail sends this installation's email.
	Mail *email.Service
	// Audit receives this installation's audit log.
	Audit *audit.Service
	// Told wakes the notifier.
	Told func()
	// Teams reports whether notifications are sent in Teams. Missed returns
	// the number of people for whom Teams rejected a notification in the
	// last week.
	Teams  func() bool
	Missed func(context.Context) int
	// Passwords hashes and checks the passwords of local accounts.
	Passwords auth.Passwords
	// Settings are the values an Administrator saves on the staff pages:
	// the sites, the organization's name, the public address, the
	// retention period and the look.
	Settings *settings.Live
	// System passes requests to the job that runs as root: the web server
	// settings, its certificate and the update schedule.
	System *system.Desk
	// Backup manages the backups of the data directory.
	Backup *backup.Service
	// Restart shuts the service down gracefully so that its supervisor
	// starts it again. A staged restore or reset is applied at startup.
	Restart func()
	// Alerts is the set of alerts that the banner on every page shows.
	Alerts *web.Alerts
	// Now is the clock.
	Now func() time.Time
	// Version is the build's version. The static files are served under
	// it.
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
	// faulty names the directories whose last sync failed, as the alert
	// text names them.
	faulty atomic.Value
	// syncing is true while a directory sync runs (ReadDirectory).
	syncing atomic.Bool
	// container is the container's time zone as last loaded (containerZone).
	container atomic.Pointer[namedZone]
	// byName and byAddress rate-limit password sign-ins. byAddress also
	// counts the Entra ID sign-ins whose code is redeemed.
	byName, byAddress *web.Limiter
	// byAccount rate-limits how often a signed-in account has its password
	// or a verification code checked again on the Account page.
	byAccount       *web.Limiter
	settings        *settings.Live
	alerts          *web.Alerts
	now             func() time.Time
	version, static string
	// templates are the pages, each parsed together with the shared
	// layout. info is each page's row of the pages table, and nav is the
	// navigation built from that table.
	templates map[string]*template.Template
	info      map[string]page
	nav       []navGroup
	pages     web.Pages
}

// New returns the staff routes.
func New(o Options) (*Handler, error) {
	if o.System == nil {
		return nil, errors.New("admin: the system client is missing")
	}
	if o.Sources == nil {
		return nil, errors.New("admin: the sign-in sources are missing")
	}
	if o.M365 == nil {
		return nil, errors.New("admin: the Microsoft 365 registration is missing")
	}
	if o.Mail == nil {
		return nil, errors.New("admin: the email service is missing")
	}
	if o.Audit == nil {
		return nil, errors.New("admin: the auditing service is missing")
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
		// A sign-in counts under a name only after its address was allowed,
		// and under at most two names: the one typed and, for a directory
		// account, the person found. The name limiter has room for all the
		// names the addresses can bring in one window, so a flood of names
		// never fills it.
		byName:    web.NewLimiter(signInsPerName, signInWindow).Holding(2 * signInsPerAddress * web.LimiterKeys),
		byAddress: web.NewLimiter(signInsPerAddress, signInWindow),
		byAccount: web.NewLimiter(signInsPerName, signInWindow),
		settings:  o.Settings,
		alerts:    o.Alerts,
		now:       o.Now,
		version:   o.Version,
		static:    web.StaticPath(o.Version),
		templates: map[string]*template.Template{},
		info:      map[string]page{},
		nav:       navigation(),
	}
	for _, p := range pages {
		parsed, err := template.New("").Funcs(template.FuncMap{"icon": o.Icon, "application": application, "count": count, "size": size}).ParseFS(o.Templates, "brand.html", "admin_layout.html", "admin_"+p.name+".html")
		if err != nil {
			return nil, fmt.Errorf("admin templates: %w", err)
		}
		h.templates[p.name], h.info[p.name] = parsed, p
	}
	return h, nil
}

// The access levels a route can require.
const (
	// anyone: the sign-in routes, which need no session.
	anyone = iota
	// self: any signed-in user, including one who must still change their
	// password.
	self
	// staff: a Host or an Administrator. A Host gets data only for the
	// sites assigned to them; each such route enforces that itself.
	staff
	// admin: an Administrator only.
	admin
)

// route is one route and the access level it requires. open is the handler
// of a route for anyone; run is the handler of every other route. body is
// the body limit of a route whose form carries a file: its handler reads
// the multipart body itself, part by part. Every other POST is a plain
// form and has no limit of its own.
type route struct {
	pattern string
	needs   int
	body    int64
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
		{pattern: "POST " + restorePath, needs: admin, body: maxUpload, run: h.restore},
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
		{pattern: "POST " + backgroundPath, needs: admin, body: maxMedia, run: h.saveBackground},
		{pattern: "POST " + mediaPath, needs: admin, body: maxMedia, run: h.uploadMedia},
		{pattern: "POST /admin/appearance/media/remove", needs: admin, run: h.removeMedia},
		{pattern: "GET /admin/web", needs: admin, run: h.webPage},
		{pattern: "POST /admin/web", needs: admin, run: h.saveWeb},
		{pattern: "POST /admin/web/confirm", needs: admin, run: h.confirmWeb},
		{pattern: "GET " + certificatePath, needs: admin, run: h.certificatePage},
		{pattern: "POST " + certificatePath, needs: admin, body: maxCertificate, run: h.uploadCertificate},
		{pattern: "POST /admin/certificate/self", needs: admin, run: h.selfSign},
		{pattern: "POST /admin/certificate/request", needs: admin, run: h.requestCertificate},
		{pattern: "GET /admin/certificate/request.csr", needs: admin, run: h.downloadRequest},
		{pattern: "POST /admin/certificate/request/remove", needs: admin, run: h.dropRequest},
		{pattern: "POST /admin/certificate/acme", needs: admin, run: h.saveACME},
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

// Bodies returns the body limit of every route whose form carries a file,
// by path, for the server to enforce. The route table is their one home.
func Bodies() map[string]int64 {
	limits := map[string]int64{}
	// Only the patterns and the limits are read, so no handler is set up.
	for _, route := range new(Handler).routes() {
		if _, path, _ := strings.Cut(route.pattern, " "); route.body != 0 {
			limits[path] = route.body
		}
	}
	return limits
}

// Register adds the staff routes to the mux.
func (h *Handler) Register(mux *http.ServeMux) {
	for _, route := range h.routes() {
		if route.needs == anyone {
			mux.HandleFunc(route.pattern, route.open)
		} else {
			mux.HandleFunc(route.pattern, h.signedIn(route))
		}
	}
}

// signedIn wraps a route that needs a session. Without one, the browser is
// redirected to the sign-in page: no staff route serves an anonymous user.
// The user is loaded on every request, so an Administrator's change to an
// account applies from its next request.
//
// A background request by which a page's script refreshes its content does
// not count as session activity, so a page left open times out like any
// idle session. The browser marks such a request in a header that no script
// can set.
func (h *Handler) signedIn(route route) http.HandlerFunc {
	needs, run := route.needs, route.run
	return func(w http.ResponseWriter, r *http.Request) {
		// A plain form is checked here, before its handler runs. An upload
		// route's handler checks its own body.
		form := r.Method == http.MethodPost && route.body == 0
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
			h.fail(w, r, store.User{}, err)
		case needs != self && h.owes(user):
			http.Redirect(w, r, "/admin/account", http.StatusSeeOther)
		case needs == admin && !user.Administrator():
			web.Note(r.Context(), slog.String("refused", "not an Administrator"))
			h.say(w, r, user, http.StatusForbidden, "Access Denied", message{Text: "This page requires the Administrator role.", Link: "/admin/visits", LinkText: "Back to Visits"})
		case form && multipartForm(r):
			// ParseForm does not read a multipart body. The handler's first
			// read of a field would read it and drop the error, so a body
			// that is truncated or too large would be saved as a form with
			// every field empty. No page sends a multipart form to a route
			// that takes no file.
			web.Note(r.Context(), slog.String("refused", "a multipart form on a route that takes no file"))
			h.say(w, r, user, http.StatusUnsupportedMediaType, "No Changes Saved", message{Text: "The form was submitted in a format that this page does not accept. Go back and try again.", Link: "/admin/", LinkText: "Back to Dashboard"})
		case form && r.ParseForm() != nil:
			// Without this check, a form that is truncated or over the size
			// limit would be saved with every field empty and every switch
			// off.
			web.Note(r.Context(), slog.String("refused", "the form was incomplete or too large"))
			h.say(w, r, user, http.StatusRequestEntityTooLarge, "No Changes Saved", message{Text: "The form submission was incomplete or exceeded the maximum size. Go back and try again.", Link: "/admin/", LinkText: "Back to Dashboard"})
		default:
			run(w, r, user)
		}
	}
}

// multipartForm reports whether a request's body is a multipart form. The
// media type is parsed as the standard library parses it, so its case does
// not matter.
func multipartForm(r *http.Request) bool {
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return strings.HasPrefix(kind, "multipart/")
}

// owes reports whether an account is restricted to its own Account page:
// it has an assigned password that it has not changed yet, or an
// Administrator requires a second factor that it has not set up yet.
func (h *Handler) owes(user store.User) bool {
	return user.MustChange || h.factorOwed(user)
}

func (h *Handler) factorOwed(user store.User) bool {
	return h.sources.Settings().RequireFactor && user.SignsInWithAPassword() && len(user.TOTPKey) == 0
}

// application returns the application's name for the templates.
func application() string { return brand.Name }

// view is the data every page is rendered with: the values the layout
// shows, and the page's own data.
type view struct {
	Title  string
	Static string
	// Styles is the stylesheet's path, named after the look.
	Styles string
	// Organization is the installation's owner, or a placeholder for it.
	// Place is the organization's name only, empty when none is set. It is
	// shown under the application's logo, and Mode selects the logo's
	// variant.
	Organization string
	Place        string
	Mode         string
	// Nav is the navigation. Section is the highlighted entry: the page's
	// own, or the entry it belongs to.
	Nav     []navGroup
	Section string
	// User is the name of the signed-in user. It is empty on the sign-in
	// pages.
	User string
	// Administrator shows the pages that a Host cannot open, and the
	// alerts.
	Administrator bool
	// Account shows the link to the Account page. Only an account that
	// signs in with a password has one.
	Account bool
	// Held marks an account that must change its password or set up a
	// second factor. It gets no navigation, because every other page would
	// redirect it back.
	Held bool
	// Alerts are the raised alerts, in the text shown to an Administrator.
	Alerts []string
	// Notice says that no visit data leaves this server, while neither an
	// external backup nor auditing is configured.
	Notice string
	// Undecided lists the settings an Administrator has not set yet, each
	// with the page where it is set.
	Undecided []todo
	// Reload is the number of seconds after which the page reloads itself
	// when no script refreshes it, or zero for a static page. Path is the
	// URL to reload, because the response to an action is served at the
	// action's URL.
	Reload int
	Path   string
	// notice is the result of the action this page responds to.
	notice
	Page any
}

// alertWords holds the banner text for each alert code except the directory
// sync alert, whose text names the directory.
var alertWords = map[string]string{
	web.ChainBroken:             "The visit log failed verification. See the Visit Log Integrity page.",
	web.UpdateFailed:            "The last update failed. See the Updates page.",
	web.CertificateExpiring:     "The TLS certificate expires soon. Replace it on the TLS Certificate page.",
	web.BackupFailed:            "The last backup failed. See the Backups page.",
	web.DefaultPassword:         "An Administrator account still has its initial password. It must be changed at the next sign-in.",
	web.M365CertificateExpiring: "The Microsoft 365 certificate expires within 30 days. Generate a new certificate on the Microsoft 365 page.",
	web.MailFailed:              "Email delivery failed. No email is sent until delivery succeeds. Send a test email on the Notifications page for details.",
	web.TeamsFailed:             "Teams notification delivery failed. No Teams notifications are sent until delivery succeeds. Send a test notification on the Notifications page for details.",
	web.SyslogFailed:            "The syslog server has not accepted messages for five minutes. See the Auditing page.",
	web.SharePointFailed:        "A visit could not be written to the SharePoint list. No visits are written to the list until the error is resolved. See the Auditing page.",
	web.TLSFailed:               "The web server does not serve its certificate and settings as configured. See the Web Server page.",
	web.ACMEFailed:              "The certificate from Let's Encrypt could not be renewed or installed. See the TLS Certificate page.",
}

// AlertSays returns the banner text for an alert. The alert email uses the
// same text.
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

// The functions that answer with a page take their arguments in one order:
// the user, the status code, the page, and what the layout says about the
// action. Each leaves out what it sets itself.

// render writes a requested page, with the title from the pages table.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, user store.User, page content) {
	h.reply(w, r, user, http.StatusOK, page, "")
}

// reply writes a page as the response to an action, with the action's
// result: the problem when the status code is an error, otherwise what was
// done. Every action that has a page responds through reply, and the
// layout shows the result, so no page reports results in its own way.
func (h *Handler) reply(w http.ResponseWriter, r *http.Request, user store.User, code int, page content, said string) {
	h.show(w, r, user, code, h.info[page.template()].title, page, said)
}

// declined adds the reason why a form was rejected to the request's log
// line, as its "refused" field. The reason is a message of the service's
// own validation. A notice that quotes another system, such as a mail
// server's response or a text from Microsoft, is never passed here: such a
// text can name a person.
func declined(r *http.Request, problem string) {
	web.Note(r.Context(), slog.String("refused", problem))
}

// respond writes a page as the response to an action whose result is the
// service's own statement: what was done, or why the service refused. A
// refusal is a status code from 400 to 499, and respond logs its reason, so
// every page's refusals are logged in this one place. A notice that quotes
// another system goes through reply and stays out of the log.
func (h *Handler) respond(w http.ResponseWriter, r *http.Request, user store.User, code int, page content, said string) {
	if code >= http.StatusBadRequest && code < http.StatusInternalServerError {
		declined(r, said)
	}
	h.reply(w, r, user, code, page, said)
}

// reject answers a form that the service's own validation rejected: it
// logs the reason and shows the page again with the reason as its notice.
func (h *Handler) reject(w http.ResponseWriter, r *http.Request, user store.User, page content, problem string) {
	h.respond(w, r, user, http.StatusBadRequest, page, problem)
}

// reloaded responds to an action with its page as loaded after the action,
// and the action's result. err is the error of loading the page, and fill
// returns to the page what a rejected form submitted.
func reloaded[P content](h *Handler, w http.ResponseWriter, r *http.Request, user store.User, code int, page P, err error, said string, fill func(*P)) {
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	if fill != nil {
		fill(&page)
	}
	h.respond(w, r, user, code, page, said)
}

// show writes a whole page or, when the template fails, none of it.
func (h *Handler) show(w http.ResponseWriter, r *http.Request, user store.User, code int, title string, page content, said string) {
	now, name := h.settings.Get(), page.template()
	section := h.info[name].under
	if section == "" {
		section = name
	}
	held := h.owes(user)
	v := view{
		Title: title, Static: h.static, Styles: web.LookPath(now.Look), Organization: now.Headline(), Place: now.Organization, Mode: now.Mode, Nav: h.nav, Section: section, Page: page,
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
	// Only an Administrator can act on the backups and the alerts.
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

// message is the page for any single statement: access denied, not found,
// something failed.
type message struct {
	Text string
	// Link and LinkText offer the next step, when there is one.
	Link     string
	LinkText string
}

func (h *Handler) say(w http.ResponseWriter, r *http.Request, user store.User, code int, title string, m message) {
	h.show(w, r, user, code, title, m, "")
}

// elsewhere refuses a download that another site initiated. The session
// cookie is sent with a link from any site, so that links to staff pages
// work, but a snapshot of the database must not be saved to disk because
// some other page requested it. A request from a browser that does not
// send its origin is allowed.
func (h *Handler) elsewhere(w http.ResponseWriter, r *http.Request, user store.User) bool {
	if r.Header.Get("Sec-Fetch-Site") != "cross-site" {
		return false
	}
	web.Note(r.Context(), slog.String("refused", "a download requested by another site"))
	h.say(w, r, user, http.StatusForbidden, "Access Denied",
		message{Text: "Downloads must be started from the staff pages. Links from other sites are not accepted.", Link: "/admin/", LinkText: "Back to Dashboard"})
	return true
}

// fail returns status 500 and adds the error to the request's log line.
// The errors that reach it are internal ones, mostly from the database, so
// the page asks the database for nothing: with the user that the request
// already holds it keeps the staff layout. A page without a user has the
// sign-in page's layout, which would look like a sign-out while the session
// is intact, so only a route on which nobody is signed in passes none.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, user store.User, err error) {
	web.Note(r.Context(), slog.String("error", err.Error()))
	h.say(w, r, user, http.StatusInternalServerError, "Error",
		message{Text: "The request could not be completed. See the service log for details.", Link: "/admin/", LinkText: "Back to Dashboard"})
}

func (h *Handler) site(code string) (Site, bool) {
	return h.settings.Get().Site(code)
}

// zone returns the time zone in which a site's times are shown. A site that
// is no longer configured can still have records; they are shown in the
// first site's time zone.
func (h *Handler) zone(code string) *time.Location {
	return siteZone(h.settings.Get(), code)
}

// siteZone is zone with the settings given, for a request that uses one
// copy of them throughout.
func siteZone(now *settings.Current, code string) *time.Location {
	if s, ok := now.Site(code); ok {
		return s.Zone
	}
	return now.Zone()
}

// here returns the current time in the first site's time zone, in which the
// pages show every time that belongs to no site. The certificate package
// writes the dates of its notices in the zone of the time it is given. Given
// this time, a notice names the same day as the page under it.
func (h *Handler) here() time.Time {
	return h.now().In(h.settings.Get().Zone())
}

// The staff pages use one format for dates and one for times. Times include
// the time zone, because sites can be in different time zones.
const (
	dateLayout = "Jan 2, 2006"
	timeLayout = dateLayout + ", 3:04:05 PM MST"
)

// date formats a stored date (YYYY-MM-DD) in the pages' date format.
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

// day returns the date of a time in the installation's time zone, for a
// list that has no room for the full time.
func (h *Handler) day(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.In(h.zone("")).Format(dateLayout)
}

// validity returns the date on which a certificate expires and the number
// of full days left until then, which is negative once it expired a day
// ago or longer.
func (h *Handler) validity(until time.Time) (date string, days int) {
	return h.day(until), int(until.Sub(h.now()) / (24 * time.Hour))
}

// sitesOf returns the sites a user can access, in their configured order.
func (h *Handler) sitesOf(user store.User) []Site {
	var list []Site
	for _, s := range h.settings.Get().Sites {
		if user.Allows(s.Code) {
			list = append(list, s)
		}
	}
	return list
}
