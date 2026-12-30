// Package admin serves the staff pages under /admin, listed in pages.go.
// Every page works with JavaScript turned off, every route declares the role
// it requires, and every request log line names the user, so the request log
// is the log of staff actions.
package admin

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/backup"
	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/logfile"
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
	SetUserPassword(ctx context.Context, id int64, password string, given bool, session string) error
	SetUserTOTP(ctx context.Context, id int64, key []byte, step int64, session string) error
	UseTOTPStep(ctx context.Context, id, step int64) (bool, error)
	SetUserSites(ctx context.Context, id int64, sites []string) error
	SetUserMail(ctx context.Context, id int64, mail string) error
	GivenPasswords(ctx context.Context) (bool, error)
	SetUpFirstUser(ctx context.Context, subject, password, digest string, stands func() bool, now time.Time) error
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
	CurrentNDADigest(ctx context.Context) (string, error)
	NDAs(ctx context.Context) ([]store.NDA, error)
	PublishNDA(ctx context.Context, body, by string, now time.Time) (store.NDA, error)

	Kiosks(ctx context.Context) ([]store.Kiosk, error)
	CreateKiosk(ctx context.Context, site, label string, now time.Time) (store.Kiosk, string, error)
	RevokeKiosk(ctx context.Context, id int64, now time.Time) error

	Head(ctx context.Context) (store.Head, error)
	Verify(ctx context.Context, recorded *store.Head) (store.Report, error)

	StageRestore(ctx context.Context, upload io.Reader, by, session string) error
	StageReset(ctx context.Context, subject, password, by, session string, now time.Time) error

	Database(ctx context.Context) (store.Facts, error)
	Tuning() (open, next store.Tuning)
	SaveTuning(tuning store.Tuning) error
	Maintain(ctx context.Context, action string) (store.Maintained, error)
}

// Site is one building, as stored in the settings.
type Site = settings.Site

// Options holds the dependencies of the staff routes.
type Options struct {
	Store   Store
	Sources *auth.Sources
	M365    *m365.Service
	Mail    *email.Service
	Audit   *audit.Service
	// Log is the service log, which the Service Log page shows.
	Log logfile.Log
	// Told wakes the notifier after a save of the Notifications page, which
	// also ends a channel's wait and clears the list of refused addresses.
	Told func(context.Context)
	// Owed wakes the notifier for an expected guest's message. It must not
	// end a wait: a server that asked to be called later is not called early.
	Owed func()
	// Teams reports whether notifications are sent in Teams. Missed returns
	// the recipients that a channel, store.ByMail or store.ByTeams, rejected in
	// the last week, and Rejected whether a person is one of them. Reached is
	// told for whom a channel accepted a test, by the name it knows them by.
	Teams     func() bool
	Missed    func(ctx context.Context, way string) []string
	Rejected  func(ctx context.Context, way string, person store.Person) bool
	Reached   func(ctx context.Context, way, to string)
	Passwords auth.Passwords
	Settings  *settings.Live
	// System passes requests to the job that runs as root.
	System *system.Desk
	Backup *backup.Service
	// Restart shuts the service down so that its supervisor starts it
	// again; a staged restore or reset is applied at startup.
	Restart func()
	// Alerts is the set of alerts that the banner on every page shows.
	Alerts *web.Alerts
	Now    func() time.Time
	// Version is the build's version; the static files are served under it.
	Version string
	// Templates holds the admin_*.html files.
	Templates fs.FS
	Icon      func(name string) (template.HTML, error)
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
	log       logfile.Log
	told      func(context.Context)
	owed      func()
	teams     func() bool
	missed    func(ctx context.Context, way string) []string
	rejected  func(ctx context.Context, way string, person store.Person) bool
	reached   func(ctx context.Context, way, to string)
	passwords auth.Passwords
	// faulty names the directories whose last sync failed, as the alert
	// text names them.
	faulty atomic.Value
	// syncing is held for the length of a directory sync.
	syncing sync.Mutex
	// byName and byAddress rate-limit password sign-ins; byAddress also
	// counts the Entra ID sign-ins whose code is redeemed. byAccount limits
	// password and code checks on the Account page.
	byName, byAddress *web.Limiter
	byAccount         *web.Limiter
	settings          *settings.Live
	alerts            *web.Alerts
	now               func() time.Time
	// local returns the server's own addresses, for the Web Server page.
	local           func() []netip.Addr
	version, static string
	// templates holds each page parsed with the shared layout; info is its
	// row of the pages table.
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
	if o.Log == "" {
		return nil, errors.New("admin: the service log is missing")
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
		log:       o.Log,
		told:      o.Told,
		owed:      o.Owed,
		teams:     o.Teams,
		missed:    o.Missed,
		rejected:  o.Rejected,
		reached:   o.Reached,
		passwords: o.Passwords,
		// A sign-in counts under a name only after its address was allowed,
		// and under at most two names (the one typed and the directory
		// person found), so this room holds every name the addresses can
		// bring in one window and a flood of names never fills it.
		byName:    web.NewLimiter(signInsPerName, signInWindow).Holding(2 * signInsPerAddress * web.LimiterKeys),
		byAddress: web.NewLimiter(signInsPerAddress, signInWindow),
		byAccount: web.NewLimiter(signInsPerName, signInWindow),
		settings:  o.Settings,
		alerts:    o.Alerts,
		now:       o.Now,
		local:     system.Local,
		version:   o.Version,
		static:    web.StaticPath(o.Version),
		templates: map[string]*template.Template{},
		info:      map[string]page{},
		nav:       navigation(),
	}
	funcs := template.FuncMap{"icon": o.Icon, "application": application, "count": count, "size": size,
		"group": system.GroupName, "hybrid": system.Hybrid, "fips": system.FIPSAllows, "keys": func() []certs.Key { return certs.Keys },
		"clients": clientMode}
	for _, p := range pages {
		parsed, err := template.New("").Funcs(funcs).ParseFS(o.Templates, "brand.html", "admin_layout.html", "admin_"+p.name+".html")
		if err != nil {
			return nil, fmt.Errorf("admin templates: %w", err)
		}
		p.live = strings.Contains(parsed.Lookup("content").Tree.Root.String(), "data-live")
		h.templates[p.name], h.info[p.name] = parsed, p
	}
	return h, nil
}

// The access levels a route can require.
const (
	// anyone needs no session.
	anyone = iota
	// self is any signed-in user, even one who still owes a password change.
	self
	// staff is a Host or an Administrator. A Host gets data only for the
	// sites assigned to them; each such route enforces that itself.
	staff
	admin
)

// route is one route and the access level it requires. open serves a route
// for anyone, run every other. body is the body limit of a route whose form
// carries a file, which its handler reads part by part; a plain form has no
// limit of its own.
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
		{pattern: "GET /admin/setup", open: h.setupPage},
		{pattern: "POST /admin/setup", open: h.setUp},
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
		{pattern: "POST /admin/auditing/test", needs: admin, run: h.testSyslog},
		{pattern: "POST /admin/auditing/certificate", needs: admin, body: maxCertificate, run: h.importClient},
		{pattern: "POST /admin/auditing/certificate/remove", needs: admin, run: h.dropClient},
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
		{pattern: "POST /admin/web/check", needs: admin, run: h.checkWeb},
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
		{pattern: "GET /admin/log", needs: admin, run: h.logPage},
		{pattern: "GET /admin/log/download", needs: admin, run: h.downloadLog},
	}
}

// Bodies returns the body limit of every route whose form carries a file,
// by path, for the server to enforce.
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
		handler := route.open
		if route.needs != anyone {
			handler = h.signedIn(route)
		}
		web.Route(mux, web.Staff, route.pattern, http.HandlerFunc(handler))
	}
}

// signedIn wraps a route that needs a session. Without one it redirects to
// the sign-in page, or answers an action with that page and the reason: a
// redirect would drop it without a word. The user is loaded on every request,
// so an Administrator's change to an account applies from its next request. A
// page's own refresh is not session activity, so a page left open times out.
func (h *Handler) signedIn(route route) http.HandlerFunc {
	needs, run := route.needs, route.run
	return func(w http.ResponseWriter, r *http.Request) {
		// An upload route's handler checks its own body.
		form := r.Method == http.MethodPost && route.body == 0
		session := h.store.Session
		if refreshes(r) {
			session = h.store.Watching
		}
		user, err := session(r.Context(), web.Cookie(r, sessionCookie), h.now())
		if err == nil {
			// This makes the request log the log of staff actions.
			web.Note(r.Context(), slog.String("admin", user.Name), slog.Int64("user", user.ID))
		}
		switch {
		case errors.Is(err, store.ErrNotFound) && r.Method == http.MethodPost:
			h.ended(w, r)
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
			// ParseForm does not read a multipart body, and the handler's
			// first field read would drop its error, saving a truncated body
			// as a form with every field empty.
			web.Note(r.Context(), slog.String("refused", "a multipart form on a route that takes no file"))
			h.say(w, r, user, http.StatusUnsupportedMediaType, "No Changes Saved", message{Text: "The form was submitted in a format that this page does not accept. Go back and try again.", Link: "/admin/", LinkText: "Back to Dashboard"})
		case form && r.ParseForm() != nil:
			// Otherwise a truncated or oversized form would be saved with
			// every field empty and every switch off.
			web.Note(r.Context(), slog.String("refused", "the form was incomplete or too large"))
			h.say(w, r, user, http.StatusRequestEntityTooLarge, "No Changes Saved", message{Text: "The form submission was incomplete or exceeded the maximum size. Go back and try again.", Link: "/admin/", LinkText: "Back to Dashboard"})
		default:
			run(w, r, user)
		}
	}
}

// ended answers an action whose session has ended.
func (h *Handler) ended(w http.ResponseWriter, r *http.Request) {
	h.respond(w, r, store.User{}, http.StatusUnauthorized, loginPage{Microsoft: h.microsoft()},
		"Failed to complete the action: the session has ended. Sign in and try again.")
}

// refreshes reports whether a page's script asks for a page: the same one
// again, or the one that a form's answer leads to, as after a password
// sign-in. The browser marks such a request with Sec-Fetch-Dest: empty, which
// no script can set.
func refreshes(r *http.Request) bool {
	return r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Dest") == "empty"
}

// multipartForm parses the media type as the standard library does, so its
// case does not matter.
func multipartForm(r *http.Request) bool {
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return strings.HasPrefix(kind, "multipart/")
}

// owes reports whether an account is restricted to its own Account page: it
// must change an assigned password or set up a required second factor.
func (h *Handler) owes(user store.User) bool {
	return user.MustChange || h.factorOwed(user)
}

func (h *Handler) factorOwed(user store.User) bool {
	return h.sources.Settings().RequireFactor && user.SignsInWithAPassword() && len(user.TOTPKey) == 0
}

func application() string { return brand.Name }

// view is the data every page is rendered with: the layout's values and the
// page's own data.
type view struct {
	Title  string
	Static string
	Styles string
	// Organization is the owner or a placeholder; Place is the name only,
	// empty when none is set, shown under the logo whose variant Mode picks.
	Organization string
	Place        string
	Mode         string
	// Section is the highlighted entry: the page's own, or its parent's.
	Nav     []navGroup
	Section string
	// User is empty on the sign-in pages.
	User          string
	Administrator bool
	// Account links the Account page, which only a password account has.
	Account bool
	// Held marks an account that owes a password change or a second factor.
	// It gets no navigation, because every other page would redirect it back.
	Held   bool
	Alerts []string
	// Notice says that no visit data leaves this server, while neither an
	// external backup nor auditing is configured.
	Notice string
	// Undecided lists the settings an Administrator has not set yet.
	Undecided []todo
	// Reload is the seconds after which a page reloads itself when no script
	// refreshes it, zero for a static page. Path is the URL to reload,
	// because an action's response is served at the action's URL.
	Reload int
	Path   string
	// notice is the result of the action this page responds to.
	notice
	Page any
}

// alertWords holds the banner text for each alert code except the directory
// sync alert, whose text names the directory. AlertSays has more texts for the
// email and the Teams alert: for messages that are sent and not confirmed, and
// for an alert from before a restart, until a message shows which of the two
// it is.
var alertWords = map[string]string{
	web.ChainBroken:               "The visit log failed verification. Select Verify visit log on the Visit Log Integrity page for details.",
	web.UpdateFailed:              "The last update failed. See the Updates page.",
	web.CertificateExpiring:       "The TLS certificate expires soon. Replace it on the TLS Certificate page.",
	web.BackupFailed:              "The last backup failed. See the Backups page.",
	web.DefaultPassword:           "The password of an Administrator account is temporary or not set. See the Users page.",
	web.M365CertificateExpiring:   "The Microsoft 365 certificate expires within 30 days. Replace it on the Microsoft 365 page.",
	web.MailFailed:                "Email delivery failed. No email is sent until delivery succeeds. Send a test email on the Notifications page for details.",
	web.MailRefused:               "Emails to one or more addresses were refused. See the Notifications page.",
	web.TeamsFailed:               "Teams notification delivery failed. No Teams notifications are sent until delivery succeeds. Send a test notification on the Notifications page for details.",
	web.SyslogFailed:              "The syslog server has not accepted messages for five minutes. See the Auditing page.",
	web.SyslogCertificateExpiring: "The syslog client certificate expires soon. Replace it on the Auditing page.",
	web.SharePointFailed:          "A visit could not be written to the SharePoint list. No visits are written to the list until the error is resolved. See the Auditing page.",
	web.TLSFailed:                 "The web server does not serve its certificate and settings as configured. See the Web Server page.",
	web.ACMEFailed:                "The certificate from Let's Encrypt could not be renewed or installed. See the TLS Certificate page.",
	web.DiskLow:                   "The server has less than " + megabytes(web.LeastSpace) + " of free disk space. When the disk is full, check-ins and sign-ins fail. Enlarge the disk or free space on it.",
}

// AlertSays returns the banner text for an alert, which the alert email
// also uses. An alert of a newer release, stored before a rollback, is named
// by its code.
func (h *Handler) AlertSays(code string) string {
	switch {
	case code == web.MailFailed && h.mail.Row.Unconfirmed() > 0:
		return "The mail server does not confirm emails. They may not arrive. Send a test email on the Notifications page for details."
	case code == web.MailFailed && !h.mail.Row.Tried() && h.mail.Fault() == nil:
		// Raised without an email since the start, and not for settings that
		// did not load.
		return "Email delivery failed or was not confirmed before the service restarted. Emails may not arrive. Send a test email on the Notifications page for details."
	case code == web.TeamsFailed && !h.alerts.Raised(code):
		// The email that the alert was cleared. Which of the two it stood for
		// is no longer known.
		return "Teams notification delivery failed or was not confirmed."
	case code == web.TeamsFailed && h.m365.Row.Unconfirmed() > 0:
		return "Microsoft does not confirm Teams notifications. They may not arrive. Send a test notification on the Notifications page for details."
	case code == web.TeamsFailed && !h.m365.Row.Tried():
		return "Teams notification delivery failed or was not confirmed before the service restarted. Teams notifications may not arrive. Send a test notification on the Notifications page for details."
	case code != web.DirectoryFailed:
		return cmp.Or(alertWords[code], code)
	}
	which, _ := h.faulty.Load().(string)
	if which == "" {
		which = "a directory"
	}
	return "The last synchronization of " + which + " failed, or a server did not respond. Select Sync directories on the Authentication page to retry."
}

func (h *Handler) render(w http.ResponseWriter, r *http.Request, user store.User, page content) {
	h.reply(w, r, user, http.StatusOK, page, "")
}

// reply writes a page as the response to an action, with its result: the
// problem when the code is an error, otherwise what was done. Every action
// responds through it, so no page reports results in its own way.
func (h *Handler) reply(w http.ResponseWriter, r *http.Request, user store.User, code int, page content, said string) {
	h.show(w, r, user, code, h.info[page.template()].title, page, said)
}

// declined logs why the service's own validation rejected a form. A notice
// that quotes another system, such as a mail server or Microsoft, is never
// passed here: such a text can name a person.
func declined(r *http.Request, problem string) {
	web.Note(r.Context(), slog.String("refused", problem))
}

// respond is reply for a result that is the service's own statement: it
// logs every refusal (400 to 499) in this one place. A notice that quotes
// another system goes through reply and stays out of the log.
func (h *Handler) respond(w http.ResponseWriter, r *http.Request, user store.User, code int, page content, said string) {
	if code >= http.StatusBadRequest && code < http.StatusInternalServerError {
		declined(r, said)
	}
	h.reply(w, r, user, code, page, said)
}

func (h *Handler) reject(w http.ResponseWriter, r *http.Request, user store.User, page content, problem string) {
	h.respond(w, r, user, http.StatusBadRequest, page, problem)
}

// reloaded responds to an action with its page as loaded after it. err is
// the error of loading the page, and fill returns what a rejected form
// submitted.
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
	// Only an Administrator can act on the backups and the alerts. A page
	// that shows what an alert is about has just set it, so that no page says
	// that all is in order under an alert of the last minute.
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
	switch {
	case err != nil:
		web.Note(r.Context(), slog.String("error", err.Error()))
		http.Error(w, "The page could not be displayed.", http.StatusInternalServerError)
	case h.info[name].live && refreshes(r):
		// The Service Log page leaves out a line with this field. An error,
		// which is a page of its own, has none, and neither has a download or
		// a page that does not refresh itself, such as a visit's record: a
		// browser sends the same header for a link that a person saves.
		web.Note(r.Context(), slog.Bool("refresh", true))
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
// cookie is sent from any site so that links to staff pages work, but no
// other page may make a browser save a database snapshot. A browser that
// does not send Sec-Fetch-Site is allowed.
func (h *Handler) elsewhere(w http.ResponseWriter, r *http.Request, user store.User) bool {
	if r.Header.Get("Sec-Fetch-Site") != "cross-site" {
		return false
	}
	web.Note(r.Context(), slog.String("refused", "a download requested by another site"))
	h.say(w, r, user, http.StatusForbidden, "Access Denied",
		message{Text: "Downloads must be started from the staff pages. Links from other sites are not accepted.", Link: "/admin/", LinkText: "Back to Dashboard"})
	return true
}

// fail returns status 500 and logs the error. Its errors are mostly the
// database's, so the page asks the database for nothing and keeps the staff
// layout with the user the request holds. Only a route with nobody signed
// in passes no user, since the sign-in layout would look like a sign-out.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, user store.User, err error) {
	if errors.Is(err, store.ErrEnded) {
		h.ended(w, r)
		return
	}
	web.Note(r.Context(), slog.String("error", err.Error()))
	h.say(w, r, user, http.StatusInternalServerError, "Error",
		message{Text: "The request could not be completed. An Administrator can find the details in the service log.", Link: "/admin/", LinkText: "Back to Dashboard"})
}

func (h *Handler) site(code string) (Site, bool) {
	return h.settings.Get().Site(code)
}

// zone returns the time zone of a site's times. A removed site's records
// are shown in the first site's zone.
func (h *Handler) zone(code string) *time.Location {
	return siteZone(h.settings.Get(), code)
}

// siteZone is zone for a request that uses one copy of the settings.
func siteZone(now *settings.Current, code string) *time.Location {
	if s, ok := now.Site(code); ok {
		return s.Zone
	}
	return now.Zone()
}

// here returns the current time in the first site's zone, in which the
// certificate pages write their dates, since a certificate belongs to no
// site. The certificate package dates its notices in the zone of the time it
// is given, so they match the page.
func (h *Handler) here() time.Time {
	return h.now().In(h.settings.Get().Zone())
}

// zoneCookie holds the time zone that admin.js reads from the browser.
const zoneCookie = "zone"

// readers caches the locations that browsers and the root job name, since
// loading one parses a file. Only names spelled as the time zone database
// names a zone, and found in it, are kept, so it holds at most one entry
// for each zone the database has.
var readers sync.Map

// zoneNamed returns the time zone of that name, or other when the database
// has none.
func zoneNamed(name string, other *time.Location) *time.Location {
	if zone, ok := readers.Load(name); ok {
		return zone.(*time.Location)
	}
	if !zoneName(name) || name == "Local" {
		return other
	}
	zone, err := time.LoadLocation(name)
	if err != nil {
		return other
	}
	readers.Store(name, zone)
	return zone
}

// viewer returns the time zone of the browser that sent r, in which a page
// writes every time, so that no time names its zone. Without one, as from
// a browser without scripts, it is the first site's.
func (h *Handler) viewer(r *http.Request) *time.Location {
	first := h.settings.Get().Zone()
	c, err := r.Cookie(zoneCookie)
	if err != nil {
		return first
	}
	return zoneNamed(c.Value, first)
}

// zoneName reports whether name is spelled as the time zone database names
// a zone: parts of letters, digits, _, + and -, none empty. The database on
// disk also opens other spellings of a zone's path, such as America//New_York
// or ./America/New_York, which would each be cached.
func zoneName(name string) bool {
	const allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+-"
	for part := range strings.SplitSeq(name, "/") {
		if part == "" || strings.Trim(part, allowed) != "" {
			return false
		}
	}
	return true
}

// attach makes a response a file to save under a name, which holds no
// quote.
func attach(w http.ResponseWriter, kind, name string) {
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
}

// A time has no zone: it is the reader's.
const (
	dateLayout = "Jan 2, 2006"
	timeLayout = dateLayout + ", 3:04:05 PM"
)

// date formats a stored YYYY-MM-DD date.
func date(day string) string {
	if at, err := time.Parse(time.DateOnly, day); err == nil {
		return at.Format(dateLayout)
	}
	return day
}

// when writes a time in the zone of the browser that sent r. A list finds
// the zone once and writes each row with timeIn: finding it parses the
// request's cookies.
func (h *Handler) when(r *http.Request, t time.Time) string {
	return timeIn(h.viewer(r), t)
}

// timeIn writes a time in a zone, and nothing for no time.
func timeIn(zone *time.Location, t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.In(zone).Format(timeLayout)
}

// day is for a list that has no room for the full time.
func (h *Handler) day(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.In(h.settings.Get().Zone()).Format(dateLayout)
}

// validity is a certificate's validity period as the pages show it. A page
// about a certificate embeds it.
type validity struct {
	// From is set only for a certificate that is not yet valid.
	From, Until string
	// Days is the number of full days left, negative as soon as it expired.
	Days int
	// Due reports that it is within the period in which the alert warns.
	Due bool
}

func (h *Handler) validity(cert *x509.Certificate) validity {
	now := h.now()
	// Rounded toward zero, a certificate that expired an hour ago would have
	// 0 days left.
	v := validity{Until: h.day(cert.NotAfter), Days: int(math.Floor(cert.NotAfter.Sub(now).Hours() / 24)), Due: certs.Due(cert, now)}
	if cert.NotBefore.After(now) {
		v.From = h.day(cert.NotBefore)
	}
	return v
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
