package admin

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/backup"
	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/logfile"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/m365test"
	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
	frontend "github.com/agentoranger/belvedere/web"
)

// The handler tests run the routes behind the real middleware, against a
// real database file and a fake Entra ID tenant.

const (
	origin  = "https://visitor.example.com"
	version = "v1.2.3-abc1234"
	// The fake tenant, its app registration and its two sign-in groups.
	tenantID   = m365test.TenantID
	clientID   = m365test.ClientID
	adminGroup = "7e57ab1e-0000-4000-8000-00000000000a"
	hostGroup  = "7e57ab1e-0000-4000-8000-00000000000b"
)

// start is noon in New York on the test day.
var start = time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

type fixture struct {
	t        testing.TB
	store    *store.Store
	path     string
	admin    *Handler
	sources  *auth.Sources
	m365     *m365.Service
	mail     *email.Service
	audit    *audit.Service
	handler  http.Handler
	now      time.Time
	provider *oidctest.Provider
	idp      *httptest.Server
	alerts   *web.Alerts
	// logs is what the service wrote in this test. log is the file that the
	// supervisor writes it to, in which a test puts the lines it needs.
	logs  *strings.Builder
	log   logfile.Log
	kiosk store.Kiosk
	nda   store.NDA

	// dir is the data directory. A fake runs the backups' programs:
	// programs records each start, copyFails is each copy's result, and a
	// copy first calls copying, if set, so a test can hold a backup open.
	dir       string
	backups   *backup.Service
	programs  []string
	copyFails error
	copying   func()
	// told counts the Notifications page's wake-ups of the notifier and owed
	// the deliveries a saved guest starts. missed lists, by channel, the
	// recipients that the notifier reports as rejected, and rejected the name
	// of one of them. reached lists the channel and recipient of each accepted
	// test, who is then no longer one.
	told, owed int
	missed     map[string][]string
	rejected   map[string]string
	reached    []string
	// restarts counts requested service restarts.
	restarts int
	// ticks, if set, is called whenever a page reads the clock, so that a test
	// can act in the middle of a request.
	ticks func()
	// settings: two sites, the base URL and a retention of one year.
	settings *settings.Live
	// system is the hand-over to root's per-minute job; a test writes that
	// job's responses into answers, and the programs that the update run built
	// into installed.
	system             *system.Desk
	answers, installed string
	// addresses counts the client addresses password sign-ins used.
	addresses int
}

// setup returns an installation whose Microsoft 365 app registration is
// configured and whose Entra ID sign-in is enabled.
func setup(t testing.TB) *fixture {
	t.Helper()
	return install(t, true)
}

// install is setup, or, when registered is false, an installation with no
// registration, no certificate and Entra ID disabled.
func install(t testing.TB, registered bool) *fixture {
	t.Helper()
	return installOn(t, registered, func(path string) *store.Store { return storetest.Open(t, path, store.Open) })
}

// installOn is install over the database that open returns for a path.
func installOn(t testing.TB, registered bool, open func(path string) *store.Store) *fixture {
	t.Helper()
	ctx := t.Context()
	f := &fixture{t: t, now: start, alerts: &web.Alerts{}, logs: &strings.Builder{}, missed: map[string][]string{}, rejected: map[string]string{}}
	f.dir = t.TempDir()
	f.path = filepath.Join(f.dir, "visitor.db")
	s := open(f.path)
	f.store = s
	var err error

	// When registered, the registration points at the stand-in and holds the
	// uploaded certificate. It has the two permissions group reads need, and
	// the signing-in user is an Administrator.
	f.provider, f.idp, f.m365 = m365test.Tenant(t, f.dir, nil, registered)
	f.provider.RedirectURL = origin + "/admin/callback"
	f.provider.Permissions = []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll}
	f.provider.Groups = map[string][]oidctest.Member{adminGroup: nil, hostGroup: nil}
	f.plays("admin@example.com", "", adminGroup)

	eastern, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	f.backups, err = backup.New(backup.Options{Root: root, Snapshot: s.Snapshot, Zone: func() *time.Location { return eastern }, Run: f.program})
	if err != nil {
		t.Fatal(err)
	}
	f.sources, err = auth.New(auth.Options{Root: root, M365: f.m365, Redirect: func() string { return origin + "/admin/callback" }})
	if err != nil {
		t.Fatal(err)
	}
	if registered {
		if err := f.sources.Save(auth.Settings{OIDC: auth.OIDC{On: true, AdminGroup: adminGroup, HostGroup: hostGroup}}, ""); err != nil {
			t.Fatal(err)
		}
	}
	library, err := media.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	f.settings, err = settings.Load(ctx, s, version, library)
	if err != nil {
		t.Fatal(err)
	}
	seed := map[string]string{"VISITOR_BASE_URL": origin, "VISITOR_SITES": "NYC=America/New_York,STL=America/Chicago", "VISITOR_RETENTION_DAYS": "365"}
	if _, wrong := f.settings.Seed(ctx, func(key string) string { return seed[key] }); len(wrong) != 0 {
		t.Fatal(wrong)
	}
	f.answers, f.installed = t.TempDir(), t.TempDir()
	if f.system, err = system.Open(root, f.answers, f.installed); err != nil {
		t.Fatal(err)
	}
	// Email, disabled, wired as main wires it.
	f.mail, err = email.Open(email.Options{Root: root, M365: f.m365, Templates: frontend.Templates, Now: func() time.Time { return f.now }, Look: func() email.Look {
		now := f.settings.Get()
		return email.Look{Organization: now.Organization, Accent: now.Theme.Light.Accent, Logo: library.Read(media.Logo, email.MaxLogo)}
	}})
	if err != nil || f.mail.Fault() != nil {
		t.Fatal(err, f.mail.Fault())
	}
	f.log = logfile.Log(filepath.Join(f.dir, "visitor.log"))
	if f.audit, err = audit.Open(audit.Options{Root: root, Log: f.log, Host: func() string { return "visitor.example.com" }, Store: s, M365: f.m365, Logger: slog.New(slog.NewJSONHandler(f.logs, nil)),
		Alert: func(failing bool) { f.alerts.Set(web.SharePointFailed, failing) }, Now: func() time.Time { return f.now }}); err != nil || f.audit.Fault() != nil {
		t.Fatal(err, f.audit.Fault())
	}
	h, err := New(Options{
		Store:    s,
		Sources:  f.sources,
		M365:     f.m365,
		Mail:     f.mail,
		Audit:    f.audit,
		Log:      f.log,
		Told:     func(context.Context) { f.told++ },
		Owed:     func() { f.owed++ },
		Teams:    func() bool { return f.mail.Settings().Teams && f.m365.HasTeams() },
		Missed:   func(_ context.Context, way string) []string { return f.missed[way] },
		Rejected: func(_ context.Context, way string, person store.Person) bool { return person.Name == f.rejected[way] },
		Reached: func(_ context.Context, way, to string) {
			f.reached = append(f.reached, way+": "+to)
			f.missed[way] = slices.DeleteFunc(f.missed[way], func(one string) bool { return one == to })
		},
		Passwords: auth.Passwords{Rounds: 1000},
		Backup:    f.backups,
		System:    f.system,
		Settings:  f.settings,
		Icon:      frontend.Icon,
		Restart:   func() { f.restarts++ },
		Alerts:    f.alerts,
		Now: func() time.Time {
			if f.ticks != nil {
				f.ticks()
			}
			return f.now
		},
		Version:   version,
		Templates: frontend.Templates,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.admin = h
	mux := http.NewServeMux()
	h.Register(mux)
	mux.Handle(media.Pattern, library)
	mux.Handle(web.StaticPattern, web.Static(version, frontend.Static))
	mux.Handle(web.LookPattern, web.Styles(frontend.Static, func() web.Sheets { return f.settings.Get().Sheets() }))
	// Small body limits (1 MB restore, 2 MB uploads) so a test can exceed
	// them.
	f.handler = web.Stack(slog.New(slog.NewJSONHandler(f.logs, nil)), smaller(Bodies(), map[string]int64{restorePath: 1 << 20, mediaPath: 2 << 20, backgroundPath: 2 << 20}), mux)

	if f.nda, err = s.PublishNDA(ctx, "Keep it confidential.\n\nAll of it.", "first@example.com", f.now); err != nil {
		t.Fatal(err)
	}
	_, code, err := s.CreateKiosk(ctx, "NYC", "Front lobby", f.now)
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.Enroll(ctx, code, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if f.kiosk, err = s.KioskByToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	return f
}

// smaller lowers the given paths' body limits. A path without a limit gets
// none, so a route missing from the service's limits is missing here too.
func smaller(limits, lowered map[string]int64) map[string]int64 {
	for path := range limits {
		if less, ok := lowered[path]; ok {
			limits[path] = less
		}
	}
	return limits
}

// plays makes the next Entra ID sign-in use the given account, in exactly
// the named groups.
func (f *fixture) plays(upn, name string, groups ...string) {
	f.provider.User, f.provider.Name = upn, name
	who := oidctest.Person(upn, name)
	for group, people := range f.provider.Groups {
		f.provider.Groups[group] = slices.DeleteFunc(people, func(m oidctest.Member) bool { return m.ID == who.ID })
	}
	for _, group := range groups {
		f.provider.Groups[group] = append(f.provider.Groups[group], who)
	}
}

// program fakes the backups' programs: ssh-keygen writes its two key files,
// a copy only returns its result, and is killed once its context has ended.
func (f *fixture) program(ctx context.Context, _, program string, args ...string) ([]byte, error) {
	f.programs = append(f.programs, program+" "+strings.Join(args, " "))
	if strings.HasSuffix(program, "ssh-keygen") {
		key := args[len(args)-1]
		if err := os.WriteFile(key, []byte("the private half\n"), 0o600); err != nil {
			return nil, err
		}
		return nil, os.WriteFile(key+".pub", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq belvedere\n"), 0o644)
	}
	if f.copying != nil {
		f.copying()
	}
	if ctx.Err() != nil {
		return nil, errors.New("signal: killed")
	}
	if f.copyFails != nil {
		return []byte("Connection refused\n"), f.copyFails
	}
	return nil, nil
}

// wrote adds lines to a file of the service log: the one being written, or
// the one that the rotation put away on a day such as 20261209.
func (f *fixture) wrote(day string, lines ...string) {
	f.t.Helper()
	path := string(f.log)
	if day != "" {
		path += "-" + day
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = file.WriteString(strings.Join(lines, "\n") + "\n")
		err = errors.Join(err, file.Close())
	}
	if err != nil {
		f.t.Fatal(err)
	}
}

// request sends one request as a staff page's browser would, to a recorder
// whose deadlines can be set like a real connection's.
func (f *fixture) request(method, target string, cookies map[string]string, form url.Values, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	f.t.Helper()
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	r := httptest.NewRequest(method, origin+target, body)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for name, value := range cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	for _, fn := range edit {
		fn(r)
	}
	w := &patientWriter{ResponseRecorder: httptest.NewRecorder()}
	f.handler.ServeHTTP(w, r)
	return w.ResponseRecorder
}

// part is one field of an upload form: a file or text.
type part struct {
	name, filename string
	body           []byte
	file           bool
}

func field(name, value string) part { return part{name: name, body: []byte(value)} }

func fileNamed(filename string, body []byte) part {
	return part{name: "file", filename: filename, body: body, file: true}
}

// sendForm posts a multipart form with its parts in order; a field is read
// only if it comes before the file.
func (f *fixture) sendForm(path string, session map[string]string, parts ...part) *httptest.ResponseRecorder {
	f.t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for _, p := range parts {
		w, err := form.CreateFormField(p.name)
		if p.file {
			w, err = form.CreateFormFile(p.name, p.filename)
		}
		if err == nil {
			_, err = w.Write(p.body)
		}
		if err != nil {
			f.t.Fatal(err)
		}
	}
	if err := form.Close(); err != nil {
		f.t.Fatal(err)
	}
	return f.request("POST", path, session, nil, func(r *http.Request) {
		r.Body, r.ContentLength = io.NopCloser(&body), int64(body.Len())
		r.Header.Set("Content-Type", form.FormDataContentType())
	})
}

func cookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// begin starts a sign-in, completes it at the provider and returns the
// callback's query and its login cookie.
func (f *fixture) begin() (url.Values, string) {
	f.t.Helper()
	login := f.request("GET", "/admin/login/oidc", nil, nil)
	if login.Code != http.StatusFound {
		f.t.Fatalf("GET /admin/login/oidc: status %d, body %s, want 302", login.Code, login.Body)
	}
	state := cookie(login, "__Host-login")
	if state == nil || !state.Secure || !state.HttpOnly || state.SameSite != http.SameSiteLaxMode || state.MaxAge != 600 {
		f.t.Fatalf("the __Host-login cookie is missing or has wrong attributes (want Secure, HttpOnly, SameSite=Lax, Max-Age 600): %+v", state)
	}
	client := f.idp.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	answer, err := client.Get(login.Header().Get("Location"))
	if err != nil {
		f.t.Fatal(err)
	}
	answer.Body.Close()
	back, err := url.Parse(answer.Header.Get("Location"))
	if err != nil || answer.StatusCode != http.StatusFound || !strings.HasPrefix(back.String(), origin+"/admin/callback?") {
		f.t.Fatalf("the provider's authorization response: status %d, Location %q, want 302 and a Location under /admin/callback", answer.StatusCode, answer.Header.Get("Location"))
	}
	return back.Query(), state.Value
}

// signIn signs in as the provider's user and returns the session cookies.
func (f *fixture) signIn() map[string]string {
	f.t.Helper()
	query, login := f.begin()
	w := f.request("GET", "/admin/callback?"+query.Encode(), map[string]string{"__Host-login": login}, nil)
	session := cookie(w, "__Host-admin")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/" || session == nil {
		f.t.Fatalf("GET /admin/callback: status %d, body %s, want 303 to /admin/ and a __Host-admin cookie", w.Code, w.Body)
	}
	return map[string]string{"__Host-admin": session.Value}
}

func (f *fixture) checkIn(n int, name, company string, at time.Time) {
	f.t.Helper()
	d := visit.Detail{VisitID: storetest.VisitID(n), Name: name, Company: company, Email: "guest@example.org", Host: "Sam Host", Purpose: "Meeting", USPerson: true}
	if _, err := f.store.CheckIn(f.t.Context(), f.kiosk, d, f.nda.SHA256, "", true, at); err != nil {
		f.t.Fatal(err)
	}
}

// A signed-out user sees the picture with the logo, and the organization's
// name above the title.
func TestSignInPageShowsFormAndOrganization(t *testing.T) {
	t.Parallel()
	f := setup(t)
	page := f.request("GET", "/admin/login", nil, nil).Body.String()
	for _, want := range []string{`<body class="door" `, `/bridge-panel.svg" alt="Belvedere. At your service" width="640" height="840">`,
		`<h1>Staff Sign-in</h1></hgroup>`, `<title>Staff Sign-in - `,
		`<label>Username <input name="name"`, `autocomplete="username"`, `autocomplete="current-password"`,
		`<label><span>Verification code <small>(if required)</small></span>`, `autocomplete="one-time-code"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the sign-in page does not contain %s", want)
		}
	}
	// The code field is shown but never required.
	if strings.Count(page, " required ") != 2 || strings.Count(page, `class="belvedere"`) != 1 {
		t.Errorf("the sign-in page: %d required fields, want 2; %d elements with class=\"belvedere\", want 1", strings.Count(page, " required "), strings.Count(page, `class="belvedere"`))
	}
	if err := f.settings.SaveGeneral(t.Context(), settings.General{Organization: "Example Aerospace", Address: "https://desk.example.com"}); err != nil {
		t.Fatal(err)
	}
	if page := f.request("GET", "/admin/login", nil, nil).Body.String(); !strings.Contains(page, `<hgroup><p>Example Aerospace</p><h1>Staff Sign-in</h1></hgroup>`) {
		t.Error("the sign-in page does not show the organization name above its title")
	}
}

func TestEntraIDSignIn(t *testing.T) {
	t.Parallel()
	f := setup(t)
	query, login := f.begin()
	w := f.request("GET", "/admin/callback?"+query.Encode(), map[string]string{"__Host-login": login}, nil)
	session := cookie(w, "__Host-admin")
	if session == nil || !session.Secure || !session.HttpOnly || session.SameSite != http.SameSiteLaxMode ||
		session.Path != "/" || session.Domain != "" || session.MaxAge != 8*60*60 {
		t.Fatalf("the __Host-admin cookie is missing or has wrong attributes (want Secure, HttpOnly, SameSite=Lax, Path /, no Domain, Max-Age 28800): %+v", session)
	}
	if gone := cookie(w, "__Host-login"); gone == nil || gone.MaxAge >= 0 {
		t.Errorf("the callback did not delete the __Host-login cookie: %+v", gone)
	}
	// The callback's own line names the account, as the line of a sign-in
	// with a password does: no request with the session was made yet.
	if logs := f.logs.String(); !strings.Contains(logs, `"admin":"admin@example.com","user":`) || !strings.Contains(logs, `"signed_in":"oidc"`) {
		t.Errorf("the log does not record the sign-in with \"admin\":\"admin@example.com\" and \"signed_in\":\"oidc\": %s", logs)
	}
	page := f.request("GET", "/admin/visits", map[string]string{"__Host-admin": session.Value}, nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "admin@example.com") {
		t.Errorf("GET /admin/visits after the sign-in: status %d, body %s, want 200 and a page that contains admin@example.com", page.Code, page.Body)
	}
	// The navigation uses a page's shorter label where it has one.
	for _, entry := range []string{`<span>Dashboard</span></a>`, `<span>Expected</span></a>`, `<span>Integrity</span></a>`, `<span>Web Server</span></a>`} {
		if !strings.Contains(page.Body.String(), entry) {
			t.Errorf("the navigation of GET /admin/visits does not contain %s", entry)
		}
	}
	// The log names the admin and never contains the session ID.
	if !strings.Contains(f.logs.String(), `"admin":"admin@example.com"`) || strings.Contains(f.logs.String(), session.Value) {
		t.Errorf("the log does not name the admin, or contains the session ID: %s", f.logs)
	}

	// The code is single-use: replaying the same callback is rejected.
	again := f.request("GET", "/admin/callback?"+query.Encode(), map[string]string{"__Host-login": login}, nil)
	if again.Code != http.StatusBadRequest || cookie(again, "__Host-admin") != nil {
		t.Errorf("replaying the callback: status %d, want 400 and no __Host-admin cookie", again.Code)
	}
}

// Sign-in state lives only in the browser's cookie, so a client can forge a
// callback whose code the service redeems at Microsoft. Such callbacks count
// against the password sign-in's per-address limit.
func TestEntraIDCallbackCountsAgainstTheAddressLimit(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	madeUp := func(address string) *httptest.ResponseRecorder {
		return f.request("GET", "/admin/callback?state=ASTATE&code=MADEUPCODE", map[string]string{"__Host-login": "ASTATE.ANONCE.AVERIFIER"}, nil, from(address))
	}
	for i := range signInsPerAddress {
		if w := madeUp("198.51.100.7"); w.Code != http.StatusBadRequest {
			t.Fatalf("made-up callback %d from one address: status %d, body %s; want 400", i+1, w.Code, w.Body)
		}
	}
	redeemed := f.provider.Asked("refused")
	if redeemed != signInsPerAddress {
		t.Fatalf("token requests the tenant refused after %d made-up callbacks: %d, want one each", signInsPerAddress, redeemed)
	}
	w := madeUp("198.51.100.7")
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "Too many attempts. Try again in 10 minutes.") || f.provider.Asked("refused") != redeemed {
		t.Errorf("made-up callback %d from one address: status %d, %d more token requests to the tenant, body %s; want 429, \"Too many attempts. Try again in 10 minutes.\" and no request to the tenant",
			signInsPerAddress+1, w.Code, f.provider.Asked("refused")-redeemed, w.Body)
	}
	if !strings.Contains(f.logs.String(), `"refused":"too many sign-in attempts"`) {
		t.Errorf("the log does not record the callback that the limit refused: %s", f.logs)
	}
	if w := f.request("POST", "/admin/login", nil, url.Values{"name": {"boss"}, "password": {chosen}}, from("198.51.100.7")); w.Code != http.StatusTooManyRequests {
		t.Errorf("a password sign-in from the address that is over the limit: status %d, want 429", w.Code)
	}
	if w := madeUp("198.51.100.8"); w.Code != http.StatusBadRequest {
		t.Errorf("a made-up callback from another address: status %d, want 400", w.Code)
	}
	// A callback that fails before redeeming its code is not counted.
	for i := range signInsPerAddress + 1 {
		if w := f.request("GET", "/admin/callback?state=ANOTHERSTATE&code=MADEUPCODE", map[string]string{"__Host-login": "ASTATE.ANONCE.AVERIFIER"}, nil, from("198.51.100.9")); w.Code != http.StatusBadRequest {
			t.Fatalf("callback %d with the state of another sign-in: status %d, want 400", i+1, w.Code)
		}
	}
	if w := madeUp("198.51.100.9"); w.Code != http.StatusBadRequest {
		t.Errorf("a made-up callback after %d callbacks that failed the state check: status %d, want 400, as those are not counted", signInsPerAddress+1, w.Code)
	}
	f.now = f.now.Add(signInWindow)
	if w := madeUp("198.51.100.7"); w.Code != http.StatusBadRequest {
		t.Errorf("a made-up callback ten minutes after the limit was reached: status %d, want 400", w.Code)
	}
}

func TestEntraIDSignInFailuresCreateNoSession(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// provider alters the provider; callback, what is sent back.
		provider func(*oidctest.Provider)
		callback func(query url.Values, cookies map[string]string)
		code     int
		logged   string
	}{
		{name: "callback without the login cookie",
			callback: func(_ url.Values, cookies map[string]string) { delete(cookies, "__Host-login") },
			code:     400, logged: "no sign-in was started"},
		// Three empty parts would match a callback with no state.
		{name: "login cookie of empty parts and a callback without a state",
			callback: func(query url.Values, cookies map[string]string) { cookies["__Host-login"] = ".."; query.Del("state") },
			code:     400, logged: "no sign-in was started"},
		{name: "login cookie without a verifier",
			callback: func(query url.Values, cookies map[string]string) {
				cookies["__Host-login"] = query.Get("state") + ".ANONCE."
			},
			code: 400, logged: "no sign-in was started"},
		{name: "state of another sign-in",
			callback: func(query url.Values, _ map[string]string) { query.Set("state", "SOMEONEELSESSTATE") },
			code:     400, logged: "the state is not this sign-in's"},
		{name: "provider returns an error",
			callback: func(query url.Values, _ map[string]string) { query.Del("code"); query.Set("error", "access_denied") },
			code:     400, logged: "the provider answered access_denied"},
		{name: "code the provider did not issue",
			callback: func(query url.Values, _ map[string]string) { query.Set("code", "MADEUPCODE") },
			code:     400, logged: "the provider refused the code"},
		{name: "token for another audience",
			provider: func(p *oidctest.Provider) { p.Audience = "another-client" },
			code:     400, logged: "the ID token is not valid"},
		{name: "token from another issuer",
			provider: func(p *oidctest.Provider) { p.IssuerNow = "https://login.example.net" },
			code:     400, logged: "the ID token is not valid"},
		{name: "expired token",
			provider: func(p *oidctest.Provider) { p.Expired = true },
			code:     400, logged: "the ID token is not valid"},
		{name: "token signed with another key",
			provider: func(p *oidctest.Provider) { p.Forged = true },
			code:     400, logged: "the ID token is not valid"},
		{name: "token with the nonce of another sign-in",
			provider: func(p *oidctest.Provider) { p.Nonce = "ANOTHERNONCE" },
			code:     400, logged: "the nonce is not this sign-in's"},
		{name: "token without an object ID",
			provider: func(p *oidctest.Provider) { p.Nameless = true },
			code:     400, logged: "the ID token names no object ID"},
		{name: "account in another group only",
			provider: func(p *oidctest.Provider) {
				p.Groups = map[string][]oidctest.Member{adminGroup: nil, "7e57ab1e-0000-4000-8000-00000000000c": {oidctest.Person(p.User, "")}}
			},
			code: 403, logged: `"refused":"in neither group"`},
		{name: "account in no group",
			provider: func(p *oidctest.Provider) { p.Groups = nil },
			code:     403, logged: `"admin":"admin@example.com"`},
		// A registration problem makes Microsoft sign-in unavailable to all.
		{name: "tenant does not have the registration's certificate",
			provider: func(p *oidctest.Provider) { p.Certificate = nil },
			code:     503, logged: "invalid_client"},
		{name: "registration lacks the permission to read group members",
			provider: func(p *oidctest.Provider) { p.Permissions = []string{oidctest.UserReadBasicAll} },
			code:     503, logged: "Authorization_RequestDenied"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			if tt.provider != nil {
				tt.provider(f.provider)
			}
			sent, login := f.begin()
			cookies := map[string]string{"__Host-login": login}
			if tt.callback != nil {
				tt.callback(sent, cookies)
			}
			w := f.request("GET", "/admin/callback?"+sent.Encode(), cookies, nil)
			if w.Code != tt.code || cookie(w, "__Host-admin") != nil {
				t.Errorf("GET /admin/callback: status %d, __Host-admin cookie %v, body %s; want the status of the case and no cookie", w.Code, cookie(w, "__Host-admin"), w.Body)
			}
			if !strings.Contains(f.logs.String(), tt.logged) {
				t.Errorf("the log does not contain %q: %s", tt.logged, f.logs)
			}
			var sessions int
			if query(t, f.path, "SELECT COUNT(*) FROM admin_session", &sessions); sessions != 0 {
				t.Errorf("rows in admin_session after the failed sign-in: %d, want 0", sessions)
			}
		})
	}
}

func TestProviderOutageAffectsOnlySignIn(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.idp.Close()
	// A signed-in admin can keep working.
	if w := f.request("GET", "/admin/visits", session, nil); w.Code != http.StatusOK {
		t.Errorf("GET /admin/visits with a session while the provider is down: status %d, want 200", w.Code)
	}

	// A service that never reached its provider reports that and retries.
	g := setup(t)
	g.idp.Close()
	if w := g.request("GET", "/admin/login/oidc", nil, nil); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "Microsoft sign-in is unavailable") {
		t.Errorf("GET /admin/login/oidc while the provider is down: status %d, body %s, want 503 and \"Microsoft sign-in is unavailable\"", w.Code, w.Body)
	}
}

// adminRoutes lists every staff route with a matching path and its role,
// apart from the handler's list, so a route added there without a decided
// role fails TestEveryRouteDeclaresRequiredRole.
var adminRoutes = []struct {
	method, pattern, path string
	needs                 int
}{
	{"GET", "/admin/login", "/admin/login", anyone},
	{"POST", "/admin/login", "/admin/login", anyone},
	{"GET", "/admin/setup", "/admin/setup", anyone},
	{"POST", "/admin/setup", "/admin/setup", anyone},
	{"GET", "/admin/login/oidc", "/admin/login/oidc", anyone},
	{"GET", "/admin/callback", "/admin/callback", anyone},
	{"POST", "/admin/logout", "/admin/logout", anyone},
	{"GET", "/admin/account", "/admin/account", self},
	{"POST", "/admin/account", "/admin/account", self},
	{"GET", "/admin/{$}", "/admin/", staff},
	{"POST", "/admin/setup/dismiss", "/admin/setup/dismiss", admin},
	{"GET", "/admin/visits", "/admin/visits", staff},
	{"GET", "/admin/visits/{id}", "/admin/visits/3f2b8c1e-5d4a-4f6b-9a7c-000000000001", staff},
	{"POST", "/admin/visits/{id}/checkout", "/admin/visits/3f2b8c1e-5d4a-4f6b-9a7c-000000000001/checkout", staff},
	{"GET", "/admin/export.csv", "/admin/export.csv", staff},
	{"GET", "/admin/expected", "/admin/expected", staff},
	{"POST", "/admin/expected", "/admin/expected", staff},
	{"POST", "/admin/expected/{id}/remove", "/admin/expected/ABCDEFGHIJKLMNOPQRSTUVWXYZ/remove", staff},
	{"GET", "/admin/nda", "/admin/nda", admin},
	{"POST", "/admin/nda", "/admin/nda", admin},
	{"POST", "/admin/nda/heading", "/admin/nda/heading", admin},
	{"GET", "/admin/kiosks", "/admin/kiosks", admin},
	{"POST", "/admin/kiosks", "/admin/kiosks", admin},
	{"POST", "/admin/kiosks/{id}/revoke", "/admin/kiosks/1/revoke", admin},
	{"GET", "/admin/verify", "/admin/verify", admin},
	{"POST", "/admin/verify", "/admin/verify", admin},
	{"GET", "/admin/backup", "/admin/backup", admin},
	{"POST", "/admin/backup", "/admin/backup", admin},
	{"POST", "/admin/backup/run", "/admin/backup/run", admin},
	{"GET", "/admin/backup/download", "/admin/backup/download", admin},
	{"POST", "/admin/backup/restore", "/admin/backup/restore", admin},
	{"POST", "/admin/backup/reset", "/admin/backup/reset", admin},
	{"GET", "/admin/users", "/admin/users", admin},
	{"POST", "/admin/users", "/admin/users", admin},
	{"POST", "/admin/users/{id}", "/admin/users/1", admin},
	{"GET", "/admin/sources", "/admin/sources", admin},
	{"POST", "/admin/sources", "/admin/sources", admin},
	{"GET", "/admin/m365", "/admin/m365", admin},
	{"POST", "/admin/m365", "/admin/m365", admin},
	{"POST", "/admin/m365/check", "/admin/m365/check", admin},
	{"POST", "/admin/m365/certificate", "/admin/m365/certificate", admin},
	{"POST", "/admin/m365/certificate/remove", "/admin/m365/certificate/remove", admin},
	{"GET", "/admin/m365/certificate.cer", "/admin/m365/certificate.cer", admin},
	{"GET", "/admin/m365/teams.zip", "/admin/m365/teams.zip", admin},
	{"GET", "/admin/notifications", "/admin/notifications", admin},
	{"POST", "/admin/notifications", "/admin/notifications", admin},
	{"POST", "/admin/notifications/test", "/admin/notifications/test", admin},
	{"POST", "/admin/notifications/teams", "/admin/notifications/teams", admin},
	{"GET", "/admin/auditing", "/admin/auditing", admin},
	{"POST", "/admin/auditing", "/admin/auditing", admin},
	{"POST", "/admin/auditing/test", "/admin/auditing/test", admin},
	{"POST", "/admin/auditing/certificate", "/admin/auditing/certificate", admin},
	{"POST", "/admin/auditing/certificate/remove", "/admin/auditing/certificate/remove", admin},
	{"POST", "/admin/auditing/list", "/admin/auditing/list", admin},
	{"GET", "/admin/sites", "/admin/sites", admin},
	{"POST", "/admin/sites", "/admin/sites", admin},
	{"POST", "/admin/sites/{code}/remove", "/admin/sites/STL/remove", admin},
	{"GET", "/admin/settings", "/admin/settings", admin},
	{"POST", "/admin/settings", "/admin/settings", admin},
	{"GET", "/admin/appearance", "/admin/appearance", admin},
	{"POST", "/admin/appearance", "/admin/appearance", admin},
	{"POST", "/admin/appearance/welcome", "/admin/appearance/welcome", admin},
	{"POST", "/admin/appearance/background", "/admin/appearance/background", admin},
	{"POST", "/admin/appearance/media", "/admin/appearance/media", admin},
	{"POST", "/admin/appearance/media/remove", "/admin/appearance/media/remove", admin},
	{"GET", "/admin/web", "/admin/web", admin},
	{"POST", "/admin/web", "/admin/web", admin},
	{"POST", "/admin/web/confirm", "/admin/web/confirm", admin},
	{"POST", "/admin/web/check", "/admin/web/check", admin},
	{"GET", "/admin/certificate", "/admin/certificate", admin},
	{"POST", "/admin/certificate", "/admin/certificate", admin},
	{"POST", "/admin/certificate/self", "/admin/certificate/self", admin},
	{"POST", "/admin/certificate/request", "/admin/certificate/request", admin},
	{"GET", "/admin/certificate/request.csr", "/admin/certificate/request.csr", admin},
	{"POST", "/admin/certificate/request/remove", "/admin/certificate/request/remove", admin},
	{"POST", "/admin/certificate/acme", "/admin/certificate/acme", admin},
	{"GET", "/admin/updates", "/admin/updates", admin},
	{"POST", "/admin/updates", "/admin/updates", admin},
	{"POST", "/admin/updates/run", "/admin/updates/run", admin},
	{"POST", "/admin/updates/check", "/admin/updates/check", admin},
	{"GET", "/admin/database", "/admin/database", admin},
	{"POST", "/admin/database", "/admin/database", admin},
	{"POST", "/admin/database/run", "/admin/database/run", admin},
	{"POST", "/admin/database/restart", "/admin/database/restart", admin},
	{"GET", "/admin/log", "/admin/log", admin},
	{"GET", "/admin/log/download", "/admin/log/download", admin},
}

// routeForm returns a form that would change something on every route that
// takes one, if allowed.
func routeForm() url.Values {
	return url.Values{"text": {"A new text."}, "site": {"NYC"}, "label": {"Side door"},
		"schedule": {"daily"}, "time": {"02:30"}, "destination": {"local"}, "confirm": {"visitor.example.com"},
		"signin": {"mallory"}, "name": {"Mallory"}, "role": {"administrator"}, "password": {"a password of length"},
		"action": {"disable"}, "factor": {"on"}, "ldap_on": {"on"}, "cloud": {"gcchigh"}, "tenant": {"7e57ab1e-0000-4000-8000-0000000000ff"}, "client": {"7e57ab1e-0000-4000-8000-0000000000fe"},
		"way": {"smtp"}, "from": {"mallory@example.com"}, "smtp_host": {"mail.example.com"}, "to": {"mallory@example.com"},
		"code": {"LAX"}, "zone": {"America/Los_Angeles"}, "organization": {"Mallory and Co"}, "retention": {"1"}, "preset": {"Ember"},
		"tls": {"1.2"}, "group": {"x25519"}, "names": {"mallory.example.com"}, "hour": {"13"}, "day": {"mon"}, "synchronous": {"NORMAL"}, "cache": {"64"}, "busy": {"9"}, "checkpoint": {"100"}, "welcome": {"Mallory was here"}, "slot": {"logo"}, "background": {"color"}, "color": {"#FF00FF"}}
}

// sessionEnded reports whether an action was answered with the sign-in page
// alone and the reason that it was not done.
func sessionEnded(w *httptest.ResponseRecorder) bool {
	body := w.Body.String()
	return w.Code == http.StatusUnauthorized && w.Header().Get("Location") == "" && strings.Contains(body, `<body class="door"`) &&
		strings.Contains(body, `<p class="problem" role="alert">Failed to complete the action: the session has ended. Sign in and try again.</p>`)
}

// Without a session, a page load leads to the sign-in page. An action is
// answered with that page and the reason, so that nobody takes it for done.
func TestAdminRoutesRefuseWithoutValidSession(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(1, "Jane Doe", "Acme", f.now)
	session := f.signIn()

	strangers := map[string]map[string]string{
		"no cookie":              nil,
		"made-up session cookie": {"__Host-admin": strings.Repeat("A", 52)},
		"kiosk token cookie":     {"__Host-kiosk": strings.Repeat("B", 52)},
	}
	check := func(who string, cookies map[string]string) {
		t.Helper()
		for _, route := range adminRoutes {
			if route.needs == anyone {
				continue
			}
			form := routeForm()
			if route.method == "GET" {
				form = nil
			}
			w := f.request(route.method, route.path, cookies, form)
			if route.method == "POST" {
				if !sessionEnded(w) {
					t.Errorf("%s, POST %s: status %d, body %s, want 401 and the sign-in page with the reason", who, route.path, w.Code, w.Body)
				}
			} else if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/login" || w.Body.Len() > 100 {
				t.Errorf("%s, %s %s: status %d, body %s, want 303 to /admin/login and a body of at most 100 bytes", who, route.method, route.path, w.Code, w.Body)
			}
		}
	}
	for who, cookies := range strangers {
		check(who, cookies)
	}

	// A session expires after 30 minutes idle, or 8 hours after sign-in.
	f.now = start.Add(31 * time.Minute)
	check("session idle for 31 minutes", session)
	f.now = start
	busy := f.signIn()
	for f.now.Before(start.Add(8 * time.Hour)) {
		if w := f.request("GET", "/admin/kiosks", busy, nil); w.Code != http.StatusOK {
			t.Fatalf("GET /admin/kiosks with an active session %s after the sign-in: status %d, want 200", f.now.Sub(start), w.Code)
		}
		f.now = f.now.Add(29 * time.Minute)
	}
	check("active session eight hours after the sign-in", busy)

	// Nothing a stranger sent changed anything.
	if list, _ := f.store.NDAs(t.Context()); len(list) != 1 {
		t.Errorf("NDA versions after the rejected requests: %d, want 1", len(list))
	}
	if rec, err := f.store.Record(t.Context(), storetest.VisitID(1)); err != nil || rec.Visit.State != store.StateOpen {
		t.Errorf("a request without a valid session checked out a visit: state %+v, error %v", rec.Visit.State, err)
	}
	if list, _ := f.store.ExpectedGuests(t.Context(), nil); len(list) != 0 {
		t.Errorf("a request without a valid session added an expected guest: %+v", list)
	}
	if f.backups.Settings().Schedule != backup.Off || !f.backups.Last().At.IsZero() || f.restarts != 0 {
		t.Errorf("after the rejected requests: backup settings %+v, last backup %+v, %d restarts; want the schedule off, no backup and 0 restarts", f.backups.Settings(), f.backups.Last(), f.restarts)
	}
	if list, _ := f.store.Kiosks(t.Context()); len(list) != 1 || !list[0].RevokedAt.IsZero() {
		t.Errorf("kiosks after the rejected requests: %+v, want 1 that is not revoked", list)
	}
}

func TestSignOut(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	w := f.request("POST", "/admin/logout", session, url.Values{})
	if gone := cookie(w, "__Host-admin"); w.Code != http.StatusSeeOther || gone == nil || gone.MaxAge >= 0 || w.Header().Get("Location") != "/admin/login" {
		t.Errorf("POST /admin/logout: status %d, headers %v, want 303 to /admin/login and a deleted __Host-admin cookie", w.Code, w.Header())
	}
	if again := f.request("GET", "/admin/visits", session, nil); again.Code != http.StatusSeeOther {
		t.Errorf("GET /admin/visits with the cookie of the signed-out session: status %d, want 303", again.Code)
	}
	// The log says who signed out.
	for line := range strings.SplitSeq(f.logs.String(), "\n") {
		if strings.Contains(line, "/admin/logout") && !strings.Contains(line, `"admin":"admin@example.com"`) {
			t.Errorf("the log line for /admin/logout does not name the admin: %s", line)
		}
	}
}

// Microsoft signs its last account in again without a question. After Sign
// out, and after an account that was refused, the next Microsoft sign-in in
// that browser therefore asks which account to use. Only a completed one ends
// that; a password sign-in does not. Nothing else has Microsoft ask: not a
// session that ends by itself, nor a sign-in that failed for another reason.
func TestMicrosoftAsksForTheAccountAfterSignOutOrARefusal(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	client := f.idp.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	// One browser, which keeps the cookies it is given.
	cookies := map[string]string{}
	send := func(method, target string, form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		w := f.request(method, target, cookies, form)
		for _, c := range w.Result().Cookies() {
			if cookies[c.Name] = c.Value; c.MaxAge < 0 {
				delete(cookies, c.Name)
			}
		}
		return w
	}
	// microsoft signs in as the provider's user, and checks what the provider
	// is told to ask and how the sign-in ends.
	microsoft := func(when, prompt string, code int) *httptest.ResponseRecorder {
		t.Helper()
		login := send("GET", "/admin/login/oidc", nil)
		to, err := url.Parse(login.Header().Get("Location"))
		if err != nil || login.Code != http.StatusFound {
			t.Fatalf("GET /admin/login/oidc %s: status %d, Location %q, want 302 to the provider", when, login.Code, login.Header().Get("Location"))
		}
		if got := to.Query().Get("prompt"); got != prompt {
			t.Errorf("a Microsoft sign-in %s has the prompt %q, want %q", when, got, prompt)
		}
		answer, err := client.Get(to.String())
		if err != nil {
			t.Fatal(err)
		}
		answer.Body.Close()
		back, err := url.Parse(answer.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		w := send("GET", back.RequestURI(), nil)
		if w.Code != code {
			t.Fatalf("the callback of a Microsoft sign-in %s: status %d, body %s, want %d", when, w.Code, w.Body, code)
		}
		return w
	}

	microsoft("in a new browser", "", http.StatusSeeOther)
	f.now = f.now.Add(store.SessionIdle + time.Minute)
	if w := send("GET", "/admin/visits", nil); w.Code != http.StatusSeeOther {
		t.Fatalf("GET /admin/visits with a session that was idle for too long: status %d, want 303", w.Code)
	}
	microsoft("after a session that ended by itself", "", http.StatusSeeOther)
	if w := send("GET", "/admin/callback?state=ANOTHERSTATE&code=ACODE", nil); w.Code != http.StatusBadRequest {
		t.Fatalf("a callback that belongs to no sign-in: status %d, want 400", w.Code)
	}
	microsoft("after one that was interrupted", "", http.StatusSeeOther)

	// A session at Microsoft can last for months.
	marked := func(after string, mark *http.Cookie) {
		t.Helper()
		if mark == nil || mark.MaxAge < 365*24*60*60 {
			t.Errorf("%s left the cookie %+v, want __Host-signed-out for a year or more", after, mark)
		}
	}
	marked("Sign out", cookie(send("POST", "/admin/logout", url.Values{}), "__Host-signed-out"))
	f.plays("stranger@example.com", "")
	microsoft("after Sign out", "select_account", http.StatusForbidden)
	if w := send("POST", "/admin/login", url.Values{"name": {"boss"}, "password": {chosen}}); w.Code != http.StatusSeeOther {
		t.Fatalf("a password sign-in after Sign out: status %d, body %s, want 303", w.Code, w.Body)
	}
	f.plays("admin@example.com", "", adminGroup)
	microsoft("after Sign out, a refused account and a password sign-in", "select_account", http.StatusSeeOther)
	microsoft("after the one that asked", "", http.StatusSeeOther)

	// The same person's other account is in neither group, or is disabled.
	f.plays("stranger@example.com", "")
	marked("an account in neither group", cookie(microsoft("with the wrong account", "", http.StatusForbidden), "__Host-signed-out"))
	f.plays("admin@example.com", "", adminGroup)
	microsoft("after an account in neither group", "select_account", http.StatusSeeOther)
	user, err := f.store.UserBySubject(t.Context(), store.SourceOIDC, oidctest.ObjectID("admin@example.com"))
	if err := errors.Join(err, f.store.SetUserDisabled(t.Context(), user.ID, true)); err != nil {
		t.Fatal(err)
	}
	marked("a disabled account", cookie(microsoft("with a disabled account", "", http.StatusForbidden), "__Host-signed-out"))
	microsoft("after a disabled account", "select_account", http.StatusForbidden)
}

func TestCrossSitePostsAreRejected(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	crossSite := func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.Header.Set("Origin", "https://evil.example")
	}
	f.checkIn(1, "Jane Doe", "Acme", f.now)
	entered, err := f.store.Expect(t.Context(), store.Expected{Site: "NYC", Day: f.day(0), Name: "Ada Lovelace", Host: "Sam Host", Purpose: "Meeting", EnteredBy: "admin@example.com"}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	posts := map[string]url.Values{
		"/admin/nda":             {"text": {"Nothing is confidential."}},
		"/admin/kiosks":          {"site": {"NYC"}, "label": {"Mine"}},
		"/admin/kiosks/1/revoke": {},
		"/admin/verify":          {},
		"/admin/backup":          {"schedule": {"daily"}, "time": {"02:30"}, "destination": {"local"}},
		"/admin/backup/run":      {},
		"/admin/backup/restore":  {"confirm": {"visitor.example.com"}},
		"/admin/backup/reset":    {"confirm": {"visitor.example.com"}},
		"/admin/logout":          {},
		"/admin/login":           {"name": {"admin"}, "password": {"password"}},
		"/admin/account":         {"action": {"password"}},
		"/admin/users":           {"signin": {"mallory"}, "name": {"Mallory"}, "role": {"administrator"}, "password": {"a password of length"}},
		"/admin/users/1":         {"action": {"disable"}},
		"/admin/sources":         {"factor": {"on"}},
		"/admin/visits/" + storetest.VisitID(1) + "/checkout": {},
		"/admin/expected": {"site": {"NYC"}, "day": {f.day(0)}, "name": {"Mallory"}, "host": {"Sam Host"}, "purpose": {"Mischief"}},
		"/admin/expected/" + entered.ID + "/remove": {},
	}
	for path, form := range posts {
		if w := f.request("POST", path, session, form, crossSite); w.Code != http.StatusForbidden {
			t.Errorf("cross-site POST %s: status %d, want 403", path, w.Code)
		}
	}
	// Every other changing route is also rejected: walk the route table,
	// filling in each wildcard.
	wildcard := regexp.MustCompile(`\{[a-z]+\}`)
	for _, route := range f.admin.routes() {
		method, pattern, _ := strings.Cut(route.pattern, " ")
		if method != "POST" {
			continue
		}
		path := wildcard.ReplaceAllString(pattern, "1")
		if w := f.request("POST", path, session, url.Values{}, crossSite); w.Code != http.StatusForbidden {
			t.Errorf("cross-site POST %s: status %d, want 403", path, w.Code)
		}
	}
	if list, _ := f.store.NDAs(t.Context()); len(list) != 1 {
		t.Error("a cross-site request published an NDA text")
	}
	if rec, err := f.store.Record(t.Context(), storetest.VisitID(1)); err != nil || rec.Visit.State != store.StateOpen {
		t.Errorf("a cross-site request checked out a visit: state %+v, error %v", rec.Visit.State, err)
	}
	if list, _ := f.store.ExpectedGuests(t.Context(), nil); len(list) != 1 || list[0].ID != entered.ID {
		t.Errorf("a cross-site request changed the expected guests: %+v", list)
	}
	if f.backups.Settings().Schedule != backup.Off || !f.backups.Last().At.IsZero() || f.restarts != 0 {
		t.Error("a cross-site request changed the backup schedule, started a backup or restarted the service")
	}
	if w := f.request("GET", "/admin/kiosks", session, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Enrolled") {
		t.Errorf("GET /admin/kiosks after the cross-site requests: status %d, body %s, want 200 and a kiosk shown as \"Enrolled\"", w.Code, w.Body)
	}
}

// Every time is written in the zone the reader's browser reports, so no time
// names one; without a usable zone, in the first site's.
func TestTimesAreInTheReadersZone(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", start)
	for zone, want := range map[string]string{
		"America/Los_Angeles":            "Dec 10, 2026, 9:00:00 AM",
		"Asia/Tokyo":                     "Dec 11, 2026, 2:00:00 AM",
		"America/Argentina/Buenos_Aires": "Dec 10, 2026, 2:00:00 PM",
		"Etc/GMT-14":                     "Dec 11, 2026, 7:00:00 AM",
		"(no cookie)":                    "Dec 10, 2026, 12:00:00 PM",
		"":                               "Dec 10, 2026, 12:00:00 PM",
		"Local":                          "Dec 10, 2026, 12:00:00 PM",
		"../../../etc/passwd":            "Dec 10, 2026, 12:00:00 PM",
		"Mars/Olympus_Mons":              "Dec 10, 2026, 12:00:00 PM",
	} {
		cookies := maps.Clone(session)
		if zone != "(no cookie)" {
			cookies[zoneCookie] = zone
		}
		if body := f.request("GET", "/admin/visits", cookies, nil).Body.String(); !strings.Contains(body, want) {
			t.Errorf("the visit list for a browser in %q lacks the check-in time %q", zone, want)
		}
	}
	// Only names the time zone database has are kept, so a browser cannot
	// grow the cache.
	if _, kept := readers.Load("Asia/Tokyo"); !kept {
		t.Error("a zone a browser named is loaded again for every time on every page")
	}
	if _, kept := readers.Load("Mars/Olympus_Mons"); kept {
		t.Error("a name that is no zone is kept")
	}
	// The database on disk also opens another spelling of a zone's path,
	// of which a browser could send without end.
	for _, spelling := range []string{"America//New_York", "./America/New_York", "America/./New_York"} {
		cookies := maps.Clone(session)
		cookies[zoneCookie] = spelling
		f.request("GET", "/admin/visits", cookies, nil)
		if _, kept := readers.Load(spelling); kept {
			t.Errorf("the spelling %q of a zone's path is kept", spelling)
		}
	}
}

// Where the clock skips midnight, a search's day is the one Midnight starts:
// its first hour belongs to it, and the hour before it does not.
func TestSearchOnADayWithoutMidnight(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if err := f.settings.SaveSite(t.Context(), "HAV", "Havana", "America/Havana", ""); err != nil {
		t.Fatal(err)
	}
	site, _ := f.settings.Get().Site("HAV")
	for _, query := range []string{"from=2026-03-08", "to=2026-03-07"} {
		_, filter, err := f.admin.filter(httptest.NewRequest("GET", "/admin/visits?site=HAV&"+query, nil), store.User{Role: store.RoleAdministrator}, f.settings.Get())
		want := time.Date(2026, 3, 8, 5, 0, 0, 0, time.UTC)
		got := filter.From
		if got.IsZero() {
			got = filter.To
		}
		if err != nil || !got.Equal(want) || !got.Equal(site.Midnight(want.Add(12*time.Hour))) {
			t.Errorf("the limit of a search with %s in Havana: %s, error %v, want %s", query, got, err, want)
		}
	}
}

func TestSearch(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", start.Add(-48*time.Hour))
	// A guest at the second site at 11:30 PM on the 9th local time, already
	// the 10th at the first site.
	_, code, err := f.store.CreateKiosk(t.Context(), "STL", "Side door", f.now)
	if err != nil {
		t.Fatal(err)
	}
	token, err := f.store.Enroll(t.Context(), code, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	side, err := f.store.KioskByToken(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	late := visit.Detail{VisitID: storetest.VisitID(4), Name: "Nora Late", Host: "Sam Host", Purpose: "Meeting"}
	if _, err := f.store.CheckIn(t.Context(), side, late, f.nda.SHA256, "", true, time.Date(2026, 12, 10, 5, 30, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	f.checkIn(2, "Raj Patel", "Initech", start)
	if err := f.store.CheckOut(t.Context(), f.kiosk, storetest.VisitID(2), start.Add(-time.Hour), start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.checkIn(3, "<b>Mallory</b>", "", start)

	rows := func(target string) string {
		t.Helper()
		w := f.request("GET", target, session, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: status %d, body %s, want 200", target, w.Code, w.Body)
		}
		return w.Body.String()
	}
	all := rows("/admin/visits")
	for _, want := range []string{`>Jane Doe</a><small class="facts"><span>Acme</span></small></td>`, "Raj Patel", "&lt;b&gt;Mallory&lt;/b&gt;", "Checked out", "Dec 10, 2026, 12:00:00 PM", "Dec 10, 2026, 1:00:00 PM", "/admin/visits/" + storetest.VisitID(1)} {
		if !strings.Contains(all, want) {
			t.Errorf("the visit list does not contain %q", want)
		}
	}
	if strings.Contains(all, "<b>Mallory") {
		t.Error("the visit list contains HTML from a guest's name unescaped")
	}

	tests := map[string][]string{
		"/admin/visits?q=initech":                        {"Raj Patel"},
		"/admin/visits?q=sam":                            {"Jane Doe", "Raj Patel", "Mallory"},
		"/admin/visits?from=2026-12-10":                  {"Raj Patel", "Mallory"},
		"/admin/visits?to=2026-12-09":                    {"Jane Doe"},
		"/admin/visits?from=2026-12-08&to=2026-12-08":    {"Jane Doe"},
		"/admin/visits?site=STL&from=2026-12-10":         {},
		"/admin/visits?site=NYC&q=doe&from=2026-12-01":   {"Jane Doe"},
		"/admin/visits?q=%25":                            {},
		"/admin/visits?q=nobody":                         {},
		"/admin/visits?from=2026-12-11&to=2026-12-31":    {},
		"/admin/visits?q=" + url.QueryEscape("' OR 1=1"): {},
	}
	for target, want := range tests {
		body := rows(target)
		for _, name := range []string{"Jane Doe", "Raj Patel", "Mallory"} {
			if got := strings.Contains(body, name); got != slices.Contains(want, name) {
				t.Errorf("GET %s: %s listed = %v, want the opposite", target, name, got)
			}
		}
		if len(want) == 0 && !strings.Contains(body, "No matching visits") {
			t.Errorf("GET %s: the page does not contain \"No matching visits\"", target)
		}
	}
	// A date is interpreted in the time zone of the selected site.
	if !strings.Contains(rows("/admin/visits?site=STL&to=2026-12-09"), "Nora Late") {
		t.Error("a search for site=STL up to 2026-12-09 does not list Nora Late, who checked in at 11:30 PM on the 9th in the time zone of STL")
	}
	for _, target := range []string{"/admin/visits?from=yesterday", "/admin/visits?to=12/10/2026", "/admin/visits?site=XYZ"} {
		if w := f.request("GET", target, session, nil); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Invalid search") {
			t.Errorf("GET %s: status %d, want 400 and \"Invalid search\"", target, w.Code)
		}
	}
	// The log names the route and the admin, and never the search terms.
	if strings.Contains(f.logs.String(), "initech") || strings.Contains(f.logs.String(), "Jane") {
		t.Errorf("the log contains a search term or a guest's name: %s", f.logs)
	}
}

func TestVisitRecordPage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", start)
	// A newer NDA: the record keeps the version the guest agreed to.
	if _, err := f.store.PublishNDA(t.Context(), "A newer text.", "admin@example.com", start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.store.CheckOut(t.Context(), f.kiosk, storetest.VisitID(1), start.Add(-time.Hour), start.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	record, err := f.store.Record(t.Context(), storetest.VisitID(1))
	if err != nil {
		t.Fatal(err)
	}

	w := f.request("GET", "/admin/visits/"+storetest.VisitID(1), session, nil)
	body := w.Body.String()
	for _, want := range []string{
		"Jane Doe of Acme accepted Agreement version 1 at NYC on Dec 10, 2026, 12:00:00 PM.",
		"<p>Keep it confidential.</p>", "<p>All of it.</p>",
		f.nda.SHA256, "first@example.com",
		"guest@example.org", "Sam Host", "Meeting", "Front lobby (Kiosk 1)",
		"Checked out, Dec 10, 2026, 2:00:00 PM",
		record.Events[0].RowHash, record.Events[1].RowHash, record.Events[0].DetailDigest,
		"Checked in; accepted the Agreement",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the visit record page does not contain %q", want)
		}
	}
	if w.Code != http.StatusOK {
		t.Errorf("the visit record page: status %d, want 200", w.Code)
	}
	if strings.Contains(body, "A newer text.") {
		t.Errorf("the visit record page contains \"A newer text.\", the NDA text that was published after the visit:\n%s", body)
	}
	if !strings.Contains(f.logs.String(), `"visit":"`+storetest.VisitID(1)+`"`) {
		t.Errorf("the log does not record the view with the visit's ID: %s", f.logs)
	}

	for _, target := range []string{"/admin/visits/" + storetest.VisitID(9), "/admin/visits/nonsense"} {
		if w := f.request("GET", target, session, nil); w.Code != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", target, w.Code)
		}
	}

	// After the purge the record still shows that the visit took place.
	if _, err := f.store.Purge(t.Context(), start.Add(time.Hour), start.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	purged := f.request("GET", "/admin/visits/"+storetest.VisitID(1), session, nil).Body.String()
	if strings.Contains(purged, "Jane") || strings.Contains(purged, "Acme") || strings.Contains(purged, "guest@example.org") {
		t.Errorf("the record page of a purged visit contains guest details: %s", purged)
	}
	for _, want := range []string{"A guest (details purged) accepted Agreement version 1", "Guest details purged (retention period ended)", record.Events[0].RowHash} {
		if !strings.Contains(purged, want) {
			t.Errorf("the record page of a purged visit does not contain %q", want)
		}
	}
	if list := f.request("GET", "/admin/visits", session, nil).Body.String(); !strings.Contains(list, "Details purged") {
		t.Error("the visit list does not show \"Details purged\" for the purged visit")
	}
	// The export says the details were purged, makes no claim about US
	// person status, and keeps the fields that show the visit happened.
	export, err := csv.NewReader(strings.NewReader(f.request("GET", "/admin/export.csv", session, nil).Body.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(export, func(row []string) bool { return row[0] == storetest.VisitID(1) })
	if at < 0 {
		t.Fatalf("the export has no row for the purged visit: %q", export)
	}
	if row := export[at]; strings.Join(row[3:9], "") != "" || row[13] != "yes" || row[2] == "" || row[10] == "" || row[11] == "" {
		t.Errorf("the export row for a purged visit: %q, want columns 3 to 8 empty, column 13 \"yes\" and columns 2, 10 and 11 filled", row)
	}
}

func TestExport(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "=HYPERLINK(\"http://evil.example\",\"Jane\")", "+1 Corp", start.Add(-48*time.Hour))
	f.checkIn(2, "Raj Patel", "@Initech", start)
	f.checkIn(3, "-Dash, \"Quote\"", "Acme", start)
	if _, err := f.store.AutoClose(t.Context(), "NYC", start.Add(-24*time.Hour), start.Add(-23*time.Hour)); err != nil {
		t.Fatal(err)
	}

	w := f.request("GET", "/admin/export.csv?from=2026-12-01&site=NYC", session, nil)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/csv; charset=utf-8" ||
		w.Header().Get("Content-Disposition") != `attachment; filename="visits-NYC-2026-12-01.csv"` {
		t.Fatalf("GET /admin/export.csv: status %d, headers %v, want 200, text/csv and the file name visits-NYC-2026-12-01.csv", w.Code, w.Header())
	}
	records, err := csv.NewReader(strings.NewReader(w.Body.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 4 || records[0][3] != "name" || len(records[0]) != 14 {
		t.Fatalf("the export: %v, want 4 rows of 14 columns with \"name\" as the header of column 3", records)
	}
	// Newest first. A guest-entered cell a spreadsheet would evaluate as a
	// formula starts with an apostrophe.
	if got := records[1][3]; got != `'-Dash, "Quote"` {
		t.Errorf("name in row 1: %q, want the name with an apostrophe before the leading minus sign", got)
	}
	if got := records[2][4]; got != "'@Initech" {
		t.Errorf("company in row 2: %q, want \"'@Initech\"", got)
	}
	jane := records[3]
	if jane[3] != `'=HYPERLINK("http://evil.example","Jane")` || jane[4] != "'+1 Corp" {
		t.Errorf("row 3: %q, want an apostrophe before the name that starts with = and before the company that starts with +", jane)
	}
	for _, record := range records[1:] {
		for i, value := range record {
			if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
				t.Errorf("cell %d starts with a character that begins a formula: %q", i, value)
			}
		}
	}
	// A visit the service closed is never shown as a guest's check-out.
	if jane[10] != "Closed by system" || jane[2] != "2026-12-08T12:00:00-05:00" || jane[11] != "2026-12-09T13:00:00-05:00" {
		t.Errorf("the row of the visit that the service closed: %q, want the state \"Closed by system\", check-in at 2026-12-08T12:00:00-05:00 and closed at 2026-12-09T13:00:00-05:00", jane)
	}
	if !strings.Contains(f.logs.String(), `"exported":3`) {
		t.Errorf("the log does not record the export with \"exported\":3: %s", f.logs)
	}

	if w := f.request("GET", "/admin/export.csv?from=soon", session, nil); w.Code != http.StatusBadRequest {
		t.Errorf("GET /admin/export.csv?from=soon: status %d, want 400", w.Code)
	}
}

func TestNDAHeadingIsSavedAndValidated(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	look := f.settings.Get().Look
	if page := f.request("GET", "/admin/nda", session, nil).Body.String(); !strings.Contains(page, `name="heading" value="Our confidentiality agreement"`) {
		t.Error("the NDA page does not show the default heading \"Our confidentiality agreement\"")
	}
	w := f.request("POST", "/admin/nda/heading", session, url.Values{"heading": {"  Site  access agreement "}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully saved the heading.`) ||
		!strings.Contains(w.Body.String(), `name="heading" value="Site access agreement"`) || f.settings.Get().Heading != "Site access agreement" {
		t.Errorf("saving a heading: status %d, stored heading %q, want 200, \"Successfully saved the heading.\" and \"Site access agreement\"", w.Code, f.settings.Get().Heading)
	}
	if !strings.Contains(f.logs.String(), `"changed":"agreement heading"`) {
		t.Errorf("the log of saving a heading lacks \"changed\":\"agreement heading\": %s", f.logs)
	}
	if f.settings.Get().Look == look {
		t.Error("saving a heading did not change the Look value of the settings, so the kiosks are not notified of the new heading")
	}
	if w := f.request("POST", "/admin/nda/heading", session, url.Values{"heading": {strings.Repeat("a", 81)}}); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), `role="alert">Heading must be at most 80 characters.`) {
		t.Errorf("saving a heading of 81 characters: status %d, want 400 and \"Heading must be at most 80 characters.\"", w.Code)
	}
	if w := f.request("POST", "/admin/nda/heading", session, url.Values{"heading": {" "}}); w.Code != http.StatusOK || f.settings.Get().Heading != settings.DefaultHeading {
		t.Errorf("saving a blank heading: status %d, stored heading %q, want 200 and the default heading", w.Code, f.settings.Get().Heading)
	}
	if list, _ := f.store.NDAs(t.Context()); len(list) != 1 {
		t.Errorf("saving a heading published an NDA version: %d versions, want 1", len(list))
	}
}

func TestPublishNDAText(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	page := f.request("GET", "/admin/nda", session, nil).Body.String()
	if !strings.Contains(page, "Agreement Version 1 (Current)") || !strings.Contains(page, "<p>All of it.</p>") || !strings.Contains(page, f.nda.SHA256) {
		t.Errorf("the NDA page does not show version 1 as current with its text and its SHA-256: %s", page)
	}

	refused := map[string]string{
		"   \r\n ": "Text is required",
		"Keep it confidential.\r\n\r\nAll of it.\r\n": "This text is already the current Agreement version",
	}
	for text, want := range refused {
		w := f.request("POST", "/admin/nda", session, url.Values{"text": {text}})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("publishing the text %q: status %d, want 400 and the error message for this text", text, w.Code)
		}
	}

	f.now = start.Add(10 * time.Minute)
	w := f.request("POST", "/admin/nda", session, url.Values{"text": {"  A newer text.\r\n\r\n<i>Second</i> paragraph.  "}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully published Agreement version 2.`) {
		t.Fatalf("publishing a new text: status %d, body %s, want 200 and \"Successfully published Agreement version 2.\"", w.Code, w.Body)
	}
	current, err := f.store.CurrentNDA(t.Context())
	if err != nil || current.ID != 2 || current.Body != "A newer text.\n\n<i>Second</i> paragraph." || current.PublishedBy != "admin@example.com" {
		t.Errorf("the current NDA after publishing: %+v, error %v, want version 2 with the trimmed text and LF line breaks, published by admin@example.com", current, err)
	}
	page = f.request("GET", "/admin/nda", session, nil).Body.String()
	for _, want := range []string{"Agreement Version 2 (Current)", "&lt;i&gt;Second&lt;/i&gt; paragraph.", "first@example.com", "admin@example.com", f.nda.SHA256, current.SHA256} {
		if !strings.Contains(page, want) {
			t.Errorf("the NDA page does not contain %q", want)
		}
	}
	if !strings.Contains(f.logs.String(), `"nda":2`) {
		t.Errorf("the log does not record the publication with \"nda\":2: %s", f.logs)
	}
	// A text over the size limit is rejected, not truncated.
	long := f.request("POST", "/admin/nda", session, url.Values{"text": {strings.Repeat("a", web.MaxBody)}})
	if long.Code != http.StatusRequestEntityTooLarge || !strings.Contains(long.Body.String(), "No Changes Saved") {
		t.Errorf("publishing a text over the request size limit: status %d, want 413 and \"No Changes Saved\"", long.Code)
	}
	if list, _ := f.store.NDAs(t.Context()); len(list) != 2 {
		t.Errorf("NDA versions: %d, want 2", len(list))
	}
}

func TestKiosks(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()

	w := f.request("POST", "/admin/kiosks", session, url.Values{"site": {"STL"}, "label": {"  Side   door "}})
	found := regexp.MustCompile(`<code class="big">([A-Z2-7]{8})</code>`).FindStringSubmatch(w.Body.String())
	if w.Code != http.StatusOK || found == nil || !strings.Contains(w.Body.String(), "Enroll Side door at STL") || !strings.Contains(w.Body.String(), "open <code>"+origin+"</code>") {
		t.Fatalf("creating a kiosk: status %d, body %s, want 200, an enrollment code, \"Enroll Side door at STL\" and the public address", w.Code, w.Body)
	}
	code := found[1]
	// The code appears only in this response, and nowhere afterwards.
	list := f.request("GET", "/admin/kiosks", session, nil).Body.String()
	if strings.Contains(list, code) || strings.Contains(f.logs.String(), code) || !strings.Contains(list, "Pending enrollment (code expires Dec 10, 2026, 12:10:00 PM)") {
		t.Errorf("the kiosk list or the log contains the enrollment code, or the list does not show the pending enrollment with its expiry: %s", list)
	}
	token, err := f.store.Enroll(t.Context(), code, nil, f.now)
	if err != nil {
		t.Fatalf("enrolling with the code from the page: %v", err)
	}

	refused := []url.Values{
		{"site": {"XYZ"}, "label": {"Lobby"}},
		{"site": {"NYC"}, "label": {"  "}},
		{"site": {"NYC"}, "label": {strings.Repeat("a", 51)}},
		{"site": {"NYC"}, "label": {"Lobby\u0000"}},
	}
	for _, form := range refused {
		if w := f.request("POST", "/admin/kiosks", session, form); w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), `class="big"`) {
			t.Errorf("creating a kiosk with the form %v: status %d, want 400 and no enrollment code", form, w.Code)
		}
	}

	w = f.request("POST", "/admin/kiosks/2/revoke", session, url.Values{})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully revoked the kiosk.`) {
		t.Fatalf("revoking kiosk 2: status %d, body %s, want 200 and \"Successfully revoked the kiosk.\"", w.Code, w.Body)
	}
	if _, err := f.store.KioskByToken(t.Context(), token); err == nil {
		t.Error("the token of the revoked kiosk is still accepted")
	}
	list = f.request("GET", "/admin/kiosks", session, nil).Body.String()
	if !strings.Contains(list, "Revoked Dec 10, 2026") || strings.Count(list, `/revoke"`) != 1 {
		t.Errorf("the kiosk list after the revocation does not show \"Revoked Dec 10, 2026\", or does not have exactly one revoke form left: %s", list)
	}
	for _, target := range []string{"/admin/kiosks/2/revoke", "/admin/kiosks/99/revoke", "/admin/kiosks/x/revoke"} {
		if w := f.request("POST", target, session, url.Values{}); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), `role="alert">Failed to revoke the kiosk: `) {
			t.Errorf("POST %s: status %d, want 404 and \"Failed to revoke the kiosk: \"", target, w.Code)
		}
	}
	if !strings.Contains(f.logs.String(), `"route":"POST /admin/kiosks/{id}/revoke","status":200`) || !strings.Contains(f.logs.String(), `"kiosk":2`) {
		t.Errorf("the log does not record the revocation of kiosk 2: %s", f.logs)
	}

	// Without a public address the device opens the address of the request.
	if err := f.settings.SaveGeneral(t.Context(), settings.General{}); err != nil {
		t.Fatal(err)
	}
	w = f.request("POST", "/admin/kiosks", session, url.Values{"site": {"NYC"}, "label": {"Lobby"}}, func(r *http.Request) { r.Host = "10.0.0.5:8443" })
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "open <code>https://10.0.0.5:8443</code>") {
		t.Errorf("creating a kiosk without a public address: status %d, body %s, want 200 and the address of the request", w.Code, w.Body)
	}
}

func TestVerifyAndAlertBanner(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", start)
	f.checkIn(2, "Raj Patel", "Initech", start)
	head, err := f.store.Head(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	f.checkIn(3, "Ana Silva", "", start)

	page := f.request("GET", "/admin/verify", session, nil).Body.String()
	newest, _ := f.store.Head(t.Context())
	if !strings.Contains(page, newest.Hash) || !strings.Contains(page, "<code>4</code>") {
		t.Errorf("the /admin/verify page does not show the chain head (its hash and the sequence number 4): %s", page)
	}

	verify := func(form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", "/admin/verify", session, form)
		return w.Code, w.Body.String()
	}
	if code, body := verify(url.Values{}); code != http.StatusOK || !strings.Contains(body, "Successfully verified 4 events.") {
		t.Errorf("Verify: status %d, body %s, want 200 and \"Successfully verified 4 events.\"", code, body)
	}
	if code, body := verify(url.Values{"seq": {"3"}, "hash": {" " + strings.ToUpper(head.Hash) + " "}}); code != http.StatusOK || !strings.Contains(body, "The recorded chain head is present") {
		t.Errorf("Verify against a recorded chain head: status %d, body %s, want 200 and \"The recorded chain head is present\"", code, body)
	}
	for _, form := range []url.Values{
		{"seq": {"2"}}, {"hash": {head.Hash}}, {"seq": {"two"}, "hash": {head.Hash}}, {"seq": {"2"}, "hash": {"xyz"}}, {"seq": {"0"}, "hash": {head.Hash}},
	} {
		if code, body := verify(form); code != http.StatusBadRequest || !strings.Contains(body, "Enter both a sequence number") {
			t.Errorf("Verify with the form %v: status %d, want 400 and \"Enter both a sequence number\"", form, code)
		}
	}
	if len(f.alerts.List()) != 0 {
		t.Fatalf("alerts before any Verify failed: %v, want none", f.alerts.List())
	}

	// A recorded head missing from the chain means the record was rewritten
	// or truncated.
	wrong := strings.Repeat("ab", 32)
	code, body := verify(url.Values{"seq": {"2"}, "hash": {wrong}})
	if code != http.StatusOK || !strings.Contains(body, "Failed to verify the visit log: 1 problem found in 4 events") || !strings.Contains(body, "Recorded chain head not found (event 2, hash "+wrong) {
		t.Errorf("Verify against a recorded chain head that the chain does not contain: status %d, body %s, want 200, \"Failed to verify the visit log: 1 problem found in 4 events\" and \"Recorded chain head not found\"", code, body)
	}
	if list := f.alerts.List(); len(list) != 1 || list[0] != web.ChainBroken {
		t.Errorf("alerts after the failed Verify: %v, want only web.ChainBroken", list)
	}
	// The banner is text on every page, for signed-in staff only.
	for _, target := range []string{"/admin/visits", "/admin/nda", "/admin/kiosks", "/admin/verify", "/admin/backup"} {
		if page := f.request("GET", target, session, nil).Body.String(); !strings.Contains(page, `class="alert"`) || !strings.Contains(page, "The visit log failed verification. Select Verify visit log on the Visit Log Integrity page for details.") {
			t.Errorf("%s does not show the alert banner for the failed verification", target)
		}
	}
	f.alerts.Set(web.UpdateFailed, true)
	f.alerts.Set(web.CertificateExpiring, true)
	f.alerts.Set(web.BackupFailed, true)
	if page := f.request("GET", "/admin/visits", session, nil).Body.String(); strings.Count(page, `class="alert"`) != 4 {
		t.Errorf("alert banners on /admin/visits with four alerts raised: %d, want 4", strings.Count(page, `class="alert"`))
	}
	f.request("POST", "/admin/logout", session, url.Values{})
	if out := f.request("GET", "/admin/login", session, nil).Body.String(); !strings.Contains(out, "Sign in") || strings.Contains(out, `class="alert"`) {
		t.Error("the sign-in page after the sign-out shows the alert banners, or does not contain \"Sign in\"")
	}

	// The missing head is checked again without being entered, so only a
	// head the chain holds clears the alert, and a Verify that passes.
	session = f.signIn()
	if _, body := verify(url.Values{}); !strings.Contains(body, "Recorded chain head not found (event 2, hash "+wrong) {
		t.Errorf("Verify without a recorded chain head after one was not found: body %s, want \"Recorded chain head not found\"", body)
	}
	if !slices.Contains(f.alerts.List(), web.ChainBroken) {
		t.Error("the web.ChainBroken alert was cleared by a Verify that checked the missing head again")
	}
	if _, body := verify(url.Values{"seq": {"3"}, "hash": {head.Hash}}); !strings.Contains(body, "Successfully verified") {
		t.Errorf("Verify against a recorded chain head the chain holds: body %s, want \"Successfully verified\"", body)
	}
	if slices.Contains(f.alerts.List(), web.ChainBroken) {
		t.Error("the web.ChainBroken alert is still raised after a Verify that passed")
	}
	if !strings.Contains(f.logs.String(), `"events":4,"problems":1`) {
		t.Errorf("the log does not record the failed Verify with \"events\":4,\"problems\":1: %s", f.logs)
	}
}

// A page's script-marked refreshes are answered but are not session use: a
// session that gets only those expires like an idle one.
func TestPollingDoesNotExtendSession(t *testing.T) {
	t.Parallel()
	f := setup(t)
	watched, used := f.signIn(), f.signIn()
	byScript := func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", "empty") }
	f.now = f.now.Add(20 * time.Minute)
	if w := f.request("GET", "/admin/", watched, nil, byScript); w.Code != http.StatusOK {
		t.Fatalf("GET /admin/ from a script, 20 minutes after the sign-in: status %d, want 200", w.Code)
	}
	if w := f.request("GET", "/admin/", used, nil); w.Code != http.StatusOK {
		t.Fatalf("GET /admin/ as a page load, 20 minutes after the sign-in: status %d, want 200", w.Code)
	}
	f.now = f.now.Add(20 * time.Minute)
	if w := f.request("GET", "/admin/", watched, nil, byScript); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/login" {
		t.Errorf("a session that received only script requests for 40 minutes: status %d, want 303 to /admin/login", w.Code)
	}
	if w := f.request("GET", "/admin/", used, nil); w.Code != http.StatusOK {
		t.Errorf("a session whose last page load was 20 minutes ago: status %d, want 200", w.Code)
	}
	// A POST from a script still counts as use: only its polls do not.
	f.now = f.now.Add(20 * time.Minute)
	if w := f.request("POST", "/admin/setup/dismiss", used, url.Values{}, byScript); sessionEnded(w) {
		t.Fatal("a POST from a script, 20 minutes after the last page load, was refused: the session expired early")
	}
	f.now = f.now.Add(20 * time.Minute)
	if w := f.request("GET", "/admin/", used, nil); w.Code != http.StatusOK {
		t.Errorf("a session whose script sent a POST 20 minutes ago: status %d, want 200", w.Code)
	}
}

// installCaddy puts a build of the web server in use that has as many modules
// as a real one, with names as long, and leaves the lists of what is newer,
// in which each mark occurs.
func (f *fixture) installCaddy(build string) {
	f.t.Helper()
	const longest, version = "exporters/otlp/otlpmetric/otlpmetrichttp", " v0.0.0-20230129092748-24d4a6f8daec "
	inputs, list := &strings.Builder{}, &strings.Builder{}
	inputs.WriteString("go-1.27.5-r0 x86_64\nGOFIPS140=v1.26.0-cd900eea\nexample.org/otel/" + longest + version + "h1:a=\n")
	list.WriteString("example.org/otel/" + longest + version + "v1.44.0 held https://github.com/open-telemetry/opentelemetry-go " + longest + "\n")
	for i := range 150 {
		module := fmt.Sprintf("example.org/cloud/library-%03d v1.0.0 ", i)
		inputs.WriteString(module + "h1:a=\n")
		list.WriteString(module + []string{"- - ", "v1.1.0 - "}[(i+1)/150] + fmt.Sprintf("https://github.com/GoogleCloudPlatform/application-library-%03d -\n", i))
	}
	programs, release := filepath.Join(f.installed, "usr/local/lib/caddy"), filepath.Join(f.installed, "etc/alpine-release")
	if err := errors.Join(os.MkdirAll(filepath.Join(programs, build), 0o755), os.Symlink(build, filepath.Join(programs, "current")),
		os.MkdirAll(filepath.Dir(release), 0o755), os.WriteFile(release, []byte("3.25.1\n"), 0o644),
		os.WriteFile(filepath.Join(programs, build, "inputs"), []byte(inputs.String()), 0o644),
		os.WriteFile(filepath.Join(f.answers, system.CaddyFile), []byte(list.String()), 0o644),
		os.WriteFile(filepath.Join(f.answers, system.PackagesFile), []byte("updated alpine-release 3.25.0 3.25.1\n"), 0o644)); err != nil {
		f.t.Fatal(err)
	}
}

// The staff pages load one script, this build's module, and nothing inline or
// from another host. A link that a reader follows to one does not tell it
// from where.
func TestAdminPagesSetSecurityHeadersAndNoInlineCode(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", start)
	module := `<script type="module" src="/static/` + version + `/admin.js"></script>`
	inline := []*regexp.Regexp{
		regexp.MustCompile(`<script`),
		regexp.MustCompile(`<style`),
		regexp.MustCompile(`\sstyle=`),
		regexp.MustCompile(`\son[a-z]+=`),
		regexp.MustCompile(`(?:src|href|action)="(?:https?:)?//`),
	}
	link := regexp.MustCompile(`<a href="https://[^"]*" rel="noreferrer">`)
	// Every page of the route table, so that a new page is held to this too.
	// The other GET routes answer with a file or a redirect.
	files := strings.Fields("/admin/login/oidc /admin/callback /admin/export.csv /admin/backup/download" +
		" /admin/m365/certificate.cer /admin/m365/teams.zip /admin/certificate/request.csr /admin/log/download")
	for _, route := range adminRoutes {
		target := route.path
		if route.method != "GET" || slices.Contains(files, target) {
			continue
		}
		w := f.request("GET", target, session, nil)
		if w.Code != http.StatusOK {
			t.Errorf("GET %s: status %d, want 200", target, w.Code)
		}
		if w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s: headers %v, want a Content-Security-Policy, Cache-Control: no-store and X-Content-Type-Options: nosniff", target, w.Header())
		}
		body := w.Body.String()
		if strings.Count(body, module) != 1 {
			t.Errorf("%s does not load the admin.js module of this build exactly once", target)
		}
		body = link.ReplaceAllString(strings.Replace(body, module, "", 1), "<a>")
		for _, pattern := range inline {
			if found := pattern.FindString(body); found != "" {
				t.Errorf("%s contains %q: an inline script, style or event handler, or a URL on another host", target, found)
			}
		}
	}
}

// The banner, whose words the alert email uses too, names the limit at which
// the service raises the alert.
func TestDiskAlertNamesTheLimit(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.alerts.Set(web.DiskLow, true)
	page := f.request("GET", "/admin/visits", f.signIn(), nil).Body.String()
	if words := f.admin.AlertSays(web.DiskLow); words != "The server has less than 500 MB of free disk space. When the disk is full, check-ins and sign-ins fail. Enlarge the disk or free space on it." || !strings.Contains(page, words) {
		t.Errorf("the text of the disk alert is %q; it differs from the expected text or is not shown on /admin/visits: %s", words, page)
	}
}
