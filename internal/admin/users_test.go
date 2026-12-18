package admin

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/backup"
	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// chosen is the password every local account in these tests has set.
const chosen = "correct horse battery"

var passwords = auth.Passwords{Rounds: 1000}

// local creates a local account whose password is already set, and assigns
// the given sites to a Host.
func (f *fixture) local(signIn, role string, sites ...string) store.User {
	f.t.Helper()
	ctx := f.t.Context()
	hash, err := passwords.Hash(chosen)
	if err != nil {
		f.t.Fatal(err)
	}
	user, err := f.store.CreateLocalUser(ctx, signIn, "The "+signIn, role, hash, f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.store.SetUserPassword(ctx, user.ID, hash, false, ""); err != nil {
		f.t.Fatal(err)
	}
	if err := f.store.SetUserSites(ctx, user.ID, sites); err != nil {
		f.t.Fatal(err)
	}
	if user, err = f.store.User(ctx, user.ID); err != nil {
		f.t.Fatal(err)
	}
	return user
}

// from sets the client address that Caddy would report for a request.
func from(address string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("X-Forwarded-For", address) }
}

// post sends the sign-in form, each time from a new address, so that only a
// test of the rate limit reaches the limit.
func (f *fixture) post(name, password, code string) *httptest.ResponseRecorder {
	f.t.Helper()
	f.addresses++
	form := url.Values{"name": {name}, "password": {password}, "code": {code}}
	return f.request("POST", "/admin/login", nil, form, from(fmt.Sprintf("198.51.100.%d", f.addresses)))
}

// as signs a local account in and returns its session's cookies.
func (f *fixture) as(name string) map[string]string {
	f.t.Helper()
	w := f.post(name, chosen, "")
	session := cookie(w, "__Host-admin")
	if w.Code != http.StatusSeeOther || session == nil {
		f.t.Fatalf("signing in as %s: status %d, want 303 and a session cookie; body %s", name, w.Code, w.Body)
	}
	return map[string]string{"__Host-admin": session.Value}
}

func TestEveryRouteDeclaresRequiredRole(t *testing.T) {
	t.Parallel()
	f := setup(t)
	var listed, served []string
	for _, route := range adminRoutes {
		listed = append(listed, fmt.Sprintf("%s %s %d", route.method, route.pattern, route.needs))
	}
	for _, route := range f.admin.routes() {
		served = append(served, fmt.Sprintf("%s %d", route.pattern, route.needs))
		if (route.needs == anyone) != (route.open != nil) || (route.needs == anyone) == (route.run != nil) {
			t.Errorf("route %s: a route that requires no sign-in must have only the open handler, and every other route only the handler that takes a user", route.pattern)
		}
	}
	slices.Sort(listed)
	slices.Sort(served)
	if !slices.Equal(listed, served) {
		t.Errorf("the handler's routes and the adminRoutes table differ; the handler serves\n%s\nand adminRoutes lists\n%s", strings.Join(served, "\n"), strings.Join(listed, "\n"))
	}
}

func TestRoutesEnforceRequiredRole(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(1, "Jane Doe", "Acme", f.now)
	f.local("boss", store.RoleAdministrator)
	f.local("here", store.RoleHost, "NYC")
	f.local("there", store.RoleHost, "STL")
	gone := f.local("gone", store.RoleHost, "NYC")
	hash, _ := passwords.Hash(chosen)
	if _, err := f.store.CreateLocalUser(ctx, "held", "The held", store.RoleAdministrator, hash, f.now); err != nil {
		t.Fatal(err)
	}

	sessions := map[string]map[string]string{}
	for _, name := range []string{"boss", "here", "there", "gone", "held"} {
		sessions[name] = f.as(name)
	}
	if err := f.store.SetUserDisabled(ctx, gone.ID, true); err != nil {
		t.Fatal(err)
	}
	before, _ := f.store.Users(ctx)

	walk := func(who string, expect func(needs int, w *httptest.ResponseRecorder) bool) {
		t.Helper()
		for _, route := range adminRoutes {
			if route.needs == anyone {
				continue
			}
			form := routeForm()
			if route.method == "GET" {
				form = nil
			}
			if w := f.request(route.method, route.path, sessions[who], form); !expect(route.needs, w) {
				t.Errorf("signed in as %s, %s %s: unexpected status %d, Location %q", who, route.method, route.path, w.Code, w.Header().Get("Location"))
			}
		}
	}
	away := func(w *httptest.ResponseRecorder, to string) bool {
		return w.Code == http.StatusSeeOther && w.Header().Get("Location") == to && w.Body.Len() < 100
	}
	host := func(needs int, w *httptest.ResponseRecorder) bool {
		if needs == admin {
			return w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), "requires the Administrator role")
		}
		return w.Code != http.StatusForbidden && !away(w, "/admin/login")
	}
	walk("here", host)
	walk("there", host)
	walk("gone", func(_ int, w *httptest.ResponseRecorder) bool { return away(w, "/admin/login") })
	// An account that must change its password reaches only its own
	// Account page.
	walk("held", func(needs int, w *httptest.ResponseRecorder) bool {
		if needs == self {
			return w.Code == http.StatusOK || w.Code == http.StatusBadRequest
		}
		return away(w, "/admin/account")
	})

	// Nothing that was refused changed anything.
	if list, _ := f.store.NDAs(ctx); len(list) != 1 {
		t.Errorf("NDA texts after the rejected requests: %d, want 1", len(list))
	}
	if list, _ := f.store.Kiosks(ctx); len(list) != 1 || !list[0].RevokedAt.IsZero() {
		t.Errorf("kiosks after the rejected requests: %+v, want one kiosk that is not revoked", list)
	}
	if f.backups.Settings().Schedule != backup.Off || !f.backups.Last().At.IsZero() || f.restarts != 0 {
		t.Errorf("backups after the rejected requests: settings %+v, last result %+v, %d restarts, want the schedule off, no backup and 0 restarts", f.backups.Settings(), f.backups.Last(), f.restarts)
	}
	if now := f.sources.Settings(); now.RequireFactor || now.LDAP.On {
		t.Errorf("the rejected requests changed the sign-in sources: %+v", now)
	}
	if now := f.settings.Get(); len(now.Sites) != 2 || now.Organization != "" || now.RetentionDays() != 365 || now.Theme != web.DefaultTheme() || now.Welcome != "" || now.Background != "none" || now.Media != (media.Shown{}) {
		t.Errorf("the rejected requests changed the settings: %+v", now)
	}
	if after, _ := f.store.Users(ctx); !reflect.DeepEqual(before, after) {
		t.Errorf("the rejected requests changed the users; before:\n%+v\nafter:\n%+v", before, after)
	}
	if !strings.Contains(f.logs.String(), `"refused":"not an Administrator"`) || !strings.Contains(f.logs.String(), `"admin":"The here","user":`) {
		t.Errorf("the log does not record which user was rejected for not being an Administrator: %s", f.logs)
	}

	// An Administrator is allowed on every route and gets a page back: no
	// action redirects.
	walk("boss", func(_ int, w *httptest.ResponseRecorder) bool {
		return w.Code != http.StatusForbidden && w.Code != http.StatusSeeOther
	})
	if after, _ := f.store.Users(ctx); len(after) != len(before)+1 {
		t.Errorf("users after the Administrator's requests: %d, want one more than before (the form creates an account)", len(after))
	}
}

func TestHostSeesOnlyAssignedSites(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(1, "Jane Doe", "Acme", f.now)
	f.local("here", store.RoleHost, "NYC")
	f.local("there", store.RoleHost, "STL")
	f.local("both", store.RoleHost, "NYC", "STL")
	f.local("nowhere", store.RoleHost)
	f.alerts.Set(web.ChainBroken, true)

	tests := []struct {
		name          string
		sees          bool
		sites, others []string
	}{
		{"here", true, []string{"NYC"}, []string{"STL"}},
		{"there", false, []string{"STL"}, []string{"NYC"}},
		{"both", true, []string{"NYC", "STL"}, nil},
		{"nowhere", false, nil, []string{"NYC", "STL"}},
	}
	for _, tt := range tests {
		session := f.as(tt.name)
		list := f.request("GET", "/admin/visits", session, nil)
		if named := strings.Contains(list.Body.String(), "Jane Doe"); list.Code != http.StatusOK || named != tt.sees {
			t.Errorf("Host %s: GET /admin/visits: status %d, the list names the guest: %v; want 200, and the list names the guest: %v", tt.name, list.Code, named, tt.sees)
		}
		record := f.request("GET", "/admin/visits/"+id(1), session, nil)
		if want := map[bool]int{true: http.StatusOK, false: http.StatusNotFound}[tt.sees]; record.Code != want || strings.Contains(record.Body.String(), "Jane Doe") != tt.sees {
			t.Errorf("Host %s: GET /admin/visits/{id}: status %d, want 200 with the guest's name for an assigned site and 404 otherwise", tt.name, record.Code)
		}
		export := f.request("GET", "/admin/export.csv", session, nil)
		if export.Code != http.StatusOK || strings.Contains(export.Body.String(), "Jane Doe") != tt.sees {
			t.Errorf("Host %s: GET /admin/export.csv: status %d, want 200 and the guest listed only for an assigned site; body %s", tt.name, export.Code, export.Body)
		}
		// The site filter offers the Host's sites and accepts no others.
		for _, site := range tt.sites {
			if !strings.Contains(list.Body.String(), `<option value="`+site+`"`) {
				t.Errorf("Host %s: the site filter lacks the assigned site %s", tt.name, site)
			}
			if w := f.request("GET", "/admin/visits?site="+site, session, nil); w.Code != http.StatusOK {
				t.Errorf("Host %s: GET /admin/visits?site=%s: status %d, want 200", tt.name, site, w.Code)
			}
		}
		for _, site := range tt.others {
			if strings.Contains(list.Body.String(), `<option value="`+site+`"`) {
				t.Errorf("Host %s: the site filter offers the unassigned site %s", tt.name, site)
			}
			for _, target := range []string{"/admin/visits?site=", "/admin/export.csv?site="} {
				if w := f.request("GET", target+site, session, nil); w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "Jane Doe") {
					t.Errorf("Host %s: GET %s%s: status %d, want 400 and no guest name", tt.name, target, site, w.Code)
				}
			}
		}
		// A Host's pages show only what a Host may use: no Administrator page
		// in the navigation, no alert, and nothing about backups.
		page := list.Body.String()
		for _, absent := range []string{`href="/admin/nda"`, `href="/admin/users"`, `href="/admin/backup"`, `class="alert"`, `class="notice"`} {
			if strings.Contains(page, absent) {
				t.Errorf("Host %s: the page contains %s, which a Host must not see", tt.name, absent)
			}
		}
		if !strings.Contains(page, `href="/admin/account"`) || !strings.Contains(page, "The "+tt.name) {
			t.Errorf("Host %s: the page lacks the link to /admin/account or the account's display name", tt.name)
		}
	}
}

func TestPasswordSignIn(t *testing.T) {
	t.Parallel()
	f := setup(t)
	user := f.local("boss", store.RoleAdministrator)

	page := f.request("GET", "/admin/login", nil, nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="/admin/login"`) || !strings.Contains(page.Body.String(), "Sign in with Microsoft") {
		t.Fatalf("GET /admin/login: status %d, want 200 with the password form and \"Sign in with Microsoft\"; body %s", page.Code, page.Body)
	}

	w := f.post(" Boss ", chosen, "")
	session := cookie(w, "__Host-admin")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/" || session == nil ||
		!session.Secure || !session.HttpOnly || session.SameSite != http.SameSiteLaxMode || session.MaxAge != 8*60*60 {
		t.Fatalf("password sign-in: status %d, session cookie %+v, want 303 to /admin/ and a Secure, HttpOnly, SameSite=Lax cookie with Max-Age 28800", w.Code, session)
	}
	if !strings.Contains(f.logs.String(), `"admin":"The boss","user":`) || !strings.Contains(f.logs.String(), `"signed_in":"local"`) {
		t.Errorf("the log does not record the local sign-in with the account's name: %s", f.logs)
	}
	if seen, _ := f.store.User(t.Context(), user.ID); !seen.SeenAt.Equal(f.now) {
		t.Errorf("the account's last sign-in time: %v, want the time of the sign-in", seen.SeenAt)
	}

	// Whatever is wrong, the response is the same.
	if err := f.store.SetUserDisabled(t.Context(), f.local("off", store.RoleHost).ID, true); err != nil {
		t.Fatal(err)
	}
	var answers []string
	for name, try := range map[string][2]string{
		"a wrong password":             {"boss", "not the password"},
		"an empty password":            {"boss", ""},
		"an unknown username":          {"nobody", chosen},
		"an empty username":            {"", chosen},
		"a disabled account":           {"off", chosen},
		"the name of an Entra ID user": {"admin@example.com", chosen},
	} {
		w := f.post(try[0], try[1], "")
		// The error appears in the page, between its title and its form.
		if w.Code != http.StatusUnauthorized || cookie(w, "__Host-admin") != nil ||
			!strings.Contains(w.Body.String(), "</hgroup>\n<p class=\"problem\" role=\"alert\">Incorrect username, password, or verification code.</p>") {
			t.Errorf("sign-in with %s: status %d, want 401, no session cookie and the generic error message; body %s", name, w.Code, w.Body)
		}
		// The pages differ only in the name they echo back.
		answers = append(answers, strings.Replace(w.Body.String(), `value="`+try[0]+`"`, "", 1))
	}
	slices.Sort(answers)
	if len(slices.Compact(answers)) != 1 {
		t.Error("the pages of the rejected sign-ins differ, so they reveal which part was wrong")
	}
	// The form gets the typed name back, up to the longest name an account
	// can have. A longer name is dropped.
	for _, n := range []int{maxName, maxName + 1} {
		name := strings.Repeat("n", n)
		w := f.post(name, chosen, "")
		if back := strings.Contains(w.Body.String(), `value="`+name+`"`); w.Code != http.StatusUnauthorized || back != (n == maxName) {
			t.Errorf("sign-in with an unknown name of %d characters: status %d, the name is returned to the form: %v; want 401 and the name returned only if it has at most %d characters", n, w.Code, back, maxName)
		}
	}
	for _, why := range []string{"wrong password", "no such account", "the account is disabled"} {
		if !strings.Contains(f.logs.String(), `"refused":"`+why+`"`) {
			t.Errorf("the log lacks a sign-in rejected with the reason %q", why)
		}
	}
	// The log entry for a failed attempt on an existing account names the
	// account; a name that matches no account is not logged.
	for line := range strings.Lines(f.logs.String()) {
		refused := strings.Contains(line, `"refused":"wrong password"`) || strings.Contains(line, `"refused":"the account is disabled"`)
		if refused && !strings.Contains(line, `"admin":`) {
			t.Errorf("the log line of a rejected attempt on an existing account lacks the account's name: %s", line)
		}
	}
	if strings.Contains(f.logs.String(), "nobody") {
		t.Error("the log contains a username that matches no account")
	}
	if strings.Contains(f.logs.String(), chosen) || strings.Contains(f.logs.String(), "not the password") {
		t.Error("the log contains a password")
	}
}

func TestSignInRateLimitPerNameAndAddress(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	try := func(name, password, address string) int {
		return f.request("POST", "/admin/login", nil, url.Values{"name": {name}, "password": {password}}, from(address)).Code
	}
	// Five attempts at one name, from five addresses; the sixth is refused
	// even with the right password.
	for i := range 5 {
		if code := try("boss", "a wrong password", fmt.Sprintf("203.0.113.%d", i)); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d at one name with a wrong password: status %d, want 401", i, code)
		}
	}
	if code := try("boss", chosen, "203.0.113.99"); code != http.StatusTooManyRequests {
		t.Errorf("sixth attempt at one name, with the right password: status %d, want 429", code)
	}
	// Twenty names from one address; the next name is refused.
	for i := range 20 {
		if code := try(fmt.Sprintf("name%d", i), "a wrong password", "192.0.2.7"); code != http.StatusUnauthorized {
			t.Fatalf("name %d from one address: status %d, want 401", i, code)
		}
	}
	if code := try("another", chosen, "192.0.2.7"); code != http.StatusTooManyRequests {
		t.Errorf("twenty-first name from one address: status %d, want 429", code)
	}
	if !strings.Contains(f.logs.String(), `"refused":"too many sign-in attempts"`) {
		t.Errorf("the log does not record a sign-in rejected for too many sign-in attempts: %s", f.logs)
	}
	// Ten minutes later the name can sign in.
	f.now = f.now.Add(10 * time.Minute)
	if code := try("boss", chosen, "203.0.113.99"); code != http.StatusSeeOther {
		t.Errorf("sign-in ten minutes after the limit was reached: status %d, want 303", code)
	}
}

// A flood of made-up names cannot keep another name from signing in. The
// limit per name has room for every name that the limit per address lets
// through in one window, so it is never full. A limiter of the default size
// would be full after 52 addresses, at twenty attempts each.
func TestFloodOfNamesLeavesOtherNamesTheirSignIn(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	// The names are counted at the limiter itself: a sign-in request for each
	// name would hash a password.
	for i := range signInsPerAddress * web.LimiterKeys {
		if !f.admin.byName.Allow("flood"+strconv.Itoa(i), f.now) {
			t.Fatalf("name %d of a flood was not counted, want room for every name the address limit lets through", i+1)
		}
	}
	w := f.request("POST", "/admin/login", nil, url.Values{"name": {"boss"}, "password": {chosen}}, from("203.0.113.5"))
	if w.Code != http.StatusSeeOther {
		t.Errorf("sign-in with the right password during a flood of other names: status %d, want 303", w.Code)
	}
}

// The Account page allows five checks of the current password in ten
// minutes, the same limit as for one name at sign-in. A new password that
// is rejected on its own merits checks nothing and is not counted.
func TestAccountPageRateLimitsPasswordChecks(t *testing.T) {
	t.Parallel()
	f := setup(t)
	hash, _ := passwords.Hash(auth.DefaultPassword)
	if made, err := f.store.EnsureFirstUser(t.Context(), auth.DefaultUser, hash, f.now); err != nil || !made {
		t.Fatalf("EnsureFirstUser for the default account: created %v, error %v; want created true and no error", made, err)
	}
	session := map[string]string{"__Host-admin": cookie(f.post("admin", "password", ""), "__Host-admin").Value}
	change := func(current, password string) (int, string) {
		t.Helper()
		w := f.request("POST", "/admin/account", session, url.Values{"action": {"password"}, "current": {current}, "new": {password}, "again": {password}})
		return w.Code, w.Body.String()
	}
	for range 10 {
		if code, body := change("password", "short"); code != http.StatusBadRequest || !strings.Contains(body, "at least 12 characters") {
			t.Fatalf("changing to a new password that is too short: status %d, want 400 with \"at least 12 characters\"; body %s", code, body)
		}
	}
	for i := range 5 {
		if code, body := change("a wrong password", chosen); code != http.StatusBadRequest || !strings.Contains(body, "The current password is incorrect") {
			t.Fatalf("password change %d with a wrong current password: status %d, want 400 with \"The current password is incorrect\"; body %s", i+1, code, body)
		}
	}
	if code, body := change("password", chosen); code != http.StatusBadRequest || !strings.Contains(body, "Too many attempts. Try again in 10 minutes.") {
		t.Fatalf("sixth password check, with the right current password: status %d, want 400 with \"Too many attempts. Try again in 10 minutes.\"; body %s", code, body)
	}
	f.now = f.now.Add(10 * time.Minute)
	if code, body := change("password", chosen); code != http.StatusOK || !strings.Contains(body, "Successfully changed the password") {
		t.Errorf("password change ten minutes later: status %d, want 200 with \"Successfully changed the password\"; body %s", code, body)
	}
}

func TestTemporaryPasswordAllowsOnlyAccountPage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	// The first account, as on a fresh install.
	hash, _ := passwords.Hash(auth.DefaultPassword)
	if made, err := f.store.EnsureFirstUser(ctx, auth.DefaultUser, hash, f.now); err != nil || !made {
		t.Fatalf("EnsureFirstUser for the default account: created %v, error %v; want created true and no error", made, err)
	}
	f.alerts.Set(web.DefaultPassword, true)

	w := f.post("admin", "password", "")
	if w.Code != http.StatusSeeOther || cookie(w, "__Host-admin") == nil {
		t.Fatalf("sign-in with the default password: status %d, want 303 and a session cookie; body %s", w.Code, w.Body)
	}
	session := map[string]string{"__Host-admin": cookie(w, "__Host-admin").Value}
	if page := f.request("GET", "/admin/visits", session, nil); page.Code != http.StatusSeeOther || page.Header().Get("Location") != "/admin/account" {
		t.Fatalf("GET /admin/visits with a password that must be changed: status %d, Location %q, want 303 to /admin/account", page.Code, page.Header().Get("Location"))
	}
	page := f.request("GET", "/admin/account", session, nil).Body.String()
	if !strings.Contains(page, "Change the password to continue") || strings.Contains(page, "<nav") || strings.Contains(page, `class="qr"`) || strings.Contains(page, `class="alert"`) {
		t.Errorf("the Account page of an account that must change its password lacks \"Change the password to continue\", or shows the navigation, a QR code or an alert: %s", page)
	}

	change := func(current, password, again string) (int, string) {
		t.Helper()
		w := f.request("POST", "/admin/account", session, url.Values{"action": {"password"}, "current": {current}, "new": {password}, "again": {again}})
		return w.Code, w.Body.String()
	}
	refusals := map[string][3]string{
		"The current password is incorrect":             {"not it", chosen, chosen},
		"The new passwords do not match":                {"password", chosen, chosen + "!"},
		"The password must be at least 12 characters":   {"password", "short", "short"},
		"The password must be at most 128 characters":   {"password", strings.Repeat("x", 129), strings.Repeat("x", 129)},
		"The password contains invalid characters":      {"password", "twelve chars \xff\xfe", "twelve chars \xff\xfe"},
		"This action is not available for this account": {"", "", ""},
	}
	for want, try := range refusals {
		var code int
		var body string
		switch {
		case strings.HasPrefix(want, "This action"):
			w := f.request("POST", "/admin/account", session, url.Values{"action": {"factor-off"}, "code": {"123456"}})
			code, body = w.Code, w.Body.String()
		default:
			code, body = change(try[0], try[1], try[2])
		}
		if code != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Errorf("expected the error %q: status %d, want 400; body %s", want, code, body)
		}
	}
	// An account that must still change its password is not offered a
	// second factor and cannot enable one.
	early := auth.NewKey()
	if w := f.request("POST", "/admin/account", session, url.Values{"action": {"factor-on"}, "key": {auth.KeyText(early)}, "code": {auth.Code(early, f.now)}, "current": {"password"}}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "This action is not available for this account") {
		t.Errorf("enabling two-factor authentication on an account that must change its password: status %d, want 400 with \"This action is not available for this account\"", w.Code)
	}
	if still, _ := f.store.UserBySubject(ctx, store.SourceLocal, "admin"); !still.MustChange || !passwords.Check(still.Password, "password") || still.TOTPKey != nil {
		t.Fatalf("a rejected request changed the account: %+v", still)
	}

	// A second session of the account, which the password change ends.
	other := f.post("admin", "password", "")
	code, body := change("password", chosen, chosen)
	if code != http.StatusOK || !strings.Contains(body, "Successfully changed the password") || !strings.Contains(body, "<nav") || !strings.Contains(body, `class="qr"`) {
		t.Fatalf("changing the password: status %d, want 200 with \"Successfully changed the password\", the navigation and a QR code; body %s", code, body)
	}
	if len(f.alerts.List()) != 0 {
		t.Errorf("alerts after the password change: %v, want none", f.alerts.List())
	}
	if w := f.request("GET", "/admin/visits", session, nil); w.Code != http.StatusOK {
		t.Errorf("GET /admin/visits with the session that changed the password: status %d, want 200", w.Code)
	}
	if w := f.request("GET", "/admin/account", map[string]string{"__Host-admin": cookie(other, "__Host-admin").Value}, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/login" {
		t.Errorf("GET /admin/account with the account's other session after the password change: status %d, want 303 to /admin/login", w.Code)
	}
	if w := f.post("admin", "password", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("sign-in with the default password after the password change: status %d, want 401", w.Code)
	}
	if code, body := change(chosen, chosen, chosen); code != http.StatusBadRequest || !strings.Contains(body, "The new password must differ from the current one") {
		t.Errorf("changing the password to the current password: status %d, want 400 with \"The new password must differ from the current one\"", code)
	}
	for want, form := range map[string]url.Values{
		"The form has expired. Use the key displayed on this page":                   {"action": {"factor-on"}, "key": {"not a key"}, "code": {"123456"}, "current": {chosen}},
		"Incorrect verification code. Enter the code currently displayed in the app": {"action": {"factor-on"}, "key": {auth.KeyText(auth.NewKey())}, "code": {"abc"}, "current": {chosen}},
	} {
		if w := f.request("POST", "/admin/account", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("expected the error %q: status %d, want 400", want, w.Code)
		}
	}
	if strings.Contains(f.logs.String(), chosen) {
		t.Error("the log contains a password")
	}
}

var (
	keyOnPage = regexp.MustCompile(`<code class="key">([A-Z2-7]+)</code>`)
	qrOnPage  = regexp.MustCompile(`<svg class="qr" viewBox="0 0 (\d+) (\d+)"[^>]*><rect width="\d+" height="\d+"/><path d="((?:M\d+ \d+h1v1h-1z)+)"/></svg>`)
)

func TestTwoFactorAuthentication(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	user := f.local("boss", store.RoleAdministrator)
	session := f.as("boss")

	// The page offers a key as a QR code and as text, with a new key on each
	// load until one is enrolled.
	page := f.request("GET", "/admin/account", session, nil).Body.String()
	shown, drawn := keyOnPage.FindStringSubmatch(page), qrOnPage.FindStringSubmatch(page)
	if shown == nil || drawn == nil || drawn[1] != drawn[2] {
		t.Fatalf("the Account page shows no key as text, or no square QR code: %s", page)
	}
	key, err := auth.ParseKey(shown[1])
	if err != nil || len(key) != 20 {
		t.Fatalf("parsing the key on the page, %q: error %v, want a key of 20 bytes", shown[1], err)
	}
	if again := keyOnPage.FindStringSubmatch(f.request("GET", "/admin/account", session, nil).Body.String()); again == nil || again[1] == shown[1] {
		t.Error("the Account page showed the same key on two loads, or no key on the second")
	}
	if stored, _ := f.store.User(ctx, user.ID); stored.TOTPKey != nil {
		t.Error("a key that the page only displayed was saved to the account")
	}

	password := chosen
	factor := func(action, key, code string) (int, string) {
		t.Helper()
		w := f.request("POST", "/admin/account", session, url.Values{"action": {action}, "key": {key}, "code": {code}, "current": {password}})
		return w.Code, w.Body.String()
	}
	// Enabling it requires the account's password as well as the code, so a
	// session left open at a desk cannot be used to enroll a phone. The key
	// stays on the page.
	for _, password = range []string{"", "not the password"} {
		if code, body := factor("factor-on", shown[1], auth.Code(key, f.now)); code != http.StatusBadRequest || !strings.Contains(body, "The current password is incorrect.") || !strings.Contains(body, shown[1]) {
			t.Fatalf("enabling two-factor authentication with a correct code and the password %q: status %d, want 400 with \"The current password is incorrect.\" and the key still on the page; body %s", password, code, body)
		}
	}
	if stored, _ := f.store.User(ctx, user.ID); stored.TOTPKey != nil {
		t.Fatal("two-factor authentication was enabled without the account's password")
	}
	password = chosen
	// A wrong code keeps the key on the page for another attempt. The code
	// sent is 000000, or 000001 when 000000 is the correct code.
	wrong := "000000"
	if auth.Code(key, f.now) == wrong {
		wrong = "000001"
	}
	if code, body := factor("factor-on", shown[1], wrong); code != http.StatusBadRequest || !strings.Contains(body, shown[1]) {
		t.Fatalf("enabling two-factor authentication with the wrong code %s: status %d, want 400 with the key still on the page; body %s", wrong, code, body)
	}
	if code, body := factor("factor-on", shown[1], auth.Code(key, f.now)); code != http.StatusOK || !strings.Contains(body, "Successfully enabled two-factor authentication") || keyOnPage.MatchString(body) {
		t.Fatalf("enabling two-factor authentication: status %d, want 200 with \"Successfully enabled two-factor authentication\" and no key on the page; body %s", code, body)
	}
	if stored, _ := f.store.User(ctx, user.ID); string(stored.TOTPKey) != string(key) {
		t.Fatalf("the stored key is %x, want the key that the page showed", stored.TOTPKey)
	}
	if strings.Contains(f.logs.String(), shown[1]) {
		t.Error("the log contains the key")
	}

	// From now on the sign-in requires the code, and accepts each code only
	// once.
	signIn := func(code string) int {
		return f.post("boss", chosen, code).Code
	}
	if got := signIn(""); got != http.StatusUnauthorized {
		t.Errorf("sign-in without a code: status %d, want 401", got)
	}
	// The code that enabled the factor is already used.
	if got := signIn(auth.Code(key, f.now)); got != http.StatusUnauthorized {
		t.Errorf("sign-in with the code that enabled two-factor authentication: status %d, want 401", got)
	}
	// Advance ten minutes each time, so that the sign-in rate limit does not
	// interfere.
	f.now = f.now.Add(10 * time.Minute)
	for name, tt := range map[string]struct {
		code string
		want int
	}{
		"a wrong code":                   {"123456", http.StatusUnauthorized},
		"a code two time steps early":    {auth.Code(key, f.now.Add(60*time.Second)), http.StatusUnauthorized},
		"a code two time steps late":     {auth.Code(key, f.now.Add(-60*time.Second)), http.StatusUnauthorized},
		"a code that is not all digits":  {"12345a", http.StatusUnauthorized},
		"the right password and no code": {"", http.StatusUnauthorized},
	} {
		if got := signIn(tt.code); got != tt.want {
			t.Errorf("sign-in with %s: unexpected status %d", name, got)
		}
	}
	f.now = f.now.Add(10 * time.Minute)
	now := auth.Code(key, f.now)
	if got := signIn(now[:3] + " " + now[3:]); got != http.StatusSeeOther {
		t.Fatalf("sign-in with the current code, written with a space as an app shows it: status %d, want 303", got)
	}
	if got := signIn(now); got != http.StatusUnauthorized {
		t.Errorf("sign-in with the same code a second time: status %d, want 401", got)
	}
	// The clocks may differ by one time step either way.
	f.now = f.now.Add(10 * time.Minute)
	if got := signIn(auth.Code(key, f.now.Add(30*time.Second))); got != http.StatusSeeOther {
		t.Errorf("sign-in with a code one time step early: status %d, want 303", got)
	}
	f.now = f.now.Add(10 * time.Minute)
	if got := signIn(auth.Code(key, f.now.Add(-30*time.Second))); got != http.StatusSeeOther {
		t.Errorf("sign-in with a code one time step late: status %d, want 303", got)
	}
	if !strings.Contains(f.logs.String(), `"refused":"wrong code"`) {
		t.Errorf("the log does not record a sign-in rejected for a wrong code: %s", f.logs)
	}

	// Disabling it requires a code that no sign-in has used.
	f.now = f.now.Add(10 * time.Minute)
	session = map[string]string{"__Host-admin": cookie(f.post("boss", chosen, auth.Code(key, f.now)), "__Host-admin").Value}
	if code, _ := factor("factor-off", "", auth.Code(key, f.now)); code != http.StatusBadRequest {
		t.Errorf("disabling two-factor authentication with the code that the sign-in used: status %d, want 400", code)
	}
	f.now = f.now.Add(time.Minute)
	if code, body := factor("factor-off", "", "000000"); code != http.StatusBadRequest || !strings.Contains(body, "Incorrect verification code") {
		t.Errorf("disabling two-factor authentication with a wrong code: status %d, want 400 with \"Incorrect verification code\"", code)
	}
	if code, body := factor("factor-off", "", auth.Code(key, f.now)); code != http.StatusOK || !strings.Contains(body, "Successfully disabled two-factor authentication") || !keyOnPage.MatchString(body) {
		t.Errorf("disabling two-factor authentication: status %d, want 200 with \"Successfully disabled two-factor authentication\" and a new key on the page; body %s", code, body)
	}
	if got := signIn(""); got != http.StatusSeeOther {
		t.Errorf("sign-in without a code after two-factor authentication was disabled: status %d, want 303", got)
	}
}

func TestUsersPage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	boss := f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	entra, _, err := f.store.SeeSourceUser(ctx, store.SourceOIDC, "subject-9", store.Listed{Name: "pat@example.com", Role: store.RoleAdministrator}, f.now)
	if err != nil {
		t.Fatal(err)
	}

	create := func(form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", "/admin/users", session, form)
		return w.Code, w.Body.String()
	}
	good := func() url.Values {
		return url.Values{"signin": {"Jo.Host"}, "name": {"Jo <b>Host</b>"}, "role": {"host"}, "password": {"a first password"}}
	}
	for want, edit := range map[string]func(url.Values){
		"Username must be 1 to 64 characters":         func(v url.Values) { v.Set("signin", "jo host") },
		"Display name must be 1 to 100":               func(v url.Values) { v.Set("name", " ") },
		"Select a role":                               func(v url.Values) { v.Set("role", "owner") },
		"The password must be at least 12 characters": func(v url.Values) { v.Set("password", "short") },
		"Username is already in use":                  func(v url.Values) { v.Set("signin", "BOSS") },
	} {
		form := good()
		edit(form)
		code, body := create(form)
		if code != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Errorf("expected the error %q: status %d, want 400; body %s", want, code, body)
		}
	}
	if list, _ := f.store.Users(ctx); len(list) != 2 {
		t.Fatalf("users after the rejected requests: %d, want 2", len(list))
	}

	code, body := create(good())
	if code != http.StatusOK || !strings.Contains(body, "Successfully created the account jo.host") || !strings.Contains(body, "Jo &lt;b&gt;Host&lt;/b&gt;") || strings.Contains(body, "<b>Host") {
		t.Fatalf("creating an account: status %d, want 200 with \"Successfully created the account jo.host\" and the display name escaped; body %s", code, body)
	}
	for _, want := range []string{"Temporary password", "Entra ID", "pat@example.com", "Local account", "<span>jo.host</span>", "Never signed in", `<span class="tag">You</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	jo, err := f.store.UserBySubject(ctx, store.SourceLocal, "jo.host")
	if err != nil || jo.Role != store.RoleHost || !jo.MustChange || !passwords.Check(jo.Password, "a first password") {
		t.Fatalf("the created account: %+v, error %v, want a Host that must change the password \"a first password\"", jo, err)
	}
	// A temporary password on a Host raises no alert: the alert is only for
	// Administrators.
	if len(f.alerts.List()) != 0 {
		t.Errorf("alerts after creating a Host with a temporary password: %v, want none", f.alerts.List())
	}

	change := func(id int64, form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", fmt.Sprintf("/admin/users/%d", id), session, form)
		return w.Code, w.Body.String()
	}
	// Each row is saved on its own: its role, its email address and its
	// sites, and nothing when the row is unchanged.
	edit := func(id int64, form url.Values) (int, string) {
		t.Helper()
		form.Set("action", "edit")
		return change(id, form)
	}
	if code, body := edit(jo.ID, url.Values{"host": {"1"}, "site": {"STL", "XYZ"}}); code != http.StatusOK || !strings.Contains(body, "Successfully saved the sites of Jo") {
		t.Errorf("saving the sites of a Host: status %d, want 200 with \"Successfully saved the sites of Jo\"; body %s", code, body)
	}
	if jo, _ = f.store.User(ctx, jo.ID); !slices.Equal(jo.Sites, []string{"STL"}) {
		t.Errorf("the Host's saved sites: %v, want only STL", jo.Sites)
	}
	joSession := map[string]string{"__Host-admin": cookie(f.post("jo.host", "a first password", ""), "__Host-admin").Value}
	if w := f.request("POST", "/admin/account", joSession, url.Values{"action": {"password"}, "current": {"a first password"}, "new": {chosen}, "again": {chosen}}); w.Code != http.StatusOK {
		t.Fatalf("Jo changing the temporary password: status %d, want 200; body %s", w.Code, w.Body)
	}
	key := auth.NewKey()
	if w := f.request("POST", "/admin/account", joSession, url.Values{"action": {"factor-on"}, "key": {auth.KeyText(key)}, "code": {auth.Code(key, f.now)}, "current": {chosen}}); w.Code != http.StatusOK {
		t.Fatalf("Jo enabling two-factor authentication: status %d, want 200; body %s", w.Code, w.Body)
	}

	// The phone is lost: an Administrator resets the factor and sets a
	// temporary password, which signs Jo out everywhere.
	if code, body := change(jo.ID, url.Values{"action": {"factor-off"}}); code != http.StatusOK || !strings.Contains(body, "Successfully reset two-factor authentication for Jo") {
		t.Errorf("an Administrator resetting Jo's two-factor authentication: status %d, want 200 with \"Successfully reset two-factor authentication for Jo\"", code)
	}
	if code, body := change(jo.ID, url.Values{"action": {"password"}, "password": {"short"}}); code != http.StatusBadRequest || !strings.Contains(body, "at least 12") {
		t.Errorf("setting a temporary password that is too short: status %d, want 400 with \"at least 12\"", code)
	}
	if still, _ := f.store.User(ctx, jo.ID); !passwords.Check(still.Password, chosen) || still.MustChange {
		t.Errorf("the rejected temporary password changed Jo's account: must change the password: %v, want the password Jo set and no required change", still.MustChange)
	}
	if code, body := change(jo.ID, url.Values{"action": {"password"}, "password": {"a second password"}}); code != http.StatusOK || !strings.Contains(body, "The password must be changed at the next sign-in") {
		t.Errorf("setting a temporary password: status %d, want 200 with \"The password must be changed at the next sign-in\"; body %s", code, body)
	}
	if w := f.request("GET", "/admin/visits", joSession, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/login" {
		t.Errorf("GET /admin/visits with Jo's session after an Administrator set the password: status %d, want 303 to /admin/login", w.Code)
	}
	if w := f.request("GET", "/admin/users", session, nil); w.Code != http.StatusOK {
		t.Errorf("GET /admin/users with the Administrator's own session: status %d, want 200", w.Code)
	}
	if jo, _ = f.store.User(ctx, jo.ID); jo.TOTPKey != nil || !jo.MustChange || !passwords.Check(jo.Password, "a second password") {
		t.Errorf("Jo's account after the reset: %+v, want no two-factor key, a required password change and the password \"a second password\"", jo)
	}

	// Role change, disable and enable.
	if code, body := edit(jo.ID, url.Values{"role": {"host"}, "host": {"1"}, "site": {"STL"}}); code != http.StatusOK || !strings.Contains(body, "No changes to save") {
		t.Errorf("saving an unchanged row: status %d, want 200 with \"No changes to save\"; body %s", code, body)
	}
	if code, body := edit(jo.ID, url.Values{"role": {"administrator"}}); code != http.StatusOK || !strings.Contains(body, " to Administrator.") {
		t.Errorf("promoting a Host to Administrator: status %d, want 200 with \" to Administrator.\"; body %s", code, body)
	}
	if list := f.alerts.List(); !slices.Equal(list, []string{web.DefaultPassword}) {
		t.Errorf("alerts after promoting an account that has a temporary password: %v, want only web.DefaultPassword", list)
	}
	if code, _ := edit(jo.ID, url.Values{"role": {"host"}}); code != http.StatusOK || len(f.alerts.List()) != 0 {
		t.Errorf("demoting the account to Host: status %d, alerts %v, want 200 and no alerts", code, f.alerts.List())
	}
	if code, body := change(jo.ID, url.Values{"action": {"disable"}}); code != http.StatusOK || !strings.Contains(body, `<span class="tag off">Disabled</span>`) {
		t.Errorf("disabling the account: status %d, want 200 with the Disabled tag", code)
	}
	if w := f.post("jo.host", "a second password", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("sign-in of a disabled account: status %d, want 401", w.Code)
	}
	if code, _ := change(jo.ID, url.Values{"action": {"enable"}}); code != http.StatusOK {
		t.Errorf("enabling the account: status %d, want 200", code)
	}

	// Requests the page rejects.
	for want, try := range map[string]struct {
		id   int64
		form url.Values
	}{
		"You cannot disable your own account":                  {boss.ID, url.Values{"action": {"disable"}}},
		"You cannot change your own role":                      {boss.ID, url.Values{"action": {"edit"}, "role": {"host"}}},
		"password of this account is managed by the directory": {entra.ID, url.Values{"action": {"password"}, "password": {"a third password"}}},
		"Unknown action.":                                      {jo.ID, url.Values{"action": {"role"}, "role": {"administrator"}}},
		"Unknown action":                                       {jo.ID, url.Values{"action": {"delete"}}},
	} {
		if code, body := change(try.id, try.form); code != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Errorf("expected the error %q: status %d, want 400; body %s", want, code, body)
		}
	}
	if code, body := edit(entra.ID, url.Values{"role": {"host"}}); code != http.StatusBadRequest || !strings.Contains(body, "is managed by the directory") {
		t.Errorf("changing the role of a directory account: status %d, want 400 with \"is managed by the directory\"; body %s", code, body)
	}
	// The own row's Role box is locked on the page, and the only other
	// local account's is not.
	page := f.request("GET", "/admin/users", session, nil).Body.String()
	for name, locked := range map[string]bool{"The boss": true, "Jo &lt;b&gt;Host&lt;/b&gt;": false} {
		if got := strings.Contains(page, `aria-label="Role of `+name+`" disabled>`); got != locked {
			t.Errorf("the Role box of %s: disabled %v, want %v", name, got, locked)
		}
	}
	// Another Administrator may change it, but not when it is the last
	// enabled local Administrator's.
	other := f.signIn()
	if w := f.request("POST", fmt.Sprintf("/admin/users/%d", boss.ID), other, url.Values{"action": {"edit"}, "role": {"host"}}); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "at least one enabled local Administrator is required") {
		t.Errorf("another Administrator demoting the last enabled local Administrator: status %d, want 400 with \"at least one enabled local Administrator is required\"; body %s", w.Code, w.Body)
	}
	if code, body := edit(jo.ID, url.Values{"role": {"owner"}}); code != http.StatusBadRequest || !strings.Contains(body, "Select a role for") {
		t.Errorf("saving an unknown role: status %d, want 400 with \"Select a role for\"; body %s", code, body)
	}
	// No form saves every row at once. A form that tries is read as a
	// request to add an account, and is rejected for lacking the fields an
	// account needs.
	if w := f.request("POST", "/admin/users", session, url.Values{"action": {"save"}, fmt.Sprintf("role-%d", jo.ID): {"administrator"}}); w.Code != http.StatusBadRequest {
		t.Errorf("POST /admin/users with a form that saves every row at once: status %d, want 400", w.Code)
	}
	for _, target := range []string{"/admin/users/999", "/admin/users/jo"} {
		if w := f.request("POST", target, session, url.Values{"action": {"disable"}}); w.Code != http.StatusNotFound {
			t.Errorf("POST %s: status %d, want 404", target, w.Code)
		}
	}
	// A directory account can be disabled here.
	if code, _ := change(entra.ID, url.Values{"action": {"disable"}}); code != http.StatusOK {
		t.Errorf("disabling an Entra ID user: status %d, want 200", code)
	}
	if still, _ := f.store.User(ctx, boss.ID); still.Disabled || !still.Administrator() {
		t.Errorf("the Administrator's account after the rejected requests: %+v, want an enabled Administrator", still)
	}
	for _, logged := range []string{`"made_user":`, `"change":"disable"`, `"changed_user":`, `"refused":"Username is already in use."`, `"refused":"You cannot disable your own account."`} {
		if !strings.Contains(f.logs.String(), logged) {
			t.Errorf("the log lacks %s", logged)
		}
	}
	for _, secret := range []string{"a first password", "a second password", chosen} {
		if strings.Contains(f.logs.String(), secret) {
			t.Errorf("the log contains the secret %q", secret)
		}
	}
}

func TestEntraIDUserIsStoredAndCanBeDisabled(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.local("boss", store.RoleAdministrator)
	session := f.signIn()
	user, err := f.store.UserBySubject(ctx, store.SourceOIDC, oidctest.ObjectID("admin@example.com"))
	if err != nil || user.Name != "admin@example.com" || !user.Administrator() || user.Password != "" || user.MustChange {
		t.Fatalf("the user created by the first Entra ID sign-in: %+v, error %v, want an Administrator named admin@example.com with no password", user, err)
	}
	// The account page says where the password is managed, and offers no
	// form.
	page := f.request("GET", "/admin/account", session, nil).Body.String()
	if !strings.Contains(page, "This account signs in with Microsoft") || strings.Contains(page, "<form method=\"post\" action=\"/admin/account\"") {
		t.Errorf("the Account page of an Entra ID user lacks \"This account signs in with Microsoft\" or shows a form: %s", page)
	}
	if w := f.request("POST", "/admin/account", session, url.Values{"action": {"password"}, "current": {""}, "new": {chosen}, "again": {chosen}}); w.Code != http.StatusBadRequest {
		t.Errorf("setting a password for an Entra ID user: status %d, want 400", w.Code)
	}

	// The second sign-in maps to the same user; once disabled, the user is
	// rejected.
	f.signIn()
	if list, _ := f.store.Users(ctx); len(list) != 2 {
		t.Fatalf("users after two sign-ins of the same Entra ID user: %d, want 2", len(list))
	}
	if err := f.store.SetUserDisabled(ctx, user.ID, true); err != nil {
		t.Fatal(err)
	}
	if w := f.request("GET", "/admin/visits", session, nil); w.Code != http.StatusSeeOther {
		t.Errorf("GET /admin/visits with the session of a disabled user: status %d, want 303", w.Code)
	}
	query, login := f.begin()
	w := f.request("GET", "/admin/callback?"+query.Encode(), map[string]string{"__Host-login": login}, nil)
	if w.Code != http.StatusForbidden || cookie(w, "__Host-admin") != nil || !strings.Contains(f.logs.String(), `"refused":"the account is disabled"`) {
		t.Errorf("Entra ID sign-in of a disabled user: status %d, want 403, no session cookie and a log entry with the reason; body %s", w.Code, w.Body)
	}
}

func TestUnknownNamesDoNotConsumeSignInAttempts(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	try := func(name, password, address string) int {
		return f.request("POST", "/admin/login", nil, url.Values{"name": {name}, "password": {password}}, from(address)).Code
	}
	// Every name longer than any account's name counts as the same name,
	// whatever it contains.
	for i := range 5 {
		if code := try(strings.Repeat("a", 255+i), "a wrong password", fmt.Sprintf("203.0.113.%d", i)); code != http.StatusUnauthorized {
			t.Fatalf("long name %d with a wrong password: status %d, want 401", i, code)
		}
	}
	if code := try(strings.Repeat("b", 300), "a wrong password", "203.0.113.99"); code != http.StatusTooManyRequests {
		t.Errorf("sixth attempt with a name longer than any account's name: status %d, want 429", code)
	}
	// Attempts from an address that is already blocked do not count against
	// any name.
	for i := range 20 {
		try(fmt.Sprintf("name%d", i), "a wrong password", "192.0.2.7")
	}
	for range 6 {
		if code := try("boss", "a wrong password", "192.0.2.7"); code != http.StatusTooManyRequests {
			t.Fatalf("attempt from a rate-limited address: status %d, want 429", code)
		}
	}
	if code := try("boss", chosen, "198.51.100.1"); code == http.StatusTooManyRequests {
		t.Error("attempts from a rate-limited address consumed an account's sign-in attempts")
	}
}

// An Administrator enters the email address of a local account. A directory
// user's address comes from the directory, and the page only displays it.
func TestLocalAccountEmailAddress(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	session := f.signIn()
	mail := func(id int64) string {
		t.Helper()
		u, err := f.store.User(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return u.Mail
	}

	// The address is saved with the account; if it is invalid, no account
	// is created.
	form := url.Values{"signin": {"hedy"}, "name": {"Hedy Host"}, "role": {store.RoleHost}, "password": {"a long enough password"}, "mail": {" hedy@example.com "}}
	if w := f.request("POST", "/admin/users", session, form); w.Code != http.StatusOK {
		t.Fatalf("creating an account with an email address: status %d, want 200; body %s", w.Code, w.Body)
	}
	hedy, err := f.store.UserBySubject(ctx, store.SourceLocal, "hedy")
	if err != nil || hedy.Mail != "hedy@example.com" {
		t.Fatalf("the created account: %+v, error %v, want the email address hedy@example.com", hedy, err)
	}
	form.Set("signin", "hal")
	form.Set("mail", "hal at example.com")
	w := f.request("POST", "/admin/users", session, form)
	if _, err := f.store.UserBySubject(ctx, store.SourceLocal, "hal"); w.Code != http.StatusBadRequest || !errors.Is(err, store.ErrNotFound) ||
		!strings.Contains(w.Body.String(), `role="alert">Invalid email address.`) || !strings.Contains(w.Body.String(), `name="mail" value="hal at example.com"`) {
		t.Errorf("creating an account with an invalid email address: status %d, lookup error %v, want 400 with \"Invalid email address.\" and no account", w.Code, err)
	}
	// A username that is in use is reported as such, with or without an
	// address, and the account that has it keeps its own address.
	form.Set("signin", "hedy")
	form.Set("mail", "other@example.com")
	if w := f.request("POST", "/admin/users", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">Username is already in use.`) || mail(hedy.ID) != "hedy@example.com" {
		t.Errorf("creating an account with a username that is in use and an email address: status %d, address of the existing account %q, want 400 with \"Username is already in use.\" and hedy@example.com", w.Code, mail(hedy.ID))
	}

	// The row shows the address under the name, and the row's Edit panel
	// changes it, removes it, and rejects an invalid one.
	id := strconv.FormatInt(hedy.ID, 10)
	page := f.request("GET", "/admin/users", session, nil).Body.String()
	if !strings.Contains(page, `<span>hedy@example.com</span>`) ||
		!strings.Contains(page, `<div class="menu panel" id="account-`+id+`" popover>`) ||
		!strings.Contains(page, `<input type="email" name="mail" value="hedy@example.com" maxlength="254" autocomplete="off">`) {
		t.Fatalf("the account's row lacks the email address, the Edit panel or the email field: %s", page)
	}
	save := func(typed string) (int, string) {
		t.Helper()
		w := f.request("POST", "/admin/users/"+id, session, url.Values{"action": {"edit"}, "mail": {typed}})
		return w.Code, w.Body.String()
	}
	if code, body := save("hedy.host@example.com"); code != http.StatusOK || mail(hedy.ID) != "hedy.host@example.com" || !strings.Contains(body, "Successfully saved the email address of Hedy Host.") {
		t.Errorf("saving a new email address: status %d, stored address %q, want 200 and hedy.host@example.com", code, mail(hedy.ID))
	}
	// The log records that the account has an address now, and not the
	// address itself.
	if logs := f.logs.String(); !strings.Contains(logs, `"mail":true`) || strings.Contains(logs, `"mail":false`) || strings.Contains(logs, "hedy.host@example.com") {
		t.Errorf("the log after an address was saved lacks \"mail\":true, or contains \"mail\":false or the address: %s", logs)
	}
	if code, body := save("hedy.host@example.com"); code != http.StatusOK || !strings.Contains(body, "No changes to save.") {
		t.Errorf("saving the same email address again: status %d, want 200 with \"No changes to save.\"", code)
	}
	if code, body := save("nobody"); code != http.StatusBadRequest || mail(hedy.ID) != "hedy.host@example.com" || !strings.Contains(body, "Invalid email address for Hedy Host.") {
		t.Errorf("saving an invalid email address: status %d, stored address %q, want 400 and hedy.host@example.com unchanged", code, mail(hedy.ID))
	}
	if code, _ := save(""); code != http.StatusOK || mail(hedy.ID) != "" {
		t.Errorf("saving an empty email address: status %d, stored address %q, want 200 and no address", code, mail(hedy.ID))
	}
	if !strings.Contains(f.logs.String(), `"mail":false`) {
		t.Errorf("the log after the address was removed lacks \"mail\":false: %s", f.logs)
	}

	// A directory user has the directory's address, which no form changes.
	pat, _, err := f.store.SeeSourceUser(ctx, store.SourceLDAP, "guid-pat", store.Listed{Name: "Pat Host", Role: store.RoleHost, Mail: "pat@example.com"}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	w = f.request("POST", "/admin/users/"+strconv.FormatInt(pat.ID, 10), session, url.Values{"action": {"edit"}, "mail": {"other@example.com"}})
	if w.Code != http.StatusOK || mail(pat.ID) != "pat@example.com" || !strings.Contains(w.Body.String(), "<span>pat@example.com</span>") ||
		strings.Contains(w.Body.String(), `id="account-`+strconv.FormatInt(pat.ID, 10)+`"`) {
		t.Errorf("changing the email address of a directory user: status %d, stored address %q, want 200 and pat@example.com unchanged", w.Code, mail(pat.ID))
	}
}

// The list can be searched by name, username and email address, and a
// change made in a filtered list returns the same filtered list.
func TestUsersPageSearch(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.local("boss", store.RoleAdministrator)
	hedy := f.local("hedy", store.RoleHost)
	if err := f.store.SetUserMail(t.Context(), hedy.ID, "lamarr@example.com"); err != nil {
		t.Fatal(err)
	}
	grace := f.local("grace", store.RoleHost)
	// A directory account's subject is the directory's identifier, which the
	// page does not show. A search for a piece of it finds nobody, and the
	// account is still found by its name and its sign-in name.
	const subject = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	if _, _, err := f.store.SeeSourceUser(t.Context(), store.SourceLDAP, subject, store.Listed{Name: "Tony Quill", SignIn: "tquill", Role: store.RoleHost}, f.now); err != nil {
		t.Fatal(err)
	}
	rows := func(page string) int { return strings.Count(page, `data-now>`) }
	for find, want := range map[string]int{"": 5, "HEDY": 1, "lamarr@": 1, "grace": 1, "nobody at all": 0, "Quill": 1, "tquill": 1, "0a1b2c3d": 0, subject: 0} {
		page := f.request("GET", "/admin/users?"+url.Values{"q": {find}}.Encode(), session, nil).Body.String()
		if rows(page) != want {
			t.Errorf("a search for %q lists %d accounts, want %d", find, rows(page), want)
		}
	}
	if page := f.request("GET", "/admin/users?q=nobody+at+all", session, nil).Body.String(); !strings.Contains(page, "No accounts match the search.") {
		t.Error("the page of a search with no results lacks \"No accounts match the search.\"")
	}
	// Each row of a filtered list posts to a URL that carries the search.
	page := f.request("GET", "/admin/users?q=grace", session, nil).Body.String()
	action := fmt.Sprintf(`action="/admin/users/%d?q=grace"`, grace.ID)
	if !strings.Contains(page, action) {
		t.Fatalf("the forms of a row in a filtered list do not post to a URL with the search query: %s", page)
	}
	w := f.request("POST", fmt.Sprintf("/admin/users/%d?q=grace", grace.ID), session, url.Values{"action": {"disable"}})
	if w.Code != http.StatusOK || rows(w.Body.String()) != 1 || !strings.Contains(w.Body.String(), `value="grace"`) {
		t.Errorf("disabling an account from a filtered list: status %d, %d rows, want 200 and the same filtered list of 1 row", w.Code, rows(w.Body.String()))
	}
}

// Each row of the Users page shows the account's own role, sites and second
// factor, and names a sign-in name only where it differs from the name
// beside it.
func TestUsersPageShowsRoleSitesAndTwoFactor(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.local("boss", store.RoleAdministrator)
	here := f.local("here", store.RoleHost, "NYC")
	f.local("nowhere", store.RoleHost)
	if err := f.store.SetUserTOTP(t.Context(), here.ID, auth.NewKey(), 0); err != nil {
		t.Fatal(err)
	}
	page := f.request("GET", "/admin/users", session, nil).Body.String()
	const (
		host          = `<option value="host" selected>Host</option>`
		administrator = `<option value="administrator" selected>Administrator</option>`
		reset         = `value="factor-off"`
	)
	for _, account := range []struct {
		name         string
		want, absent []string
	}{
		{"The boss", []string{administrator, `<span>All sites</span>`, `<small class="facts"><span>boss</span><span>Local account</span>`}, []string{host, reset}},
		{"The here", []string{host, `aria-label="Sites of The here: NYC"><span>NYC</span>`, `<span class="state">On</span>`, reset}, []string{administrator}},
		{"The nowhere", []string{host, `<span>No sites</span>`}, []string{administrator, reset}},
		// The only sign-in name of the Entra ID account is the name the row
		// already shows, so the row does not repeat it.
		{"admin@example.com", []string{administrator, `<span>All sites</span>`, ` <span class="tag">You</span><small class="facts"><span>Entra ID</span>`}, []string{host, reset}},
	} {
		_, row, found := strings.Cut(page, "<strong>"+account.name+"</strong>")
		if !found {
			t.Errorf("the Users page has no row for %s", account.name)
			continue
		}
		row, _, _ = strings.Cut(row, "</tr>")
		for _, want := range account.want {
			if !strings.Contains(row, want) {
				t.Errorf("the row of %s on the Users page does not contain %s: %s", account.name, want, row)
			}
		}
		for _, absent := range account.absent {
			if strings.Contains(row, absent) {
				t.Errorf("the row of %s on the Users page contains %s, want it absent: %s", account.name, absent, row)
			}
		}
	}
}

// An Administrator unlinks the Entra ID account of a person whose two
// accounts a name linked, and relinks it. The page offers each action only
// on a row it applies to.
func TestUsersPageUnlinkAndRelink(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	ctx := t.Context()
	lists := map[string]map[string]store.Listed{
		store.SourceOIDC: {"oid-admin": {Name: "Pat Admin", Role: store.RoleAdministrator, UPN: "pat_admin@example.com"}},
		store.SourceLDAP: {"guid-admin": {Name: "Pat Admin", SignIn: "pat_admin", Role: store.RoleAdministrator,
			UPN: "pat_admin@corp.example.com", Mail: "pat_admin@example.com", SID: "S-1-5-21-1-2-3-1190"}},
	}
	sync := func(source string, list map[string]store.Listed) {
		t.Helper()
		if _, _, err := f.store.KnowSourceUsers(ctx, source, list, f.now); err != nil {
			t.Fatal(err)
		}
	}
	sync(store.SourceOIDC, lists[store.SourceOIDC])
	sync(store.SourceLDAP, lists[store.SourceLDAP])
	row := func(source, subject string) string {
		t.Helper()
		users, err := f.store.Users(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, user := range users {
			if user.Is(source, subject) {
				return "/admin/users/" + strconv.FormatInt(user.ID, 10)
			}
		}
		t.Fatalf("no user has the account %s of %s", subject, source)
		return ""
	}
	act := func(path, action string) (int, string) {
		t.Helper()
		w := f.request("POST", path, session, url.Values{"action": {action}})
		return w.Code, w.Body.String()
	}
	const unlink, relink, tag = `value="unlink"`, `value="relink"`, `<span class="tag">Unlinked</span>`

	page := f.request("GET", "/admin/users", session, nil).Body.String()
	if strings.Count(page, unlink) != 1 || strings.Contains(page, relink) || strings.Contains(page, tag) ||
		!strings.Contains(page, `data-confirm="Unlink the Entra ID account of Pat Admin?`) {
		t.Errorf("the page with one person in both directories: want one Unlink with a confirmation that names Pat Admin, no Relink and no Unlinked tag:\n%s", page)
	}
	linked := row(store.SourceOIDC, "oid-admin")
	code, page := act(linked, "unlink")
	if code != http.StatusOK || !strings.Contains(page, "Successfully unlinked the Entra ID account of Pat Admin. It is listed as a separate user with no sites assigned.") ||
		strings.Contains(page, unlink) || strings.Count(page, relink) != 1 || strings.Count(page, tag) != 1 {
		t.Errorf("unlink: status %d, want 200, the notice, one Relink, one Unlinked tag and no Unlink:\n%s", code, page)
	}
	if rows, err := f.store.Users(ctx); err != nil || len(rows) != 3 {
		t.Fatalf("users after the unlink: %+v, error %v, want the local Administrator and the two accounts", rows, err)
	}
	if !strings.Contains(f.logs.String(), `"change":"unlink"`) {
		t.Errorf("the log after the unlink lacks \"change\":\"unlink\": %s", f.logs)
	}
	// The row that kept the Active Directory account has nothing to unlink
	// or to relink, and neither has a local account.
	stays := row(store.SourceLDAP, "guid-admin")
	local := "/admin/users/" + strconv.FormatInt(f.local("hedy", store.RoleHost).ID, 10)
	for path, action := range map[string]string{stays: "unlink", local: "relink"} {
		if code, page := act(path, action); code != http.StatusBadRequest || !strings.Contains(page, " has no account to "+action+".") {
			t.Errorf("%s for %s: status %d, want 400 and \"has no account to %s.\"", action, path, code, action)
		}
	}
	if code, _ := act(stays, "relink"); code != http.StatusBadRequest {
		t.Errorf("relink for the row without an unlinked account: status %d, want 400", code)
	}

	unlinked := row(store.SourceOIDC, "oid-admin")
	code, page = act(unlinked, "relink")
	if code != http.StatusOK || !strings.Contains(page, "Successfully linked the accounts of Pat Admin.") || strings.Count(page, unlink) != 1 ||
		strings.Contains(page, relink) || strings.Contains(page, tag) || !strings.Contains(f.logs.String(), `"linked":true`) {
		t.Errorf("relink: status %d, want 200, the notice, the Unlink again, no Relink, no tag, and \"linked\":true in the log:\n%s", code, page)
	}

	// An unlinked account whose other account is no longer listed matches
	// nobody. The relink removes the mark and says what happens next.
	if code, _ := act(row(store.SourceOIDC, "oid-admin"), "unlink"); code != http.StatusOK {
		t.Fatalf("the second unlink: status %d, want 200", code)
	}
	sync(store.SourceLDAP, nil)
	code, page = act(row(store.SourceOIDC, "oid-admin"), "relink")
	if code != http.StatusBadRequest || !strings.Contains(page, "Failed to link the accounts of Pat Admin: no account in the other directory matches. The next directory synchronization links the accounts if one matches.") ||
		strings.Contains(page, relink) || strings.Contains(page, tag) || !strings.Contains(f.logs.String(), `"linked":false`) {
		t.Errorf("relink with no account to match: status %d, want 400, the notice, no Relink, no tag, and \"linked\":false in the log:\n%s", code, page)
	}
}
