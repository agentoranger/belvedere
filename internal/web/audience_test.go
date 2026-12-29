package web

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// The web server names the client in one header of its own. A request that
// came through a configuration without it, as an earlier release wrote it,
// is told by the forwarded host that Caddy then still sets, and counts by the
// address that Caddy appended; no header that a client sends changes either.
func TestClientIsTheAddressTheWebServerHandsOver(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what   string
		header http.Header
		want   string
		handed bool
	}{
		{"the connection's address", http.Header{ClientHeader: {"198.51.100.7"}, "X-Forwarded-For": {"198.51.100.7"}}, "198.51.100.7", true},
		{"the address a listed proxy named", http.Header{ClientHeader: {"203.0.113.9"}, "X-Forwarded-For": {"203.0.113.9, 192.0.2.10"}}, "203.0.113.9", true},
		{"an IPv6 address", http.Header{ClientHeader: {"2001:DB8::9"}}, "2001:db8::9", true},
		{"an IPv4-mapped address", http.Header{ClientHeader: {"::ffff:203.0.113.9"}}, "203.0.113.9", true},
		{"an address with a zone", http.Header{ClientHeader: {"fe80::9%eth0"}}, "fe80::9", true},
		// Whatever names no single address names nobody: such requests are
		// one client for the limits, never the client of a header's choice.
		{"no address", http.Header{ClientHeader: {""}, "X-Forwarded-For": {"198.51.100.7"}}, "", false},
		{"a name", http.Header{ClientHeader: {"staff.example.com"}, "X-Forwarded-For": {"198.51.100.7"}}, "", false},
		{"an address with a port", http.Header{ClientHeader: {"198.51.100.7:443"}}, "", false},
		{"two addresses in one value", http.Header{ClientHeader: {"198.51.100.7, 203.0.113.9"}}, "", false},
		{"the header twice", http.Header{ClientHeader: {"198.51.100.7", "203.0.113.9"}}, "", false},
		// An earlier release's configuration: Caddy set the forwarded host
		// and appended the address, and the client sent the service's header.
		{"an earlier configuration, with the header sent by the client",
			http.Header{ClientHeader: {"203.0.113.9"}, "X-Forwarded-Host": {"visitor.example.com"}, "X-Forwarded-For": {"198.51.100.7"}}, "198.51.100.7", false},
		{"an earlier configuration, with an empty forwarded host",
			http.Header{ClientHeader: {"203.0.113.9"}, "X-Forwarded-Host": {""}, "X-Forwarded-For": {"192.0.2.77, 198.51.100.7"}}, "198.51.100.7", false},
		{"an earlier configuration", http.Header{"X-Forwarded-Host": {"visitor.example.com"}, "X-Forwarded-For": {"198.51.100.7"}}, "198.51.100.7", false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr, r.Header = "@", c.header
		address, handed := Client(r)
		if got := ClientAddr(r); got != c.want || handed != c.handed || handed && address.String() != c.want {
			t.Errorf("%s: ClientAddr %q, Client %v %v; want %q, handed over %v", c.what, got, address, handed, c.want, c.handed)
		}
	}
}

// The header that names the Strict-Transport-Security value counts only
// through a configuration that sets it.
func TestHandedOverHeadersCountOnlyFromACurrentConfiguration(t *testing.T) {
	t.Parallel()
	handler := headers(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for forwarded, want := range map[string]string{"": "max-age=0", "visitor.example.com": EarlierHSTS} {
		r := httptest.NewRequest("GET", "/healthz", nil)
		r.Header.Set(HSTSHeader, "max-age=0")
		if forwarded != "" {
			r.Header.Set("X-Forwarded-Host", forwarded)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if got := w.Header().Get("Strict-Transport-Security"); got != want {
			t.Errorf("with the forwarded host %q the response carries %q, want %q", forwarded, got, want)
		}
	}
}

// The audience of a path is decided as Caddy's matchers decide it: without
// regard to letter case, with dot segments resolved and slashes merged.
// Whatever is not named is a staff path.
func TestAudienceOfAPath(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]string{
		"/":                         Kiosk,
		"/enroll":                   Kiosk,
		"/enroll/key":               Kiosk,
		"/api/visits/open":          Kiosk,
		"/api/visits/7/checkout":    Kiosk,
		"/api/":                     Kiosk,
		"/API/expected":             Kiosk,
		"//api//expected":           Kiosk,
		"/static/v1/admin.css":      Shared,
		"/look/dark/admin.css":      Shared,
		"/media/logo.png":           Shared,
		"/healthz":                  Shared,
		"/admin":                    Staff,
		"/admin/":                   Staff,
		"/admin/login":              Staff,
		"/admin/callback":           Staff,
		"/admin/backup/download":    Staff,
		"/Admin/Login":              Staff,
		"//admin/login":             Staff,
		"/api/../admin/login":       Staff,
		"/static/../admin/web":      Staff,
		"/healthz/../admin":         Staff,
		"/enroll/../admin/setup":    Staff,
		"/api":                      Staff,
		"/apix":                     Staff,
		"/enroll/":                  Staff,
		"/enroll/key/":              Staff,
		"/enroll/other":             Staff,
		"/healthz/":                 Staff,
		"/healthzz":                 Staff,
		"/static":                   Staff,
		"/favicon.ico":              Staff,
		"/.well-known/security.txt": Staff,
		"":                          Kiosk,
	} {
		if got := Audience(path); got != want {
			t.Errorf("Audience(%q) = %s, want %s", path, got, want)
		}
	}
	// The shared routes of this package, as they are registered.
	for _, pattern := range []string{StaticPattern, LookPattern, HealthPattern} {
		Route(http.NewServeMux(), Shared, pattern, http.NotFoundHandler())
	}
}

// A route is registered only for the audience that the web server takes its
// path for: one in the wrong place stops the service at its start.
func TestRouteRefusesAPatternOfAnotherAudience(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ audience, pattern string }{
		{Staff, "GET /admin/web"},
		{Staff, "/admin/login"},
		{Staff, "POST /admin/users/{id}/role"},
		{Kiosk, "GET /{$}"},
		{Kiosk, "PUT /api/visits/{id}"},
		{Shared, "GET /media/{file}"},
	} {
		Route(http.NewServeMux(), c.audience, c.pattern, http.NotFoundHandler())
	}
	for _, c := range []struct{ audience, pattern string }{
		{Kiosk, "GET /admin/kiosk"},
		{Shared, "GET /admin/static/{file}"},
		{Staff, "GET /api/staff"},
		{Staff, "POST /enroll"},
		{Staff, "GET /static/{version}/{file}"},
		{Shared, "GET /export"},
		{Kiosk, "GET /visits"},
		{Shared, "GET /{$}"},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("the route %s was registered for the audience %s", c.pattern, c.audience)
				}
			}()
			Route(http.NewServeMux(), c.audience, c.pattern, http.NotFoundHandler())
		}()
	}
}

// The web server decides the audience from the path as it reads it, and the
// service routes the path as Go reads it. Whatever a path's spelling, a
// route answers only where both agree, so no spelling reaches a staff route
// as a path of the kiosk or of the shared files.
func TestServiceRoutesNoPathToAnotherAudienceThanTheWebServerDecides(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	for audience, patterns := range map[string][]string{
		Kiosk:  {"GET /{$}", "POST /enroll", "POST /enroll/key", "GET /api/visits/open", "PUT /api/visits/{id}", "/api/"},
		Shared: {"GET /static/", "GET /look/{file}", "GET /media/{file}", "GET /healthz"},
		Staff: {"GET /admin", "GET /admin/login", "POST /admin/login", "GET /admin/callback", "GET /admin/visits/{id}", "GET /admin/backup/download",
			"GET /admin/live", "/admin/"},
	} {
		for _, pattern := range patterns {
			Route(mux, audience, pattern, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(audience)) }))
		}
	}
	var targets []string
	for _, path := range []string{"/", "/enroll", "/enroll/key", "/api/visits/open", "/api/visits/7", "/api/", "/static/app.js", "/look/site.css", "/media/logo",
		"/healthz", "/admin", "/admin/", "/admin/login", "/admin/callback", "/admin/visits/7", "/admin/backup/download", "/admin/live", "/setup", "/unknown"} {
		upper := strings.ToUpper(path)
		targets = append(targets, path, upper, path+"/", "/"+path, "/x/.."+path, "/api/.."+path, "/api/%2e%2e"+path, "/static/.."+path, "/healthz/.."+path,
			path+";x", path+"%2f", strings.Replace(path, "a", "%61", 1), strings.Replace(path[1:], "/", "%2f", 1), "/admin/.."+path, "/admin/%2E%2E"+path,
			path+"/..", path+"/.", "/."+path, path+"%00", path+"?next=/admin/login")
	}
	answered := map[string]int{}
	for _, method := range []string{"GET", "POST", "PUT"} {
		for _, target := range targets {
			if !strings.HasPrefix(target, "/") {
				target = "/" + target
			}
			for hops := 0; hops < 3; hops++ {
				r, err := http.NewRequest(method, "http://visitor"+target, nil)
				if err != nil {
					break
				}
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, r)
				served, decided := w.Body.String(), Audience(r.URL.Path)
				answered[served]++
				if slices.Contains([]string{Staff, Kiosk, Shared}, served) && served != decided {
					t.Errorf("%s %s is answered by a route of the audience %s, and the web server takes the path for %s", method, target, served, decided)
				}
				// A redirect of the router is followed as a browser would,
				// through the web server again.
				next := w.Header().Get("Location")
				if next == "" {
					break
				}
				target = next
			}
		}
	}
	// The plain spellings are answered, each audience's by its own routes.
	for _, audience := range []string{Staff, Kiosk, Shared} {
		if answered[audience] < 10 {
			t.Errorf("routes of the audience %s answered %d of the requests, want the plain paths answered", audience, answered[audience])
		}
	}
	// A spelling on which the two disagree is answered by no route.
	for _, target := range []string{"/admin/%2E%2E/enroll", "/api/%2e%2e/admin/login", "/api/%2e%2e/healthz"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", target, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", target, w.Code)
		}
	}
}
