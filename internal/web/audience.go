package web

import (
	"net/http"
	"path"
	"regexp"
	"strings"
)

// The audiences of the service's routes. The web server decides by a
// request's path which one it belongs to, and with that from which networks
// and under which hostname it is accepted.
const (
	// Staff is every staff page and action, sign-in and setup included, and
	// every path that belongs to no other audience: a route that is added
	// without a place here is a staff route.
	Staff = "staff"
	// Kiosk is the tablet's page, its enrollment and its API.
	Kiosk = "kiosk"
	// Shared is what both need and what holds nothing of either: the embedded
	// files, the style sheets, the uploaded logos and backgrounds, and the
	// health route.
	Shared = "shared"
)

// KioskPaths and SharedPaths are the paths of those two audiences, in the
// form of Caddy's path matcher: a path, or with /* everything under one. The
// web server's configuration is written from these lists, and Route holds
// every registered pattern against them.
var (
	KioskPaths  = []string{"/", "/enroll", "/enroll/key", "/api/*"}
	SharedPaths = []string{"/static/*", "/look/*", "/media/*", "/healthz"}
)

// Audience returns the audience of a request path as the web server decides
// it. Caddy compares the path in lower case, with its dot segments resolved
// and repeated slashes merged, so a path that the service would not route at
// all can still have an audience, never the other way round.
func Audience(requested string) string {
	cleaned := strings.ToLower(requested)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	cleaned = path.Clean(cleaned)
	if strings.HasSuffix(requested, "/") && cleaned != "/" {
		cleaned += "/"
	}
	within := func(paths []string) bool {
		for _, pattern := range paths {
			if under, all := strings.CutSuffix(pattern, "*"); cleaned == pattern || all && strings.HasPrefix(cleaned, under) {
				return true
			}
		}
		return false
	}
	switch {
	case within(KioskPaths):
		return Kiosk
	case within(SharedPaths):
		return Shared
	}
	return Staff
}

// wildcard matches a wildcard of a route's pattern, the one for the end of
// the path included.
var wildcard = regexp.MustCompile(`\{[^}]*\}`)

// Route registers a route of one audience. It panics, at the service's start
// and in every test that registers the routes, if the web server would take
// the pattern's paths for another audience: no route is served to networks
// or under a hostname that its package did not mean.
//
// The route answers a request only if the web server took that request's
// path for the same audience, and otherwise with 404. Go's router matches a
// path segment by segment and leaves an escaped dot segment in place, where
// the web server resolves it first: /admin/%2E%2E/enroll is a path of the
// kiosk to the one, and would match a staff pattern with a wildcard in its
// second segment in the other.
func Route(mux *http.ServeMux, audience, pattern string, handler http.Handler) {
	_, route, found := strings.Cut(pattern, " ")
	if !found {
		route = pattern
	}
	sample := wildcard.ReplaceAllString(strings.ReplaceAll(route, "{$}", ""), "x")
	if got := Audience(sample); got != audience {
		panic("the route " + pattern + " is registered for the audience " + audience + ", and the web server takes its path for " + got)
	}
	mux.Handle(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if Audience(r.URL.Path) != audience {
			http.NotFound(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	}))
}
