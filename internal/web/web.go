// Package web holds what every route shares: the security headers, the body
// size limits, the request log, the cross-origin check, cookies, the rate
// limiter, the alerts, the static files, the theme and its stylesheets, and
// the health route. It imports no other package of this module, so that the
// kiosk and admin routes are tested behind exactly the middleware they run
// behind.
package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// MaxBody is the request body size limit for every route that does not set
// its own.
const MaxBody = 64 << 10

// Stack wraps the routes in the middleware that applies to all of them, in
// the only correct order: the log records every request, every response
// carries the headers (error responses too), and a cross-site request is
// rejected before a handler reads it.
//
// bodies holds the body size limit of each path that needs more than
// MaxBody.
func Stack(logger *slog.Logger, bodies map[string]int64, routes http.Handler) http.Handler {
	h := limitBodies(bodies, routes)
	h = http.NewCrossOriginProtection().Handler(h)
	h = headers(h)
	return logRequests(logger, h)
}

// headers sets the security headers. They are set here and not in Caddy, so
// that the handler tests cover them. Every response is no-store unless its
// handler overrides it. Only the handlers of files a browser may cache do
// so: the static files, the stylesheets and the media.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func limitBodies(bodies map[string]int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit, ok := bodies[r.URL.Path]
		if !ok {
			limit = MaxBody
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

// noted collects the fields that a request's handlers add to its log line.
type noted struct {
	mu    sync.Mutex
	attrs []slog.Attr
}

type notedKey struct{}

// Note adds fields to the request's log line, such as the kiosk or the
// admin, and the visit. A visitor's name or email is never logged.
func Note(ctx context.Context, attrs ...slog.Attr) {
	if n, ok := ctx.Value(notedKey{}).(*noted); ok {
		n.mu.Lock()
		n.attrs = append(n.attrs, attrs...)
		n.mu.Unlock()
	}
}

// status records the status code a handler responded with.
type status struct {
	http.ResponseWriter
	code int
}

func (s *status) WriteHeader(code int) {
	if s.code == 0 {
		s.code = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *status) Write(b []byte) (int, error) {
	if s.code == 0 {
		s.code = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the real writer.
func (s *status) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

// logRequests writes one log line per request. It logs the matched route
// pattern, never the URL, because a search query contains what an admin
// typed, which can be a visitor's name.
//
// A handler that panics gets its line as well, at error level, with the
// panic and its stack, and the request is answered with 500. net/http alone
// would log free text with no route, request id, kiosk or user, and send no
// response. A response that has already started cannot become an error, so
// its connection is closed, as net/http closes it: the client must not take
// half of an export for all of it.
func logRequests(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		n := &noted{}
		id := rand.Text()[:12]
		sw := &status{ResponseWriter: w}
		r = r.WithContext(context.WithValue(r.Context(), notedKey{}, n))
		defer func() {
			fault := recover()
			if fault == http.ErrAbortHandler {
				// A handler ends its own response this way on purpose, and
				// net/http expects to see it.
				panic(fault)
			}
			started := sw.code != 0
			if fault != nil && !started {
				http.Error(sw, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			if sw.code == 0 {
				sw.code = http.StatusOK
			}
			level := slog.LevelInfo
			switch {
			case fault != nil || sw.code >= 500:
				level = slog.LevelError
			case r.Pattern == HealthPattern && sw.code == http.StatusOK:
				// Every idle kiosk polls twice a minute.
				level = slog.LevelDebug
			}
			attrs := []slog.Attr{
				slog.String("request", id),
				slog.String("route", r.Pattern),
				slog.Int("status", sw.code),
				slog.Duration("duration", time.Since(start)),
			}
			n.mu.Lock()
			attrs = append(attrs, n.attrs...)
			n.mu.Unlock()
			if fault != nil {
				attrs = append(attrs, slog.String("panic", fmt.Sprint(fault)), slog.String("stack", string(debug.Stack())))
			}
			logger.LogAttrs(r.Context(), level, "request", attrs...)
			if fault != nil && started {
				panic(http.ErrAbortHandler)
			}
		}()
		next.ServeHTTP(sw, r)
	})
}

// Pages writes complete HTML pages: a page is rendered into a buffer, and
// the client receives it only after rendering has finished. The buffers are
// reused, because growing a new buffer from empty is about a quarter of the
// allocations of a page of 500 rows.
type Pages struct{ buffers sync.Pool }

// pooledBytes is the capacity of the largest buffer that Pages reuses. A
// buffer doubles as it grows, and the largest page of normal use, the Users
// page of 100 Hosts at 50 sites (577 KB), fills one of 1 MiB. Only the
// Updates page grows past it, with the output of an update run near its own
// limit of 1 MiB, or up to five times that once escaped. Kept, such a buffer
// would serve every later page, and the polling of the Dashboard would hold
// it for good.
const pooledBytes = 1 << 20

// Write renders a page and sends it with the status code. If rendering
// fails, it writes nothing and returns the error, and the caller writes
// the error response.
func (p *Pages) Write(w http.ResponseWriter, code int, render func(io.Writer) error) error {
	out, ok := p.buffers.Get().(*bytes.Buffer)
	if !ok {
		out = new(bytes.Buffer)
	}
	defer p.release(out)
	if err := render(out); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	// A write error means the client's connection is gone.
	_, _ = w.Write(out.Bytes())
	return nil
}

// release returns a buffer for reuse, or leaves one larger than pooledBytes
// to the garbage collector, and reports whether it kept it. A kept buffer
// is zeroed first: a page can hold what is shown only once, such as a
// second factor's key or a kiosk's one-time code, and the buffer outlives
// the request. Past the page's own bytes, a buffer is zero already: fresh
// from the allocator, or cleared by the release before.
func (p *Pages) release(out *bytes.Buffer) bool {
	if out.Cap() > pooledBytes {
		return false
	}
	clear(out.Bytes())
	out.Reset()
	p.buffers.Put(out)
	return true
}

// JSON writes a response with a JSON body.
func JSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	// A write error means the client's connection is gone.
	_ = json.NewEncoder(w).Encode(body)
}

// ClientAddr returns the client address of a request. The service listens
// on a Unix socket that only Caddy can reach, and Caddy writes the address
// it saw into X-Forwarded-For. Whether Caddy replaces a header the client
// sent or appends to it, the last entry is Caddy's own, so it is trusted.
func ClientAddr(r *http.Request) string {
	forwarded := r.Header.Get("X-Forwarded-For")
	if i := strings.LastIndexByte(forwarded, ','); i >= 0 {
		forwarded = forwarded[i+1:]
	}
	if forwarded = strings.TrimSpace(forwarded); forwarded != "" {
		return forwarded
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// SetCookie sets a cookie that only this origin can see: the __Host- prefix
// makes the browser require Secure, the path / and no Domain. The cookie is
// SameSite=Lax. The browser sends it on every top-level navigation to a
// page, including a link or a redirect from another site, and never on a
// request that another site initiates in the background. A Strict cookie
// is not sent on such a navigation: the redirect back from the sign-in
// provider would arrive without it, and a tablet that opens the kiosk
// through a link would look as if it had never been enrolled.
func SetCookie(w http.ResponseWriter, name, value string, life time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     "__Host-" + name,
		Value:    value,
		Path:     "/",
		MaxAge:   int(life / time.Second),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearCookie removes a cookie set by SetCookie.
func ClearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "__Host-" + name,
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// Cookie returns the value of a cookie set by SetCookie, or "".
func Cookie(r *http.Request, name string) string {
	c, err := r.Cookie("__Host-" + name)
	if err != nil {
		return ""
	}
	return c.Value
}

// Limiter allows a number of events per key within a sliding window. Its
// state is in memory only, so a restart resets it. At these limits, that
// gives an attacker no useful advantage.
type Limiter struct {
	limit, keys int
	window      time.Duration

	mu   sync.Mutex
	seen map[string][]time.Time
}

// LimiterKeys is the number of keys a Limiter holds at one time. Normal use
// stays far below it: the keys are the addresses, the account names and the
// kiosks of one organization that had an event inside one window.
const LimiterKeys = 1024

// NewLimiter returns a limiter of limit events per window for each key.
func NewLimiter(limit int, window time.Duration) *Limiter {
	return &Limiter{limit: limit, keys: LimiterKeys, window: window, seen: map[string][]time.Time{}}
}

// Holding sets the number of keys the limiter holds at one time, and returns
// the limiter. It is for a limiter whose every event has passed another
// limiter first. What that limiter allows in one window bounds the keys of
// this one, so with room for that many, no flood of keys fills it.
func (l *Limiter) Holding(keys int) *Limiter {
	l.keys = keys
	return l
}

// Allow counts an event for the key and reports whether it is within the
// limit. A rejected event is not counted.
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	times, held := l.seen[key]
	if !held && len(l.seen) >= l.keys {
		// There is no room for a new key. The keys with no event inside the
		// window are dropped. If that makes no room, the event is rejected,
		// because every key that is left is still needed to hold its own
		// limit. A flood of keys therefore costs new keys their events for
		// one window and never unbounded memory. Only a new key at a full
		// limiter pays for this walk.
		for k, times := range l.seen {
			if len(times) == 0 || now.Sub(times[len(times)-1]) >= l.window {
				delete(l.seen, k)
			}
		}
		if len(l.seen) >= l.keys {
			return false
		}
	}

	first := 0
	for first < len(times) && now.Sub(times[first]) >= l.window {
		first++
	}
	times = times[first:]
	if len(times) >= l.limit {
		l.seen[key] = times
		return false
	}
	l.seen[key] = append(times, now)
	return true
}
