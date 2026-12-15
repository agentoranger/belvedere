// Package web holds what every route shares: the security headers, the body
// limits, the request log, the cross-origin check, cookies, the rate limiter,
// the alerts, the static files, the theme with its stylesheets and the health
// route. It imports nothing else of this
// module, so that the kiosk and the admin routes are tested behind exactly
// the middleware they run behind.
package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// MaxBody is the limit of a request body on every route that does not set
// its own.
const MaxBody = 64 << 10

// Stack wraps the routes in everything that applies to all of them, in the
// one order that is right: the log sees every request, the headers are on
// every response (a refusal's too), and a cross-site request is refused
// before a handler reads it.
//
// bodies holds the body limit of each path that needs more than MaxBody.
func Stack(logger *slog.Logger, bodies map[string]int64, routes http.Handler) http.Handler {
	h := limitBodies(bodies, routes)
	h = http.NewCrossOriginProtection().Handler(h)
	h = headers(h)
	return logRequests(logger, h)
}

// headers sets the security headers. They are set here and not in Caddy, so
// that the handler tests cover them. Every response is no-store unless its
// handler says otherwise, which only the files a browser may keep do: the
// static files, the stylesheets and the media.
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

// noted is what the handlers of one request add to its log line.
type noted struct {
	mu    sync.Mutex
	attrs []slog.Attr
}

type notedKey struct{}

// Note adds fields to the request's log line: the kiosk or the admin, and
// the visit. A visitor's name or email is never one of them.
func Note(ctx context.Context, attrs ...slog.Attr) {
	if n, ok := ctx.Value(notedKey{}).(*noted); ok {
		n.mu.Lock()
		n.attrs = append(n.attrs, attrs...)
		n.mu.Unlock()
	}
}

// status remembers the status a handler answered with.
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

// logRequests writes one line per request. The route is the pattern that
// matched, never the URL: a search's query holds what an admin typed, which
// can be a visitor's name.
func logRequests(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		n := &noted{}
		id := rand.Text()[:12]
		sw := &status{ResponseWriter: w}
		r = r.WithContext(context.WithValue(r.Context(), notedKey{}, n))
		next.ServeHTTP(sw, r)

		if sw.code == 0 {
			sw.code = http.StatusOK
		}
		level := slog.LevelInfo
		switch {
		case sw.code >= 500:
			level = slog.LevelError
		case r.Pattern == HealthPattern && sw.code == http.StatusOK:
			// Every idle kiosk asks twice a minute.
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
		logger.LogAttrs(r.Context(), level, "request", attrs...)
	})
}

// Pages writes HTML pages whole: a page is rendered into a buffer, and the
// client gets it only when the rendering finished. The buffers are used
// again: a page of 500 rows otherwise grows a new one from nothing, which
// was a quarter of everything such a page allocates.
type Pages struct{ buffers sync.Pool }

// Write renders a page and answers with it and the status code. When the
// rendering fails it writes nothing and returns the error, for the caller
// to answer.
func (p *Pages) Write(w http.ResponseWriter, code int, render func(io.Writer) error) error {
	out, ok := p.buffers.Get().(*bytes.Buffer)
	if !ok {
		out = new(bytes.Buffer)
	}
	defer func() {
		out.Reset()
		p.buffers.Put(out)
	}()
	if err := render(out); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	// The writer's own error is the client's connection, which is gone.
	_, _ = out.WriteTo(w)
	return nil
}

// JSON answers with a JSON body.
func JSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	// The writer's own error is the client's connection, which is gone.
	_ = json.NewEncoder(w).Encode(body)
}

// ClientAddr returns the address a request came from. The service listens on
// a Unix socket that only Caddy reaches, and Caddy replaces whatever
// X-Forwarded-For a client sent with the address it saw, so the last entry
// of that header is the one to trust.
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

// SetCookie sets a cookie that only this origin ever sees: the __Host-
// prefix makes the browser insist on Secure, on the path / and on no Domain.
// It is SameSite=Lax. The browser sends it with every way of arriving at a
// page, a link or a redirect from elsewhere among them, and with no request
// another site makes of its own. A Strict cookie stays behind on such an
// arrival: a sign-in did not come back from its provider with one, and a
// tablet reached through a link looked like one that was never enrolled.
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

// ClearCookie removes a cookie SetCookie set.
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

// Cookie returns the value of a cookie SetCookie set, or the empty string.
func Cookie(r *http.Request, name string) string {
	c, err := r.Cookie("__Host-" + name)
	if err != nil {
		return ""
	}
	return c.Value
}

// Limiter allows a number of events per key within a sliding window. It
// holds its state in memory: a restart forgets it, which at these limits
// gives an attacker nothing worth having.
type Limiter struct {
	limit  int
	window time.Duration

	mu   sync.Mutex
	seen map[string][]time.Time
}

// NewLimiter returns a limiter of limit events per window for each key.
func NewLimiter(limit int, window time.Duration) *Limiter {
	return &Limiter{limit: limit, window: window, seen: map[string][]time.Time{}}
}

// Allow counts an event for the key and reports whether it is within the
// limit. A refused event does not count.
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Keys that went quiet are dropped once there are many of them, so that
	// a flood of addresses cannot grow the map without end.
	if len(l.seen) > 1024 {
		for k, times := range l.seen {
			if len(times) == 0 || now.Sub(times[len(times)-1]) >= l.window {
				delete(l.seen, k)
			}
		}
	}

	times := l.seen[key]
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
