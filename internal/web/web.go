// Package web holds what every route shares: security headers, body limits,
// the request log, the cross-origin check, cookies, the rate limiter, alerts,
// static files, the theme and its stylesheets, and the health route. It
// imports no other package of this module, so the kiosk and admin routes are
// tested behind exactly the middleware they run behind.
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
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// MaxBody is the request body size limit for every route that does not set
// its own.
const MaxBody = 64 << 10

// Stack wraps the routes in the common middleware, in the only correct order:
// the log records every request, every response (errors too) carries the
// headers, and a cross-site request is rejected before a handler reads it.
// bodies holds the limit of each path that needs more than MaxBody.
func Stack(logger *slog.Logger, bodies map[string]int64, routes http.Handler) http.Handler {
	h := limitBodies(bodies, routes)
	h = http.NewCrossOriginProtection().Handler(h)
	h = headers(h)
	return logRequests(logger, h)
}

// headers sets the security headers here, not in Caddy, so the handler tests
// cover them. Every response is no-store unless its handler overrides it, as
// only those of the static files, stylesheets and media do.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		handed := ""
		if handedOver(r) {
			handed = r.Header.Get(HSTSHeader)
		}
		h.Set("Strict-Transport-Security", transport(handed))
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// HSTSHeader is the request header in which the web server hands the service
// the value of Strict-Transport-Security to send. The web server's
// configuration states the value, so the header in force changes, is proven
// and is restored with that file, and no request reads a file for it.
const HSTSHeader = "X-Visitor-HSTS"

// ClientHeader is the request header in which the web server hands the
// service the client's address as it determined it: the address of the
// connection or, behind proxies that an Administrator listed, the one their
// X-Forwarded-For header names. The web server sets it on every request, so
// no value that a client sent under the name reaches the service.
const ClientHeader = "X-Visitor-Client"

// handedOver reports whether the request came through a configuration of the
// web server that sets the service's own headers. Caddy sets X-Forwarded-Host
// on every request it passes on, whatever the client sent, and only such a
// configuration removes it: no client can make an earlier release's
// configuration, which serves until the root job has written it again, look
// like one.
func handedOver(r *http.Request) bool {
	_, earlier := r.Header["X-Forwarded-Host"]
	return !earlier
}

// EarlierHSTS is the Strict-Transport-Security header of every release
// before the header was a choice. An installation of such a release keeps it
// until an Administrator saves another one.
const EarlierHSTS = "max-age=63072000; includeSubDomains"

// transport returns the Strict-Transport-Security header for what the web
// server handed over: that value, if it is a max-age of up to eight digits,
// with or without includeSubDomains. Anything else is a request that came
// through a configuration without the value, as during an upgrade from an
// earlier release, and gets that release's header.
func transport(handed string) string {
	age, _ := strings.CutSuffix(handed, "; includeSubDomains")
	digits, named := strings.CutPrefix(age, "max-age=")
	if !named || digits == "" || len(digits) > 8 || strings.Trim(digits, "0123456789") != "" {
		return EarlierHSTS
	}
	return handed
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

// logRequests writes one log line per request, with the route pattern, never
// the URL: a search query can hold a visitor's name.
//
// A panic is logged at error level with its stack and answered with 500,
// where net/http alone would log free text and send no response. A response
// already started has its connection closed, so the client does not take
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
				// A deliberate abort, which net/http expects to see.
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

// Pages writes complete HTML pages, rendered into a buffer before any byte
// is sent. Reusing buffers saves about a quarter of the allocations of a page
// of 500 rows.
type Pages struct{ buffers sync.Pool }

// pooledBytes is the largest buffer Pages reuses. The largest normal page,
// Users with 100 Hosts at 50 sites (577 KB), fills 1 MiB; only Updates grows
// past it (an update run's output near its 1 MiB limit, up to five times that
// escaped), and the Dashboard's polling would hold such a buffer for good.
const pooledBytes = 1 << 20

// Write renders a page and sends it with the status code. If rendering
// fails, it writes nothing and returns the error for the caller to answer.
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

// release keeps a buffer up to pooledBytes for reuse and reports whether it
// did. A kept buffer is zeroed, since a page can hold a one-time secret (a
// second factor's key, an enrollment code); past the page's bytes it is zero
// already.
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

// Client returns the client's address as the web server handed it over, and
// whether it did: one address in ClientHeader, through a configuration that
// sets it. An IPv4-mapped IPv6 address is the IPv4 one, and a zone is left
// out, so that one client is one address.
func Client(r *http.Request) (netip.Addr, bool) {
	named := r.Header[ClientHeader]
	if !handedOver(r) || len(named) != 1 {
		return netip.Addr{}, false
	}
	address, err := netip.ParseAddr(named[0])
	return address.Unmap().WithZone(""), err == nil
}

// ClientAddr returns the client address of a request, for the limits on
// attempts. Only Caddy reaches the service's Unix socket. It names the
// client in ClientHeader; a value there that is no single address names
// nobody, and every such request counts as one client. Through an earlier
// release's configuration the last X-Forwarded-For entry is Caddy's own,
// whether it replaces or appends.
func ClientAddr(r *http.Request) string {
	if address, ok := Client(r); ok {
		return address.String()
	} else if handedOver(r) && len(r.Header[ClientHeader]) > 0 {
		return ""
	}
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

// SetCookie sets a cookie only this origin sees: __Host- requires Secure,
// path / and no Domain. It is SameSite=Lax, not Strict: Strict is not sent on
// a navigation from another site, so the sign-in provider's redirect back,
// or a tablet that follows a link to the kiosk, would arrive without it.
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
	SetCookie(w, name, "", -time.Second)
}

// Cookie returns the value of a cookie set by SetCookie, or "".
func Cookie(r *http.Request, name string) string {
	c, err := r.Cookie("__Host-" + name)
	if err != nil {
		return ""
	}
	return c.Value
}

// Limiter allows a number of events per key within a sliding window. It is
// in memory only; at these limits a reset by restart gives an attacker
// nothing useful.
type Limiter struct {
	limit, keys int
	window      time.Duration

	mu   sync.Mutex
	seen map[string][]time.Time
}

// LimiterKeys is the number of keys a Limiter holds at one time, far above
// one organization's addresses, accounts and kiosks active in one window.
const LimiterKeys = 1024

// NewLimiter returns a limiter of limit events per window for each key.
func NewLimiter(limit int, window time.Duration) *Limiter {
	return &Limiter{limit: limit, keys: LimiterKeys, window: window, seen: map[string][]time.Time{}}
}

// Holding sets the number of keys and returns the limiter. It is for a
// limiter behind another, whose allowance per window bounds this one's keys,
// so with room for that many no flood fills it.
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
		// Full: drop keys with no event in the window, else reject, since
		// every key left still holds its limit. A flood of keys costs new
		// keys one window, never unbounded memory.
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
