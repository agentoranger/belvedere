package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestLimiter(t *testing.T) {
	t.Parallel()
	l := NewLimiter(3, time.Minute)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for i := range 3 {
		if !l.Allow("a", now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("event %d was rejected, want the first 3 events in the window allowed", i+1)
		}
	}
	if l.Allow("a", now.Add(3*time.Second)) {
		t.Error("the fourth event in the window was allowed")
	}
	if !l.Allow("b", now.Add(3*time.Second)) {
		t.Error("an event for another key was rejected")
	}
	// The window slides: the first event leaves it after a minute, and the
	// rejected event was never counted in it.
	if !l.Allow("a", now.Add(time.Minute)) {
		t.Error("an event was rejected after the first event left the window")
	}
	if l.Allow("a", now.Add(time.Minute)) {
		t.Error("an event was allowed while the window is full again")
	}
}

// A limiter full of keys inside their window rejects a new key and serves the
// held ones as before; a key that has left its window makes room.
func TestLimiterHoldsLimitedNumberOfKeys(t *testing.T) {
	t.Parallel()
	l := NewLimiter(2, time.Minute)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for i := range LimiterKeys {
		if !l.Allow("key "+strconv.Itoa(i), now) {
			t.Fatalf("the first event of key %d of %d was rejected", i+1, LimiterKeys)
		}
	}
	later := now.Add(30 * time.Second)
	if l.Allow("one more", later) {
		t.Errorf("a new key was allowed while the limiter held %d keys inside their window", LimiterKeys)
	}
	if len(l.seen) != LimiterKeys {
		t.Errorf("the limiter holds %d keys after a flood, want %d", len(l.seen), LimiterKeys)
	}
	if !l.Allow("key 0", later) {
		t.Error("the second event of a key the full limiter holds was rejected, want it allowed: its limit is 2")
	}
	if l.Allow("key 0", later) {
		t.Error("the third event of a key the full limiter holds was allowed, want it rejected: its limit is 2")
	}
	// A minute after the flood, every key but the one that had a second
	// event has left its window.
	if !l.Allow("one more", now.Add(time.Minute)) {
		t.Error("a new key was rejected after the other keys left their window")
	}
	if len(l.seen) != 2 {
		t.Errorf("the limiter holds %d keys after the window passed, want 2: the key that is still inside its window, and the new one", len(l.seen))
	}
}

// A limiter behind another holds as many keys as it is given, and no more.
func TestLimiterHoldsNumberOfKeysItIsGiven(t *testing.T) {
	t.Parallel()
	l := NewLimiter(1, time.Minute).Holding(LimiterKeys + 1)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for i := range LimiterKeys + 1 {
		if !l.Allow("key "+strconv.Itoa(i), now) {
			t.Fatalf("the first event of key %d was rejected, want room for %d keys", i+1, LimiterKeys+1)
		}
	}
	if l.Allow("one more", now) {
		t.Errorf("a new key was allowed while the limiter held the %d keys it was given room for", LimiterKeys+1)
	}
}

func TestClientAddr(t *testing.T) {
	t.Parallel()
	tests := []struct{ forwarded, remote, want string }{
		{"10.0.0.7", "@", "10.0.0.7"},
		{"1.2.3.4, 10.0.0.7", "@", "10.0.0.7"}, // only the entry Caddy appended is used
		{", 10.0.0.7", "@", "10.0.0.7"},        // also after an empty entry from the client
		{"", "192.0.2.1:5000", "192.0.2.1"},
		{"", "@", "@"},
	}
	for _, tt := range tests {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tt.remote
		if tt.forwarded != "" {
			r.Header.Set("X-Forwarded-For", tt.forwarded)
		}
		if got := ClientAddr(r); got != tt.want {
			t.Errorf("X-Forwarded-For %q, RemoteAddr %q: ClientAddr returned %q, want %q", tt.forwarded, tt.remote, got, tt.want)
		}
	}
}

// Shared buffers still send each page alone and whole; a failed render sends
// nothing.
func TestPagesWriteSendsEachPageAlone(t *testing.T) {
	t.Parallel()
	var pages Pages
	write := func(text string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		err := pages.Write(w, http.StatusAccepted, func(out io.Writer) error {
			_, err := io.WriteString(out, text)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	long := strings.Repeat("a long page ", 100)
	// A sync.Pool does not reuse on every call, hence many rounds.
	for range 100 {
		if first, second := write(long), write("a short page"); first.Body.String() != long || second.Body.String() != "a short page" {
			t.Fatalf("a long page and then a short page were sent as %d and %d bytes, want %d and 12: the second is %q", first.Body.Len(), second.Body.Len(), len(long), second.Body.String())
		}
	}
	if w := write("a page"); w.Code != http.StatusAccepted || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("a page written with status 202: status %d, Content-Type %q; want 202 and text/html; charset=utf-8", w.Code, w.Header().Get("Content-Type"))
	}

	broken := errors.New("no such row")
	for range 100 {
		w := httptest.NewRecorder()
		err := pages.Write(w, http.StatusOK, func(out io.Writer) error {
			_, _ = io.WriteString(out, "half a page")
			return broken
		})
		if !errors.Is(err, broken) || w.Body.Len() != 0 || w.Header().Get("Content-Type") != "" {
			t.Fatalf("a page that failed to render: error %v, %d bytes sent, headers %v; want the error of the rendering, nothing sent and no header", err, w.Body.Len(), w.Header())
		}
		if next := write("the next page"); next.Body.String() != "the next page" {
			t.Fatalf("the page after one that failed to render was sent as %q, want \"the next page\"", next.Body.String())
		}
	}
}

// A buffer up to the largest normal page is kept, zeroed, for a later page;
// one an exceptional page grew is not. The buffers grow in small writes, as
// a template's do.
func TestPagesKeepOnlyBuffersOfNormalPages(t *testing.T) {
	t.Parallel()
	chunk := strings.Repeat("a secret ", 455)
	for size, kept := range map[int]bool{30 << 10: true, 577 << 10: true, 1100 << 10: false, 5 << 20: false} {
		var pages Pages
		out := new(bytes.Buffer)
		for out.Len() < size {
			out.WriteString(chunk)
		}
		if got := pages.release(out); got != kept {
			t.Errorf("a buffer of %d bytes of capacity, grown by a page of %d bytes: kept %v, want %v", out.Cap(), size, got, kept)
			continue
		}
		if all := out.Bytes()[:out.Cap()]; kept && (out.Len() != 0 || bytes.ContainsFunc(all, func(r rune) bool { return r != 0 })) {
			t.Errorf("a kept buffer of a page of %d bytes holds %d bytes, or bytes of its page", size, out.Len())
		}
		// A sync.Pool may drop what it is given, hence many rounds.
		reused := false
		for range 100 {
			if next, _ := pages.buffers.Get().(*bytes.Buffer); next == out {
				reused = true
				break
			}
			pages.release(out)
		}
		if reused != kept {
			t.Errorf("a buffer released after a page of %d bytes, 100 times: given to a later page: %v, want %v", size, reused, kept)
		}
	}
	// A page larger than any buffer that is kept is still sent whole.
	var pages Pages
	page := strings.Repeat("x", 2*pooledBytes)
	w := httptest.NewRecorder()
	if err := pages.Write(w, http.StatusOK, func(out io.Writer) error {
		_, err := io.WriteString(out, page)
		return err
	}); err != nil || w.Body.String() != page {
		t.Errorf("a page of %d bytes: error %v, %d bytes sent, want the whole page", len(page), err, w.Body.Len())
	}
}

// Raised reports one alert, for the zero value too, and follows Set.
func TestAlertsReportOneAlert(t *testing.T) {
	t.Parallel()
	alerts := &Alerts{}
	if alerts.Raised(MailFailed) {
		t.Error("Raised reports an alert of a set in which none was raised")
	}
	alerts.Set(MailFailed, true)
	if !alerts.Raised(MailFailed) || alerts.Raised(TeamsFailed) {
		t.Errorf("after MailFailed was raised: Raised reports %v for it and %v for TeamsFailed, want true and false", alerts.Raised(MailFailed), alerts.Raised(TeamsFailed))
	}
	alerts.Set(MailFailed, false)
	if alerts.Raised(MailFailed) {
		t.Error("Raised still reports MailFailed after it was cleared")
	}
}

// Each change of an alert is one line of the log: an error when it is raised,
// information when it is cleared. What the jobs find unchanged is none.
func TestAlertsLogEachChangeOnce(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	alerts := &Alerts{Logger: slog.New(slog.NewJSONHandler(&out, nil))}
	const raised, cleared = `"level":"ERROR","msg":"an alert was raised","alert":"`, `"level":"INFO","msg":"an alert was cleared","alert":"`
	for i, step := range []struct {
		code string
		set  bool
		want string
	}{
		{UpdateFailed, false, ""},
		{UpdateFailed, true, raised + UpdateFailed + `"}`},
		{UpdateFailed, true, ""},
		{MailFailed, true, raised + MailFailed + `"}`},
		{UpdateFailed, false, cleared + UpdateFailed + `"}`},
		{UpdateFailed, false, ""},
		{UpdateFailed, true, raised + UpdateFailed + `"}`},
	} {
		out.Reset()
		alerts.Set(step.code, step.set)
		// The time comes first in a line.
		_, got, _ := strings.Cut(strings.TrimSuffix(out.String(), "\n"), ",")
		if got != step.want {
			t.Errorf("step %d, %s set to %v: the log holds %q after the time, want %q", i+1, step.code, step.set, got, step.want)
		}
	}
}

func TestHealth(t *testing.T) {
	t.Parallel()
	alerts := &Alerts{}
	var broken, unread error
	h := Health{
		Version:  "v1.2.3 (abc1234)",
		Alerts:   alerts,
		Writable: func(context.Context) error { return broken },
		NDA:      func(context.Context) (string, error) { return "the text's digest", unread },
		Look:     func() string { return "0123456789abcdef" },
	}
	get := func() (int, Status) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
		var s Status
		if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
		if kind := w.Header().Get("Content-Type"); kind != "application/json; charset=utf-8" {
			t.Errorf("Content-Type of the health route: %q, want application/json; charset=utf-8", kind)
		}
		return w.Code, s
	}

	code, s := get()
	if code != 200 || s.Status != "ok" || s.Version != h.Version || s.NDA != "the text's digest" || s.Look != "0123456789abcdef" || s.Alerts == nil || len(s.Alerts) != 0 {
		t.Errorf("healthy service: status %d, body %+v, want 200 with the status ok, the version, the NDA's digest, the look's name and an empty alerts list", code, s)
	}

	alerts.Set(UpdateFailed, true)
	alerts.Set(ChainBroken, true)
	alerts.Set(BackupFailed, true)
	alerts.Set(BackupFailed, false)
	code, s = get()
	if code != 200 || s.Status != "degraded" || strings.Join(s.Alerts, ",") != "chain_broken,update_failed" {
		t.Errorf("with two alerts set: status %d, body %+v, want 200 with the status degraded and the alerts chain_broken,update_failed", code, s)
	}

	broken = errors.New("disk full")
	if code, s = get(); code != 503 || s.Status != "degraded" {
		t.Errorf("with a database that is not writable: status %d, body %+v, want 503 with the status degraded", code, s)
	}
	// An unreadable database is unhealthy too, and no write is tried.
	broken, unread = nil, errors.New("database is locked")
	if code, s = get(); code != 503 || s.Status != "degraded" {
		t.Errorf("with a database that does not return the NDA: status %d, body %+v, want 503 with the status degraded", code, s)
	}
}

// The log names the cause of a failed health check, and the response does not.
func TestFailedHealthCheckIsLoggedWithItsCause(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	mux := http.NewServeMux()
	mux.Handle(HealthPattern, Health{
		Alerts:   &Alerts{},
		Writable: func(context.Context) error { return errors.New("disk full") },
		NDA:      func(context.Context) (string, error) { return "", nil },
		Look:     func() string { return "0123456789abcdef" },
	})
	w := httptest.NewRecorder()
	Stack(slog.New(slog.NewJSONHandler(&out, nil)), nil, mux).ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	var line map[string]any
	if err := json.Unmarshal([]byte(out.String()), &line); err != nil {
		t.Fatalf("the log after a failed health check: error %v, want one line: %s", err, out.String())
	}
	if line["error"] != "disk full" || line["status"] != float64(503) {
		t.Errorf("the log line of a failed health check is %v, want the status 503 and the error \"disk full\"", line)
	}
	if strings.Contains(w.Body.String(), "disk full") {
		t.Errorf("the response of a failed health check names the error: %s", w.Body.String())
	}
}

func TestStaticFilesAreImmutableUnderVersion(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{"kiosk.js": {Data: []byte("export {}")}}
	mux := http.NewServeMux()
	mux.Handle(StaticPattern, Static("v1.2.3", files))
	handler := Stack(slog.New(slog.DiscardHandler), nil, mux)

	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	w := get(StaticPath("v1.2.3") + "/kiosk.js")
	if w.Code != 200 || w.Body.String() != "export {}" ||
		w.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" ||
		!strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Errorf("GET /static/v1.2.3/kiosk.js: status %d, headers %v, want 200, the file's content, an immutable Cache-Control and a JavaScript Content-Type", w.Code, w.Header())
	}
	for _, path := range []string{"/static/v1.2.2/kiosk.js", "/static/v1.2.3/nothing.js", "/static/v1.2.3/", "/static/v1.2.3/%2F%2F", "/static/v1.2.3/kiosk.js%2F"} {
		if w := get(path); w.Code != 404 {
			t.Errorf("GET %s: status %d, want 404", path, w.Code)
		}
	}
}

func TestRequestLogRecordsRouteNotURL(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/visits", func(w http.ResponseWriter, r *http.Request) {
		Note(r.Context(), slog.String("admin", "admin@example.com"))
		w.WriteHeader(http.StatusTeapot)
	})
	mux.Handle(HealthPattern, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	handler := Stack(slog.New(slog.NewJSONHandler(&out, nil)), nil, mux)
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/admin/visits?q=Jane+Doe", nil))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/healthz", nil))

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("%d log lines, want 1 (a successful health check is not logged at info level): %s", len(lines), out.String())
	}
	var line map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
		t.Fatal(err)
	}
	request, _ := line["request"].(string)
	if line["route"] != "GET /admin/visits" || line["status"] != float64(418) || line["admin"] != "admin@example.com" ||
		request == "" || line["duration"] == nil {
		t.Errorf("the log line is %v, want the route GET /admin/visits, the status 418, the admin attribute, a request id and a duration", line)
	}
	if strings.Contains(out.String(), "Jane") {
		t.Errorf("the log contains the query string: %s", out.String())
	}
}

// A panicking handler is answered with 500 and gets its request line at error
// level, with the route, its notes, the panic and the stack.
func TestRequestLogRecordsPanicOfHandler(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/visits", func(_ http.ResponseWriter, r *http.Request) {
		Note(r.Context(), slog.String("admin", "admin@example.com"))
		panic(errors.New("the visits could not be listed"))
	})
	mux.HandleFunc("GET /admin/export", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "the first row\n")
		panic("no second row")
	})
	mux.HandleFunc("GET /admin/stream", func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	})
	handler := Stack(slog.New(slog.NewJSONHandler(&out, nil)), nil, mux)
	// serve returns the response, the panic that left the middleware, and
	// the request's log line.
	serve := func(path string) (*httptest.ResponseRecorder, any, map[string]any) {
		t.Helper()
		out.Reset()
		rec := httptest.NewRecorder()
		var left any
		func() {
			defer func() { left = recover() }()
			handler.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		}()
		var line map[string]any
		if out.Len() > 0 {
			if err := json.Unmarshal([]byte(out.String()), &line); err != nil {
				t.Fatalf("the log of GET %s is not one JSON line: %v: %s", path, err, out.String())
			}
		}
		return rec, left, line
	}

	rec, left, line := serve("/admin/visits?q=Jane+Doe")
	if left != nil || rec.Code != http.StatusInternalServerError || rec.Header().Get("Content-Security-Policy") == "" {
		t.Errorf("a handler that panics before it responds: panic %v left the middleware, status %d, headers %v; want no panic, status 500 and the security headers",
			left, rec.Code, rec.Header())
	}
	stack, _ := line["stack"].(string)
	if line["level"] != "ERROR" || line["route"] != "GET /admin/visits" || line["status"] != float64(500) ||
		line["admin"] != "admin@example.com" || line["panic"] != "the visits could not be listed" ||
		!strings.Contains(stack, "TestRequestLogRecordsPanicOfHandler") {
		t.Errorf("the log line is %v, want level ERROR, the route GET /admin/visits, the status 500, the admin attribute, the panic and a stack that names the handler", line)
	}
	if strings.Contains(out.String(), "Jane") {
		t.Errorf("the log contains the query string: %s", out.String())
	}

	// A started response has its connection closed, so the client does not
	// take the part for the whole.
	rec, left, line = serve("/admin/export")
	if left != http.ErrAbortHandler || rec.Body.String() != "the first row\n" {
		t.Errorf("a handler that panics after it began to respond: panic %v left the middleware, body %q; want http.ErrAbortHandler and only what the handler wrote",
			left, rec.Body.String())
	}
	if line["level"] != "ERROR" || line["route"] != "GET /admin/export" || line["status"] != float64(200) || line["panic"] != "no second row" {
		t.Errorf("the log line is %v, want level ERROR, the route GET /admin/export, the status 200 that was sent, and the panic", line)
	}

	// A deliberate http.ErrAbortHandler passes through unlogged.
	rec, left, line = serve("/admin/stream")
	if left != http.ErrAbortHandler || rec.Body.Len() != 0 || line != nil {
		t.Errorf("a handler that aborts its response: panic %v left the middleware, body %q, log line %v; want http.ErrAbortHandler, no body and no line",
			left, rec.Body.String(), line)
	}
}

func TestRequestBodyOverLimitIsRejected(t *testing.T) {
	t.Parallel()
	read := func(w http.ResponseWriter, r *http.Request) {
		buffer := make([]byte, 1<<20)
		total := 0
		for {
			n, err := r.Body.Read(buffer)
			total += n
			if err != nil {
				if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
					w.WriteHeader(http.StatusRequestEntityTooLarge)
				}
				return
			}
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /small", read)
	mux.HandleFunc("POST /large", read)
	handler := Stack(slog.New(slog.DiscardHandler), map[string]int64{"/large": 1 << 20}, mux)

	post := func(path string, size int) int {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader(strings.Repeat("a", size))))
		return w.Code
	}
	if code := post("/small", MaxBody); code != 200 {
		t.Errorf("a body at the default limit: status %d, want 200", code)
	}
	if code := post("/small", MaxBody+1); code != 413 {
		t.Errorf("a body over the default limit: status %d, want 413", code)
	}
	if code := post("/large", MaxBody+1); code != 200 {
		t.Errorf("a body over the default limit on a route with its own limit: status %d, want 200", code)
	}
	if code := post("/large", 1<<20+1); code != 413 {
		t.Errorf("a body over that route's own limit: status %d, want 413", code)
	}
}

// The service sends the Strict-Transport-Security header that the web server
// hands over, once, and the header of the releases before it was a choice
// when the web server hands over none or something that is no such header.
func TestStrictTransportSecurityIsTheValueHandedOver(t *testing.T) {
	t.Parallel()
	handler := headers(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for handed, want := range map[string]string{
		"":                                    EarlierHSTS,
		"max-age=31536000":                    "max-age=31536000",
		"max-age=3600; includeSubDomains":     "max-age=3600; includeSubDomains",
		"max-age=0":                           "max-age=0",
		"max-age=63072000; includeSubDomains": EarlierHSTS,
		"max-age=":                            EarlierHSTS,
		"max-age=-1":                          EarlierHSTS,
		"max-age=123456789":                   EarlierHSTS,
		"max-age=3600; preload":               EarlierHSTS,
		"max-age=3600; includeSubDomains; preload": EarlierHSTS,
		"max-age=3600\r\nX-Injected: 1":            EarlierHSTS,
		"includeSubDomains":                        EarlierHSTS,
		"MAX-AGE=3600":                             EarlierHSTS,
	} {
		r := httptest.NewRequest("GET", "/healthz", nil)
		if handed != "" {
			r.Header.Set(HSTSHeader, handed)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if got := w.Header().Values("Strict-Transport-Security"); len(got) != 1 || got[0] != want {
			t.Errorf("handed %q: the response carries %q, want %q once", handed, got, want)
		}
	}
}
