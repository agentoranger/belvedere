package web

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
			t.Fatalf("event %d refused", i+1)
		}
	}
	if l.Allow("a", now.Add(3*time.Second)) {
		t.Error("the fourth event in the window was allowed")
	}
	if !l.Allow("b", now.Add(3*time.Second)) {
		t.Error("another key was refused")
	}
	// The window slides: the first event leaves it after a minute, and the
	// rejected event was never counted in it.
	if !l.Allow("a", now.Add(time.Minute)) {
		t.Error("refused after the first event left the window")
	}
	if l.Allow("a", now.Add(time.Minute)) {
		t.Error("allowed while the window is full again")
	}
}

func TestLimiterForgetsQuietKeys(t *testing.T) {
	t.Parallel()
	l := NewLimiter(1, time.Minute)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for i := range 2000 {
		l.Allow(string(rune('a'+i%26))+string(rune('0'+i/26%10))+string(rune('0'+i/260)), now)
	}
	l.Allow("late", now.Add(2*time.Minute))
	if len(l.seen) > 2 {
		t.Errorf("%d keys kept", len(l.seen))
	}
}

func TestClientAddr(t *testing.T) {
	t.Parallel()
	tests := []struct{ forwarded, remote, want string }{
		{"10.0.0.7", "@", "10.0.0.7"},
		{"1.2.3.4, 10.0.0.7", "@", "10.0.0.7"}, // only the entry Caddy appended is used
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
			t.Errorf("forwarded %q, remote %q: %q", tt.forwarded, tt.remote, got)
		}
	}
}

func TestHealth(t *testing.T) {
	t.Parallel()
	alerts := &Alerts{}
	var broken error
	h := Health{
		Version:  "v1.2.3 (abc1234)",
		Alerts:   alerts,
		Writable: func(context.Context) error { return broken },
		NDA:      func(context.Context) (int64, error) { return 3, nil },
	}
	get := func() (int, Status) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
		var s Status
		if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
		return w.Code, s
	}

	code, s := get()
	if code != 200 || s.Status != "ok" || s.Version != h.Version || s.NDA != 3 || s.Alerts == nil || len(s.Alerts) != 0 {
		t.Errorf("healthy: %d %+v", code, s)
	}

	alerts.Set(UpdateFailed, true)
	alerts.Set(ChainBroken, true)
	alerts.Set(BackupFailed, true)
	alerts.Set(BackupFailed, false)
	code, s = get()
	if code != 200 || s.Status != "degraded" || strings.Join(s.Alerts, ",") != "chain_broken,update_failed" {
		t.Errorf("with alerts: %d %+v", code, s)
	}

	broken = errors.New("disk full")
	if code, s = get(); code != 503 || s.Status != "degraded" {
		t.Errorf("not writable: %d %+v", code, s)
	}
}

func TestStaticIsImmutableUnderItsVersion(t *testing.T) {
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
	w := get("/static/v1.2.3/kiosk.js")
	if w.Code != 200 || w.Body.String() != "export {}" ||
		w.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" ||
		!strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Errorf("the file: %d %v", w.Code, w.Header())
	}
	for _, path := range []string{"/static/v1.2.2/kiosk.js", "/static/v1.2.3/nothing.js", "/static/v1.2.3/", "/static/v1.2.3/%2F%2F", "/static/v1.2.3/kiosk.js%2F"} {
		if w := get(path); w.Code != 404 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestTheLogNamesTheRouteAndNeverTheURL(t *testing.T) {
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
		t.Fatalf("%d lines, want one (a healthy health check is not logged at info): %s", len(lines), out.String())
	}
	var line map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
		t.Fatal(err)
	}
	if line["route"] != "GET /admin/visits" || line["status"] != float64(418) || line["admin"] != "admin@example.com" ||
		line["request"] == "" || line["duration"] == nil {
		t.Errorf("line: %v", line)
	}
	if strings.Contains(out.String(), "Jane") {
		t.Errorf("the log holds the query: %s", out.String())
	}
}

func TestABodyOverItsLimitIsCutOff(t *testing.T) {
	t.Parallel()
	read := func(w http.ResponseWriter, r *http.Request) {
		buffer := make([]byte, 1<<20)
		total := 0
		for {
			n, err := r.Body.Read(buffer)
			total += n
			if err != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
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
		t.Errorf("a body at the limit: %d", code)
	}
	if code := post("/small", MaxBody+1); code != 413 {
		t.Errorf("a body over the limit: %d", code)
	}
	if code := post("/large", MaxBody+1); code != 200 {
		t.Errorf("a route with a limit of its own: %d", code)
	}
	if code := post("/large", 1<<20+1); code != 413 {
		t.Errorf("over that route's own limit: %d", code)
	}
}
