package kiosk

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/web"
	frontend "github.com/agentoranger/belvedere/web"
)

// The handler tests run the routes behind the real middleware and against a
// real database in a temporary file.

// start is noon in New York on the test's day.
var start = time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

const version = "v1.2.3-abc1234"

type fixture struct {
	t        *testing.T
	store    *store.Store
	handler  http.Handler
	now      time.Time
	nda      store.NDA
	token    string // the enrolled kiosk's cookie value
	arrivals int    // how often the routes reported a check-in
	logs     *strings.Builder
	settings *settings.Live
}

func setup(t *testing.T) *fixture {
	t.Helper()
	return build(t, open(t), true)
}

// setupWithout returns a kiosk enrolled before any NDA text is published (as
// after a reset).
func setupWithout(t *testing.T) *fixture {
	t.Helper()
	return build(t, open(t), false)
}

func open(t *testing.T) *store.Store {
	t.Helper()
	return storetest.Open(t, filepath.Join(t.TempDir(), "visitor.db"), store.Open)
}

// build serves the routes over a store, with one kiosk enrolled at NYC.
func build(t *testing.T, s *store.Store, nda bool) *fixture {
	t.Helper()
	ctx := t.Context()

	f := &fixture{t: t, store: s, now: start, logs: &strings.Builder{}}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	library, err := media.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	live, err := settings.Load(ctx, s, version, library)
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"NYC", "PIT"} {
		if err := live.SaveSite(ctx, code, "", "America/New_York", ""); err != nil {
			t.Fatal(err)
		}
	}
	f.settings = live
	h, err := New(Options{
		Store:     s,
		Arrived:   func() { f.arrivals++ },
		Settings:  live,
		Icon:      frontend.Icon,
		Now:       func() time.Time { return f.now },
		Version:   version,
		Templates: frontend.Templates,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	mux.Handle(web.StaticPattern, web.Static(version, frontend.Static))
	mux.Handle(web.LookPattern, web.Styles(frontend.Static, func() web.Sheets { return live.Get().Sheets() }))
	mux.Handle(web.HealthPattern, web.Health{Version: version, Alerts: &web.Alerts{}, Writable: s.Writable, NDA: s.CurrentNDADigest, Look: func() string { return live.Get().Look }})
	f.handler = web.Stack(slog.New(slog.NewJSONHandler(f.logs, nil)), nil, mux)

	if nda {
		if f.nda, err = s.PublishNDA(ctx, "Keep it confidential.", "admin@example.com", f.now); err != nil {
			t.Fatal(err)
		}
	}
	f.token = f.enroll("NYC")
	return f
}

// enroll creates a kiosk for a site and enrolls it through the route.
func (f *fixture) enroll(site string) string {
	f.t.Helper()
	_, code, err := f.store.CreateKiosk(f.t.Context(), site, "Lobby", f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	response := f.post("/enroll", "", url.Values{"code": {code}})
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		f.t.Fatalf("enrolling a kiosk: status %d, redirect to %q, want 303 to \"/\"", response.Code, response.Header().Get("Location"))
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		f.t.Fatalf("enrolling a kiosk set %d cookies, want 1", len(cookies))
	}
	return cookies[0].Value
}

// request sends one request as a browser on the kiosk page would.
func (f *fixture) request(method, path, token, contentType, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("X-Forwarded-For", "10.0.0.7")
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-kiosk", Value: token})
	}
	for _, fn := range edit {
		fn(r)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func (f *fixture) post(path, token string, form url.Values) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.request("POST", path, token, "application/x-www-form-urlencoded", form.Encode())
}

func (f *fixture) send(method, path, token, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.request(method, path, token, "application/json", body)
}

func (f *fixture) visitBody(name string) string {
	body, _ := json.Marshal(map[string]any{
		"nda": f.nda.SHA256, "name": name, "company": "Acme", "email": "",
		"host": "Sam Host", "purpose": "Meeting", "us_person": true,
	})
	return string(body)
}

func (f *fixture) checkIn(n int, name string) {
	f.t.Helper()
	if w := f.send("PUT", "/api/visits/"+storetest.VisitID(n), f.token, f.visitBody(name)); w.Code != http.StatusCreated {
		f.t.Fatalf("check-in of %s: status %d, body %s, want 201", name, w.Code, w.Body)
	}
}

// reason decodes the error body of an API response.
func reason(t *testing.T, w *httptest.ResponseRecorder) failure {
	t.Helper()
	var f failure
	if err := json.Unmarshal(w.Body.Bytes(), &f); err != nil {
		t.Fatalf("the response is not a JSON error body: status %d, body %q", w.Code, w.Body)
	}
	return f
}

func (f *fixture) open(token string) []map[string]any {
	f.t.Helper()
	w := f.send("GET", "/api/visits/open", token, "")
	if w.Code != http.StatusOK {
		f.t.Fatalf("GET /api/visits/open: status %d, body %s, want 200", w.Code, w.Body)
	}
	var body struct {
		Visits []map[string]any `json:"visits"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		f.t.Fatal(err)
	}
	return body.Visits
}

func TestEnrollmentSetsKioskCookie(t *testing.T) {
	t.Parallel()
	f := setup(t)
	_, code, err := f.store.CreateKiosk(t.Context(), "NYC", "Side door", f.now)
	if err != nil {
		t.Fatal(err)
	}

	wrong := f.post("/enroll", "", url.Values{"code": {"WRONGCOD"}})
	if wrong.Code != http.StatusSeeOther || wrong.Header().Get("Location") != "/?enroll=failed" || len(wrong.Result().Cookies()) != 0 {
		t.Errorf("enrolling with a wrong code: status %d, redirect to %q, want 303 to \"/?enroll=failed\" and no cookie", wrong.Code, wrong.Header().Get("Location"))
	}

	right := f.post("/enroll", "", url.Values{"code": {code}})
	cookies := right.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("enrolling with a valid code set %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != "__Host-kiosk" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode ||
		c.Path != "/" || c.Domain != "" || c.MaxAge != 400*24*60*60 {
		t.Errorf("the kiosk cookie is %+v, want __Host-kiosk with Secure, HttpOnly, SameSite=Lax, Path=/, no Domain and a Max-Age of 400 days", c)
	}
	// 260 random bits in base 32 are 52 characters.
	if len(c.Value) != 52 {
		t.Errorf("the cookie's token has %d characters, want 52", len(c.Value))
	}

	again := f.post("/enroll", "", url.Values{"code": {code}})
	if again.Header().Get("Location") != "/?enroll=failed" {
		t.Errorf("enrolling with a code that was already used: redirect to %q, want \"/?enroll=failed\"", again.Header().Get("Location"))
	}
}

func TestEnrollmentRateLimitPerAddress(t *testing.T) {
	t.Parallel()
	f := setup(t) // setup already made one attempt from this address
	for range 4 {
		if w := f.post("/enroll", "", url.Values{"code": {"WRONGCOD"}}); w.Header().Get("Location") != "/?enroll=failed" {
			t.Fatalf("a wrong code within the rate limit: redirect to %q, want \"/?enroll=failed\"", w.Header().Get("Location"))
		}
	}
	_, code, err := f.store.CreateKiosk(t.Context(), "NYC", "Side door", f.now)
	if err != nil {
		t.Fatalf("CreateKiosk for the kiosk \"Side door\": %v", err)
	}
	if w := f.post("/enroll", "", url.Values{"code": {code}}); w.Header().Get("Location") != "/?enroll=wait" || len(w.Result().Cookies()) != 0 {
		t.Errorf("the sixth attempt from one address, with a valid code: redirect to %q, want \"/?enroll=wait\" and no cookie", w.Header().Get("Location"))
	}
	other := f.request("POST", "/enroll", "", "application/x-www-form-urlencoded", url.Values{"code": {"WRONGCOD"}}.Encode(),
		func(r *http.Request) { r.Header.Set("X-Forwarded-For", "10.0.0.8") })
	if other.Header().Get("Location") != "/?enroll=failed" {
		t.Errorf("an attempt from another address: redirect to %q, want \"/?enroll=failed\"", other.Header().Get("Location"))
	}
	f.now = f.now.Add(10 * time.Minute)
	if w := f.post("/enroll", "", url.Values{"code": {"WRONGCOD"}}); w.Header().Get("Location") != "/?enroll=failed" {
		t.Errorf("an attempt after the rate-limit window: redirect to %q, want \"/?enroll=failed\"", w.Header().Get("Location"))
	}
}

func TestAPIRequiresEnrolledKiosk(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(1, "Jane Doe")
	jane := f.expect("NYC", 0, "Jane Roe")
	kiosks, err := f.store.Kiosks(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	routes := []struct{ method, path, body string }{
		{"PUT", "/api/visits/" + storetest.VisitID(2), f.visitBody("Raj Patel")},
		{"GET", "/api/visits/open", ""},
		{"POST", "/api/visits/" + storetest.VisitID(1) + "/checkout", ""},
		{"POST", "/api/visits/" + storetest.VisitID(1) + "/checkout/undo", ""},
		{"GET", "/api/expected", ""},
		{"GET", "/api/expected/" + jane.ID, ""},
	}
	check := func(who, token string) {
		for _, route := range routes {
			w := f.send(route.method, route.path, token, route.body)
			if w.Code != http.StatusUnauthorized || reason(t, w).Error != "unenrolled" {
				t.Errorf("%s, %s %s: status %d, body %s, want 401 with the error \"unenrolled\"", who, route.method, route.path, w.Code, w.Body)
			}
			if strings.Contains(w.Body.String(), "Jane") {
				t.Errorf("%s, %s %s: the response contains a guest's name", who, route.method, route.path)
			}
		}
	}
	check("no cookie", "")
	check("an unknown token", strings.Repeat("A", 52))
	if err := f.store.RevokeKiosk(t.Context(), kiosks[0].ID, f.now); err != nil {
		t.Fatal(err)
	}
	check("a revoked kiosk", f.token)

	report, err := f.store.Verify(t.Context(), nil)
	if err != nil || report.Events != 2 {
		t.Errorf("the record has %d events after the rejected requests, want 2 (Verify error: %v)", report.Events, err)
	}
}

func TestCheckInRetryDoesNotChangeRecord(t *testing.T) {
	t.Parallel()
	f := setup(t)
	first := f.send("PUT", "/api/visits/"+storetest.VisitID(1), f.token, f.visitBody("  Jane   Doe "))
	if first.Code != http.StatusCreated || !strings.Contains(first.Body.String(), `"host":"Sam Host"`) {
		t.Fatalf("first check-in: status %d, body %s, want 201 and the host Sam Host in the body", first.Code, first.Body)
	}
	// A retry after a dropped connection, and a retry with changed content:
	// both get the first response, and neither changes the record.
	for _, body := range []string{f.visitBody("Jane Doe"), f.visitBody("Someone Else")} {
		again := f.send("PUT", "/api/visits/"+storetest.VisitID(1), f.token, body)
		if again.Code != http.StatusOK || again.Body.String() != first.Body.String() {
			t.Errorf("repeated check-in: status %d, body %s, want 200 and the body of the first response", again.Code, again.Body)
		}
	}
	// A request with the id of a stored visit learns nothing about that
	// visit: the response names the host that the request itself sent.
	other := f.send("PUT", "/api/visits/"+storetest.VisitID(1), f.token, strings.ReplaceAll(f.visitBody("Jane Doe"), "Sam Host", "Another Host"))
	if other.Code != http.StatusOK || !strings.Contains(other.Body.String(), `"host":"Another Host"`) || strings.Contains(other.Body.String(), "Sam Host") {
		t.Errorf("repeated check-in with another host: status %d, body %s, want 200 and only the host Another Host in the body", other.Code, other.Body)
	}
	record, err := f.store.Record(t.Context(), storetest.VisitID(1))
	if err != nil {
		t.Fatal(err)
	}
	if record.Visit.Detail.Name != "Jane Doe" || len(record.Events) != 1 || record.Visit.Site != "NYC" {
		t.Errorf("the stored visit is %+v, want the name Jane Doe, the site NYC and one event", record.Visit)
	}
	if f.arrivals != 1 {
		t.Errorf("check-ins reported to the notifier: %d, want 1: the first check-in and none of its repeats", f.arrivals)
	}
	// The log identifies the visit by its id, never by the guest's name.
	if logs := f.logs.String(); !strings.Contains(logs, storetest.VisitID(1)) || strings.Contains(logs, "Jane") || strings.Contains(logs, "Sam Host") {
		t.Errorf("the log lacks the visit id, or contains the guest's name or the host's name: %s", logs)
	}
	// A check-in that names no expected guest logs none.
	if logs := f.logs.String(); strings.Contains(logs, `"expected"`) {
		t.Errorf("the log of check-ins that name no expected guest contains the field \"expected\": %s", logs)
	}
}

func TestCheckInRejectsInvalidRequests(t *testing.T) {
	t.Parallel()
	f := setup(t)
	edit := func(key string, value any) string {
		var body map[string]any
		json.Unmarshal([]byte(f.visitBody("Jane Doe")), &body)
		if value == nil {
			delete(body, key)
		} else {
			body[key] = value
		}
		out, _ := json.Marshal(body)
		return string(out)
	}
	tests := []struct {
		name, path, body string
		code             int
		reason, field    string
	}{
		{"an id that is not a UUID", "/api/visits/1234", f.visitBody("Jane Doe"), 400, "invalid", "id"},
		{"an id in capitals", "/api/visits/" + strings.ToUpper(storetest.VisitID(1)), f.visitBody("Jane Doe"), 400, "invalid", "id"},
		{"a body that is not JSON", "/api/visits/" + storetest.VisitID(1), "name=Jane", 400, "invalid", ""},
		{"an unknown field", "/api/visits/" + storetest.VisitID(1), edit("site", "STL"), 400, "invalid", ""},
		{"no name", "/api/visits/" + storetest.VisitID(1), edit("name", "  "), 422, "invalid", "name"},
		{"a name of 101 characters", "/api/visits/" + storetest.VisitID(1), edit("name", strings.Repeat("a", 101)), 422, "invalid", "name"},
		{"a name with a control character", "/api/visits/" + storetest.VisitID(1), edit("name", "Jane\u0000Doe"), 422, "invalid", "name"},
		{"no host", "/api/visits/" + storetest.VisitID(1), edit("host", ""), 422, "invalid", "host"},
		{"no purpose", "/api/visits/" + storetest.VisitID(1), edit("purpose", ""), 422, "invalid", "purpose"},
		{"an invalid email address", "/api/visits/" + storetest.VisitID(1), edit("email", "jane at acme"), 422, "invalid", "email"},
		{"no answer to the US person question", "/api/visits/" + storetest.VisitID(1), edit("us_person", nil), 422, "invalid", "us_person"},
		{"the digest of another NDA text", "/api/visits/" + storetest.VisitID(1), edit("nda", strings.Repeat("0", 64)), 409, "stale_nda", ""},
		{"no NDA", "/api/visits/" + storetest.VisitID(1), edit("nda", nil), 409, "stale_nda", ""},
		{"a body over the limit", "/api/visits/" + storetest.VisitID(1), edit("purpose", strings.Repeat("a", web.MaxBody)), 413, "too_large", ""},
	}
	for _, tt := range tests {
		f.now = f.now.Add(time.Minute) // keeps the check-in rate limit out of the way
		w := f.send("PUT", tt.path, f.token, tt.body)
		got := reason(t, w)
		if w.Code != tt.code || got.Error != tt.reason || got.Field != tt.field {
			t.Errorf("check-in with %s: status %d, error body %+v; want status %d, the error %q and the field %q", tt.name, w.Code, got, tt.code, tt.reason, tt.field)
		}
	}
	if report, err := f.store.Verify(t.Context(), nil); err != nil {
		t.Fatalf("Verify after the rejected check-ins: %v", err)
	} else if report.Events != 1 {
		t.Errorf("the record has %d events after the rejected check-ins, want 1", report.Events)
	}
}

func TestCheckInRejectsStaleNDA(t *testing.T) {
	t.Parallel()
	f := setup(t)
	body := f.visitBody("Jane Doe") // names the NDA text the guest read
	if _, err := f.store.PublishNDA(t.Context(), "A newer text.", "admin@example.com", f.now); err != nil {
		t.Fatal(err)
	}
	w := f.send("PUT", "/api/visits/"+storetest.VisitID(1), f.token, body)
	if w.Code != http.StatusConflict || reason(t, w).Error != "stale_nda" {
		t.Errorf("check-in that names a replaced NDA text: status %d, body %s, want 409 with the error \"stale_nda\"", w.Code, w.Body)
	}
}

func TestCheckInRateLimitPerKiosk(t *testing.T) {
	t.Parallel()
	f := setup(t)
	for n := range 10 {
		f.checkIn(n, "Guest Number")
	}
	// The eleventh request in a minute is rejected, even a retry of a
	// stored visit.
	if w := f.send("PUT", "/api/visits/"+storetest.VisitID(0), f.token, f.visitBody("Guest Number")); w.Code != http.StatusTooManyRequests {
		t.Errorf("the eleventh check-in request within a minute: status %d, body %s, want 429", w.Code, w.Body)
	}
	// Each kiosk has its own count.
	other := f.request("PUT", "/api/visits/3f2b8c1e-5d4a-4f6b-9a7c-0000000000aa", f.enrollFrom("PIT", "10.0.0.9"),
		"application/json", f.visitBody("Other Site"))
	if other.Code != http.StatusCreated {
		t.Errorf("check-in from another kiosk: status %d, body %s, want 201", other.Code, other.Body)
	}
	f.now = f.now.Add(time.Minute)
	if w := f.send("PUT", "/api/visits/"+storetest.VisitID(0), f.token, f.visitBody("Guest Number")); w.Code != http.StatusOK {
		t.Errorf("retry of a stored check-in after the minute: status %d, body %s, want 200", w.Code, w.Body)
	}
}

// enrollFrom enrolls a kiosk from another address, clear of the fixture's
// enrollment rate limit.
func (f *fixture) enrollFrom(site, address string) string {
	f.t.Helper()
	_, code, err := f.store.CreateKiosk(f.t.Context(), site, "Lobby", f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	w := f.request("POST", "/enroll", "", "application/x-www-form-urlencoded", url.Values{"code": {code}}.Encode(),
		func(r *http.Request) { r.Header.Set("X-Forwarded-For", address) })
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		f.t.Fatalf("enrolling a kiosk from %s: status %d, redirect to %q, want 1 cookie", address, w.Code, w.Header().Get("Location"))
	}
	return cookies[0].Value
}

// The clients of one trusted proxy each have a limit of their own: it counts
// by the address the web server resolved, not by the proxy's.
func TestEnrollmentLimitFollowsTheAddressTheWebServerHandsOver(t *testing.T) {
	t.Parallel()
	f := setup(t)
	try := func(client, forwarded string) string {
		return f.request("POST", "/enroll", "", "application/x-www-form-urlencoded", url.Values{"code": {"WRONGCOD"}}.Encode(), func(r *http.Request) {
			r.Header.Set(web.ClientHeader, client)
			r.Header.Set("X-Forwarded-For", forwarded)
		}).Header().Get("Location")
	}
	for i := range 5 {
		if where := try("203.0.113.9", fmt.Sprintf("198.51.100.%d, 203.0.113.9, 192.0.2.10", i)); where != "/?enroll=failed" {
			t.Fatalf("attempt %d of one client of the proxy: redirect to %q, want \"/?enroll=failed\"", i+1, where)
		}
	}
	if where := try("203.0.113.9", "198.51.100.200, 203.0.113.9, 192.0.2.10"); where != "/?enroll=wait" {
		t.Errorf("the sixth attempt of that client, with another address written first in the header: redirect to %q, want \"/?enroll=wait\"", where)
	}
	if where := try("203.0.113.10", "203.0.113.10, 192.0.2.10"); where != "/?enroll=failed" {
		t.Errorf("an attempt of another client of the same proxy: redirect to %q, want \"/?enroll=failed\"", where)
	}
}

func TestOpenListShowsOnlyTodaysVisitsAtSite(t *testing.T) {
	t.Parallel()
	f := setup(t)
	elsewhere := f.enrollFrom("PIT", "10.0.0.9")

	// One visit from yesterday evening that was never checked out.
	f.now = start.Add(-20 * time.Hour)
	f.checkIn(1, "Yesterday Guest")
	f.now = start
	f.checkIn(2, "Jane Doe")
	f.now = start.Add(90 * time.Minute)
	f.checkIn(3, "Raj van der Berg")
	if w := f.request("PUT", "/api/visits/"+storetest.VisitID(4), elsewhere, "application/json", f.visitBody("Other Site")); w.Code != http.StatusCreated {
		t.Fatalf("check-in at the other site: status %d, want 201", w.Code)
	}

	list := f.open(f.token)
	if len(list) != 2 {
		t.Fatalf("the open list is %v, want 2 visits", list)
	}
	want := []map[string]any{
		{"id": storetest.VisitID(3), "first": "Raj", "initial": "B"},
		{"id": storetest.VisitID(2), "first": "Jane", "initial": "D"},
	}
	for i, line := range list {
		if len(line) != 3 {
			t.Errorf("entry %d of the open list has %d fields, want 3: %v", i, len(line), line)
		}
		for key, value := range want[i] {
			if line[key] != value {
				t.Errorf("entry %d of the open list, field %s: %v, want %v", i, key, line[key], value)
			}
		}
	}
	if other := f.open(elsewhere); len(other) != 1 || other[0]["first"] != "Other" {
		t.Errorf("the other site's open list is %v, want one visit with the first name Other", other)
	}
	if w := f.send("GET", "/api/visits/open", f.token, ""); strings.Contains(w.Body.String(), "Acme") || strings.Contains(w.Body.String(), "Sam") {
		t.Errorf("the open list contains the company or the host: %s", w.Body)
	}
}

// Two guests whose lines read alike see what tells them apart: on the
// check-out list the time of their check-in on their site's clock, on the list
// of expected guests the company. Nobody else's is on the screen in the lobby,
// nor sent to it.
func TestOnlyNamesThatReadAlikeAreToldApart(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if err := f.settings.SaveSite(t.Context(), "LAX", "", "America/Los_Angeles", ""); err != nil {
		t.Fatal(err)
	}
	west := f.enrollFrom("LAX", "10.0.0.9")
	for i, visited := range []struct{ token, name string }{{f.token, "Ada Lovelace"}, {west, "Ada Lovelace"}, {west, "Raj van der Berg"}, {west, "ADA Lane"}, {west, "Ada Byron"}, {west, "Ada"}} {
		if w := f.send("PUT", "/api/visits/"+storetest.VisitID(i), visited.token, f.visitBody(visited.name)); w.Code != http.StatusCreated {
			t.Fatalf("check-in of %s: status %d, body %s, want 201", visited.name, w.Code, w.Body)
		}
		f.now = f.now.Add(time.Minute)
	}
	line := func(n int, first, initial, field, value string) map[string]any {
		l := map[string]any{"id": storetest.VisitID(n), "first": first, "initial": initial}
		if field != "" {
			l[field] = value
		}
		return l
	}
	want := []map[string]any{line(5, "Ada", "", "", ""), line(4, "Ada", "B", "", ""), line(3, "ADA", "L", "at", "9:03 AM"), line(2, "Raj", "B", "", ""), line(1, "Ada", "L", "at", "9:01 AM")}
	if list := f.open(west); !reflect.DeepEqual(list, want) {
		t.Errorf("the open list with two names that read alike: %v, want %v", list, want)
	}
	// One of the two has left.
	if w := f.send("POST", "/api/visits/"+storetest.VisitID(1)+"/checkout", west, ""); w.Code != http.StatusNoContent {
		t.Fatalf("check-out: status %d, want 204", w.Code)
	}
	if list := f.open(west); len(list) != 4 || len(list[2]) != 3 {
		t.Errorf("the open list once only one of them is left: %v, want no time in it", list)
	}

	// Three of the four expected guests read alike, and one of them has no
	// company.
	names := map[any]string{}
	for name, company := range map[string]string{"Ada Lovelace": "Analytical Engines", "ada lane": "Lane & Sons", "Ada Long": "", "Grace Hopper": "Navy"} {
		e, err := f.store.Expect(t.Context(), store.Expected{Site: "LAX", Day: "2026-12-10", Name: name, Company: company, Host: "Sam Host", Purpose: "Meeting", EnteredBy: "The here"}, f.now)
		if err != nil {
			t.Fatal(err)
		}
		names[e.ID] = name
	}
	f.expect("NYC", 0, "Ada Lovelace")
	list, raw := f.expected(west)
	companies := map[string]any{}
	for _, guest := range list {
		companies[names[guest["id"]]] = guest["company"]
	}
	if want := map[string]any{"Ada Lovelace": "Analytical Engines", "ada lane": "Lane & Sons", "Ada Long": nil, "Grace Hopper": nil}; !reflect.DeepEqual(companies, want) {
		t.Errorf("the companies in the expected list: %v, want %v: %s", companies, want, raw)
	}
	if list, raw := f.expected(f.token); len(list) != 1 || len(list[0]) != 3 {
		t.Errorf("the other site's expected list: %s, want one guest without a company", raw)
	}
}

func TestCheckOutAndUndo(t *testing.T) {
	t.Parallel()
	f := setup(t)
	elsewhere := f.enrollFrom("PIT", "10.0.0.9")
	second := f.enrollFrom("NYC", "10.0.0.10")
	f.checkIn(1, "Jane Doe")
	out := "/api/visits/" + storetest.VisitID(1) + "/checkout"

	if w := f.send("POST", out, elsewhere, ""); w.Code != http.StatusConflict || reason(t, w).Error != "not_open" {
		t.Errorf("check-out by a kiosk of another site: status %d, body %s, want 409 with the error \"not_open\"", w.Code, w.Body)
	}
	if w := f.send("POST", "/api/visits/"+storetest.VisitID(9)+"/checkout", f.token, ""); w.Code != http.StatusConflict {
		t.Errorf("check-out of an unknown visit: status %d, body %s, want 409", w.Code, w.Body)
	}
	if w := f.send("POST", "/api/visits/nonsense/checkout", f.token, ""); w.Code != http.StatusBadRequest {
		t.Errorf("check-out with an invalid id: status %d, body %s, want 400", w.Code, w.Body)
	}
	// A browser whose connection broke before the answer sends it again.
	for range 2 {
		if w := f.send("POST", out, f.token, ""); w.Code != http.StatusNoContent {
			t.Fatalf("check-out: status %d, body %s, want 204", w.Code, w.Body)
		}
	}
	if len(f.open(f.token)) != 0 {
		t.Error("the visit is still in the open list after check-out")
	}
	if w := f.send("POST", out, second, ""); w.Code != http.StatusConflict {
		t.Errorf("check-out of a visit that another kiosk closed: status %d, want 409", w.Code)
	}

	f.now = f.now.Add(5 * time.Second)
	if w := f.send("POST", out+"/undo", second, ""); w.Code != http.StatusConflict || reason(t, w).Error != "undo_expired" {
		t.Errorf("undo from another kiosk: status %d, body %s, want 409 with the error \"undo_expired\"", w.Code, w.Body)
	}
	for range 2 {
		if w := f.send("POST", out+"/undo", f.token, ""); w.Code != http.StatusNoContent {
			t.Fatalf("undo: status %d, body %s, want 204", w.Code, w.Body)
		}
	}
	if len(f.open(f.token)) != 1 {
		t.Error("the visit is not in the open list after undo")
	}

	// A second check-out, from the site's other tablet, undone too late.
	if w := f.send("POST", out, second, ""); w.Code != http.StatusNoContent {
		t.Fatalf("check-out from the second kiosk: status %d, want 204", w.Code)
	}
	f.now = f.now.Add(16 * time.Second)
	if w := f.send("POST", out+"/undo", second, ""); w.Code != http.StatusConflict || reason(t, w).Error != "undo_expired" {
		t.Errorf("undo 16 seconds after the check-out: status %d, body %s, want 409 with the error \"undo_expired\"", w.Code, w.Body)
	}
	report, err := f.store.Verify(t.Context(), nil)
	if err != nil || !report.OK() || report.Events != 5 {
		t.Errorf("Verify: report %+v, error %v, want an intact chain of 5 events", report, err)
	}
}

func TestCheckOutRejectsYesterdaysVisit(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.now = start.Add(-20 * time.Hour)
	f.checkIn(1, "Yesterday Guest")
	f.now = start
	if w := f.send("POST", "/api/visits/"+storetest.VisitID(1)+"/checkout", f.token, ""); w.Code != http.StatusConflict {
		t.Errorf("check-out of a visit from yesterday: status %d, body %s, want 409", w.Code, w.Body)
	}
}

// A tablet's day is that of its own site, not of the first in the list: with
// another site's midnight, its guests could not check out in the evening. An
// undo just after midnight still counts, although the visit is then one of
// the day before, which the tablet can no longer end, but staff can.
func TestTabletFollowsItsOwnSitesDay(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if err := f.settings.SaveSite(t.Context(), "LAX", "", "America/Los_Angeles", ""); err != nil {
		t.Fatal(err)
	}
	west := f.enrollFrom("LAX", "10.0.0.9")
	f.checkIn(1, "Jane Doe")
	if w := f.send("PUT", "/api/visits/"+storetest.VisitID(2), west, f.visitBody("Ada Lovelace")); w.Code != http.StatusCreated {
		t.Fatalf("check-in at LAX: status %d, body %s, want 201", w.Code, w.Body)
	}

	// The last second of the day in Los Angeles, 2:59 AM in New York.
	f.now = time.Date(2026, 12, 11, 7, 59, 59, 0, time.UTC)
	if list := f.open(f.token); len(list) != 0 {
		t.Errorf("the open list at NYC at 2:59 AM: %v, want no visit of the day before", list)
	}
	if list := f.open(west); len(list) != 1 || list[0]["first"] != "Ada" {
		t.Errorf("the open list at LAX a second before its midnight: %v, want Ada", list)
	}
	out := "/api/visits/" + storetest.VisitID(2) + "/checkout"
	if w := f.send("POST", out, west, ""); w.Code != http.StatusNoContent {
		t.Fatalf("check-out at LAX a second before its midnight: status %d, body %s, want 204", w.Code, w.Body)
	}

	f.now = f.now.Add(4 * time.Second)
	if w := f.send("POST", out+"/undo", west, ""); w.Code != http.StatusNoContent {
		t.Errorf("undo four seconds later, after midnight: status %d, body %s, want 204", w.Code, w.Body)
	}
	if v, err := f.store.Visit(t.Context(), storetest.VisitID(2)); err != nil || v.State != store.StateOpen || !v.Ended.IsZero() {
		t.Errorf("the visit after the undo: %+v, error %v, want it on site without an end", v, err)
	}
	if list := f.open(west); len(list) != 0 {
		t.Errorf("the open list at LAX after the undo: %v, want no visit of the day before", list)
	}
	if w := f.send("POST", out, west, ""); w.Code != http.StatusConflict || reason(t, w).Error != "not_open" {
		t.Errorf("check-out of the reopened visit after midnight: status %d, body %s, want 409 with the error \"not_open\"", w.Code, w.Body)
	}
	host := store.User{Role: store.RoleHost, Sites: []string{"LAX"}}
	if err := f.store.StaffCheckOut(t.Context(), storetest.VisitID(2), host, f.now); err != nil {
		t.Errorf("staff check-out of the reopened visit after midnight: error %v, want none", err)
	}
}

func TestCrossSiteRequestsAreRejected(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(1, "Jane Doe")
	crossSite := func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.Header.Set("Origin", "https://evil.example")
	}
	routes := []struct{ method, path, body string }{
		{"PUT", "/api/visits/" + storetest.VisitID(2), f.visitBody("Raj Patel")},
		{"POST", "/api/visits/" + storetest.VisitID(1) + "/checkout", ""},
		{"POST", "/enroll", "code=ABCDEFGH"},
		{"POST", "/enroll/key", strings.Repeat("k", 160)},
	}
	for _, route := range routes {
		w := f.request(route.method, route.path, f.token, "application/json", route.body, crossSite)
		if w.Code != http.StatusForbidden {
			t.Errorf("cross-site %s %s: status %d, want 403", route.method, route.path, w.Code)
		}
	}
	if len(f.open(f.token)) != 1 {
		t.Error("a cross-site request changed the open list")
	}
	// An older browser sends no Sec-Fetch-Site header, so the Origin header
	// is checked instead.
	w := f.request("POST", "/api/visits/"+storetest.VisitID(1)+"/checkout", f.token, "", "", func(r *http.Request) {
		r.Header.Del("Sec-Fetch-Site")
		r.Header.Set("Origin", "https://evil.example")
	})
	if w.Code != http.StatusForbidden {
		t.Errorf("request from another origin without a Sec-Fetch-Site header: status %d, want 403", w.Code)
	}
}

func TestEveryResponseHasSecurityHeaders(t *testing.T) {
	t.Parallel()
	f := setup(t)
	want := map[string]string{
		"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
		"Content-Security-Policy":   "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "no-referrer",
		"Permissions-Policy":        "camera=(), microphone=(), geolocation=()",
		"Cache-Control":             "no-store",
	}
	answers := map[string]*httptest.ResponseRecorder{
		"the open list":           f.send("GET", "/api/visits/open", f.token, ""),
		"an unauthorized request": f.send("GET", "/api/visits/open", "", ""),
		"an unknown route":        f.send("GET", "/nothing/here", "", ""),
		"a cross-site request":    f.request("POST", "/enroll", "", "", "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }),
	}
	for name, w := range answers {
		for header, value := range want {
			if got := w.Header().Get(header); got != value {
				t.Errorf("%s: the %s header is %q, want %q", name, header, got, value)
			}
		}
		io.Copy(io.Discard, w.Body)
	}
}

// people returns a site's people as a names-only directory lists them.
func people(names []string) []store.Person {
	list := make([]store.Person, len(names))
	for i, name := range names {
		list[i] = store.Person{Key: "name:" + name, Name: name}
	}
	return list
}
