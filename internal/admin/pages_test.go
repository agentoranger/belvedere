package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/ldaptest"
	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// patientWriter is a recorder whose connection deadlines can be set, as a
// plain recorder's cannot, and records those a handler sets.
type patientWriter struct {
	*httptest.ResponseRecorder
	read, write time.Time
}

func (w *patientWriter) SetReadDeadline(until time.Time) error {
	w.read = until
	return nil
}

func (w *patientWriter) SetWriteDeadline(until time.Time) error {
	w.write = until
	return nil
}

// patiently is request, to a patientWriter.
func (f *fixture) patiently(method, target string, session map[string]string, form url.Values) *patientWriter {
	f.t.Helper()
	r := httptest.NewRequest(method, origin+target, strings.NewReader(form.Encode()))
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for name, value := range session {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	w := &patientWriter{ResponseRecorder: httptest.NewRecorder()}
	f.handler.ServeHTTP(w, r)
	return w
}

// extended reports whether both deadlines are five minutes after began.
func (w *patientWriter) extended(began time.Time) bool {
	for _, until := range []time.Time{w.read, w.write} {
		if until.Before(began.Add(patient)) || until.After(time.Now().Add(patient)) {
			return false
		}
	}
	return true
}

// A route that transfers a file or waits for another server gets five
// minutes each way; every other route keeps the server's short deadlines.
func TestSlowRoutesExtendDeadlines(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	for _, route := range []struct {
		method, path string
		code         int
	}{
		{"POST", "/admin/auditing", http.StatusOK},
		{"POST", "/admin/auditing/list", http.StatusBadRequest},
		{"POST", "/admin/auditing/test", http.StatusBadRequest},
		{"GET", "/admin/log", http.StatusOK},
		{"GET", "/admin/log/download", http.StatusOK},
		{"POST", "/admin/backup/run", http.StatusOK},
		{"GET", "/admin/backup/download", http.StatusOK},
		// Uploads without a file: the deadlines must be set before reading.
		{"POST", restorePath, http.StatusBadRequest},
		{"POST", mediaPath, http.StatusBadRequest},
		{"POST", backgroundPath, http.StatusBadRequest},
		{"POST", "/admin/notifications/test", http.StatusBadRequest},
		{"POST", "/admin/notifications/teams", http.StatusBadRequest},
		{"GET", "/admin/export.csv", http.StatusOK},
	} {
		began := time.Now()
		w := f.patiently(route.method, route.path, session, nil)
		if w.Code != route.code || !w.extended(began) {
			t.Errorf("%s %s: status %d, read deadline %s after the request, write deadline %s after the request; want status %d and both deadlines %s after the request",
				route.method, route.path, w.Code, w.read.Sub(began).Round(time.Second), w.write.Sub(began).Round(time.Second), route.code, patient)
		}
	}
	if w := f.patiently("GET", "/admin/visits", session, nil); w.Code != http.StatusOK || !w.read.IsZero() || !w.write.IsZero() {
		t.Errorf("GET /admin/visits: status %d, read deadline %v, write deadline %v; want 200 and no deadline set by the route", w.Code, w.read, w.write)
	}
	// Short deadlines that cannot be extended would cut a transfer off
	// silently, so the log line says so.
	const unset = `"deadline_error":"`
	if strings.Contains(f.logs.String(), unset) {
		t.Errorf("the log reports deadlines that could not be set, on connections that accept them: %s", f.logs)
	}
	r := httptest.NewRequest("GET", origin+"/admin/export.csv", nil)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for name, value := range session {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	before := f.logs.Len()
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	if logged := f.logs.String()[before:]; w.Code != http.StatusOK || !strings.Contains(logged, unset) {
		t.Errorf("GET /admin/export.csv on a connection without deadlines: status %d, want 200 and a \"deadline_error\" field in its log line: %s", w.Code, logged)
	}
}

// A rejected NDA text and heading come back in their fields for correction.
func TestNDAPageReturnsRejectedInput(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	w := f.request("POST", "/admin/nda", session, url.Values{"text": {"Keep it confidential.\r\n\r\nAll of it."}})
	if body := w.Body.String(); w.Code != http.StatusBadRequest || !strings.Contains(body, "<textarea name=\"text\" rows=\"16\" required>Keep it confidential.\n\nAll of it.</textarea>") {
		t.Errorf("publishing the text that is already current: status %d, body %s; want 400 and the text in the form's text area", w.Code, body)
	}
	long := strings.Repeat("a", 81)
	w = f.request("POST", "/admin/nda/heading", session, url.Values{"heading": {long}})
	if body := w.Body.String(); w.Code != http.StatusBadRequest || !strings.Contains(body, `name="heading" value="`+long+`"`) {
		t.Errorf("saving a heading of 81 characters: status %d, body %s; want 400 and the heading in its field", w.Code, body)
	}
	// Opened fresh: an empty text area and the saved heading.
	page := f.request("GET", "/admin/nda", session, nil).Body.String()
	if !strings.Contains(page, `required></textarea>`) || !strings.Contains(page, `name="heading" value="Our confidentiality agreement"`) {
		t.Errorf("GET /admin/nda after the rejected forms: want an empty text area and the default heading; body %s", page)
	}
}

// The oldest recordable chain head is the first event, sequence number 1.
func TestVerifyAcceptsRecordedHeadOfFirstEvent(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	first, err := f.store.Head(t.Context())
	if err != nil || first.Seq != 1 {
		t.Fatalf("the chain head of a new installation: %+v, error %v; want the event with the sequence number 1", first, err)
	}
	f.checkIn(1, "Jane Doe", "Acme", start)
	w := f.request("POST", "/admin/verify", session, url.Values{"seq": {"1"}, "hash": {first.Hash}})
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, "The recorded chain head is present") {
		t.Errorf("Verify against the recorded chain head of event 1: status %d, body %s; want 200 and \"The recorded chain head is present\"", w.Code, body)
	}
	w = f.request("POST", "/admin/verify", session, url.Values{"seq": {"0"}, "hash": {first.Hash}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Enter both a sequence number") {
		t.Errorf("Verify against a recorded chain head with the sequence number 0: status %d; want 400 and \"Enter both a sequence number\"", w.Code)
	}
}

// The Visits page lists 500 visits and says so only when more match; the
// export holds them all.
func TestVisitsPageListsAtMost500(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	const note = "Showing the 500 most recent matching visits."
	enter := func(from, to int) {
		t.Helper()
		for i := from; i <= to; i++ {
			d := visit.Detail{VisitID: storetest.VisitID(i), Name: "Guest " + strconv.Itoa(i), Host: "Sam Host", Purpose: "Meeting"}
			if _, err := f.store.CheckIn(t.Context(), f.kiosk, d, f.nda.SHA256, "", true, start.Add(time.Duration(i)*time.Second)); err != nil {
				t.Fatal(err)
			}
		}
	}
	rows := func() (int, bool) {
		t.Helper()
		w := f.request("GET", "/admin/visits", session, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /admin/visits: status %d, want 200", w.Code)
		}
		return strings.Count(w.Body.String(), `href="/admin/visits/3f2b8c1e-`), strings.Contains(w.Body.String(), note)
	}
	enter(1, shown)
	if listed, cut := rows(); listed != shown || cut {
		t.Errorf("the Visits page with %d visits: %d listed, the note that the list is cut shown = %v; want %d listed and no note", shown, listed, cut, shown)
	}
	enter(shown+1, shown+1)
	listed, cut := rows()
	if listed != shown || !cut {
		t.Errorf("the Visits page with %d visits: %d listed, the note that the list is cut shown = %v; want %d listed and the note", shown+1, listed, cut, shown)
	}
	// The oldest is the one left out.
	page := f.request("GET", "/admin/visits", session, nil).Body.String()
	if !strings.Contains(page, storetest.VisitID(shown+1)) || strings.Contains(page, storetest.VisitID(1)) {
		t.Errorf("the Visits page with %d visits: want the newest visit listed and the oldest left out", shown+1)
	}
	if exported := strings.Count(f.request("GET", "/admin/export.csv", session, nil).Body.String(), "\n"); exported != shown+2 {
		t.Errorf("the export with %d visits: %d lines, want %d (a header and every visit)", shown+1, exported, shown+2)
	}
}

// unreadable is a store that cannot list users and, with failing set, cannot
// read a session for a refresh either, as when the database failed.
type unreadable struct {
	Store
	failing bool
}

func (unreadable) Users(context.Context, string, int) ([]store.User, error) {
	return nil, errors.New("the list of users cannot be read")
}

func (u unreadable) Watching(ctx context.Context, id string, now time.Time) (store.User, error) {
	if u.failing {
		return store.User{}, errors.New("the session cannot be read")
	}
	return u.Store.Watching(ctx, id, now)
}

// An internal error keeps the staff layout for a signed-in user; the sign-in
// layout would read as a sign-out while the session is intact.
func TestInternalErrorKeepsTheStaffLayout(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	f.admin.store = unreadable{Store: f.admin.store}
	const text = "The request could not be completed. An Administrator can find the details in the service log."

	w := f.request("GET", "/admin/users", session, nil)
	page := w.Body.String()
	if w.Code != http.StatusInternalServerError || !strings.Contains(page, text) {
		t.Fatalf("GET /admin/users while the users cannot be read: status %d, body %s; want 500 and %q", w.Code, page, text)
	}
	for _, want := range []string{`<body class="app" `, `<nav aria-label="Staff">`, `<span>Dashboard</span></a>`, "<title>Error - "} {
		if !strings.Contains(page, want) {
			t.Errorf("the error page of a signed-in Administrator does not contain %s: %s", want, page)
		}
	}
	if strings.Contains(page, `<body class="door" `) {
		t.Errorf("the error page of a signed-in Administrator has the layout of the sign-in page: %s", page)
	}
	if !strings.Contains(f.logs.String(), `"error":"the list of users cannot be read"`) {
		t.Errorf("the log does not contain the error that the page reports: %s", f.logs)
	}
	// A refresh ending in the error page does not keep an idle session alive.
	f.now = f.now.Add(store.SessionIdle - time.Minute)
	if w := f.request("GET", "/admin/users", session, nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", "empty") }); w.Code != http.StatusInternalServerError {
		t.Fatalf("a page's own refresh of /admin/users shortly before the session is idle too long: status %d, want 500", w.Code)
	}
	f.now = f.now.Add(2 * time.Minute)
	if w := f.request("GET", "/admin/users", session, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/login" {
		t.Errorf("GET /admin/users after the session was idle too long: status %d, Location %q; want 303 to /admin/login, as an error page must not renew a session", w.Code, w.Header().Get("Location"))
	}

	// The error page asks the database nothing, so it keeps the layout when
	// the session cannot be read a second time.
	session = f.as("boss")
	f.admin.store = unreadable{Store: f.store, failing: true}
	if page := f.request("GET", "/admin/users", session, nil).Body.String(); !strings.Contains(page, text) || !strings.Contains(page, `<body class="app" `) {
		t.Errorf("the error page while neither the users nor the session can be read: %s; want %q in the staff layout", page, text)
	}
	// No user when the request's own session read fails, or when nobody is
	// signed in.
	refresh := f.request("GET", "/admin/users", session, nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", "empty") })
	nobody := httptest.NewRecorder()
	f.admin.fail(nobody, httptest.NewRequest("GET", origin+"/admin/login", nil), store.User{}, errors.New("an internal error"))
	for name, w := range map[string]*httptest.ResponseRecorder{"a session that cannot be read": refresh, "nobody signed in": nobody} {
		if page := w.Body.String(); w.Code != http.StatusInternalServerError || !strings.Contains(page, text) || !strings.Contains(page, `<body class="door" `) {
			t.Errorf("the error page with %s: status %d, body %s; want 500, %q and the layout without a user", name, w.Code, page, text)
		}
	}
}

// Every page has both notice slots, alert first; a result goes in the status
// slot below 400 and the alert slot from 400. The server-only storage notice
// is the one unlinked notice, after any alerts; Verify reports in the page.
// scripts/lab/driver judges by this markup, not by words, so a markup change
// fails here rather than in the end-to-end run.
func TestLayoutMarksResultsAsTheLabDriverReadsThem(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.local("boss", store.RoleAdministrator)
	slots := regexp.MustCompile(`<p class="problem" role="alert">([^<]*)</p>\s*<p class="ok" role="status">([^<]*)</p>`)
	standing := regexp.MustCompile(`<div class="said">\s*(?:<p class="alert" role="alert">[^<]*</p>\s*)*<p class="notice">[^<]+</p>`)
	for _, test := range []struct {
		what          string
		w             *httptest.ResponseRecorder
		alert, status bool
	}{
		{"a page that was only opened", f.request("GET", "/admin/nda", session, nil), false, false},
		{"a saved heading", f.request("POST", "/admin/nda/heading", session, url.Values{"heading": {"Site access agreement"}}), false, true},
		{"a heading of 81 characters", f.request("POST", "/admin/nda/heading", session, url.Values{"heading": {strings.Repeat("a", 81)}}), true, false},
		{"a sign-in with a wrong password", f.request("POST", "/admin/login", nil, url.Values{"name": {"boss"}, "password": {"not the password"}}), true, false},
	} {
		m := slots.FindStringSubmatch(test.w.Body.String())
		if m == nil || (m[1] != "") != test.alert || (m[2] != "") != test.status {
			t.Errorf("%s: status %d and the slots %q, want a notice in the alert slot %t and in the status slot %t; body %s", test.what, test.w.Code, m, test.alert, test.status, test.w.Body)
		}
	}
	if page := f.request("GET", "/admin/visits", session, nil).Body.String(); !standing.MatchString(page) {
		t.Errorf("/admin/visits while scheduled backups are disabled: the notice area holds no notice without a link: %s", page)
	}
	f.save(session, sshForm)
	if page := f.request("GET", "/admin/visits", session, nil).Body.String(); standing.MatchString(page) {
		t.Errorf("/admin/visits with a backup destination: the notice area still holds a notice without a link: %s", page)
	}
	_, report, _ := strings.Cut(f.request("POST", "/admin/verify", session, url.Values{}).Body.String(), `<main id="main">`)
	if !strings.Contains(report, `role="status">`) || strings.Contains(report, `role="alert"`) {
		t.Errorf("the Verify page of a record that verifies: want the report in a status element inside the page and no alert there: %s", report)
	}
}

// An expired stored CA certificate fails its connection. Each of the three
// pages holding one says so in place of its trusted list, since an empty
// list would suggest a server fault.
func TestPagesSayThatAStoredCACertificateHasExpired(t *testing.T) {
	t.Parallel()
	f := setup(t)
	_, session := f.directory()
	_, authority, err := ldaptest.Authority("mail.example.com", "logs.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for path, form := range map[string]url.Values{
		"/admin/notifications": {"way": {"smtp"}, "from": {"visitors@example.com"}, "smtp_host": {"mail.example.com"}, "smtp_security": {"starttls"}, "smtp_ca": {authority}},
		"/admin/auditing":      {"syslog_way": {"tls"}, "syslog_host": {"logs.example.com"}, "syslog_ca": {authority}},
	} {
		if w := f.request("POST", path, session, form); w.Code != http.StatusOK {
			t.Fatalf("POST %s with a CA certificate: status %d, body %s; want 200", path, w.Code, w.Body)
		}
	}
	pages := []string{"/admin/sources", "/admin/notifications", "/admin/auditing"}
	const listed, expired = "Trusted CA certificates: the stand-in directory (expires ", `<p class="problem">The CA certificate the stand-in directory expired on `
	for _, path := range pages {
		if page := f.request("GET", path, session, nil).Body.String(); !strings.Contains(page, listed) || strings.Contains(page, expired) {
			t.Errorf("GET %s while its CA certificate is valid: want %q and not %q: %s", path, listed, expired, page)
		}
	}
	// The stand-in's certificates are valid for three days.
	f.now = time.Now().Add(4 * 24 * time.Hour)
	session = f.as("boss")
	for _, path := range pages {
		if page := f.request("GET", path, session, nil).Body.String(); !strings.Contains(page, expired) || strings.Contains(page, "Trusted CA certificates:") {
			t.Errorf("GET %s after its CA certificate expired: want %q and no list of trusted certificates: %s", path, expired, page)
		}
	}
}

// A published version cannot be taken back, so an invisible character is
// refused with its line number; line feeds, tabs and visible ones pass.
func TestPublishNDARefusesACharacterThatCannotBeSeen(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	for _, test := range []struct {
		name, text string
		line       int
	}{
		{"a NUL", "First line.\nSecond\x00 line.", 2},
		{"an escape", "\x1b[1mFirst line.", 1},
		{"a carriage return without a line feed", "First line.\nSecond line.\n\nFourth\rline.", 4},
		{"a vertical tab", "First line.\n\tSecond\vline.", 2},
		{"a zero-width space", "First\u200b line.", 1},
		{"a right-to-left override", "First line.\r\nSecond line.\r\nThird \u202eline.", 3},
		{"a byte order mark", "\ufeffFirst line.", 1},
		{"a line separator", "First line.\u2028Second line.", 1},
		{"a paragraph separator", "First line.\n\nThird\u2029line.", 3},
	} {
		want := "Text contains a non-printing character on line " + strconv.Itoa(test.line) + "."
		w := f.request("POST", "/admin/nda", session, url.Values{"text": {test.text}})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("publishing a text with %s: status %d, body %s; want 400 and %q", test.name, w.Code, w.Body, want)
		}
	}
	if list, err := f.store.NDAs(t.Context()); err != nil || len(list) != 1 {
		t.Fatalf("NDA versions after the refused texts: %d, error %v; want the 1 of the fixture", len(list), err)
	}

	// Tabs, typographic quotes and dashes, a no-break space, accented and
	// other letters and a pictograph are published as written.
	const written = "1.\tThe \u201cRecipient\u201d \u2014 that is you \u2014 keeps it confidential.\n\n" +
		"2.\tDamages of 10\u00a0000\u00a0\u20ac apply; see the caf\u00e9 notice, \u5951\u7d04, \U0001F512."
	w := f.request("POST", "/admin/nda", session, url.Values{"text": {strings.ReplaceAll(written, "\n", "\r\n")}})
	current, err := f.store.CurrentNDA(t.Context())
	if w.Code != http.StatusOK || err != nil || current.Body != written {
		t.Errorf("publishing a text of visible characters, tabs and line breaks: status %d, error %v, stored text %q; want 200 and the text as written, %q", w.Code, err, current.Body, written)
	}
}

// On every page, a rejected form's log line has the shown notice in its
// "refused" field.
func TestRejectedFormNamesItsReasonInTheLog(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	const opens = `<p class="problem" role="alert">`
	refused := func(what string, code int, send func() *httptest.ResponseRecorder) {
		t.Helper()
		before := f.logs.Len()
		w := send()
		_, notice, shown := strings.Cut(w.Body.String(), opens)
		notice, _, _ = strings.Cut(notice, "<")
		notice = html.UnescapeString(strings.TrimSpace(notice))
		if w.Code != code || !shown || notice == "" {
			t.Errorf("%s: status %d and the notice %q, want %d and a notice", what, w.Code, notice, code)
			return
		}
		reason, err := json.Marshal(notice)
		if err != nil {
			t.Fatal(err)
		}
		if logged := f.logs.String()[before:]; !strings.Contains(logged, `"refused":`+string(reason)) {
			t.Errorf("%s: the log lacks the \"refused\" field with the notice %q: %s", what, notice, logged)
		}
	}
	for _, test := range []struct {
		what, method, target string
		form                 url.Values
		code                 int
	}{
		{"a retention period of zero days", "POST", "/admin/settings", url.Values{"retention": {"0"}}, 400},
		{"a site whose code exists", "POST", "/admin/sites", url.Values{"add": {"1"}, "code": {"nyc"}, "name": {"Typed Twice"}, "zone": {"America/Denver"}}, 400},
		{"a kiosk at an unknown site", "POST", "/admin/kiosks", url.Values{"site": {"XYZ"}, "label": {"Lobby"}}, 400},
		{"a kiosk without a label", "POST", "/admin/kiosks", url.Values{"site": {"NYC"}, "label": {" "}}, 400},
		{"an agreement text with a NUL", "POST", "/admin/nda", url.Values{"text": {"Keep it\x00 confidential."}}, 400},
		{"a heading of 81 characters", "POST", "/admin/nda/heading", url.Values{"heading": {strings.Repeat("a", 81)}}, 400},
		{"an expected guest for yesterday", "POST", "/admin/expected", guest("NYC", f.day(-1), "Mallory"), 400},
		{"an unknown preset theme", "POST", "/admin/appearance", url.Values{"preset": {"Neon"}}, 400},
		{"web settings without a key exchange group", "POST", "/admin/web", url.Values{"tls": {"1.3"}}, 400},
		{"an update schedule without a day", "POST", "/admin/updates", url.Values{"automatic": {"on"}, "hour": {"2"}, "delay": {"30"}}, 400},
		{"a self-signed certificate for an invalid name", "POST", "/admin/certificate/self", url.Values{"names": {"not a name!"}}, 400},
		{"an unknown database action", "POST", "/admin/database/run", url.Values{"action": {"defragment"}}, 400},
		{"a search from a day that is no date", "GET", "/admin/visits?from=yesterday", nil, 400},
		{"a verification without a hash", "POST", "/admin/verify", url.Values{"seq": {"1"}}, 400},
		{"a test email while email is disabled", "POST", "/admin/notifications/test", url.Values{"to": {"sam@example.com"}}, 400},
		{"a reset without its confirmation", "POST", "/admin/backup/reset", url.Values{"confirm": {"no"}}, 400},
		{"a site that has a registered kiosk", "POST", "/admin/sites/NYC/remove", nil, 409},
		{"a busy timeout of 61 seconds", "POST", "/admin/database", url.Values{"synchronous": {"FULL"}, "cache": {"2"}, "busy": {"61"}, "checkpoint": {"1000"}}, 400},
		{"a certificate form without an upload", "POST", certificatePath, url.Values{}, 400},
		// What a form asks for can be gone or under way when submitted;
		// these refusals are logged the same way.
		{"the row of a site that does not exist", "POST", "/admin/sites", url.Values{"code": {"LAX"}, "zone": {"America/Los_Angeles"}}, 404},
		{"the removal of a site that does not exist", "POST", "/admin/sites/LAX/remove", nil, 404},
		{"the revocation of a kiosk that does not exist", "POST", "/admin/kiosks/999/revoke", nil, 404},
		{"the removal of an expected guest that does not exist", "POST", "/admin/expected/" + strings.Repeat("A", 26) + "/remove", nil, 404},
	} {
		refused(test.what, test.code, func() *httptest.ResponseRecorder { return f.request(test.method, test.target, session, test.form) })
	}
	post := func(target string, form url.Values) func() *httptest.ResponseRecorder {
		return func() *httptest.ResponseRecorder { return f.request("POST", target, session, form) }
	}
	f.checkIn(1, "Jane Doe", "Acme", start)
	// What was done logs no refusal.
	mark := f.logs.Len()
	if w := post("/admin/visits/"+storetest.VisitID(1)+"/checkout", nil)(); w.Code != http.StatusOK || strings.Contains(f.logs.String()[mark:], `"refused"`) {
		t.Fatalf("checking out an open visit: status %d, want 200 and no \"refused\" field in the log: %s", w.Code, f.logs.String()[mark:])
	}
	refused("the check-out of a visit that is closed", 409, post("/admin/visits/"+storetest.VisitID(1)+"/checkout", nil))
	if err := f.system.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	refused("an update while one is requested", 409, post("/admin/updates/run", nil))
	// A backup that is still copying its file keeps a second one out.
	f.save(session, sshForm)
	copying, release, done := make(chan struct{}), make(chan struct{}), make(chan int)
	f.copying = func() {
		close(copying)
		<-release
	}
	go func() { done <- post("/admin/backup/run", nil)().Code }()
	<-copying
	f.copying = nil
	refused("a backup while one is in progress", 409, post("/admin/backup/run", nil))
	close(release)
	if code := <-done; code != http.StatusOK {
		t.Fatalf("the backup that was in progress: status %d, want 200", code)
	}
	// A refused upload is logged the same way, whatever its status.
	refused("a logo that is no picture", 400, func() *httptest.ResponseRecorder { return f.sendMedia(session, media.Logo, []byte("no picture")) })
	refused("a restore from a file that is no database", 422, func() *httptest.ResponseRecorder {
		return f.upload(session, host, bytes.Repeat([]byte("no database "), 500))
	})
	refused("a restore from a file over the size limit", 413, func() *httptest.ResponseRecorder {
		return f.upload(session, host, make([]byte, 2<<20))
	})

	// So is the export's message page.
	before := f.logs.Len()
	w := f.request("GET", "/admin/export.csv?from=yesterday", session, nil)
	if logged := f.logs.String()[before:]; w.Code != http.StatusBadRequest || !strings.Contains(logged, `"refused":"Invalid search: `) {
		t.Errorf("an export from a day that is no date: status %d, want 400 and a \"refused\" field that begins with \"Invalid search: \": %s", w.Code, logged)
	}

	if err := f.store.StageReset(t.Context(), "admin", "hash", "admin@example.com", "", f.now); err != nil {
		t.Fatal(err)
	}
	refused("a reset while one is pending", 409, post("/admin/backup/reset", url.Values{"confirm": {host}, "new": {chosen}, "again": {chosen}}))
	if err := f.sources.Save(auth.Settings{}, ""); err != nil {
		t.Fatal(err)
	}
	refused("a directory sync while no directory is enabled", 409, post("/admin/sources", url.Values{"action": {"sync"}}))
}

// current is a store whose current agreement reads as a test chose.
type current struct {
	Store
	err error
}

func (c current) CurrentNDA(context.Context) (store.NDA, error) {
	return store.NDA{}, c.err
}

// A text is published only when it is known to differ from the current one,
// because a version stays in the record for good: when the current text
// cannot be read, nothing is published. A new installation has no current
// text, and its first one is published.
func TestPublishNDAWhenTheCurrentTextIsNotRead(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	real := f.admin.store
	for _, test := range []struct {
		what     string
		err      error
		code     int
		want     string
		versions int
	}{
		{"the current text cannot be read", errors.New("disk I/O error"), 500, "The request could not be completed.", 1},
		{"no text is published yet", store.ErrNotFound, 200, `role="status">Successfully published Agreement version 2. Kiosks update within one minute.`, 2},
	} {
		f.admin.store = current{Store: real, err: test.err}
		w := f.request("POST", "/admin/nda", session, url.Values{"text": {"Tell nobody."}})
		list, err := f.store.NDAs(t.Context())
		if w.Code != test.code || !strings.Contains(w.Body.String(), test.want) || err != nil || len(list) != test.versions {
			t.Errorf("publishing a text while %s: status %d, %d versions, error %v, body %s; want %d, %d versions and %q", test.what, w.Code, len(list), err, w.Body, test.code, test.versions, test.want)
		}
	}
}
