package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// patientWriter is a response writer whose connection deadlines can be set,
// as those of a real connection can. It records the deadlines a handler
// sets. The recorder that the other tests use cannot have any.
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

// patiently sends one request as request does, to a writer that records the
// deadlines the route sets for its connection.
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

// extended reports whether both deadlines of a response that was requested
// at began are five minutes after the request.
func (w *patientWriter) extended(began time.Time) bool {
	for _, until := range []time.Time{w.read, w.write} {
		if until.Before(began.Add(patient)) || until.After(time.Now().Add(patient)) {
			return false
		}
	}
	return true
}

// A route that transfers a file, or waits for another server, gets five
// minutes for its request and its response. Every other route keeps the
// server's short deadlines.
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
		{"POST", "/admin/backup/run", http.StatusOK},
		{"GET", "/admin/backup/download", http.StatusOK},
		// The three uploads are sent without a file: the deadlines are for
		// reading the upload, so the route sets them before it reads.
		{"POST", RestorePath, http.StatusBadRequest},
		{"POST", MediaPath, http.StatusBadRequest},
		{"POST", BackgroundPath, http.StatusBadRequest},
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
}

// A rejected NDA text and a rejected heading are returned to their fields,
// so that an Administrator corrects them instead of typing them again.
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
	// A page that is only opened shows an empty text area and the saved
	// heading.
	page := f.request("GET", "/admin/nda", session, nil).Body.String()
	if !strings.Contains(page, `required></textarea>`) || !strings.Contains(page, `name="heading" value="Our confidentiality agreement"`) {
		t.Errorf("GET /admin/nda after the rejected forms: want an empty text area and the default heading; body %s", page)
	}
}

// The oldest chain head an Administrator can have recorded is the first
// event, whose sequence number is 1.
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

// The Visits page lists 500 visits. Only when more match does it say that
// the list is cut, and the export still holds them all.
func TestVisitsPageListsAtMost500(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	const note = "Showing the 500 most recent matching visits."
	enter := func(from, to int) {
		t.Helper()
		for i := from; i <= to; i++ {
			d := visit.Detail{VisitID: fmt.Sprintf("3f2b8c1e-5d4a-4f6b-9a7c-%012d", i), Name: "Guest " + strconv.Itoa(i), Host: "Sam Host", Purpose: "Meeting"}
			if _, err := f.store.CheckIn(t.Context(), f.kiosk, d, f.nda.ID, "", true, start.Add(time.Duration(i)*time.Second)); err != nil {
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
	// The newest visit is listed, and the oldest is the one left out.
	page := f.request("GET", "/admin/visits", session, nil).Body.String()
	if !strings.Contains(page, fmt.Sprintf("3f2b8c1e-5d4a-4f6b-9a7c-%012d", shown+1)) || strings.Contains(page, fmt.Sprintf("3f2b8c1e-5d4a-4f6b-9a7c-%012d", 1)) {
		t.Errorf("the Visits page with %d visits: want the newest visit listed and the oldest left out", shown+1)
	}
	if exported := strings.Count(f.request("GET", "/admin/export.csv", session, nil).Body.String(), "\n"); exported != shown+2 {
		t.Errorf("the export with %d visits: %d lines, want %d (a header and every visit)", shown+1, exported, shown+2)
	}
}
