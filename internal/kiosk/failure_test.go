package kiosk

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
)

// failing is setup over a database whose statements the test can make
// fail.
func failing(t *testing.T) (*fixture, *storetest.Faults) {
	t.Helper()
	s, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
	return build(t, s, true), faults
}

// What a guest at the tablet gets when the database fails under a route. A
// route of the API answers 500 with the error code that the page turns into
// "Please try again". A route that answers with a page answers with a plain
// one that sends the guest to a person and loads the kiosk page again every
// minute, since it runs no script. Either way the request's log line is an
// error that carries the database's error and no name of a guest, and the
// request changes nothing: the same request works once the database does.
func TestRoutesAnswerAFailingDatabase(t *testing.T) {
	t.Parallel()
	f, faults := failing(t)
	ctx := t.Context()
	f.checkIn(1, "Jane Doe")
	f.checkIn(2, "Joan Doe")
	if w := f.send("POST", "/api/visits/"+storetest.VisitID(2)+"/checkout", f.token, ""); w.Code != http.StatusNoContent {
		t.Fatalf("check-out of Joan Doe: status %d, body %s, want 204", w.Code, w.Body)
	}
	jane := f.expect("NYC", 0, "Jane Roe")
	// A second tablet whose browser holds a key, for the route that
	// exchanges a signature for a cookie.
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	enrollment := func(label string, key ed25519.PublicKey) string {
		t.Helper()
		_, code, err := f.store.CreateKiosk(ctx, "NYC", label, f.now)
		if err != nil {
			t.Fatal(err)
		}
		return url.Values{"code": {code}, "key": {base64.StdEncoding.EncodeToString(key)}}.Encode()
	}
	enroll := func(form string) *httptest.ResponseRecorder {
		return f.request("POST", "/enroll", "", "application/x-www-form-urlencoded", form)
	}
	if w := enroll(enrollment("Side door", public)); w.Code != http.StatusSeeOther {
		t.Fatalf("enrolling the kiosk Side door: status %d, body %s, want 303", w.Code, w.Body)
	}
	challenge := f.challenged()
	// A third tablet, whose browser has a key of its own, is about to enroll.
	fresh, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	form := enrollment("Dock", fresh)
	raj := f.visitBody("Raj Patel")
	arrivals := f.arrivals
	before, err := f.store.Verify(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}

	const lookup = "WHERE token_hash = ? AND revoked_at IS NULL"
	api := func(method, path, body string) func() *httptest.ResponseRecorder {
		return func() *httptest.ResponseRecorder { return f.send(method, path, f.token, body) }
	}
	page := func() *httptest.ResponseRecorder { return f.request("GET", "/", f.token, "", "") }
	tests := []struct {
		name      string
		statement string // a fragment of the statement that fails
		send      func() *httptest.ResponseRecorder
		page      bool // the route answers with a page
		// cookies is the number of cookies the response sets. The kiosk page
		// renews the tablet's cookie before it reads what it shows.
		cookies int
	}{
		{"any route of the API, the kiosk's row", lookup, api("GET", "/api/visits/open", ""), false, 0},
		{"a check-in", "INSERT INTO visitor_detail", api("PUT", "/api/visits/"+storetest.VisitID(3), raj), false, 0},
		{"the check-out list", "JOIN visitor_detail d ON d.visit_id = c.visit_id", api("GET", "/api/visits/open", ""), false, 0},
		{"a check-out", "INSERT INTO event", api("POST", "/api/visits/"+storetest.VisitID(1)+"/checkout", ""), false, 0},
		{"an undone check-out", "INSERT INTO event", api("POST", "/api/visits/"+storetest.VisitID(2)+"/checkout/undo", ""), false, 0},
		{"the list of expected guests", "FROM expected_guest WHERE site = ? AND day = ?", api("GET", "/api/expected", ""), false, 0},
		{"one expected guest", "FROM expected_guest WHERE id = ?", api("GET", "/api/expected/"+jane.ID, ""), false, 0},
		{"a signature for a new cookie, the kiosk's row", "WHERE device_key = ? AND token_hash IS NOT NULL", func() *httptest.ResponseRecorder {
			return f.request("POST", "/enroll/key", "", "", string(public)+string(ed25519.Sign(private, []byte(challenge)))+challenge)
		}, false, 0},
		{"a signature for a new cookie, the new token", "UPDATE kiosk SET token_hash = ?", func() *httptest.ResponseRecorder {
			return f.request("POST", "/enroll/key", "", "", string(public)+string(ed25519.Sign(private, []byte(challenge)))+challenge)
		}, false, 0},
		{"the kiosk page, the kiosk's row", lookup, page, true, 0},
		{"the kiosk page, the NDA text", "FROM nda_version ORDER BY id DESC", page, true, 1},
		{"the kiosk page, the suggested names", "FROM site_person WHERE site = ?1", page, true, 1},
		{"an enrollment, the code", "SET token_hash = ?, enrolled_at = ?", func() *httptest.ResponseRecorder { return enroll(form) }, true, 0},
		{"an enrollment, the browser's key", "SET device_key = NULL WHERE device_key = ?", func() *httptest.ResponseRecorder { return enroll(form) }, true, 0},
	}
	for _, test := range tests {
		faults.Fail(test.statement, 0, errors.New("disk I/O error"))
		earlier := f.logs.Len()
		w := test.send()
		if w.Code != http.StatusInternalServerError || len(w.Result().Cookies()) != test.cookies {
			t.Errorf("%s: status %d, %d cookies, want 500 and %d", test.name, w.Code, len(w.Result().Cookies()), test.cookies)
		}
		if body := strings.TrimSpace(w.Body.String()); test.page {
			if body != "This kiosk is temporarily unavailable. Please ask your host or the front desk to sign you in." ||
				w.Header().Get("Refresh") != "60; url=/" || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s: body %q, Refresh %q, Cache-Control %q; want the sentence that sends the guest to a person, \"60; url=/\" and no-store",
					test.name, body, w.Header().Get("Refresh"), w.Header().Get("Cache-Control"))
			}
		} else if body != `{"error":"internal"}` {
			t.Errorf("%s: body %s, want only the error code \"internal\"", test.name, body)
		}
		line := f.logs.String()[earlier:]
		if !strings.Contains(line, `"level":"ERROR"`) || !strings.Contains(line, `disk I/O error"`) || !strings.Contains(line, `"status":500`) {
			t.Errorf("%s: the request's log line is not an error that carries the database's error: %s", test.name, line)
		}
		for _, name := range []string{"Jane", "Joan", "Raj"} {
			if strings.Contains(line, name) {
				t.Errorf("%s: the request's log line contains the guest's name %s: %s", test.name, name, line)
			}
		}
	}

	// Nothing was stored, and nobody was told of an arrival.
	if report, err := f.store.Verify(ctx, nil); err != nil || report.Events != before.Events || f.arrivals != arrivals {
		t.Errorf("after the failed requests: %d events (Verify error %v), %d check-ins reported; want the %d events from before and no report", report.Events, err, f.arrivals-arrivals, before.Events)
	}
	if list := f.open(f.token); len(list) != 1 || list[0]["first"] != "Jane" {
		t.Errorf("the check-out list after the failed requests: %v, want only Jane", list)
	}
	// The check-in that failed is a first check-in when it is sent again.
	if w := f.send("PUT", "/api/visits/"+storetest.VisitID(3), f.token, raj); w.Code != http.StatusCreated {
		t.Errorf("the failed check-in, sent again: status %d, body %s, want 201", w.Code, w.Body)
	}
	// The enrollment that failed twice left its code valid, and the tablet
	// is enrolled with its key by the next attempt.
	w := enroll(form)
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" || len(cookies) != 1 {
		t.Fatalf("the failed enrollment, sent again: status %d, redirect to %q, %d cookies; want 303 to \"/\" and 1 cookie", w.Code, w.Header().Get("Location"), len(cookies))
	}
	if k, err := f.store.KioskByToken(ctx, cookies[0].Value); err != nil || k.Label != "Dock" || !bytes.Equal(k.Key, fresh) {
		t.Errorf("the kiosk enrolled after two failed attempts: %+v, error %v, want the kiosk Dock with its browser's key", k, err)
	}
}
