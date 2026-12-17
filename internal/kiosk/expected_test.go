package kiosk

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
)

// expect adds an expected guest as a host would on the staff pages. ahead
// is the number of days after the test's current day, in the New York time
// zone. answer, if given, is the host's answer to the US person question.
func (f *fixture) expect(site string, ahead int, name string, answer ...bool) store.Expected {
	f.t.Helper()
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		f.t.Fatal(err)
	}
	var us *bool
	if len(answer) > 0 {
		us = &answer[0]
	}
	e, err := f.store.Expect(f.t.Context(), store.Expected{
		Site: site, Day: f.now.In(zone).AddDate(0, 0, ahead).Format(time.DateOnly),
		Name: name, Company: "Analytical Engines", Host: "Sam Host", Purpose: "A demonstration", EnteredBy: "The here", USPerson: us,
	}, f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	return e
}

// expected fetches the I am expected list as a kiosk receives it.
func (f *fixture) expected(token string) (list []map[string]any, raw string) {
	f.t.Helper()
	w := f.send("GET", "/api/expected", token, "")
	if w.Code != http.StatusOK {
		f.t.Fatalf("the expected list: %d %s", w.Code, w.Body)
	}
	var body struct {
		Guests []map[string]any `json:"guests"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		f.t.Fatal(err)
	}
	return body.Guests, w.Body.String()
}

func TestTheTabletListsTodaysExpectedGuestsOfItsSite(t *testing.T) {
	t.Parallel()
	f := setup(t)
	elsewhere := f.enrollFrom("PIT", "10.0.0.9")
	if list, raw := f.expected(f.token); len(list) != 0 || raw != `{"guests":[]}`+"\n" {
		t.Errorf("nobody is expected, and the list is %q", raw)
	}
	ada := f.expect("NYC", 0, "Ada Lovelace")
	f.expect("NYC", 0, "Grace")
	tom := f.expect("NYC", 1, "Tom Morrow")
	other := f.expect("PIT", 0, "Other Site")

	// The list has three fields per guest, covers only today's guests at
	// this site, and identifies each guest by name.
	list, raw := f.expected(f.token)
	if len(list) != 2 || len(list[0]) != 3 || list[0]["id"] != ada.ID || list[0]["first"] != "Ada" || list[0]["initial"] != "L" ||
		list[1]["first"] != "Grace" || list[1]["initial"] != "" {
		t.Fatalf("the list: %s", raw)
	}
	for _, more := range []string{"Lovelace", "Analytical", "Sam Host", "demonstration", "Tom", "Other", "The here"} {
		if strings.Contains(raw, more) {
			t.Errorf("the list holds %q: %s", more, raw)
		}
	}
	if list, raw := f.expected(elsewhere); len(list) != 1 || list[0]["first"] != "Other" {
		t.Errorf("the other site's list: %s", raw)
	}

	// One guest: the four fields the host typed, the fact that the host left
	// the US person question to the guest, and nothing else.
	w := f.send("GET", "/api/expected/"+ada.ID, f.token, "")
	var one map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &one); err != nil || w.Code != http.StatusOK || len(one) != 5 || one["answered"] != false ||
		one["name"] != "Ada Lovelace" || one["company"] != "Analytical Engines" || one["host"] != "Sam Host" || one["purpose"] != "A demonstration" {
		t.Errorf("one expected guest: %d %s", w.Code, w.Body)
	}
	// This tablet gets not found for a guest of another day or site.
	for who, guest := range map[string]string{
		"tomorrow's guest":        tom.ID,
		"another site's guest":    other.ID,
		"an id that is nobody's":  strings.Repeat("A", 26),
		"an id of no form":        "1",
		"an id that is a visit's": id(1),
	} {
		w := f.send("GET", "/api/expected/"+guest, f.token, "")
		if w.Code != http.StatusNotFound || reason(t, w).Error != "not_expected" || strings.Contains(w.Body.String(), "Tom") || strings.Contains(w.Body.String(), "Other") {
			t.Errorf("%s: %d %s", who, w.Code, w.Body)
		}
	}

	// A check-in that names the expected guest works like any other
	// check-in, stores the data the guest sent, and removes the guest from
	// the list.
	checkIn := func(n int, expected string) *http.Response {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"nda": f.nda.ID, "name": "Ada Lovelace", "company": "Analytical Engines", "email": "ada@example.org",
			"host": "Sam Host", "purpose": "A longer demonstration", "us_person": false, "expected": expected,
		})
		return f.send("PUT", "/api/visits/"+id(n), f.token, string(body)).Result()
	}
	if w := checkIn(1, "nobody"); w.StatusCode != http.StatusBadRequest {
		t.Errorf("an expected guest's id of no form: %d", w.StatusCode)
	}
	if w := checkIn(1, ada.ID); w.StatusCode != http.StatusCreated {
		t.Fatalf("the check-in of an expected guest: %d", w.StatusCode)
	}
	if !strings.Contains(f.logs.String(), `"expected":"`+ada.ID+`"`) {
		t.Errorf("the log does not name the expected guest: %s", f.logs)
	}
	if list, raw := f.expected(f.token); len(list) != 1 || list[0]["first"] != "Grace" {
		t.Errorf("after the check-in the list is %s", raw)
	}
	visits, err := f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 1 || visits[0].Detail.Purpose != "A longer demonstration" || visits[0].Detail.Email != "ada@example.org" || visits[0].Detail.USPerson {
		t.Errorf("stored: %+v, %v", visits, err)
	}
	// Reusing the id after its entry was consumed does not block a check-in.
	if w := checkIn(2, ada.ID); w.StatusCode != http.StatusCreated {
		t.Errorf("a check-in that names a guest who is gone: %d", w.StatusCode)
	}

	// The next day, the list shows that day's guests.
	f.now = f.now.Add(24 * time.Hour)
	if list, raw := f.expected(f.token); len(list) != 1 || list[0]["first"] != "Tom" {
		t.Errorf("tomorrow's list: %s", raw)
	}
}

// The tablet never receives an email address the host entered. If the
// check-in sends no email address, the visit stores the one the host
// entered.
func TestAnExpectedGuestsEmailIsNotTheTabletsToKnow(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ada := f.expect("NYC", 0, "Ada Lovelace")
	if err := f.store.RemoveExpected(t.Context(), ada.ID); err != nil {
		t.Fatal(err)
	}
	ada.Email = "ahead@example.org"
	ada, err := f.store.Expect(t.Context(), ada, f.now)
	if err != nil {
		t.Fatal(err)
	}
	w := f.send("GET", "/api/expected/"+ada.ID, f.token, "")
	var one map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &one); err != nil || w.Code != http.StatusOK || len(one) != 5 || strings.Contains(w.Body.String(), "example.org") {
		t.Errorf("one expected guest: %d %s", w.Code, w.Body)
	}
	body, _ := json.Marshal(map[string]any{
		"nda": f.nda.ID, "name": "Ada Lovelace", "company": "Analytical Engines", "email": "",
		"host": "Sam Host", "purpose": "A demonstration", "us_person": false, "expected": ada.ID,
	})
	if w := f.send("PUT", "/api/visits/"+id(1), f.token, string(body)); w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "example.org") {
		t.Fatalf("the check-in: %d %s", w.Code, w.Body)
	}
	visits, err := f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 1 || visits[0].Detail.Email != "ahead@example.org" {
		t.Errorf("stored: %+v, %v", visits, err)
	}
}

// If the host answered the US person question in advance, the guest is not
// asked. The tablet learns that there is an answer but never the answer
// itself, and a check-in that sends no answer stores the entry's answer.
func TestAnExpectedGuestWhoseHostAnsweredIsNotAsked(t *testing.T) {
	t.Parallel()
	f := setup(t)
	grace := f.expect("NYC", 0, "Grace Hopper", true)
	ada := f.expect("NYC", 0, "Ada Lovelace")
	cy := f.expect("NYC", 0, "Cy Young", true)
	other := f.expect("PIT", 0, "Other Site", true)

	w := f.send("GET", "/api/expected/"+grace.ID, f.token, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"answered":true`) || strings.Contains(w.Body.String(), "us_person") {
		t.Fatalf("the guest whose host answered: %d %s", w.Code, w.Body)
	}
	checkIn := func(n int, name, expected string, answer any) *httptest.ResponseRecorder {
		t.Helper()
		fields := map[string]any{"nda": f.nda.ID, "name": name, "company": "", "email": "", "host": "Sam Host", "purpose": "A demonstration", "expected": expected}
		if answer != nil {
			fields["us_person"] = answer
		}
		body, _ := json.Marshal(fields)
		return f.send("PUT", "/api/visits/"+id(n), f.token, string(body))
	}
	unanswered := func(why string, w *httptest.ResponseRecorder) {
		t.Helper()
		if got := reason(t, w); w.Code != http.StatusUnprocessableEntity || got.Error != "invalid" || got.Field != "us_person" {
			t.Errorf("%s: %d %s", why, w.Code, w.Body)
		}
	}
	// No answer from the guest and none in the entry: the guest is asked.
	unanswered("a guest who names no entry", checkIn(1, "Grace Hopper", "", nil))
	unanswered("an entry without an answer", checkIn(1, "Ada Lovelace", ada.ID, nil))
	unanswered("an entry of another site", checkIn(1, "Other Site", other.ID, nil))

	// The visit stores the entry's answer, a retry is treated as a retry,
	// and the entry can be used only once.
	if w := checkIn(1, "Grace Hopper", grace.ID, nil); w.Code != http.StatusCreated {
		t.Fatalf("the check-in of a guest who was not asked: %d %s", w.Code, w.Body)
	}
	if w := checkIn(1, "Grace Hopper", grace.ID, nil); w.Code != http.StatusOK {
		t.Errorf("its retry: %d %s", w.Code, w.Body)
	}
	unanswered("an entry that is used up", checkIn(2, "Grace Hopper", grace.ID, nil))
	// A guest who answers anyway keeps their own answer.
	if w := checkIn(3, "Cy Young", cy.ID, false); w.Code != http.StatusCreated {
		t.Fatalf("the check-in of a guest who answered: %d %s", w.Code, w.Body)
	}
	visits, err := f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 2 || visits[0].Detail.Name != "Cy Young" || visits[0].Detail.USPerson || !visits[1].Detail.USPerson {
		t.Errorf("stored: %+v, %v", visits, err)
	}
	if list, raw := f.expected(f.token); len(list) != 1 || list[0]["first"] != "Ada" {
		t.Errorf("after the check-ins the list is %s", raw)
	}
}
