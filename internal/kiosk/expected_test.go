package kiosk

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
)

// expect adds an expected guest ahead days after the test's day (New York
// time). answer, if given, is the host's answer to the US person question.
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
		f.t.Fatalf("GET /api/expected: status %d, body %s, want 200", w.Code, w.Body)
	}
	var body struct {
		Guests []map[string]any `json:"guests"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		f.t.Fatal(err)
	}
	return body.Guests, w.Body.String()
}

func TestExpectedListShowsOnlyTodaysGuestsAtSite(t *testing.T) {
	t.Parallel()
	f := setup(t)
	elsewhere := f.enrollFrom("PIT", "10.0.0.9")
	if list, raw := f.expected(f.token); len(list) != 0 || raw != `{"guests":[]}`+"\n" {
		t.Errorf("with no expected guests the response is %q, want an empty guests array", raw)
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
		t.Fatalf("the expected list is %s, want two guests: Ada with the initial L and three fields, then Grace with no initial", raw)
	}
	for _, more := range []string{"Lovelace", "Analytical", "Sam Host", "demonstration", "Tom", "Other", "The here"} {
		if strings.Contains(raw, more) {
			t.Errorf("the expected list contains %q: %s", more, raw)
		}
	}
	if list, raw := f.expected(elsewhere); len(list) != 1 || list[0]["first"] != "Other" {
		t.Errorf("the other site's expected list is %s, want one guest with the first name Other", raw)
	}

	// One guest: the four fields the host typed, the fact that the host left
	// the US person question to the guest, and nothing else.
	w := f.send("GET", "/api/expected/"+ada.ID, f.token, "")
	var one map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &one); err != nil || w.Code != http.StatusOK || len(one) != 5 || one["answered"] != false ||
		one["name"] != "Ada Lovelace" || one["company"] != "Analytical Engines" || one["host"] != "Sam Host" || one["purpose"] != "A demonstration" {
		t.Errorf("fetching one expected guest: status %d, body %s, want 200 and five fields: the four that the host entered, and \"answered\" false", w.Code, w.Body)
	}
	// This tablet gets not found for a guest of another day or site.
	for who, guest := range map[string]string{
		"tomorrow's guest":     tom.ID,
		"another site's guest": other.ID,
		"an unknown id":        strings.Repeat("A", 26),
		"a malformed id":       "1",
		"a visit's id":         storetest.VisitID(1),
	} {
		w := f.send("GET", "/api/expected/"+guest, f.token, "")
		if w.Code != http.StatusNotFound || reason(t, w).Error != "not_expected" || strings.Contains(w.Body.String(), "Tom") || strings.Contains(w.Body.String(), "Other") {
			t.Errorf("fetching an expected guest, %s: status %d, body %s, want 404 with the error \"not_expected\" and no guest's name", who, w.Code, w.Body)
		}
	}

	// A check-in naming the expected guest stores what the guest sent and
	// removes the guest from the list.
	checkIn := func(n int, expected string) *http.Response {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"nda": f.nda.SHA256, "name": "Ada Lovelace", "company": "Analytical Engines", "email": "ada@example.org",
			"host": "Sam Host", "purpose": "A longer demonstration", "us_person": false, "expected": expected,
		})
		return f.send("PUT", "/api/visits/"+storetest.VisitID(n), f.token, string(body)).Result()
	}
	if w := checkIn(1, "nobody"); w.StatusCode != http.StatusBadRequest {
		t.Errorf("check-in with a malformed expected guest id: status %d, want 400", w.StatusCode)
	}
	if w := checkIn(1, ada.ID); w.StatusCode != http.StatusCreated {
		t.Fatalf("check-in of an expected guest: status %d, want 201", w.StatusCode)
	}
	if !strings.Contains(f.logs.String(), `"expected":"`+ada.ID+`"`) {
		t.Errorf("the log does not contain the expected guest's id: %s", f.logs)
	}
	// The line of the check-in itself names the entry it used.
	if !regexp.MustCompile(`"route":"PUT /api/visits/\{id\}","status":201,[^\n]*"expected":"` + ada.ID + `"`).MatchString(f.logs.String()) {
		t.Errorf("the log has no line for PUT /api/visits/{id} with status 201 and the expected guest's id: %s", f.logs)
	}
	if list, raw := f.expected(f.token); len(list) != 1 || list[0]["first"] != "Grace" {
		t.Errorf("the expected list after the check-in is %s, want only Grace", raw)
	}
	visits, err := f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 1 || visits[0].Detail.Purpose != "A longer demonstration" || visits[0].Detail.Email != "ada@example.org" || visits[0].Detail.USPerson {
		t.Errorf("stored visits: %+v, error %v, want one visit with the purpose, the email address and the US person answer that the guest sent", visits, err)
	}
	// Reusing the id after its entry was consumed does not block a check-in.
	if w := checkIn(2, ada.ID); w.StatusCode != http.StatusCreated {
		t.Errorf("check-in that names an expected guest entry that was already used: status %d, want 201", w.StatusCode)
	}

	// The next day, the list shows that day's guests.
	f.now = f.now.Add(24 * time.Hour)
	if list, raw := f.expected(f.token); len(list) != 1 || list[0]["first"] != "Tom" {
		t.Errorf("the next day's expected list is %s, want only Tom", raw)
	}
}

// I am expected follows the calendar of the tablet's own site until its
// midnight. By the day of UTC, or of another site, the guests of an evening
// would not find their names, and the lobby would read those of the next day.
func TestExpectedListFollowsItsOwnSitesDay(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if err := f.settings.SaveSite(t.Context(), "LAX", "", "America/Los_Angeles", ""); err != nil {
		t.Fatal(err)
	}
	west := f.enrollFrom("LAX", "10.0.0.9")
	// Each site expects a guest on the 10th and one on the 11th.
	guests := map[string][]store.Expected{}
	for _, site := range []string{"NYC", "LAX"} {
		guests[site] = []store.Expected{f.expect(site, 0, "Ada Lovelace"), f.expect(site, 1, "Tom Morrow")}
	}
	// The last second of the 10th in Los Angeles, 2:59 AM in New York.
	last := time.Date(2026, 12, 11, 7, 59, 59, 0, time.UTC)
	for _, step := range []struct {
		site, token string
		now         time.Time
		due         int // the guest of the day: 0 for the 10th, 1 for the 11th
	}{{"NYC", f.token, last, 1}, {"LAX", west, last, 0}, {"LAX", west, last.Add(time.Second), 1}} {
		f.now = step.now
		if list, raw := f.expected(step.token); len(list) != 1 || list[0]["id"] != guests[step.site][step.due].ID {
			t.Errorf("the expected list at %s at %s: %s, want only %s", step.site, step.now, raw, guests[step.site][step.due].Name)
		}
		for i, guest := range guests[step.site] {
			want := http.StatusNotFound
			if i == step.due {
				want = http.StatusOK
			}
			if w := f.send("GET", "/api/expected/"+guest.ID, step.token, ""); w.Code != want {
				t.Errorf("fetching %s, expected at %s on %s, at %s: status %d, body %s, want %d", guest.Name, step.site, guest.Day, step.now, w.Code, w.Body, want)
			}
		}
	}
}

// The tablet never receives the email address the host entered; a check-in
// without one stores the host's.
func TestExpectedGuestEmailIsNotSentToKiosk(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ada := f.expect("NYC", 0, "Ada Lovelace")
	if err := f.store.RemoveExpected(t.Context(), ada.ID, store.User{Role: store.RoleAdministrator}); err != nil {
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
		t.Errorf("fetching one expected guest: status %d, body %s, want 200, five fields and no email address", w.Code, w.Body)
	}
	body, _ := json.Marshal(map[string]any{
		"nda": f.nda.SHA256, "name": "Ada Lovelace", "company": "Analytical Engines", "email": "",
		"host": "Sam Host", "purpose": "A demonstration", "us_person": false, "expected": ada.ID,
	})
	if w := f.send("PUT", "/api/visits/"+storetest.VisitID(1), f.token, string(body)); w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "example.org") {
		t.Fatalf("check-in of the expected guest: status %d, body %s, want 201 and no email address in the body", w.Code, w.Body)
	}
	visits, err := f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 1 || visits[0].Detail.Email != "ahead@example.org" {
		t.Errorf("stored visits: %+v, error %v, want one visit with the email address ahead@example.org that the host entered", visits, err)
	}
}

// A guest who was expected and answers the US person question keeps that
// answer, whether the host left the question open or answered it otherwise.
func TestExpectedGuestKeepsOwnUSPersonAnswer(t *testing.T) {
	t.Parallel()
	f := setup(t)
	for n, guest := range []store.Expected{f.expect("NYC", 0, "Ada Lovelace"), f.expect("NYC", 0, "Grace Hopper", false)} {
		body, _ := json.Marshal(map[string]any{
			"nda": f.nda.SHA256, "name": guest.Name, "company": "", "email": "",
			"host": "Sam Host", "purpose": "A demonstration", "us_person": true, "expected": guest.ID,
		})
		if w := f.send("PUT", "/api/visits/"+storetest.VisitID(n), f.token, string(body)); w.Code != http.StatusCreated {
			t.Fatalf("check-in of the expected guest %s with the guest's own answer: status %d, body %s, want 201", guest.Name, w.Code, w.Body)
		}
	}
	visits, err := f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 2 || !visits[0].Detail.USPerson || !visits[1].Detail.USPerson {
		t.Errorf("stored visits: %+v, error %v, want two visits, each with the guest's own answer (a US person)", visits, err)
	}
}

// If the host answered the US person question, the guest is not asked: the
// tablet learns only that there is an answer, and the visit stores it.
func TestExpectedGuestWithHostAnswerSkipsUSPersonQuestion(t *testing.T) {
	t.Parallel()
	f := setup(t)
	grace := f.expect("NYC", 0, "Grace Hopper", true)
	ada := f.expect("NYC", 0, "Ada Lovelace")
	cy := f.expect("NYC", 0, "Cy Young", true)
	other := f.expect("PIT", 0, "Other Site", true)

	w := f.send("GET", "/api/expected/"+grace.ID, f.token, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"answered":true`) || strings.Contains(w.Body.String(), "us_person") {
		t.Fatalf("fetching an expected guest whose host answered the US person question: status %d, body %s, want 200 with \"answered\":true and without us_person", w.Code, w.Body)
	}
	checkIn := func(n int, name, expected string, answer any) *httptest.ResponseRecorder {
		t.Helper()
		fields := map[string]any{"nda": f.nda.SHA256, "name": name, "company": "", "email": "", "host": "Sam Host", "purpose": "A demonstration", "expected": expected}
		if answer != nil {
			fields["us_person"] = answer
		}
		body, _ := json.Marshal(fields)
		return f.send("PUT", "/api/visits/"+storetest.VisitID(n), f.token, string(body))
	}
	unanswered := func(why string, w *httptest.ResponseRecorder) {
		t.Helper()
		// The kiosk writes the field's name before the message, as for a
		// form the guest left incomplete.
		if got := reason(t, w); w.Code != http.StatusUnprocessableEntity || got.Error != "invalid" || got.Field != "us_person" || got.Message != "is required" {
			t.Errorf("check-in with no US person answer, %s: status %d, body %s, want 422 with the error \"invalid\" and the message \"is required\" for the field us_person", why, w.Code, w.Body)
		}
	}
	// No answer from the guest and none in the entry: the guest is asked.
	unanswered("naming no expected guest entry", checkIn(1, "Grace Hopper", "", nil))
	unanswered("naming an entry without an answer", checkIn(1, "Ada Lovelace", ada.ID, nil))
	unanswered("naming an entry of another site", checkIn(1, "Other Site", other.ID, nil))

	// The visit stores the entry's answer, a retry is treated as a retry,
	// and the entry can be used only once.
	if w := checkIn(1, "Grace Hopper", grace.ID, nil); w.Code != http.StatusCreated {
		t.Fatalf("check-in with no US person answer, naming an entry with the host's answer: status %d, body %s, want 201", w.Code, w.Body)
	}
	if w := checkIn(1, "Grace Hopper", grace.ID, nil); w.Code != http.StatusOK {
		t.Errorf("retry of that check-in: status %d, body %s, want 200", w.Code, w.Body)
	}
	unanswered("naming an entry that was already used", checkIn(2, "Grace Hopper", grace.ID, nil))
	// A guest who answers anyway keeps their own answer.
	if w := checkIn(3, "Cy Young", cy.ID, false); w.Code != http.StatusCreated {
		t.Fatalf("check-in with the guest's own answer, naming an entry with the host's answer: status %d, body %s, want 201", w.Code, w.Body)
	}
	visits, err := f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 2 || visits[0].Detail.Name != "Cy Young" || visits[0].Detail.USPerson || !visits[1].Detail.USPerson {
		t.Errorf("stored visits: %+v, error %v, want Cy Young with the guest's own answer (not a US person), then a visit with the host's answer (a US person)", visits, err)
	}
	if list, raw := f.expected(f.token); len(list) != 1 || list[0]["first"] != "Ada" {
		t.Errorf("the expected list after the check-ins is %s, want only Ada", raw)
	}
}
