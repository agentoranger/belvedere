package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/agentoranger/visitor-kiosk/internal/store"
	"github.com/agentoranger/visitor-kiosk/internal/visit"
	"github.com/agentoranger/visitor-kiosk/internal/web"
)

// aheadDays is how far ahead a guest can be expected.
const aheadDays = 90

// expectedForm is the form as it was sent: a refused one is shown again.
type expectedForm struct {
	Site    string
	Day     string
	Name    string
	Company string
	Email   string
	Host    string
	Purpose string
	// USPerson is yes or no, or empty where the question is left to the
	// guest.
	USPerson string
}

// expectedRow is one line of the list. Date is the day of the visit as the
// pages write a day, and Answer the host's answer to the US person question
// in words, empty where the guest is asked.
type expectedRow struct {
	store.Expected
	Date, Answer string
}

type expectedPage struct {
	Sites []Site
	Rows  []expectedRow
	Form  expectedForm
	// First and Last are the days the form takes, on the calendar of the
	// first of the user's sites.
	First string
	Last  string
	// Unassigned says whose page it is where there is no site: a Host's,
	// to whom none is assigned. An Administrator has none because none
	// exists yet.
	Unassigned bool
}

// days returns the first and the last day the form takes at a site: today
// there, and aheadDays later on its calendar.
func days(site Site, now time.Time) (first, last string) {
	return site.Day(now), now.In(site.Zone).AddDate(0, 0, aheadDays).Format(time.DateOnly)
}

// expectedData reads the page: the expected guests of the user's sites, and
// a form that names the user as the host, which is the usual case.
func (h *Handler) expectedData(r *http.Request, user store.User) (expectedPage, error) {
	page := expectedPage{Sites: h.sitesOf(user), Form: expectedForm{Host: user.Name}, Unassigned: !user.Administrator()}
	if len(page.Sites) == 0 {
		return page, nil
	}
	page.First, page.Last = days(page.Sites[0], h.now())
	page.Form.Day = page.First
	list, err := h.store.ExpectedGuests(r.Context(), reach(user))
	for _, e := range list {
		row := expectedRow{Expected: e, Date: date(e.Day)}
		if e.USPerson != nil {
			row.Answer = yesNo(*e.USPerson)
		}
		page.Rows = append(page.Rows, row)
	}
	return page, err
}

// showExpected answers with the page as it is now and, after an action,
// what the action came to.
func (h *Handler) showExpected(w http.ResponseWriter, r *http.Request, user store.User, code int, said string, fill func(*expectedPage)) {
	page, err := h.expectedData(r, user)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if fill != nil {
		fill(&page)
	}
	h.reply(w, r, code, "expected", user, page, said)
}

func (h *Handler) expected(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showExpected(w, r, user, http.StatusOK, "", nil)
}

// The form's fields in the words that start a reason for refusing one.
var expectedFields = map[string]string{
	"name":    "The guest's name",
	"company": "The company",
	"email":   "The email address",
	"host":    "The host's name",
	"purpose": "The purpose",
}

// expect enters a guest ahead of the visit, for one of the user's own sites
// and a day from today to 90 days ahead on that site's calendar.
func (h *Handler) expect(w http.ResponseWriter, r *http.Request, user store.User) {
	form := expectedForm{
		Site: r.PostFormValue("site"), Day: r.PostFormValue("day"),
		Name: r.PostFormValue("name"), Company: r.PostFormValue("company"), Email: r.PostFormValue("email"),
		Host: r.PostFormValue("host"), Purpose: r.PostFormValue("purpose"),
		USPerson: r.PostFormValue("us_person"),
	}
	problem := ""
	site, known := h.site(form.Site)
	detail, err := visit.Form{Name: form.Name, Company: form.Company, Email: form.Email, Host: form.Host, Purpose: form.Purpose}.Ahead()
	var field *visit.FieldError
	switch {
	case !known || !user.Allows(form.Site):
		problem = "Choose one of your sites."
	case errors.As(err, &field):
		problem = expectedFields[field.Field] + " " + field.Problem + "."
	case err != nil:
		problem = "The form is invalid. Reload the page and try again."
	case !slices.Contains([]string{"", "yes", "no"}, form.USPerson):
		problem = "The U.S. person answer must be Yes, No or left to the guest."
	default:
		// Days in this form sort as they follow each other.
		first, last := days(site, h.now())
		if _, err := time.Parse(time.DateOnly, form.Day); err != nil || form.Day < first || form.Day > last {
			problem = "The visit date must be between today and 90 days from now."
		}
	}
	if problem != "" {
		// A refused form is shown again as it was sent.
		h.showExpected(w, r, user, http.StatusBadRequest, problem, func(p *expectedPage) { p.Form = form })
		return
	}
	var answer *bool
	if form.USPerson != "" {
		yes := form.USPerson == "yes"
		answer = &yes
	}
	entered, err := h.store.Expect(r.Context(), store.Expected{
		Site: site.Code, Day: form.Day, Name: detail.Name, Company: detail.Company, Email: detail.Email,
		Host: detail.Host, Purpose: detail.Purpose, USPerson: answer, EnteredBy: user.Name,
	}, h.now())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	web.Note(r.Context(), slog.String("expected", entered.ID), slog.String("site", entered.Site))
	h.showExpected(w, r, user, http.StatusOK, "Guest registered.", nil)
}

// removeExpected takes back an expected guest that was not used. One of a
// site that is not the Host's is, to the Host, not there.
func (h *Handler) removeExpected(w http.ResponseWriter, r *http.Request, user store.User) {
	id := r.PathValue("id")
	guest, err := store.Expected{}, store.ErrNotFound
	if store.ValidExpectedID(id) {
		web.Note(r.Context(), slog.String("expected", id))
		guest, err = h.store.ExpectedGuest(r.Context(), id)
	}
	if err == nil && !user.Allows(guest.Site) {
		err = store.ErrNotFound
	}
	if err == nil {
		err = h.store.RemoveExpected(r.Context(), id)
	}
	code, said := http.StatusOK, "Registration removed."
	switch {
	case errors.Is(err, store.ErrNotFound):
		code, said = http.StatusNotFound, "That guest is no longer expected."
	case err != nil:
		h.fail(w, r, err)
		return
	}
	h.showExpected(w, r, user, code, said, nil)
}
