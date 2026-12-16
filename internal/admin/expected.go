package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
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
	// People are the people of the user's sites, as the form offers them for
	// the person a guest visits.
	People []string
}

// offered is how the form offers one of a site's people and how a Host
// names them back: the name and, beside it, what tells two people of one
// name apart.
func offered(p store.Person) string {
	if hint := p.Hint(); hint != "" {
		return p.Name + " (" + hint + ")"
	}
	return p.Name
}

// pick finds the one of a site's people a typed host is: the one the form
// offers in those words, else the only one of that name. Two people of one
// name whom something tells apart are nobody until one of them is chosen,
// and several says so. Two whom nothing tells apart have no address either,
// and the name stays text.
func pick(people []store.Person, typed string) (person store.Person, several bool) {
	var listed, alike []store.Person
	for _, p := range people {
		if strings.EqualFold(typed, offered(p)) {
			listed = append(listed, p)
		}
		if strings.EqualFold(typed, p.Name) {
			alike = append(alike, p)
		}
	}
	switch {
	case len(listed) == 1:
		return listed[0], false
	case len(listed) == 0 && len(alike) == 1:
		return alike[0], false
	}
	return store.Person{}, len(listed) == 0 && len(alike) > 1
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
	for _, site := range page.Sites {
		people, err := h.store.People(r.Context(), site.Code)
		if err != nil {
			return page, err
		}
		for _, p := range people {
			page.People = append(page.People, offered(p))
		}
	}
	// Someone of two sites is offered once.
	page.People = slices.Compact(slices.Sorted(slices.Values(page.People)))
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
	"name":    "Guest name",
	"company": "Company",
	"email":   "Email",
	"host":    "Host",
	"purpose": "Purpose",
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
	known = known && user.Allows(form.Site)
	// The person visited is one of the site's people where the form's words
	// are one of theirs, and the record then keeps that person's name.
	// Anything else is a name, as a guest at the tablet may type one.
	host, person, several, elsewhere := form.Host, store.Person{}, false, ""
	if typed, ok := visit.Line(form.Host); ok && typed != "" && known {
		people, err := h.store.People(r.Context(), site.Code)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		if person, several = pick(people, typed); person.Name != "" {
			host = person.Name
		}
		// The form offers the people of every site of the user's. The words
		// it offers for one of another site hold what tells that person
		// apart, an address: kept as a name, the tablet would show it.
		for _, other := range h.sitesOf(user) {
			if person.Name != "" || several || other.Code == site.Code {
				continue
			}
			others, err := h.store.People(r.Context(), other.Code)
			if err != nil {
				h.fail(w, r, err)
				return
			}
			if p, _ := pick(others, typed); p.Name != "" && !strings.EqualFold(typed, p.Name) {
				elsewhere = other.Code
			}
		}
	}
	detail, err := visit.Form{Name: form.Name, Company: form.Company, Email: form.Email, Host: host, Purpose: form.Purpose}.Ahead()
	var field *visit.FieldError
	switch {
	case !known:
		problem = "Select one of your sites."
	case several:
		problem = "More than one person at " + site.Code + " has that name. Select the host from the list."
	case elsewhere != "":
		problem = "The selected host is listed at " + elsewhere + ", not at " + site.Code + ". Select a host at " + site.Code + ", or enter the name only."
	case errors.As(err, &field):
		problem = expectedFields[field.Field] + " " + field.Problem + "."
	case err != nil:
		problem = "The form is invalid. Reload the page and try again."
	case !slices.Contains([]string{"", "yes", "no"}, form.USPerson):
		problem = "U.S. person must be Ask at check-in, Yes, or No."
	default:
		// Days in this form sort as they follow each other.
		first, last := days(site, h.now())
		if _, err := time.Parse(time.DateOnly, form.Day); err != nil || form.Day < first || form.Day > last {
			problem = "Visit date must be between today and 90 days from today."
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
	// Whoever enters their own guest is not told of it: they are told when
	// the guest arrives. And a way that is off, or does not reach the
	// person, owes them nothing, then or once it is on.
	self := person.Mail != "" && strings.EqualFold(person.Mail, user.Mail) || person.Entra != "" && user.Is(store.SourceOIDC, person.Entra)
	byMail := h.mail.On() && person.Mail != ""
	byTeams := h.teams() && (person.Entra != "" || person.UPN != "")
	entered, err := h.store.Expect(r.Context(), store.Expected{
		Site: site.Code, Day: form.Day, Name: detail.Name, Company: detail.Company, Email: detail.Email,
		Host: detail.Host, Person: person, Purpose: detail.Purpose, USPerson: answer, EnteredBy: user.Name, Told: self || !byMail, ToldTeams: self || !byTeams,
	}, h.now())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	web.Note(r.Context(), slog.String("expected", entered.ID), slog.String("site", entered.Site))
	said, how := "Guest registered.", ""
	switch {
	case byMail && byTeams:
		how = "by email and in Teams"
	case byMail:
		how = "by email"
	case byTeams:
		how = "in Teams"
	}
	switch {
	case how == "":
	case self:
		said += " You are notified " + how + " when the guest checks in."
	default:
		said += " " + person.Name + " is notified " + how + " now, and again when the guest checks in."
		h.told()
	}
	h.showExpected(w, r, user, http.StatusOK, said, nil)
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
	code, said := http.StatusOK, "Expected guest removed."
	switch {
	case errors.Is(err, store.ErrNotFound):
		code, said = http.StatusNotFound, "Expected guest not found."
	case err != nil:
		h.fail(w, r, err)
		return
	}
	h.showExpected(w, r, user, code, said, nil)
}
