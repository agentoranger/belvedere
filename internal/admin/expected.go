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

// aheadDays is how many days ahead a guest can be expected.
const aheadDays = 90

// expectedForm holds the form values as submitted, so that a rejected form
// can be shown again.
type expectedForm struct {
	Site    string
	Day     string
	Name    string
	Company string
	Email   string
	Host    string
	Purpose string
	// USPerson is yes or no, or empty when the question is left to the
	// guest.
	USPerson string
}

// expectedRow is one row of the list. Date is the visit's date in the
// pages' date format. Answer is the host's answer to the US person
// question as text, or empty when the guest is asked.
type expectedRow struct {
	store.Expected
	Date, Answer string
}

type expectedPage struct {
	Sites []Site
	Rows  []expectedRow
	Form  expectedForm
	// First and Last are the earliest and latest dates the form accepts,
	// on the calendar of the user's first site.
	First string
	Last  string
	// Unassigned explains an empty site list: for a Host, no site is
	// assigned. For an Administrator, no site exists yet.
	Unassigned bool
	// People are the people of the user's sites, as the form lists them
	// for the person visited.
	People []string
}

// offered returns the text that the form lists for one of a site's people,
// which a Host submits back: the name, followed by the hint that
// distinguishes people with the same name.
func offered(p store.Person) string {
	if hint := p.Hint(); hint != "" {
		return p.Name + " (" + hint + ")"
	}
	return p.Name
}

// pick finds the person among a site's people that a typed host refers to:
// the one whose listed text matches, otherwise the only one with that name.
// When people share the name and have hints, nobody matches until one of
// them is selected, and several reports that case. When they have no hints,
// none has an address to use, so the name stays plain text.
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

// days returns the earliest and latest dates the form accepts for a site:
// today at the site, and aheadDays later on its calendar.
func days(site Site, now time.Time) (first, last string) {
	return site.Day(now), now.In(site.Zone).AddDate(0, 0, aheadDays).Format(time.DateOnly)
}

// expectedData loads the page: the expected guests of the user's sites,
// and a form with the user as the host, which is the common case. people
// are the people of the user's sites when the request has read them, and
// nil otherwise.
func (h *Handler) expectedData(r *http.Request, user store.User, people map[string][]store.Person) (expectedPage, error) {
	page := expectedPage{Sites: h.sitesOf(user), Form: expectedForm{Host: user.Name}, Unassigned: !user.Administrator()}
	if len(page.Sites) == 0 {
		return page, nil
	}
	page.First, page.Last = days(page.Sites[0], h.now())
	page.Form.Day = page.First
	if people == nil {
		var err error
		if people, err = h.peopleOf(r, page.Sites); err != nil {
			return page, err
		}
	}
	for _, listed := range people {
		for _, p := range listed {
			page.People = append(page.People, offered(p))
		}
	}
	// A person listed at two sites appears once.
	page.People = slices.Compact(slices.Sorted(slices.Values(page.People)))
	list, err := h.store.ExpectedGuests(r.Context(), codesOf(page.Sites))
	for _, e := range list {
		row := expectedRow{Expected: e, Date: date(e.Day)}
		if e.USPerson != nil {
			row.Answer = yesNo(*e.USPerson)
		}
		page.Rows = append(page.Rows, row)
	}
	return page, err
}

// peopleOf reads the people of all the given sites at once, by site. The
// page lists them all, so one read per site would be up to 50 on each view.
func (h *Handler) peopleOf(r *http.Request, sites []Site) (map[string][]store.Person, error) {
	return h.store.PeopleOf(r.Context(), codesOf(sites))
}

// codesOf returns the codes of the given sites, in their order.
func codesOf(sites []Site) []string {
	codes := make([]string, len(sites))
	for i, site := range sites {
		codes[i] = site.Code
	}
	return codes
}

// showExpected responds with the current page and, after an action, the
// action's result. people are the people of the user's sites when the
// action has read them, and nil otherwise.
func (h *Handler) showExpected(w http.ResponseWriter, r *http.Request, user store.User, code int, said string, people map[string][]store.Person, fill func(*expectedPage)) {
	page, err := h.expectedData(r, user, people)
	reloaded(h, w, r, user, code, page, err, said, fill)
}

func (h *Handler) expected(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showExpected(w, r, user, http.StatusOK, "", nil, nil)
}

// expectedFields maps each form field to the label that starts its
// validation error message.
var expectedFields = map[string]string{
	"name":    "Guest name",
	"company": "Company",
	"email":   "Email",
	"host":    "Host",
	"purpose": "Purpose",
}

// expect registers a guest ahead of the visit, for one of the user's own
// sites and a date from today to aheadDays ahead on that site's calendar.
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
	// Text that matches one of the site's people names the person visited,
	// and the record stores their name. Any other text is kept as a plain
	// name, as a guest at the tablet may type one.
	host, person, several, elsewhere := form.Host, store.Person{}, false, ""
	var people map[string][]store.Person
	if typed, ok := visit.Line(form.Host); ok && typed != "" && known {
		sites := h.sitesOf(user)
		var err error
		if people, err = h.peopleOf(r, sites); err != nil {
			h.fail(w, r, user, err)
			return
		}
		if person, several = pick(people[site.Code], typed); person.Name != "" {
			host = person.Name
		}
		// The form lists the people of all of the user's sites. The text
		// for a person at another site includes their hint, which is an
		// address. If it were kept as a plain name, the tablet would show
		// that address. The first such site in the configured order is the
		// one the notice names.
		for _, other := range sites {
			if person.Name != "" || several {
				break
			}
			if p, _ := pick(people[other.Code], typed); other.Code != site.Code && p.Name != "" && !strings.EqualFold(typed, p.Name) {
				elsewhere = other.Code
				break
			}
		}
	}
	detail, err := visit.Form{Name: form.Name, Company: form.Company, Email: form.Email, Host: host, Purpose: form.Purpose}.Ahead()
	field, wrong := errors.AsType[*visit.FieldError](err)
	switch {
	case !known:
		problem = "Select one of your sites."
	case several:
		problem = "More than one person at " + site.Code + " has that name. Select the host from the list."
	case elsewhere != "":
		problem = "The selected host is listed at " + elsewhere + ", not at " + site.Code + ". Select a host at " + site.Code + ", or enter the name only."
	case wrong:
		problem = expectedFields[field.Field] + " " + field.Problem + "."
	case err != nil:
		// Ahead reports a field. Any other error is not one of the form.
		h.fail(w, r, user, err)
		return
	case !slices.Contains([]string{"", "yes", "no"}, form.USPerson):
		problem = "U.S. person must be Ask at check-in, Yes, or No."
	default:
		// Dates in this format sort in chronological order as strings.
		first, last := days(site, h.now())
		if _, err := time.Parse(time.DateOnly, form.Day); err != nil || form.Day < first || form.Day > last {
			problem = "Visit date must be between today and " + counted(aheadDays, "day") + " from today."
		}
	}
	if problem != "" {
		h.showExpected(w, r, user, http.StatusBadRequest, problem, people, func(p *expectedPage) { p.Form = form })
		return
	}
	var answer *bool
	if form.USPerson != "" {
		yes := form.USPerson == "yes"
		answer = &yes
	}
	// A user who registers their own guest is notified only when the guest
	// arrives. A notification channel that is disabled, or has no address
	// for the person, is marked as done: it sends nothing now, and nothing
	// later if it is enabled.
	self := person.Mail != "" && strings.EqualFold(person.Mail, user.Mail) || person.Entra != "" && user.Is(store.SourceOIDC, person.Entra)
	byMail := h.mail.On() && person.Mail != ""
	byTeams := h.teams() && (person.Entra != "" || person.UPN != "")
	entered, err := h.store.Expect(r.Context(), store.Expected{
		Site: site.Code, Day: form.Day, Name: detail.Name, Company: detail.Company, Email: detail.Email,
		Host: detail.Host, Person: person, Purpose: detail.Purpose, USPerson: answer, EnteredBy: user.Name, Told: self || !byMail, ToldTeams: self || !byTeams,
	}, h.now())
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	web.Note(r.Context(), slog.String("expected", entered.ID), slog.String("site", entered.Site))
	said, how := "Successfully registered the guest.", ""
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
	h.showExpected(w, r, user, http.StatusOK, said, people, nil)
}

// removeExpected removes an expected guest that was not used. For a Host,
// the store reports an expected guest at a site not assigned to them as
// not found.
func (h *Handler) removeExpected(w http.ResponseWriter, r *http.Request, user store.User) {
	id, err := r.PathValue("id"), store.ErrNotFound
	if store.ValidExpectedID(id) {
		web.Note(r.Context(), slog.String("expected", id))
		err = h.store.RemoveExpected(r.Context(), id, user)
	}
	code, said := http.StatusOK, "Successfully removed the expected guest."
	switch {
	case errors.Is(err, store.ErrNotFound):
		code, said = http.StatusNotFound, "Expected guest not found."
	case err != nil:
		h.fail(w, r, user, err)
		return
	}
	h.showExpected(w, r, user, code, said, nil, nil)
}
