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
	// People are the people of the selected site that the host field finds,
	// as the form lists them for the person visited, and More reports that
	// it finds more than the form lists.
	People []string
	More   bool
}

// listedPeople is the number of people that the form lists for the person
// visited. A site can have thousands of people, every Host among them, and
// a list longer than a few lines is not read.
const listedPeople = 20

// pick finds the person among a site's people that a typed host refers to:
// the one whose listed text matches, otherwise the only one with that name.
// When people share the name and have hints, nobody matches until one of
// them is selected, and several reports that case. When they have no hints,
// none has an address to use, so the name stays plain text.
func pick(people []store.Person, typed string) (person store.Person, several bool) {
	var listed, alike []store.Person
	for _, p := range people {
		if strings.EqualFold(typed, p.Listed()) {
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

// expectedData loads the page: the expected guests of the user's sites, and
// the form as it was sent, or else a form for the user's first site with
// the user as the host, which is the common case. The form lists the people
// of its selected site that its host field finds, the first listedPeople
// of them.
func (h *Handler) expectedData(r *http.Request, user store.User, sent *expectedForm) (expectedPage, error) {
	page := expectedPage{Sites: h.sitesOf(user), Form: expectedForm{Host: user.Name}, Unassigned: !user.Administrator()}
	if len(page.Sites) == 0 {
		return page, nil
	}
	page.First, page.Last = days(page.Sites[0], h.now())
	page.Form.Site, page.Form.Day = page.Sites[0].Code, page.First
	if sent != nil {
		page.Form = *sent
	}
	// A site that is not one of the user's lists nobody. The field's text is
	// searched as the check of the form reads it, without extra spaces.
	if slices.ContainsFunc(page.Sites, func(s Site) bool { return s.Code == page.Form.Site }) {
		find := page.Form.Host
		if line, ok := visit.Line(find); ok {
			find = line
		}
		found, err := h.store.FindPeople(r.Context(), page.Form.Site, find, listedPeople+1)
		if err != nil {
			return page, err
		}
		page.More = len(found) > listedPeople
		for _, p := range found[:min(len(found), listedPeople)] {
			page.People = append(page.People, p.Listed())
		}
	}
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

// codesOf returns the codes of the given sites, in their order.
func codesOf(sites []Site) []string {
	codes := make([]string, len(sites))
	for i, site := range sites {
		codes[i] = site.Code
	}
	return codes
}

// showExpected responds with the current page and, after an action, the
// action's result. sent is the form as it was sent, which the page shows
// again, or nil for a new form.
func (h *Handler) showExpected(w http.ResponseWriter, r *http.Request, user store.User, code int, said string, sent *expectedForm) {
	page, err := h.expectedData(r, user, sent)
	reloaded(h, w, r, user, code, page, err, said, nil)
}

func (h *Handler) expected(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showExpected(w, r, user, http.StatusOK, "", nil)
}

// hinted reports whether a host is written as the form lists a person, with
// an address in parentheses after the name. Saved as a plain name, it would
// show that address on the tablet.
func hinted(host string) bool {
	at := strings.LastIndex(host, " (")
	if at < 0 || !strings.HasSuffix(host, ")") {
		return false
	}
	_, ok := visit.Email(host[at+2 : len(host)-1])
	return ok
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
	// Find host shows the form again as it was sent, with the people that
	// its host field finds at its site.
	if r.PostFormValue("find") != "" {
		h.showExpected(w, r, user, http.StatusOK, "", &form)
		return
	}
	problem := ""
	site, known := h.site(form.Site)
	known = known && user.Allows(form.Site)
	// Text that matches one of the site's people names the person visited,
	// and the record stores their name. Any other text is kept as a plain
	// name, as a guest at the tablet may type one, unless it is written as
	// the form lists a person: that person is not one of this site's, and
	// the address after the name would show on the tablet.
	host, person, several, unlisted := form.Host, store.Person{}, false, false
	if typed, ok := visit.Line(form.Host); ok && typed != "" && known {
		people, err := h.store.FindPeople(r.Context(), site.Code, typed, 0)
		if err != nil {
			h.fail(w, r, user, err)
			return
		}
		if person, several = pick(people, typed); person.Name != "" {
			host = person.Name
		}
		unlisted = person.Name == "" && !several && hinted(typed)
	}
	detail, err := visit.Form{Name: form.Name, Company: form.Company, Email: form.Email, Host: host, Purpose: form.Purpose}.Ahead()
	field, wrong := errors.AsType[*visit.FieldError](err)
	switch {
	case !known:
		problem = "Select one of your sites."
	case several:
		problem = "More than one person at " + site.Code + " has that name. Select the host from the list."
	case unlisted:
		problem = "The selected host is not listed at " + site.Code + ". Select a host at " + site.Code + ", or enter the name only."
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
		h.showExpected(w, r, user, http.StatusBadRequest, problem, &form)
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
	h.showExpected(w, r, user, http.StatusOK, said, nil)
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
	h.showExpected(w, r, user, code, said, nil)
}
