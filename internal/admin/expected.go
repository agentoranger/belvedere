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

// expectedForm holds the form as submitted, so that a rejected form can be
// shown again.
type expectedForm struct {
	Site    string
	Day     string
	Name    string
	Company string
	Email   string
	Host    string
	Purpose string
	// USPerson is yes or no, or empty when the guest is asked.
	USPerson string
	// Find marks a form that Find host sent. The page then says what the
	// host field found, because the field's list shows nothing until opened.
	Find bool
}

// expectedRow is one row of the list. Answer is empty when the guest is
// asked the US person question.
type expectedRow struct {
	store.Expected
	Date, Answer string
}

type expectedPage struct {
	Sites []Site
	Rows  []expectedRow
	Form  expectedForm
	// First and Last are the dates the form accepts at any of the sites,
	// whose calendars can be a day apart; the check knows the chosen one.
	First string
	Last  string
	// Unassigned explains an empty site list: no site is assigned to the
	// Host, or for an Administrator none exists yet.
	Unassigned bool
	// People are the selected site's people the host field finds; More
	// reports that it finds more than the form lists.
	People []string
	More   bool
}

// listedPeople caps the host list: a site can have thousands of people, and
// a list longer than a few lines is not read.
const listedPeople = 20

// pick finds the person a typed host refers to: the one whose listed text,
// user principal name or email address it is, else the only one with that
// name. When people share it and have hints, nobody matches until one is
// selected, and several is true; without hints none has an address to use,
// so the name stays plain text.
func pick(people []store.Person, typed string) (person store.Person, several bool) {
	var listed, alike []store.Person
	for _, p := range people {
		if strings.EqualFold(typed, p.Listed()) || strings.EqualFold(typed, p.UPN) || strings.EqualFold(typed, p.Mail) {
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
	return store.Person{}, len(listed) == 0 && len(alike) > 1 || len(listed) > 1 && listed[0].Hint() != ""
}

// days returns the date range the form accepts for a site: today there, to
// aheadDays later on its calendar.
func days(site Site, now time.Time) (first, last string) {
	return site.Day(now), now.In(site.Zone).AddDate(0, 0, aheadDays).Format(time.DateOnly)
}

// expectedData loads the page with the form as sent, or else a new form for
// the user's first site with the user as the host, the common case.
func (h *Handler) expectedData(r *http.Request, user store.User, sent *expectedForm) (expectedPage, error) {
	page := expectedPage{Sites: h.sitesOf(user), Form: expectedForm{Host: user.Name}, Unassigned: !user.Administrator()}
	if len(page.Sites) == 0 {
		return page, nil
	}
	page.First, page.Last = days(page.Sites[0], h.now())
	page.Form.Site, page.Form.Day = page.Sites[0].Code, page.First
	for _, site := range page.Sites[1:] {
		first, last := days(site, h.now())
		page.First, page.Last = min(page.First, first), max(page.Last, last)
	}
	if sent != nil {
		page.Form = *sent
	}
	// A site that is not the user's lists nobody. The text is searched as
	// the form's check reads it, without extra spaces.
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

func codesOf(sites []Site) []string {
	codes := make([]string, len(sites))
	for i, site := range sites {
		codes[i] = site.Code
	}
	return codes
}

// showExpected shows sent again, or a new form when it is nil.
func (h *Handler) showExpected(w http.ResponseWriter, r *http.Request, user store.User, code int, said string, sent *expectedForm) {
	page, err := h.expectedData(r, user, sent)
	reloaded(h, w, r, user, code, page, err, said, nil)
}

func (h *Handler) expected(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showExpected(w, r, user, http.StatusOK, "", nil)
}

// expectedFields maps each form field to the label that starts its error.
var expectedFields = map[string]string{
	"name":    "Guest name",
	"company": "Company",
	"email":   "Email",
	"host":    "Host",
	"purpose": "Purpose",
}

// expect registers a guest ahead of the visit, for one of the user's sites.
func (h *Handler) expect(w http.ResponseWriter, r *http.Request, user store.User) {
	form := expectedForm{
		Site: r.PostFormValue("site"), Day: r.PostFormValue("day"),
		Name: r.PostFormValue("name"), Company: r.PostFormValue("company"), Email: r.PostFormValue("email"),
		Host: r.PostFormValue("host"), Purpose: r.PostFormValue("purpose"),
		USPerson: r.PostFormValue("us_person"), Find: r.PostFormValue("find") != "",
	}
	// Find host shows the form again with the people its host field finds.
	if form.Find {
		h.showExpected(w, r, user, http.StatusOK, "", &form)
		return
	}
	problem := ""
	site, known := h.site(form.Site)
	known = known && user.Allows(form.Site)
	// Text that matches one of the site's people names the person visited.
	// Other text is kept as a plain name, as a guest may type one, unless it
	// has an @: the tablet shows the host, and must not show an address.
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
		unlisted = person.Name == "" && strings.Contains(typed, "@")
	}
	detail, err := visit.Form{Name: form.Name, Company: form.Company, Email: form.Email, Host: host, Purpose: form.Purpose}.Ahead()
	field, wrong := errors.AsType[*visit.FieldError](err)
	switch {
	case !known:
		problem = "Select one of your sites."
	case several:
		problem = "More than one person at " + site.Code + " matches the Host text. Select the host from the list."
	case unlisted:
		problem = "Host must be a person listed at " + site.Code + ", or a name without an @ sign."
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
	// A user who registers their own guest is notified only on arrival. A
	// channel that is disabled or has no address is marked as done, so it
	// sends nothing later if it is enabled.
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
	// The notifier still tries a channel whose alert is raised, but the page
	// promises no message through it.
	said, how := "Successfully registered the guest.", ""
	mails, teams := byMail && !h.alerts.Raised(web.MailFailed), byTeams && !h.alerts.Raised(web.TeamsFailed)
	switch {
	case mails && teams:
		how = "by email and in Teams"
	case mails:
		how = "by email"
	case teams:
		how = "in Teams"
	}
	if !self && (byMail || byTeams) {
		h.owed()
	}
	switch {
	case how == "" && (byMail || byTeams):
		said += " Notification delivery is failing, so " + detail.Host + " may not be notified."
	case how == "" && (h.mail.On() || h.teams()):
		said += " " + detail.Host + " is not notified."
	case how == "":
	case self:
		said += " You are notified " + how + " when the guest checks in."
	default:
		said += " " + person.Name + " is notified " + how + " now, and again when the guest checks in."
	}
	h.showExpected(w, r, user, http.StatusOK, said, nil)
}

// removeExpected removes an unused expected guest. For a Host, one at a
// site not assigned to them is not found.
func (h *Handler) removeExpected(w http.ResponseWriter, r *http.Request, user store.User) {
	id, err := r.PathValue("id"), store.ErrNotFound
	if store.ValidExpectedID(id) {
		web.Note(r.Context(), slog.String("expected", id))
		err = h.store.RemoveExpected(r.Context(), id, user)
	}
	code, said := http.StatusOK, "Successfully removed the expected guest."
	switch {
	case errors.Is(err, store.ErrNotFound):
		code, said = http.StatusNotFound, "Failed to remove the expected guest: it was not found."
	case err != nil:
		h.fail(w, r, user, err)
		return
	}
	h.showExpected(w, r, user, code, said, nil)
}
