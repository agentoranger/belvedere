package admin

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/store"
)

// The Dashboard.

type siteToday struct {
	Site     Site
	Here     int // checked in today and still on site
	Today    int // checked in today
	Expected int // expected today and not yet arrived
}

// The home page's list is the day as it stands: every guest on site, the
// newest first, and every guest still expected today. Neither is cut short
// but by listMost, which only an unusual day reaches. A list of fewer than
// listRows lines is filled, so that a quiet day is not an empty page: with
// the guests expected on the days ahead, listAhead of them at most, and then
// with the latest visits that ended.
const (
	listMost  = 50
	listAhead = 4
	listRows  = 12
)

// homeRow is one line of the home page's list: a visit, or an expected
// guest.
type homeRow struct {
	Link, Name, Host, When, State string
	// Here is a guest on site now, and Purged a visit whose details are gone.
	Here, Purged bool
}

type homePage struct {
	Sites []siteToday
	// The three numbers over every site of the user.
	Here, Today, Expected int
	// Rows is the list, and Cut what of the guests on site and of those
	// expected today is beyond listMost.
	Rows []homeRow
	Cut  string
	// Steps is the way from a new installation to a working lobby, for an
	// Administrator, until every step is complete or one of them dismisses it.
	Steps     []todo
	StepsDone int
	NoSites   bool
	// Unassigned says whose page it is where there is no site: a Host's,
	// to whom none is assigned. An Administrator has none because none
	// exists yet, which the banner says.
	Unassigned bool
	// Day is today, on the installation's clock.
	Day string
}

func (h *Handler) home(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showHome(w, r, user, "")
}

// showHome answers with the page as it is now and, after an action, what
// was done.
func (h *Handler) showHome(w http.ResponseWriter, r *http.Request, user store.User, said string) {
	ctx, now := r.Context(), h.now()
	sites := h.sitesOf(user)
	page := homePage{NoSites: len(sites) == 0, Unassigned: !user.Administrator(), Day: now.In(h.settings.Get().Zone()).Format(dateLayout)}
	// The list reads the open visits since the earliest midnight of the
	// sites, and each site's own day says which of its expected guests
	// come today.
	codes, today := make([]string, 0, len(sites)), map[string]string{}
	var since time.Time
	for _, site := range sites {
		midnight := site.Midnight(now)
		if since.IsZero() || midnight.Before(since) {
			since = midnight
		}
		codes, today[site.Code] = append(codes, site.Code), site.Day(now)
		day, err := h.store.Today(ctx, site.Code, midnight, today[site.Code])
		if err != nil {
			h.fail(w, r, err)
			return
		}
		row := siteToday{Site: site, Here: day.Open, Today: day.Visits, Expected: day.Expected}
		page.Sites = append(page.Sites, row)
		page.Here, page.Today, page.Expected = page.Here+row.Here, page.Today+row.Today, page.Expected+row.Expected
	}
	if len(codes) > 0 {
		if err := h.list(ctx, &page, codes, since, today); err != nil {
			h.fail(w, r, err)
			return
		}
	}
	if user.Administrator() && !h.settings.Get().SetupDismissed {
		steps, err := h.steps(r, user)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		for _, step := range steps {
			if step.Done {
				page.StepsDone++
			}
		}
		if page.StepsDone < len(steps) {
			page.Steps = steps
		}
	}
	h.reply(w, r, http.StatusOK, "home", user, page, said)
}

// list fills the home page's list for the given sites: the visits open since
// the given time, the guests expected on their site's day, of today, and
// what fills a short list.
func (h *Handler) list(ctx context.Context, page *homePage, sites []string, since time.Time, today map[string]string) error {
	// The list is the day's, so a visit of its site's today reads by its
	// time of day, and an earlier one by its day. The visit's own page has
	// the moment.
	when := func(v store.Visit) string {
		at := v.CheckedIn.In(h.zone(v.Site))
		if at.Format(time.DateOnly) == today[v.Site] {
			return at.Format("3:04 PM")
		}
		return at.Format(dateLayout)
	}
	visits := func(f store.Filter) (int, error) {
		list, err := h.store.Visits(ctx, f)
		for _, v := range list {
			page.Rows = append(page.Rows, homeRow{Link: "/admin/visits/" + v.ID, Name: v.Detail.Name, Host: v.Detail.Host,
				When: when(v), State: stateWords(v), Here: v.State == store.StateOpen, Purged: v.Purged})
		}
		return len(list), err
	}
	open, err := visits(store.Filter{Sites: sites, From: since, Open: true, Limit: listMost})
	if err != nil {
		return err
	}
	expected, err := h.store.ExpectedGuests(ctx, sites)
	if err != nil {
		return err
	}
	// A guest who did not come is removed at the site's midnight, and is not
	// listed in the minute until that is done.
	var coming, ahead []store.Expected
	for _, e := range expected {
		switch day := today[e.Site]; {
		case e.Day == day:
			coming = append(coming, e)
		case e.Day > day:
			ahead = append(ahead, e)
		}
	}
	expect := func(list []store.Expected, most int) {
		for _, e := range list[:max(0, min(len(list), most))] {
			when := "Today"
			if e.Day != today[e.Site] {
				when = date(e.Day)
			}
			page.Rows = append(page.Rows, homeRow{Link: "/admin/expected", Name: e.Name, Host: e.Host, When: when, State: "Expected"})
		}
	}
	expect(coming, listMost)
	expect(ahead, min(listAhead, listRows-len(page.Rows)))
	// A search without a limit returns every visit, so a full list asks for
	// none.
	if room := listRows - len(page.Rows); room > 0 {
		if _, err := visits(store.Filter{Sites: sites, Ended: true, Limit: room}); err != nil {
			return err
		}
	}
	var cut []string
	if more := page.Here - open; more > 0 {
		cut = append(cut, additional(more, "on site"))
	}
	if more := len(coming) - listMost; more > 0 {
		cut = append(cut, additional(more, "expected"))
	}
	page.Cut = strings.Join(cut, " ")
	return nil
}

// additional says how many guests of a kind the list has no room for.
func additional(count int, kind string) string {
	guests := "guests"
	if count == 1 {
		guests = "guest"
	}
	return fmt.Sprintf("%d additional %s %s.", count, guests, kind)
}

// dismissSetup takes the setup checklist off the home page for good, for
// an installation that leaves a step of it out on purpose.
func (h *Handler) dismissSetup(w http.ResponseWriter, r *http.Request, user store.User) {
	if err := h.settings.DismissSetup(r.Context()); err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "setup checklist dismissed")
	h.showHome(w, r, user, "Setup checklist dismissed.")
}

// steps is what a new installation needs before its lobby works and its
// record is safe, in the order it is done in.
func (h *Handler) steps(r *http.Request, user store.User) ([]todo, error) {
	now := h.settings.Get()
	version, err := h.store.CurrentNDAID(r.Context())
	if err != nil {
		return nil, err
	}
	published := version != 0
	tablets, err := h.store.Kiosks(r.Context())
	if err != nil {
		return nil, err
	}
	enrolled := slices.ContainsFunc(tablets, func(k store.Kiosk) bool { return !k.EnrolledAt.IsZero() && k.RevokedAt.IsZero() })
	steps := []todo{
		{Text: "Set the organization name", Link: "/admin/settings", LinkText: "Settings", Done: now.Organization != ""},
		{Text: "Add a site", Link: "/admin/sites", LinkText: "Sites", Done: len(now.Sites) > 0},
		{Text: "Publish the NDA", Link: "/admin/nda", LinkText: "Agreements", Done: published},
		{Text: "Register and enroll a kiosk", Link: "/admin/kiosks", LinkText: "Kiosks", Done: enrolled},
		{Text: "Set the retention period", Link: "/admin/settings", LinkText: "Settings", Done: now.Retention > 0},
		{Text: "Configure external backups or auditing", Link: "/admin/backup", LinkText: "Backups", Done: h.unkept() == ""},
	}
	if user.SignsInWithAPassword() {
		steps = append(steps, todo{Text: "Enable two-factor authentication for your account", Link: "/admin/account", LinkText: "Account", Done: len(user.TOTPKey) > 0})
	}
	return steps, nil
}

// unkept is the notice every Administrator's page carries while nothing of
// the visits leaves this server: no scheduled backup to another place, and
// no auditing. Either one clears it.
func (h *Handler) unkept() string {
	if audited := h.audit.Settings(); audited.Syslog.Way != audit.Off || audited.SharePoint.On {
		return ""
	}
	return h.backup.Notice()
}
