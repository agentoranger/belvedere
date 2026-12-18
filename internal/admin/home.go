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

// The home page's list shows the current day: every guest on site, newest
// first, and every guest still expected today. Each part is cut at
// listMost, which only an unusual day reaches. A list of fewer than
// listRows rows is filled up, so that a quiet day does not show an empty
// page: first with guests expected on later days (at most listAhead), then
// with the most recent visits that ended.
const (
	listMost  = 50
	listAhead = 4
	listRows  = 12
)

// homeRow is one row of the home page's list: a visit, or an expected
// guest.
type homeRow struct {
	Link, Name, Host, When, State string
	// Here marks a guest who is on site now. Purged marks a visit whose
	// details were purged.
	Here, Purged bool
}

type homePage struct {
	Sites []siteToday
	// The three totals across all of the user's sites.
	Here, Today, Expected int
	// Rows is the list. Cut describes the guests on site and the guests
	// expected today that exceed listMost.
	Rows []homeRow
	Cut  string
	// Steps is the setup checklist, from a new installation to a working
	// lobby. It is shown to Administrators until every step is complete or
	// an Administrator dismisses it.
	Steps     []todo
	StepsDone int
	NoSites   bool
	// Unassigned explains an empty site list: for a Host, no site is
	// assigned. For an Administrator, no site exists yet, which the banner
	// states.
	Unassigned bool
	// Day is today's date in the installation's time zone.
	Day string
}

func (h *Handler) home(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showHome(w, r, user, "")
}

// showHome responds with the current page and, after an action, what was
// done.
func (h *Handler) showHome(w http.ResponseWriter, r *http.Request, user store.User, said string) {
	ctx, now := r.Context(), h.now()
	sites := h.sitesOf(user)
	page := homePage{NoSites: len(sites) == 0, Unassigned: !user.Administrator(), Day: now.In(h.settings.Get().Zone()).Format(dateLayout)}
	// The list loads the open visits since the earliest midnight among the
	// sites. Each site's own current date determines which of its expected
	// guests are due today.
	codes, today := make([]string, 0, len(sites)), map[string]string{}
	days := make([]store.SiteDay, 0, len(sites))
	var since time.Time
	for _, site := range sites {
		midnight := site.Midnight(now)
		if since.IsZero() || midnight.Before(since) {
			since = midnight
		}
		codes, today[site.Code] = append(codes, site.Code), site.Day(now)
		days = append(days, store.SiteDay{Site: site.Code, Since: midnight, Day: today[site.Code]})
	}
	// The page refreshes itself every 30 seconds, so the days of all sites
	// are counted in one query.
	counts, err := h.store.Today(ctx, days)
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	for i, day := range counts {
		row := siteToday{Site: sites[i], Here: day.Open, Today: day.Visits, Expected: day.Expected}
		page.Sites = append(page.Sites, row)
		page.Here, page.Today, page.Expected = page.Here+row.Here, page.Today+row.Today, page.Expected+row.Expected
	}
	if len(codes) > 0 {
		if err := h.list(ctx, &page, codes, since, today); err != nil {
			h.fail(w, r, user, err)
			return
		}
	}
	if user.Administrator() && !h.settings.Get().SetupDismissed {
		steps, err := h.steps(r, user)
		if err != nil {
			h.fail(w, r, user, err)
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
	h.reply(w, r, user, http.StatusOK, page, said)
}

// list fills the home page's list for the given sites: the visits open
// since the given time, the guests expected today by their site's date,
// and the rows that fill up a short list.
func (h *Handler) list(ctx context.Context, page *homePage, sites []string, since time.Time, today map[string]string) error {
	// A visit from today at its site shows the time of day, and an earlier
	// visit shows the date. The visit's own page shows the full time.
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
	// An expected guest who did not arrive is removed at the site's
	// midnight. In the minute between midnight and the removal, the guest
	// is not listed.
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
	// A search without a limit returns every visit, so a full list does not
	// search at all.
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

// additional states how many guests of one kind do not fit in the list.
func additional(count int, kind string) string {
	guests := "guests"
	if count == 1 {
		guests = "guest"
	}
	return fmt.Sprintf("%d additional %s %s.", count, guests, kind)
}

// dismissSetup removes the setup checklist from the home page permanently,
// for an installation that skips one of its steps on purpose.
func (h *Handler) dismissSetup(w http.ResponseWriter, r *http.Request, user store.User) {
	if err := h.settings.DismissSetup(r.Context()); err != nil {
		h.fail(w, r, user, err)
		return
	}
	changed(r, "setup checklist dismissed")
	h.showHome(w, r, user, "Successfully dismissed the setup checklist.")
}

// steps returns the setup checklist: what a new installation needs before
// its lobby works and its record is safe, in the order of completion.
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

// unkept returns the notice shown on every Administrator page while no
// visit data leaves this server: there is no scheduled backup to another
// location and no auditing. Either one clears the notice.
func (h *Handler) unkept() string {
	if audited := h.audit.Settings(); audited.Syslog.Way != audit.Off || audited.SharePoint.On {
		return ""
	}
	return h.backup.Notice()
}
