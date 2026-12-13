package admin

import (
	"net/http"
	"slices"

	"github.com/agentoranger/visitor-kiosk/internal/store"
)

// The home page.

type siteToday struct {
	Site     Site
	Here     int // checked in today and still on site
	Today    int // checked in today
	Expected int // expected today and not yet arrived
}

type homePage struct {
	Sites []siteToday
	// The three numbers over every site of the user.
	Here, Today, Expected int
	Recent                []visitRow
	// Steps is the way from a new installation to a working lobby, for an
	// Administrator, until every step is complete or one of them dismisses it.
	Steps     []todo
	StepsDone int
	NoSites   bool
	// Unassigned is a Host without a site. An Administrator without one
	// has none because none exists yet, which the banner says.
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
	page := homePage{NoSites: len(sites) == 0, Unassigned: !user.Administrator(), Day: now.In(h.settings.Get().Zone()).Format("Monday, January 2")}
	codes := make([]string, 0, len(sites))
	for _, site := range sites {
		codes = append(codes, site.Code)
	}
	for _, site := range sites {
		day, err := h.store.Today(ctx, site.Code, site.Midnight(now), site.Day(now))
		if err != nil {
			h.fail(w, r, err)
			return
		}
		row := siteToday{Site: site, Here: day.Open, Today: day.Visits, Expected: day.Expected}
		page.Sites = append(page.Sites, row)
		page.Here, page.Today, page.Expected = page.Here+row.Here, page.Today+row.Today, page.Expected+row.Expected
	}
	if len(codes) > 0 {
		recent, err := h.store.Visits(ctx, store.Filter{Sites: codes, Limit: 8})
		if err != nil {
			h.fail(w, r, err)
			return
		}
		for _, v := range recent {
			page.Recent = append(page.Recent, h.visitRow(v))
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

// dismissSetup takes the setup checklist off the home page for good, for
// an installation that leaves a step of it out on purpose.
func (h *Handler) dismissSetup(w http.ResponseWriter, r *http.Request, user store.User) {
	if err := h.settings.DismissSetup(r.Context()); err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "setup checklist dismissed")
	h.showHome(w, r, user, "The setup checklist is dismissed.")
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
		{Text: "Configure your organization name", Link: "/admin/settings", LinkText: "Settings", Done: now.Organization != ""},
		{Text: "Configure a site and its time zone", Link: "/admin/sites", LinkText: "Sites", Done: len(now.Sites) > 0},
		{Text: "Publish the visitor agreement", Link: "/admin/nda", LinkText: "NDA text", Done: published},
		{Text: "Register and enroll a kiosk device", Link: "/admin/kiosks", LinkText: "Kiosks", Done: enrolled},
		{Text: "Configure the visitor data retention policy", Link: "/admin/settings", LinkText: "Settings", Done: now.Retention > 0},
		{Text: "Configure external backups", Link: "/admin/backup", LinkText: "Backups", Done: h.backup.Notice() == ""},
	}
	if user.SignsInWithAPassword() {
		steps = append(steps, todo{Text: "Enable two-factor authentication for your account", Link: "/admin/account", LinkText: "Your account", Done: len(user.TOTPKey) > 0})
	}
	return steps, nil
}
