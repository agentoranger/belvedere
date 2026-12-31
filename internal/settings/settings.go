// Package settings holds the settings an Administrator saves on the staff
// pages and every part of the service reads. They are stored in the
// database, except the logo and background (media library files). A change
// is validated before it is stored, and the current settings stay in
// memory, so reading them adds no cost to a request.
package settings

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// Store is the part of the database that stores the settings.
type Store interface {
	Sites(ctx context.Context) ([]store.Site, error)
	PutSite(ctx context.Context, site store.Site) error
	RemoveSite(ctx context.Context, code string, now time.Time) error
	Settings(ctx context.Context) (map[string]string, error)
	PutSettings(ctx context.Context, settings map[string]string) error
}

// Keys in the setting table.
const (
	keyOrganization = "organization"
	keyAddress      = "address"
	keyRetention    = "retention_days"
	keyTheme        = "theme"
	keyWelcome      = "welcome"
	keyHeading      = "agreement_heading"
	keyBackground   = "background"
	keyBackdrop     = "backdrop"
	keySetupDone    = "setup_dismissed"
	keySeeded       = "seeded"
)

// Defaults.
const (
	DefaultHeading  = "Our confidentiality agreement"
	defaultBackdrop = "#1F2933"
)

// Background options for the tablet's screens.
const (
	BackgroundNone  = "none"  // the look's own page background
	BackgroundColor = "color" // a solid color, with each screen a card on it
	BackgroundMedia = "media" // the uploaded picture or video, likewise
)

// Site is one building. Code is stored in the record, and Zone defines its
// day.
type Site struct {
	Code string
	Name string
	Zone *time.Location
	// Desk is the front desk's email address, notified of a guest whose host
	// cannot be matched to one person of the site with an email address;
	// empty for none.
	Desk string
}

// Label returns the site's name as shown on a single line.
func (s Site) Label() string {
	if s.Name == "" || s.Name == s.Code {
		return s.Code
	}
	return s.Name + " (" + s.Code + ")"
}

// Midnight returns the start of the site's day that contains now. Where
// the clock skips midnight, time.Date may return the previous evening, so
// the day starts at its first moment.
func (s Site) Midnight(now time.Time) time.Time {
	local := now.In(s.Zone)
	start := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, s.Zone)
	for start.In(s.Zone).Day() != local.Day() {
		start = start.Add(15 * time.Minute)
	}
	return start
}

// Day returns the site's date at now, as an expected guest's row holds it.
func (s Site) Day(now time.Time) string {
	return now.In(s.Zone).Format(time.DateOnly)
}

// Current is an immutable snapshot of the settings: a change creates a new
// one.
type Current struct {
	// Sites are in the order they were added. The first site's zone serves
	// the backup schedule and a date that has no site.
	Sites []Site
	// Organization is shown on the tablet and the staff pages; empty until
	// entered.
	Organization string
	// Address is the public HTTPS origin Entra ID redirects to after a
	// sign-in; nil until entered.
	Address *url.URL
	// Retention is zero until set, and nothing is purged until then.
	Retention time.Duration
	// Mode selects which of the theme's two palettes a page uses.
	Mode  string
	Theme web.Theme
	// Welcome is the line under the logo on the tablet's first screen.
	Welcome string
	// Heading is the heading above the agreement on the tablet.
	Heading string
	// Background is one of the Background constants. Media without an
	// uploaded file counts as none.
	Background string
	// Backdrop (#RRGGBB) is used when Background is color, and kept while
	// another is selected.
	Backdrop string
	// Media holds the uploaded logo and background.
	Media media.Shown
	// SetupDismissed reports that the Dashboard's setup checklist was
	// dismissed before every step was done.
	SetupDismissed bool
	// seeded lists which of the three settings-file values were ever set,
	// here or from the file. A listed value is never read from the file
	// again, so one an Administrator cleared stays empty. SaveGeneral adds
	// the address when it sets one and the retention when it sets or clears
	// one, RemoveSite the sites, and Seed whatever is set at a start.
	seeded string
	// unused marks a database without any site or setting. It can hold no
	// visit, as a kiosk needs a site.
	unused bool
	// fault names each site whose stored time zone this build cannot load.
	fault error
	// Look names the stylesheets. It changes with the build and with any
	// setting here that a page displays.
	Look string
	// css and samples are made once per read, so a stylesheet request
	// computes nothing.
	css, samples string
}

// Site returns the site with the given code.
func (c *Current) Site(code string) (Site, bool) {
	for _, s := range c.Sites {
		if s.Code == code {
			return s, true
		}
	}
	return Site{}, false
}

// Zone returns the installation's time zone: the first site's, or UTC if
// there is no site.
func (c *Current) Zone() *time.Location {
	if len(c.Sites) == 0 {
		return time.UTC
	}
	return c.Sites[0].Zone
}

// ZoneOf returns the time zone of a site's times. Those of a site that was
// removed since are written in the installation's zone.
func (c *Current) ZoneOf(code string) *time.Location {
	if s, ok := c.Site(code); ok {
		return s.Zone
	}
	return c.Zone()
}

// Headline returns the organization's name, or the application's.
func (c *Current) Headline() string {
	if c.Organization == "" {
		return brand.Name
	}
	return c.Organization
}

// RetentionDays returns the retention period in days, zero if unset.
func (c *Current) RetentionDays() int {
	return int(c.Retention / (24 * time.Hour))
}

// General returns the Settings page's own values as its form shows them.
func (c *Current) General() General {
	g := General{Organization: c.Organization}
	if c.Address != nil {
		g.Address = c.Address.String()
	}
	if c.Retention > 0 {
		g.Retention = strconv.Itoa(c.RetentionDays())
	}
	return g
}

// Callback returns the URL to which Entra ID redirects after a sign-in, or
// "" if the public address is not set.
func (c *Current) Callback() string {
	if c.Address == nil {
		return ""
	}
	return c.Address.String() + "/admin/callback"
}

// Sheets returns what the stylesheets start with: the theme's rules and a
// backdrop color, plus, for the staff pages only, the two palettes as
// classes (web.Theme.Samples).
func (c *Current) Sheets() web.Sheets {
	return web.Sheets{Look: c.Look, Rules: c.css, Staff: c.samples}
}

// Live holds the current settings and the methods that change them.
type Live struct {
	store   Store
	build   string
	media   *media.Library
	current atomic.Pointer[Current]

	mu sync.Mutex // one change at a time
}

// Load reads the settings. build, the version, is part of the stylesheets'
// name. A stored theme this build cannot parse gives the default theme.
func Load(ctx context.Context, db Store, build string, library *media.Library) (*Live, error) {
	l := &Live{store: db, build: build, media: library}
	return l, l.reload(ctx)
}

// Get returns the current settings.
func (l *Live) Get() *Current {
	return l.current.Load()
}

// Fault names each site whose stored time zone this build cannot load, or
// returns nil. Such a site's day, its closing of visits and removal of
// expected guests, follows UTC until a zone is entered again. Only the
// Sites page shows it, so the start logs it.
func (l *Live) Fault() error {
	return l.Get().fault
}

func (l *Live) reload(ctx context.Context) error {
	stored, err := l.store.Sites(ctx)
	if err != nil {
		return err
	}
	values, err := l.store.Settings(ctx)
	if err != nil {
		return err
	}
	c := &Current{Organization: values[keyOrganization], Mode: web.ModeLight, Theme: web.DefaultTheme(), unused: len(stored) == 0 && len(values) == 0}
	var faults []error
	for _, site := range stored {
		// A zone missing from this build's data is read as UTC, and the
		// site kept.
		zone, err := time.LoadLocation(site.Zone)
		if err != nil {
			zone = time.UTC
			faults = append(faults, fmt.Errorf("site %s: %w", site.Code, err))
		}
		c.Sites = append(c.Sites, Site{Code: site.Code, Name: site.Name, Zone: zone, Desk: site.DeskMail})
	}
	c.fault = errors.Join(faults...)
	if address, err := parseAddress(values[keyAddress]); err == nil {
		c.Address = address
	}
	if days, err := strconv.Atoi(values[keyRetention]); err == nil && days > 0 {
		c.Retention = time.Duration(days) * 24 * time.Hour
	}
	if mode, theme, err := web.ParseLook(values[keyTheme]); err == nil {
		c.Mode, c.Theme = mode, theme
	}
	c.Welcome = values[keyWelcome]
	if c.Heading = values[keyHeading]; c.Heading == "" {
		c.Heading = DefaultHeading
	}
	c.SetupDismissed = values[keySetupDone] != ""
	c.seeded = values[keySeeded]
	c.Media = l.media.Shown()
	c.Backdrop = values[keyBackdrop]
	if !web.ValidColor(c.Backdrop) {
		c.Backdrop = defaultBackdrop
	}
	// A backup does not hold the uploaded files, so a database restored
	// from before the first background upload stores no choice while the
	// file is in the library: it is shown, as the logos are.
	switch mode := values[keyBackground]; {
	case mode == BackgroundColor:
		c.Background = BackgroundColor
	case (mode == BackgroundMedia || mode == "") && c.Media.Background.Name != "":
		c.Background = BackgroundMedia
	default:
		c.Background = BackgroundNone
	}
	c.css = c.Theme.CSS(c.Mode)
	if c.Background == BackgroundColor {
		c.css += ":root{--backdrop:" + c.Backdrop + "}\n"
	}
	c.samples = c.Theme.Samples()
	c.Look = web.Look(l.build, c.Theme.Stored(c.Mode), c.Organization, c.Welcome, c.Heading, c.Media.Logo.Name, c.Media.LogoDark.Name, c.Media.Background.Name, c.Background, c.Backdrop)
	l.current.Store(c)
	return nil
}
