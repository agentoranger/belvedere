// Package settings holds the settings an Administrator saves on the staff
// pages and every part of the service reads: the sites, the organization's
// name, the public address, the retention period, the look and the tablet's
// welcome screen. They are stored in the database, except for the logo and
// the background, which are files in the media library. This package
// validates a change before it is stored, and keeps the current settings in
// memory, so that reading them adds no cost to a request.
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

// Input limits, and defaults.
const (
	MaxSites        = 50
	MaxName         = 60
	MaxRetention    = 36500
	MaxWelcome      = 200
	MaxHeading      = 80
	DefaultHeading  = "Our confidentiality agreement"
	defaultBackdrop = "#1F2933"
)

// Background options for the tablet's screens.
const (
	BackgroundNone  = "none"  // the look's own page background
	BackgroundColor = "color" // a solid color, with each screen a card on it
	BackgroundMedia = "media" // the uploaded picture or video, likewise
)

// Problem is the reason a change was rejected, worded for display on the
// page where it was entered.
type Problem string

func (p Problem) Error() string { return string(p) }

// Site is one building: its code (stored in the record), its display name,
// and the time zone that defines its day.
type Site struct {
	Code string
	Name string
	Zone *time.Location
	// Desk is the email address of the site's front desk. The front desk is
	// notified of a guest whose host does not match any person the site
	// knows by that name. Empty if the site has none.
	Desk string
}

// Label returns the site's name as shown on a single line.
func (s Site) Label() string {
	if s.Name == "" || s.Name == s.Code {
		return s.Code
	}
	return s.Name + " (" + s.Code + ")"
}

// Midnight returns the start of the site's day that contains the given
// time. On a day when the zone's clock skips midnight, time.Date may return
// a time in the previous evening, so the day starts at the first moment
// that belongs to it.
func (s Site) Midnight(now time.Time) time.Time {
	local := now.In(s.Zone)
	start := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, s.Zone)
	for start.In(s.Zone).Day() != local.Day() {
		start = start.Add(15 * time.Minute)
	}
	return start
}

// Day returns the site's date at the given time, in the format of an
// expected guest's row.
func (s Site) Day(now time.Time) string {
	return now.In(s.Zone).Format(time.DateOnly)
}

// Current is a snapshot of the settings at one moment. It is immutable: a
// change creates a new Current.
type Current struct {
	// Sites are in the order they were added. The first site's time zone is
	// used for the backup schedule and for a date that has no site.
	Sites []Site
	// Organization is the name shown on the tablet's welcome screen and on
	// the staff pages; empty until an Administrator enters one.
	Organization string
	// Address is the public HTTPS origin, to which Entra ID redirects after
	// a sign-in; nil until an Administrator enters one.
	Address *url.URL
	// Retention is how long a visitor's details are kept. It is zero until
	// an Administrator sets it, and nothing is purged until then.
	Retention time.Duration
	// Mode selects which of the theme's two palettes a page uses.
	Mode  string
	Theme web.Theme
	// Welcome is the line under the logo on the tablet's first screen;
	// empty for none.
	Welcome string
	// Heading is the heading above the agreement on the tablet: the default
	// until an Administrator enters another.
	Heading string
	// Background is the background of the tablet's screens: one of the three
	// Background constants. Media without an uploaded file counts as none.
	Background string
	// Backdrop is the background color, as #RRGGBB, used when Background is
	// color. It is kept while another background is selected.
	Backdrop string
	// Media holds the uploaded logo and background.
	Media media.Shown
	// SetupDismissed reports whether an Administrator dismissed the
	// Dashboard's setup checklist before completing every step.
	SetupDismissed bool
	// seeded lists which of the three values from the settings file were
	// ever set, here or from the file. A listed value is never read from
	// the file again, so one that an Administrator cleared stays empty.
	// SaveGeneral adds the address and the retention period when it sets
	// them, RemoveSite adds the sites, and Seed adds whatever is set at a
	// start.
	seeded string
	// fault names each site whose stored time zone this build cannot load.
	fault error
	// Look names the stylesheets for this build and this theme. It changes
	// whenever any setting here that a page displays changes.
	Look string
	// css and samples are the rules the stylesheets start with. They are
	// made once, when the settings are read, so that a request for a
	// stylesheet computes nothing.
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

// Headline returns the organization's name, or the application's name as a
// fallback.
func (c *Current) Headline() string {
	if c.Organization == "" {
		return brand.Name
	}
	return c.Organization
}

// RetentionDays returns the retention period in days, or zero if it is not
// set.
func (c *Current) RetentionDays() int {
	return int(c.Retention / (24 * time.Hour))
}

// Callback returns the URL to which Entra ID redirects after a sign-in, or
// "" if the public address is not set.
func (c *Current) Callback() string {
	if c.Address == nil {
		return ""
	}
	return c.Address.String() + "/admin/callback"
}

// CSS returns the rules every stylesheet starts with: the theme's rules,
// and the background color of the tablet's screens when the background is
// a color.
func (c *Current) CSS() string {
	return c.css
}

// Samples returns the rules that only the staff pages' stylesheet starts
// with: the two palettes as classes (web.Theme.Samples).
func (c *Current) Samples() string {
	return c.samples
}

// Live holds the current settings and provides the methods that change
// them.
type Live struct {
	store   Store
	build   string
	media   *media.Library
	current atomic.Pointer[Current]

	mu sync.Mutex // one change at a time
}

// Load reads the settings. build is the build's version, which is part of
// the stylesheets' name, and library stores the logo and the background.
// If this build cannot parse the stored theme, the default theme is used.
func Load(ctx context.Context, db Store, build string, library *media.Library) (*Live, error) {
	l := &Live{store: db, build: build, media: library}
	return l, l.reload(ctx)
}

// Get returns the current settings.
func (l *Live) Get() *Current {
	return l.current.Load()
}

// Fault names each site whose stored time zone this build cannot load, or
// returns nil. Such a site's day follows UTC until an Administrator enters
// a time zone again: its open visits are closed, and its expected guests
// removed, at midnight UTC. Only the Sites page shows it, so the start logs
// it.
func (l *Live) Fault() error {
	return l.Get().fault
}

// reload reads the database into a new Current.
func (l *Live) reload(ctx context.Context) error {
	stored, err := l.store.Sites(ctx)
	if err != nil {
		return err
	}
	values, err := l.store.Settings(ctx)
	if err != nil {
		return err
	}
	c := &Current{Organization: values[keyOrganization], Mode: web.ModeLight, Theme: web.DefaultTheme()}
	var faults []error
	for _, site := range stored {
		// A zone missing from this build's time zone data is read as UTC.
		// The site is kept, and the Sites page shows UTC for it until a
		// zone is entered again.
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
	// A backup does not hold the uploaded files. A database restored from a
	// backup that was made before the first background was uploaded stores
	// no choice, while the file is still in the library: it is shown, as
	// the logos are.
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
