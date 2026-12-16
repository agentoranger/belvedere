// Package settings is what an Administrator decides on the staff pages and
// every part of the service then reads: the sites, the organization's name,
// the public address, the retention period, the look and the tablet's
// welcome. They live in the database, but for the logo and the background,
// which are files of the media library. This package checks a change before
// it is stored, and keeps the settings of this moment in memory, so that
// reading them costs a request nothing.
package settings

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// Store is the part of the database the settings are kept in.
type Store interface {
	Sites(ctx context.Context) ([]store.Site, error)
	PutSite(ctx context.Context, site store.Site) error
	RemoveSite(ctx context.Context, code string, now time.Time) error
	Settings(ctx context.Context) (map[string]string, error)
	PutSettings(ctx context.Context, settings map[string]string) error
}

// The keys of the setting table.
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

// The limits of what can be entered.
const (
	MaxSites        = 50
	MaxName         = 60
	MaxRetention    = 36500
	MaxWelcome      = 200
	MaxHeading      = 80
	DefaultHeading  = "Our confidentiality agreement"
	defaultBackdrop = "#1F2933"
)

// What lies behind the tablet's screens.
const (
	BackgroundNone  = "none"  // the look's own page
	BackgroundColor = "color" // one color, with each screen a card on it
	BackgroundMedia = "media" // the uploaded picture or video, likewise
)

// Problem is a change that was not stored, in words for the page it was
// entered on.
type Problem string

func (p Problem) Error() string { return string(p) }

// Site is one building: its code, which the record keeps, the name people
// know it by, and the time zone its day is counted in.
type Site struct {
	Code string
	Name string
	Zone *time.Location
	// Desk is the address of the site's front desk, which is told of a guest
	// whose person visited is nobody the site knows by that name. Empty
	// where the site has none.
	Desk string
}

// Label is how a site is shown where there is room for one line.
func (s Site) Label() string {
	if s.Name == "" || s.Name == s.Code {
		return s.Code
	}
	return s.Name + " (" + s.Code + ")"
}

// Midnight returns the start of the site's day that holds the given time. On
// the day a zone's clock skips midnight, time.Date answers an hour that lies
// in the evening before, and the day starts at the first moment that is its
// own.
func (s Site) Midnight(now time.Time) time.Time {
	local := now.In(s.Zone)
	start := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, s.Zone)
	for start.In(s.Zone).Day() != local.Day() {
		start = start.Add(15 * time.Minute)
	}
	return start
}

// Day returns the site's date at the given time, as an expected guest's row
// names its day.
func (s Site) Day(now time.Time) string {
	return now.In(s.Zone).Format(time.DateOnly)
}

// Current is the settings of one moment. It is never changed: a change
// makes a new one.
type Current struct {
	// Sites are in the order they were added. The first one's clock is the
	// one a backup schedule and a date without a site are read on.
	Sites []Site
	// Organization is the name on the tablet's welcome and on the staff
	// pages; empty until an Administrator enters one.
	Organization string
	// Address is the public HTTPS origin, which Entra ID sends a sign-in
	// back to; nil until an Administrator enters one.
	Address *url.URL
	// Retention is how long a visitor's details are kept; zero until an
	// Administrator decides, and nothing is purged until then.
	Retention time.Duration
	// Mode is which of the theme's two palettes a page uses.
	Mode  string
	Theme web.Theme
	// Welcome is the line under the logo on the tablet's first page; empty
	// when there is to be none.
	Welcome string
	// Heading is what stands over the agreement on the tablet: the
	// default until an Administrator enters another.
	Heading string
	// Background is what lies behind the tablet's screens: one of the
	// three above. Media without an uploaded file is none.
	Background string
	// Backdrop is the color of a background that is one, as #RRGGBB.
	// It is kept while another background is chosen.
	Backdrop string
	// Media is the logo and the background that were uploaded.
	Media media.Shown
	// SetupDismissed is whether an Administrator dismissed the setup
	// checklist of the Dashboard before every step of it was complete.
	SetupDismissed bool
	// seeded names which of the settings file's three were ever set, here
	// or from the file. None of those is taken from the file again, so one
	// that an Administrator emptied stays empty.
	seeded string
	// Look names the stylesheets for this build and this theme, and
	// changes with everything else a page shows that is set here.
	Look string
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

// Zone is the installation's clock: the first site's, and UTC while there
// is no site.
func (c *Current) Zone() *time.Location {
	if len(c.Sites) == 0 {
		return time.UTC
	}
	return c.Sites[0].Zone
}

// Headline is the organization's name, or what stands in for it.
func (c *Current) Headline() string {
	if c.Organization == "" {
		return brand.Name
	}
	return c.Organization
}

// RetentionDays is the retention period in days, zero while undecided.
func (c *Current) RetentionDays() int {
	return int(c.Retention / (24 * time.Hour))
}

// Callback is the address Entra ID sends a sign-in back to, empty while
// the public address is not set.
func (c *Current) Callback() string {
	if c.Address == nil {
		return ""
	}
	return c.Address.String() + "/admin/callback"
}

// Live holds the settings of this moment and is how they are changed.
type Live struct {
	store   Store
	build   string
	media   *media.Library
	current atomic.Pointer[Current]

	mu sync.Mutex // one change at a time
}

// Load reads the settings. build is the build's version, which is part of
// the stylesheets' name. A stored theme that this build does not take gives
// way to the default one.
func Load(ctx context.Context, db Store, build string) (*Live, error) {
	l := &Live{store: db, build: build}
	return l, l.reload(ctx)
}

// Get returns the settings of this moment.
func (l *Live) Get() *Current {
	return l.current.Load()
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
	for _, site := range stored {
		// A zone this build's time zone data lacks is read as UTC: the site
		// stays, and the Sites page shows UTC for it until a zone is entered
		// again.
		zone, err := time.LoadLocation(site.Zone)
		if err != nil {
			zone = time.UTC
		}
		c.Sites = append(c.Sites, Site{Code: site.Code, Name: site.Name, Zone: zone, Desk: site.DeskMail})
	}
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
	// A background file with no stored choice is shown: an installation
	// upgraded from a release that had no choice keeps its background.
	switch mode := values[keyBackground]; {
	case mode == BackgroundColor:
		c.Background = BackgroundColor
	case (mode == BackgroundMedia || mode == "") && c.Media.Background.Name != "":
		c.Background = BackgroundMedia
	default:
		c.Background = BackgroundNone
	}
	c.Look = web.Look(l.build, c.Theme.Stored(c.Mode), c.Organization, c.Welcome, c.Heading, c.Media.Logo.Name, c.Media.LogoDark.Name, c.Media.Background.Name, c.Background, c.Backdrop)
	l.current.Store(c)
	return nil
}

// change runs one change under the lock and reads the result back.
func (l *Live) change(ctx context.Context, write func() error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := write(); err != nil {
		return err
	}
	return l.reload(ctx)
}

// ValidCode reports whether a site code is 2 to 8 capital letters or
// digits, so that it is safe wherever it is shown or sent.
func ValidCode(code string) bool {
	if len(code) < 2 || len(code) > 8 {
		return false
	}
	for _, c := range code {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func parseZone(name string) (*time.Location, error) {
	zone, err := time.LoadLocation(name)
	if err != nil || name == "" || name == "Local" {
		return nil, Problem(fmt.Sprintf("Unknown time zone %q. Enter an IANA time zone name, for example America/New_York.", name))
	}
	return zone, nil
}

func parseAddress(text string) (*url.URL, error) {
	u, err := url.Parse(text)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, Problem("Public address must be an HTTPS URL without a path, for example https://visitor.example.com.")
	}
	u.Path = ""
	return u, nil
}

// line cleans one line of what an Administrator typed and holds it to its
// length. what starts the sentence that refuses it.
func line(what, text string, most int) (string, error) {
	text, ok := visit.Line(text)
	switch {
	case !ok:
		return "", Problem(what + " contains an invalid character.")
	case utf8.RuneCountInString(text) > most:
		return "", Problem(fmt.Sprintf("%s must be at most %d characters.", what, most))
	}
	return text, nil
}

// parseRetention reads a retention period: a whole number of days.
func parseRetention(text string) (string, error) {
	days, err := strconv.Atoi(text)
	if err != nil || days < 1 || days > MaxRetention {
		return "", Problem(fmt.Sprintf("Retention period must be a whole number of days from 1 to %d.", MaxRetention))
	}
	return strconv.Itoa(days), nil
}

// SaveSite adds a site, or gives the site of that code its new name, zone
// and front desk address, which may be empty. A site's code is never
// changed: the record names it.
func (l *Live) SaveSite(ctx context.Context, code, name, zone, desk string) error {
	code, zone, desk = strings.TrimSpace(code), strings.TrimSpace(zone), strings.TrimSpace(desk)
	if !ValidCode(code) {
		return Problem("Site code must be 2 to 8 uppercase letters or digits, for example HQ.")
	}
	name, err := line("Site name", name, MaxName)
	if err != nil {
		return err
	}
	if name == "" {
		name = code
	}
	if _, err := parseZone(zone); err != nil {
		return err
	}
	if desk != "" {
		address, ok := visit.Email(desk)
		if !ok {
			return Problem("Front desk email address must be a single email address, for example frontdesk@example.com.")
		}
		desk = address
	}
	if _, known := l.Get().Site(code); !known && len(l.Get().Sites) >= MaxSites {
		return Problem(fmt.Sprintf("Maximum number of sites (%d) reached.", MaxSites))
	}
	return l.change(ctx, func() error {
		return l.store.PutSite(ctx, store.Site{Code: code, Name: name, Zone: zone, DeskMail: desk})
	})
}

// RemoveSite removes a site. Its visits stay in the record, and those still
// open are closed as of now.
func (l *Live) RemoveSite(ctx context.Context, code string, now time.Time) error {
	return l.change(ctx, func() error {
		err := l.store.RemoveSite(ctx, code, now)
		if errors.Is(err, store.ErrInUse) {
			return Problem("Site " + code + " has a registered kiosk and cannot be removed. Revoke the kiosk on the Kiosks page first.")
		}
		return err
	})
}

// SaveGeneral stores the organization's name, the public address and the
// retention period, each as it was typed. An empty one is undecided again.
func (l *Live) SaveGeneral(ctx context.Context, organization, address, retention string) error {
	organization, err := line("Organization name", organization, MaxName)
	if err != nil {
		return err
	}
	address = strings.TrimSpace(address)
	if address != "" {
		u, err := parseAddress(address)
		if err != nil {
			return err
		}
		address = u.String()
	}
	retention = strings.TrimSpace(retention)
	if retention != "" {
		if retention, err = parseRetention(retention); err != nil {
			return err
		}
	}
	return l.change(ctx, func() error {
		return l.store.PutSettings(ctx, map[string]string{keyOrganization: organization, keyAddress: address, keyRetention: retention})
	})
}

// DismissSetup stores that an Administrator dismissed the setup checklist.
func (l *Live) DismissSetup(ctx context.Context) error {
	return l.change(ctx, func() error {
		return l.store.PutSettings(ctx, map[string]string{keySetupDone: "1"})
	})
}

// SaveTheme stores the look. The mode is kept in the one text with it, and
// stays as it is set.
func (l *Live) SaveTheme(ctx context.Context, theme web.Theme) error {
	theme.Light, theme.Dark = upper(theme.Light), upper(theme.Dark)
	if err := theme.Valid(); err != nil {
		return Problem("Theme not saved: " + strings.ReplaceAll(err.Error(), "\n", "; ") + ".")
	}
	return l.change(ctx, func() error {
		return l.store.PutSettings(ctx, map[string]string{keyTheme: theme.Stored(l.Get().Mode)})
	})
}

// SaveMode stores which palette a page uses, and leaves the look as it is.
func (l *Live) SaveMode(ctx context.Context, mode string) error {
	if err := web.ValidMode(mode); err != nil {
		return Problem("Theme not saved: " + err.Error() + ".")
	}
	return l.change(ctx, func() error {
		return l.store.PutSettings(ctx, map[string]string{keyTheme: l.Get().Theme.Stored(mode)})
	})
}

// UseMedia names the library the logo and the background are kept in.
// Without one there are none.
func (l *Live) UseMedia(ctx context.Context, library *media.Library) error {
	return l.change(ctx, func() error {
		l.media = library
		return nil
	})
}

// SaveWelcome stores the line under the logo on the tablet's first page.
// An empty one means there is none.
func (l *Live) SaveWelcome(ctx context.Context, text string) error {
	return l.saveLine(ctx, keyWelcome, "Welcome message", text, MaxWelcome)
}

// SaveHeading stores what stands over the agreement on the tablet. An
// empty one brings the default back.
func (l *Live) SaveHeading(ctx context.Context, text string) error {
	return l.saveLine(ctx, keyHeading, "Heading", text, MaxHeading)
}

// saveLine stores one line of what the tablet says, under its key.
func (l *Live) saveLine(ctx context.Context, key, name, text string, most int) error {
	text, err := line(name, text, most)
	if err != nil {
		return err
	}
	return l.change(ctx, func() error {
		return l.store.PutSettings(ctx, map[string]string{key: text})
	})
}

// PutMedia keeps an uploaded logo or background in its place. A background
// that was just uploaded is the one that shows.
func (l *Live) PutMedia(ctx context.Context, slot string, upload io.Reader) error {
	// The file is read before the settings are held: an upload over a slow
	// link would otherwise keep every other change waiting for as long as
	// it takes.
	_, err := l.media.Put(slot, upload)
	var refused media.Problem
	if errors.As(err, &refused) {
		return Problem(refused)
	}
	if err != nil {
		return err
	}
	return l.change(ctx, func() error {
		if slot != media.Background {
			return nil
		}
		return l.store.PutSettings(ctx, map[string]string{keyBackground: BackgroundMedia})
	})
}

// CSS is the rules every stylesheet starts with: the theme's, and the
// color behind the tablet's screens where the background is one.
func (c *Current) CSS() string {
	css := c.Theme.CSS(c.Mode)
	if c.Background == BackgroundColor {
		css += ":root{--backdrop:" + c.Backdrop + "}\n"
	}
	return css
}

// SaveBackground chooses what lies behind the tablet's screens: nothing,
// a color, or the uploaded file, which has to be there.
func (l *Live) SaveBackground(ctx context.Context, mode, color string) error {
	change := map[string]string{keyBackground: mode}
	switch mode {
	case BackgroundNone:
	case BackgroundColor:
		color = strings.ToUpper(strings.TrimSpace(color))
		if !web.ValidColor(color) {
			return Problem("Background color must be in the format #RRGGBB.")
		}
		change[keyBackdrop] = color
	case BackgroundMedia:
		if l.Get().Media.Background.Name == "" {
			return Problem("No background image or video uploaded. Upload a file first.")
		}
	default:
		return Problem("Invalid background. Select None, Solid color, or the uploaded image or video.")
	}
	return l.change(ctx, func() error {
		return l.store.PutSettings(ctx, change)
	})
}

// RemoveMedia empties the place of a logo or of the background.
func (l *Live) RemoveMedia(ctx context.Context, slot string) error {
	return l.change(ctx, func() error {
		return l.media.Remove(slot)
	})
}

func upper(p web.Palette) web.Palette {
	return web.Palette{Ink: strings.ToUpper(p.Ink), Accent: strings.ToUpper(p.Accent), Surface: strings.ToUpper(p.Surface)}
}

// Seed takes VISITOR_BASE_URL, VISITOR_SITES and VISITOR_RETENTION_DAYS from
// the settings file provisioning may be given, each for what nobody has ever
// set, so that an installation with such a file starts set up, and a value
// that was emptied since is not brought back at the next start. It returns
// what it took, and the values it could not take, which stop nothing.
func (l *Live) Seed(ctx context.Context, getenv func(string) string) (took []string, errs []error) {
	c := l.Get()
	ever := func(name string) bool { return strings.Contains(c.seeded, name) }
	if raw := strings.TrimSpace(getenv("VISITOR_SITES")); raw != "" && len(c.Sites) == 0 && !ever("sites") {
		for _, part := range strings.Split(raw, ",") {
			code, zone, _ := strings.Cut(strings.TrimSpace(part), "=")
			if err := l.SaveSite(ctx, code, "", zone, ""); err != nil {
				errs = append(errs, fmt.Errorf("VISITOR_SITES: %q: %w", part, err))
				continue
			}
			took = append(took, "site "+code)
		}
	}
	c = l.Get()
	address, retention := "", ""
	if c.Address != nil {
		address = c.Address.String()
	} else if raw := strings.TrimSpace(getenv("VISITOR_BASE_URL")); raw != "" && !ever("address") {
		if _, err := parseAddress(raw); err != nil {
			errs = append(errs, fmt.Errorf("VISITOR_BASE_URL: %w", err))
		} else {
			address = raw
			took = append(took, "the public address")
		}
	}
	if c.Retention > 0 {
		retention = strconv.Itoa(c.RetentionDays())
	} else if raw := strings.TrimSpace(getenv("VISITOR_RETENTION_DAYS")); raw != "" && !ever("retention") {
		if _, err := parseRetention(raw); err != nil {
			errs = append(errs, fmt.Errorf("VISITOR_RETENTION_DAYS: %w", err))
		} else {
			retention = raw
			took = append(took, "the retention period")
		}
	}
	if len(took) > 0 {
		if err := l.SaveGeneral(ctx, c.Organization, address, retention); err != nil {
			errs = append(errs, err)
		}
	}
	c = l.Get()
	seeded := c.seeded
	for _, s := range []struct {
		name string
		set  bool
	}{{"sites", len(c.Sites) > 0}, {"address", c.Address != nil}, {"retention", c.Retention > 0}} {
		if s.set && !ever(s.name) {
			seeded = strings.TrimSpace(seeded + " " + s.name)
		}
	}
	if seeded != c.seeded {
		err := l.change(ctx, func() error {
			return l.store.PutSettings(ctx, map[string]string{keySeeded: seeded})
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	return took, errs
}
