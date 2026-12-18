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
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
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

// The names under which the seeded list holds the three values.
const (
	everSites     = "sites"
	everAddress   = "address"
	everRetention = "retention"
)

// ever reports whether the named value was ever set.
func (c *Current) ever(name string) bool {
	return strings.Contains(c.seeded, name)
}

// everSet returns the seeded list with the given names added to it.
func (c *Current) everSet(names ...string) string {
	seeded := c.seeded
	for _, name := range names {
		if !strings.Contains(seeded, name) {
			seeded = strings.TrimSpace(seeded + " " + name)
		}
	}
	return seeded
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

// change runs one write under the lock and then reloads the settings.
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

// line cleans one line of text that an Administrator typed and checks its
// length. what is the field name that starts the error message.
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

// SaveSite adds a site, or updates the name, zone and front desk address
// (which may be empty) of the site with that code. A site's code never
// changes, because the record refers to it.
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
		// No message can be sent to an address that is not ASCII, so the
		// page refuses it here, in the words of the Notifications page.
		if strings.ContainsFunc(address, func(r rune) bool { return r > unicode.MaxASCII }) {
			return Problem("Front desk email address must be ASCII. Enter an internationalized domain in its xn-- form.")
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

// RemoveSite removes a site. Its visits stay in the record, and any that
// are still open are closed as of now.
func (l *Live) RemoveSite(ctx context.Context, code string, now time.Time) error {
	// The seeded list records the sites before the last one can go, so that
	// the settings file does not bring its sites back at the next start. The
	// write is separate and made while there is a site, so it is true
	// whether or not the removal succeeds. The reload after it keeps a later
	// save from writing an older list.
	if c := l.Get(); len(c.Sites) > 0 && !c.ever(everSites) {
		err := l.change(ctx, func() error {
			return l.store.PutSettings(ctx, map[string]string{keySeeded: l.Get().everSet(everSites)})
		})
		if err != nil {
			return err
		}
	}
	return l.change(ctx, func() error {
		err := l.store.RemoveSite(ctx, code, now)
		if errors.Is(err, store.ErrInUse) {
			return Problem("Site " + code + " has a registered kiosk and cannot be removed. Revoke the kiosk on the Kiosks page first.")
		}
		return err
	})
}

// SaveGeneral stores the organization's name, the public address and the
// retention period, each as typed. An empty value clears the setting.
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
		// A value set here joins the seeded list in the same write. A
		// retention period that is set and then cleared before the next
		// start must not come back from the settings file: the purge that
		// follows cannot be undone.
		var set []string
		if address != "" {
			set = append(set, everAddress)
		}
		if retention != "" {
			set = append(set, everRetention)
		}
		return l.store.PutSettings(ctx, map[string]string{
			keyOrganization: organization, keyAddress: address, keyRetention: retention, keySeeded: l.Get().everSet(set...),
		})
	})
}

// DismissSetup stores that an Administrator dismissed the setup checklist.
func (l *Live) DismissSetup(ctx context.Context) error {
	return l.change(ctx, func() error {
		return l.store.PutSettings(ctx, map[string]string{keySetupDone: "1"})
	})
}

// SaveTheme stores the theme. The mode is stored in the same value and
// keeps its current setting.
func (l *Live) SaveTheme(ctx context.Context, theme web.Theme) error {
	theme.Light, theme.Dark = upper(theme.Light), upper(theme.Dark)
	if err := theme.Valid(); err != nil {
		return Problem("Failed to save the theme: " + strings.ReplaceAll(err.Error(), "\n", "; ") + ".")
	}
	return l.change(ctx, func() error {
		return l.store.PutSettings(ctx, map[string]string{keyTheme: theme.Stored(l.Get().Mode)})
	})
}

// SaveMode stores which palette a page uses, and leaves the theme
// unchanged.
func (l *Live) SaveMode(ctx context.Context, mode string) error {
	if err := web.ValidMode(mode); err != nil {
		return Problem(err.Error() + ".")
	}
	return l.change(ctx, func() error {
		return l.store.PutSettings(ctx, map[string]string{keyTheme: l.Get().Theme.Stored(mode)})
	})
}

// SaveWelcome stores the line under the logo on the tablet's first screen.
// An empty value removes the line.
func (l *Live) SaveWelcome(ctx context.Context, text string) error {
	return l.saveLine(ctx, keyWelcome, "Welcome message", text, MaxWelcome)
}

// SaveHeading stores the heading above the agreement on the tablet. An
// empty value restores the default.
func (l *Live) SaveHeading(ctx context.Context, text string) error {
	return l.saveLine(ctx, keyHeading, "Heading", text, MaxHeading)
}

// saveLine stores one line of tablet text under its key.
func (l *Live) saveLine(ctx context.Context, key, name, text string, most int) error {
	text, err := line(name, text, most)
	if err != nil {
		return err
	}
	return l.change(ctx, func() error {
		return l.store.PutSettings(ctx, map[string]string{key: text})
	})
}

// PutMedia stores an uploaded logo or background in its slot. Uploading a
// background also selects it as the background.
func (l *Live) PutMedia(ctx context.Context, slot string, upload io.Reader) error {
	// The file is read before the settings lock is taken. Otherwise an
	// upload over a slow connection would block every other change until
	// it finished.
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

// SaveBackground selects the background of the tablet's screens: none, a
// color, or the uploaded file, which must exist.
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

// RemoveMedia deletes the file in a logo slot or the background slot.
func (l *Live) RemoveMedia(ctx context.Context, slot string) error {
	return l.change(ctx, func() error {
		return l.media.Remove(slot)
	})
}

func upper(p web.Palette) web.Palette {
	return web.Palette{Ink: strings.ToUpper(p.Ink), Accent: strings.ToUpper(p.Accent), Surface: strings.ToUpper(p.Surface)}
}

// Seed reads VISITOR_BASE_URL, VISITOR_SITES and VISITOR_RETENTION_DAYS from
// the optional provisioning settings file. Each value is applied only if its
// setting has never been set: an installation with such a file starts
// configured, and a value cleared later is not restored at the next start.
// Seed returns the values it applied and an error for each value it could
// not apply. Those errors do not stop the start.
func (l *Live) Seed(ctx context.Context, getenv func(string) string) (took []string, errs []error) {
	c := l.Get()
	if raw := strings.TrimSpace(getenv("VISITOR_SITES")); raw != "" && len(c.Sites) == 0 && !c.ever(everSites) {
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
	} else if raw := strings.TrimSpace(getenv("VISITOR_BASE_URL")); raw != "" && !c.ever(everAddress) {
		if _, err := parseAddress(raw); err != nil {
			errs = append(errs, fmt.Errorf("VISITOR_BASE_URL: %w", err))
		} else {
			address = raw
			took = append(took, "the public address")
		}
	}
	if c.Retention > 0 {
		retention = strconv.Itoa(c.RetentionDays())
	} else if raw := strings.TrimSpace(getenv("VISITOR_RETENTION_DAYS")); raw != "" && !c.ever(everRetention) {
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
	// Whatever is set at a start joins the seeded list: the sites, and an
	// address or a retention period from a database whose release listed
	// them only at a start.
	c = l.Get()
	var set []string
	if len(c.Sites) > 0 {
		set = append(set, everSites)
	}
	if c.Address != nil {
		set = append(set, everAddress)
	}
	if c.Retention > 0 {
		set = append(set, everRetention)
	}
	if seeded := c.everSet(set...); seeded != c.seeded {
		err := l.change(ctx, func() error {
			return l.store.PutSettings(ctx, map[string]string{keySeeded: seeded})
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	return took, errs
}
