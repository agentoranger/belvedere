package settings

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// MaxSites is the largest number of sites an installation can have.
const MaxSites = 50

// Input limits. The pages' maxlength attributes repeat the lengths.
const (
	maxName      = 60
	maxRetention = 36500
	maxWelcome   = 200
	maxHeading   = 80
)

// change runs one write under the lock and then reloads the settings.
func (l *Live) change(ctx context.Context, write func() error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := write(); err != nil {
		return err
	}
	return l.reload(ctx)
}

// validCode reports whether a site code is 2 to 8 capital letters or
// digits, so that it is safe wherever it is shown or sent.
func validCode(code string) bool {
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
	if err != nil || days < 1 || days > maxRetention {
		return "", Problem(fmt.Sprintf("Retention period must be a whole number of days from 1 to %d.", maxRetention))
	}
	return strconv.Itoa(days), nil
}

// SaveSite adds a site, or updates the name, zone and front desk address
// (which may be empty) of the site with that code. A site's code never
// changes, because the record refers to it.
func (l *Live) SaveSite(ctx context.Context, code, name, zone, desk string) error {
	code, zone, desk = strings.TrimSpace(code), strings.TrimSpace(zone), strings.TrimSpace(desk)
	if !validCode(code) {
		return Problem("Site code must be 2 to 8 uppercase letters or digits, for example HQ.")
	}
	name, err := line("Site name", name, maxName)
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
	return l.change(ctx, func() error {
		// The limit is tested here, under the lock, so that of two saves
		// that arrive together the later one counts the earlier one's site.
		if _, known := l.Get().Site(code); !known && len(l.Get().Sites) >= MaxSites {
			return Problem(fmt.Sprintf("Maximum number of sites (%d) reached.", MaxSites))
		}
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
	organization, err := line("Organization name", organization, maxName)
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
	return l.saveLine(ctx, keyWelcome, "Welcome message", text, maxWelcome)
}

// SaveHeading stores the heading above the agreement on the tablet. An
// empty value restores the default.
func (l *Live) SaveHeading(ctx context.Context, text string) error {
	return l.saveLine(ctx, keyHeading, "Heading", text, maxHeading)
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
