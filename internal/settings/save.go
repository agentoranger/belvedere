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

// change makes a write and reads the settings again. A browser that
// disconnects in between stops neither: what is stored would differ from
// what is in use until the next change.
func (l *Live) change(ctx context.Context, write func(context.Context) error) error {
	ctx = context.WithoutCancel(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := write(ctx); err != nil {
		return err
	}
	return l.reload(ctx)
}

// validCode keeps a site code safe wherever it is shown or sent.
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
		return nil, web.Problem(fmt.Sprintf("Unknown time zone %q. Enter an IANA time zone name, for example America/New_York.", name))
	}
	return zone, nil
}

func parseAddress(text string) (*url.URL, error) {
	u, err := url.Parse(text)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, web.Problem("Public address must be an HTTPS URL without a path, for example https://visitor.example.com.")
	}
	u.Path = ""
	return u, nil
}

// line cleans one typed line and checks its length. what is the field name
// that starts the error message.
func line(what, text string, most int) (string, error) {
	text, ok := visit.Line(text)
	switch {
	case !ok:
		return "", web.Problem(what + " contains an invalid character.")
	case utf8.RuneCountInString(text) > most:
		return "", web.Problem(fmt.Sprintf("%s must be at most %d characters.", what, most))
	}
	return text, nil
}

func parseRetention(text string) (string, error) {
	days, err := strconv.Atoi(text)
	if err != nil || days < 1 || days > maxRetention {
		return "", web.Problem("Retention period must be a whole number of days from 1 to 36,500.")
	}
	return strconv.Itoa(days), nil
}

// SaveSite adds a site or updates the one with that code. A code never
// changes, because the record refers to it.
func (l *Live) SaveSite(ctx context.Context, code, name, zone, desk string) error {
	code, zone, desk = strings.TrimSpace(code), strings.TrimSpace(zone), strings.TrimSpace(desk)
	if !validCode(code) {
		return web.Problem("Site code must be 2 to 8 letters or digits, for example HQ.")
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
			return web.Problem("Front desk email must be a single email address, for example frontdesk@example.com.")
		}
		// No message can be sent to a non-ASCII address; the words are
		// the Notifications page's.
		if strings.ContainsFunc(address, func(r rune) bool { return r > unicode.MaxASCII }) {
			return web.Problem("Front desk email must be ASCII. Enter an internationalized domain in its xn-- form.")
		}
		desk = address
	}
	return l.change(ctx, func(ctx context.Context) error {
		// Counted under the lock, so of two concurrent saves the later
		// counts the earlier's site.
		if _, known := l.Get().Site(code); !known && len(l.Get().Sites) >= MaxSites {
			return web.Problem(fmt.Sprintf("Maximum number of sites (%d) reached.", MaxSites))
		}
		return l.store.PutSite(ctx, store.Site{Code: code, Name: name, Zone: zone, DeskMail: desk})
	})
}

// RemoveSite removes a site. Its visits stay in the record, and any that
// are still open are closed as of now.
func (l *Live) RemoveSite(ctx context.Context, code string, now time.Time) error {
	// The seeded list records the sites before the last one can go, so the
	// settings file does not bring them back. The write is separate, made
	// while a site exists, so it holds whether or not the removal succeeds;
	// its reload keeps a later save from writing an older list.
	if c := l.Get(); len(c.Sites) > 0 && !c.ever(everSites) {
		err := l.change(ctx, func(ctx context.Context) error {
			return l.store.PutSettings(ctx, map[string]string{keySeeded: l.Get().everSet(everSites)})
		})
		if err != nil {
			return err
		}
	}
	return l.change(ctx, func(ctx context.Context) error {
		err := l.store.RemoveSite(ctx, code, now)
		if errors.Is(err, store.ErrInUse) {
			return web.Problem("Failed to remove site " + code + ": it has a registered kiosk. Revoke the kiosk on the Kiosks page first.")
		}
		return err
	})
}

// general validates the values of SaveGeneral and returns them by their keys.
func general(organization, address, retention string) (map[string]string, error) {
	organization, err := line("Organization name", organization, maxName)
	if err != nil {
		return nil, err
	}
	address = strings.TrimSpace(address)
	if address != "" {
		u, err := parseAddress(address)
		if err != nil {
			return nil, err
		}
		address = u.String()
	}
	retention = strings.TrimSpace(retention)
	if retention != "" {
		if retention, err = parseRetention(retention); err != nil {
			return nil, err
		}
	}
	return map[string]string{keyOrganization: organization, keyAddress: address, keyRetention: retention}, nil
}

// CheckGeneral returns the problem for which SaveGeneral would store none of
// these values.
func CheckGeneral(organization, address, retention string) error {
	_, err := general(organization, address, retention)
	return err
}

// SaveGeneral stores the organization's name, the public address and the
// retention period. An empty value clears the setting.
func (l *Live) SaveGeneral(ctx context.Context, organization, address, retention string) error {
	values, err := general(organization, address, retention)
	if err != nil {
		return err
	}
	return l.change(ctx, func(ctx context.Context) error {
		// A value set or cleared here joins the seeded list in the same
		// write: a cleared retention period must not come back from the
		// settings file, as the purge that follows cannot be undone.
		var set []string
		if values[keyAddress] != "" {
			set = append(set, everAddress)
		}
		if values[keyRetention] != "" || l.Get().Retention > 0 {
			set = append(set, everRetention)
		}
		values[keySeeded] = l.Get().everSet(set...)
		return l.store.PutSettings(ctx, values)
	})
}

// DismissSetup stores that an Administrator dismissed the setup checklist.
func (l *Live) DismissSetup(ctx context.Context) error {
	return l.change(ctx, func(ctx context.Context) error {
		return l.store.PutSettings(ctx, map[string]string{keySetupDone: "1"})
	})
}

// SaveTheme stores the theme, keeping the mode stored in the same value.
func (l *Live) SaveTheme(ctx context.Context, theme web.Theme) error {
	theme.Light, theme.Dark = upper(theme.Light), upper(theme.Dark)
	if err := theme.Valid(); err != nil {
		return web.Problem("Failed to save the theme: " + strings.ReplaceAll(err.Error(), "\n", "; ") + ".")
	}
	return l.change(ctx, func(ctx context.Context) error {
		return l.store.PutSettings(ctx, map[string]string{keyTheme: theme.Stored(l.Get().Mode)})
	})
}

// SaveMode stores which palette a page uses.
func (l *Live) SaveMode(ctx context.Context, mode string) error {
	if err := web.ValidMode(mode); err != nil {
		return web.Problem(err.Error() + ".")
	}
	return l.change(ctx, func(ctx context.Context) error {
		return l.store.PutSettings(ctx, map[string]string{keyTheme: l.Get().Theme.Stored(mode)})
	})
}

// SaveWelcome stores the line under the logo on the tablet's first screen;
// empty removes it.
func (l *Live) SaveWelcome(ctx context.Context, text string) error {
	return l.saveLine(ctx, keyWelcome, "Welcome message", text, maxWelcome)
}

// SaveHeading stores the heading above the agreement on the tablet; empty
// restores the default.
func (l *Live) SaveHeading(ctx context.Context, text string) error {
	return l.saveLine(ctx, keyHeading, "Heading", text, maxHeading)
}

func (l *Live) saveLine(ctx context.Context, key, name, text string, most int) error {
	text, err := line(name, text, most)
	if err != nil {
		return err
	}
	return l.change(ctx, func(ctx context.Context) error {
		return l.store.PutSettings(ctx, map[string]string{key: text})
	})
}

// PutMedia stores an uploaded logo or background in its slot. Uploading a
// background also selects it as the background.
func (l *Live) PutMedia(ctx context.Context, slot string, upload io.Reader) error {
	// Read before the lock, so a slow upload blocks no other change.
	if _, err := l.media.Put(slot, upload); err != nil {
		return err
	}
	return l.change(ctx, func(ctx context.Context) error {
		if slot != media.Background {
			return nil
		}
		return l.store.PutSettings(ctx, map[string]string{keyBackground: BackgroundMedia})
	})
}

// SaveBackground selects the background of the tablet's screens.
func (l *Live) SaveBackground(ctx context.Context, mode, color string) error {
	change := map[string]string{keyBackground: mode}
	switch mode {
	case BackgroundNone:
	case BackgroundColor:
		color = strings.ToUpper(strings.TrimSpace(color))
		if !web.ValidColor(color) {
			return web.Problem("Background color must be in the format #RRGGBB.")
		}
		change[keyBackdrop] = color
	case BackgroundMedia:
		if l.Get().Media.Background.Name == "" {
			return web.Problem("No background image or video uploaded. Upload a file first.")
		}
	default:
		return web.Problem("Invalid background. Select None, Solid color, or the uploaded image or video.")
	}
	return l.change(ctx, func(ctx context.Context) error {
		return l.store.PutSettings(ctx, change)
	})
}

// RemoveMedia deletes the file in a logo slot or the background slot.
func (l *Live) RemoveMedia(ctx context.Context, slot string) error {
	return l.change(ctx, func(ctx context.Context) error {
		return l.media.Remove(slot)
	})
}

func upper(p web.Palette) web.Palette {
	return web.Palette{Ink: strings.ToUpper(p.Ink), Accent: strings.ToUpper(p.Accent), Surface: strings.ToUpper(p.Surface)}
}
