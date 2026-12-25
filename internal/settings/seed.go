package settings

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// newRetention is the retention period of a new installation, in days.
const newRetention = 2 * 365

// The names under which the seeded list holds the three values, and the one
// that says that the retention period is newRetention, which nobody chose.
const (
	everSites     = "sites"
	everAddress   = "address"
	everRetention = "retention"
	onlyBaseline  = "baseline"
)

// ever reports whether the named value was ever set.
func (c *Current) ever(name string) bool {
	return slices.Contains(strings.Fields(c.seeded), name)
}

func (c *Current) everSet(names ...string) string {
	seeded := c.seeded
	for _, name := range names {
		if !c.ever(name) {
			seeded = strings.TrimSpace(seeded + " " + name)
		}
	}
	return seeded
}

// Seed applies VISITOR_BASE_URL, VISITOR_SITES and VISITOR_RETENTION_DAYS
// from the optional provisioning settings file, each only if its setting
// was never set, so a value cleared later is not restored at the next
// start. A new installation gets newRetention until a file or an
// Administrator names another period. Seed returns what it applied from the
// file, and errors that do not stop the start.
func (l *Live) Seed(ctx context.Context, getenv func(string) string) (took []string, errs []error) {
	c := l.Get()
	unused := c.unused
	if raw := strings.TrimSpace(getenv("VISITOR_SITES")); raw != "" && len(c.Sites) == 0 && !c.ever(everSites) {
		for part := range strings.SplitSeq(raw, ",") {
			code, zone, _ := strings.Cut(strings.TrimSpace(part), "=")
			if err := l.SaveSite(ctx, code, "", zone, ""); err != nil {
				errs = append(errs, fmt.Errorf("VISITOR_SITES: %q: %w", part, err))
				continue
			}
			took = append(took, "site "+code)
		}
	}
	// One write stores the file's values and the seeded list, so a value
	// joins the list in the write that sets it. Whatever is already set
	// joins it too.
	c = l.Get()
	sites := len(took)
	change := map[string]string{}
	var set []string
	if len(c.Sites) > 0 {
		set = append(set, everSites)
	}
	if c.Address != nil {
		set = append(set, everAddress)
	} else if raw := strings.TrimSpace(getenv("VISITOR_BASE_URL")); raw != "" && !c.ever(everAddress) {
		if address, err := parseAddress(raw); err != nil {
			errs = append(errs, fmt.Errorf("VISITOR_BASE_URL: %w", err))
		} else {
			change[keyAddress] = address.String()
			set = append(set, everAddress)
			took = append(took, "the public address")
		}
	}
	if c.Retention > 0 && !c.ever(onlyBaseline) {
		set = append(set, everRetention)
	} else if raw := strings.TrimSpace(getenv("VISITOR_RETENTION_DAYS")); raw != "" && !c.ever(everRetention) {
		if days, err := parseRetention(raw); err != nil {
			errs = append(errs, fmt.Errorf("VISITOR_RETENTION_DAYS: %w", err))
		} else {
			change[keyRetention] = days
			set = append(set, everRetention)
			took = append(took, "the retention period")
		}
	}
	if unused && change[keyRetention] == "" {
		change[keyRetention] = strconv.Itoa(newRetention)
		set = append(set, onlyBaseline)
	}
	if seeded := c.everSet(set...); seeded != c.seeded {
		change[keySeeded] = seeded
	}
	if len(change) > 0 {
		err := l.change(ctx, func(ctx context.Context) error {
			return l.store.PutSettings(ctx, change)
		})
		if err != nil {
			// The sites are stored; nothing of this write is.
			took, errs = took[:sites], append(errs, err)
		}
	}
	return took, errs
}
