package settings

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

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
