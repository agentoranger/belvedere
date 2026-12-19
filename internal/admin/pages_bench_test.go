package admin

// The staff pages that grow with the data, each at the size the design
// allows it, and the Users page in its parts: the database and the page's
// data, the template alone, and the whole request as a browser sends it.
// Each benchmark reports the size of the page it renders as page-bytes.
//
//	go test -run '^$' -bench StaffPages ./internal/admin

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// crowd fills the Users page to its limits: as many sites as an
// installation can have, and a full page of Hosts from a directory, whom a
// search for "host" lists and nobody else. Each Host is assigned a
// different share of the sites, from every site to one in seven. It
// returns the site codes in their order and the Hosts in the page's order.
func crowd(f *fixture) (codes []string, hosts []store.User) {
	f.t.Helper()
	ctx := f.t.Context()
	for i := len(f.settings.Get().Sites); i < settings.MaxSites; i++ {
		if err := f.settings.SaveSite(ctx, fmt.Sprintf("S%02d", i), "", "America/Chicago", ""); err != nil {
			f.t.Fatal(err)
		}
	}
	for _, site := range f.settings.Get().Sites {
		codes = append(codes, site.Code)
	}
	listed := map[string]store.Listed{}
	for i := range shownUsers {
		upn := fmt.Sprintf("host%03d@example.com", i)
		listed[fmt.Sprintf("subject-%d", i)] = store.Listed{Name: fmt.Sprintf("Host Number%03d", i), SignIn: upn, Role: store.RoleHost, UPN: upn, Mail: upn}
	}
	if _, _, err := f.store.KnowSourceUsers(ctx, store.SourceLDAP, listed, f.now); err != nil {
		f.t.Fatal(err)
	}
	hosts, err := f.store.Users(ctx, "host", 0)
	if err != nil || len(hosts) != shownUsers {
		f.t.Fatalf("the Hosts: %d, error %v, want %d", len(hosts), err, shownUsers)
	}
	for i, u := range hosts {
		var sites []string
		for j, code := range codes {
			if (i+j)%(i%7+1) == 0 {
				sites = append(sites, code)
			}
		}
		if err := f.store.SetUserSites(ctx, u.ID, sites); err != nil {
			f.t.Fatal(err)
		}
		hosts[i].Sites = sites
	}
	return codes, hosts
}

func BenchmarkStaffPages(b *testing.B) {
	f := setup(b)
	ctx := b.Context()
	session := f.signIn()
	codes, hosts := crowd(f)
	admins, err := f.store.Users(ctx, "admin@example.com", 0)
	if err != nil || len(admins) != 1 {
		b.Fatalf("the signed-in Administrator: %d accounts, error %v, want 1", len(admins), err)
	}

	// The visit lists at their limits: more visits than the Visits page
	// lists, and more of today's visits and expected guests than the
	// Dashboard lists of each kind.
	for i := range shown + 20 {
		at := f.now.Add(-time.Duration(shown+20-i) * 20 * time.Minute)
		d := visit.Detail{VisitID: storetest.VisitID(i), Name: fmt.Sprintf("Guest Number%d", i), Company: "Example Works", Host: "Sam Host", Purpose: "Meeting"}
		if _, err := f.store.CheckIn(ctx, f.kiosk, d, f.nda.ID, "", true, at); err != nil {
			b.Fatal(err)
		}
	}
	for i := range 60 {
		code := codes[i%len(codes)]
		site, _ := f.settings.Get().Site(code)
		if _, err := f.store.Expect(ctx, store.Expected{Site: code, Day: site.Day(f.now), Name: fmt.Sprintf("Expected Guest%d", i), Host: "Sam Host", EnteredBy: "admin"}, f.now); err != nil {
			b.Fatal(err)
		}
	}
	// The output of an update run that has ended, as long as a build's.
	text := &strings.Builder{}
	for n := range 2000 {
		fmt.Fprintf(text, "12:00:02 line %d of the update run's output\n", n+1)
	}
	text.WriteString("12:03:10 Update completed\n")
	if err := os.WriteFile(filepath.Join(f.answers, system.OutputFile), []byte(text.String()), 0o644); err != nil {
		b.Fatal(err)
	}

	page := func(name, method, target string, form url.Values) {
		b.Run(name, func(b *testing.B) {
			size := 0
			for b.Loop() {
				w := f.request(method, target, session, form)
				if w.Code != http.StatusOK {
					b.Fatalf("%s %s: status %d", method, target, w.Code)
				}
				size = w.Body.Len()
			}
			b.ReportMetric(float64(size), "page-bytes")
		})
	}
	page("users", "GET", "/admin/users?q=host", nil)
	page("users_saved", "POST", fmt.Sprintf("/admin/users/%d?q=host", hosts[0].ID), url.Values{"action": {"edit"}, "host": {"1"}, "site": codes})
	b.Run("users_data", func(b *testing.B) {
		r := httptest.NewRequestWithContext(ctx, "GET", origin+"/admin/users?q=host", nil)
		for b.Loop() {
			if _, err := f.admin.usersData(r, admins[0]); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("users_template", func(b *testing.B) {
		r := httptest.NewRequestWithContext(ctx, "GET", origin+"/admin/users?q=host", nil)
		data, err := f.admin.usersData(r, admins[0])
		if err != nil {
			b.Fatal(err)
		}
		v := view{Title: "Users", Static: f.admin.static, Styles: web.LookPath(f.settings.Get().Look), Nav: f.admin.nav, Section: "users", User: admins[0].Name, Administrator: true, Page: data}
		var out bytes.Buffer
		for b.Loop() {
			out.Reset()
			if err := f.admin.templates["users"].ExecuteTemplate(&out, "layout", v); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(out.Len()), "page-bytes")
	})
	page("home", "GET", "/admin/", nil)
	page("visits", "GET", "/admin/visits", nil)
	page("expected", "GET", "/admin/expected", nil)
	page("updates", "GET", "/admin/updates", nil)
}
