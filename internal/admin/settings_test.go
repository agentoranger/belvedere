package admin

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/web"
)

func TestSites(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", path, session, form)
		return w.Code, w.Body.String()
	}

	// A revoked kiosk no longer counts as one of its site's kiosks.
	old, _, err := f.store.CreateKiosk(t.Context(), "NYC", "Old tablet", f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RevokeKiosk(t.Context(), old.ID, f.now); err != nil {
		t.Fatal(err)
	}

	page := f.request("GET", "/admin/sites", session, nil).Body.String()
	for _, want := range []string{`<strong>NYC</strong> <span class="tag">Primary</span>`, `<strong>STL</strong>`, `value="America/Chicago"`, `<option value="Europe/London">`, "Thu 12:00 PM EST"} {
		if !strings.Contains(page, want) {
			t.Errorf("the Sites page does not contain %s", want)
		}
	}
	// Each site's row shows its local time, then the number of its kiosks.
	for site, row := range map[string]string{"NYC": `Local time Thu 12:00 PM EST</small></td>\s*<td><input[^>]*></td>\s*<td>1</td>`, "STL": `Local time Thu 11:00 AM CST</small></td>\s*<td><input[^>]*></td>\s*<td>0</td>`} {
		if !regexp.MustCompile(row).MatchString(page) {
			t.Errorf("the Sites page does not show the row %s for %s, with one kiosk that is not revoked at NYC and none at STL: %s", row, site, page)
		}
	}

	// A site code is accepted in any letter case and stored in uppercase.
	code, body := post("/admin/sites", url.Values{"add": {"1"}, "code": {" lax "}, "name": {"  Los   Angeles "}, "zone": {"America/Los_Angeles"}})
	if code != http.StatusOK || !strings.Contains(body, "Successfully added site LAX.") {
		t.Errorf("adding the site LAX: status %d, body %s; want 200 and \"Successfully added site LAX.\"", code, body)
	}
	if site, ok := f.settings.Get().Site("LAX"); !ok || site.Name != "Los Angeles" || site.Zone.String() != "America/Los_Angeles" || site.Label() != "Los Angeles (LAX)" {
		t.Errorf("the added site LAX: %+v; want the name \"Los Angeles\", the zone America/Los_Angeles and the label \"Los Angeles (LAX)\"", site)
	}
	if list := f.request("GET", "/admin/visits", session, nil).Body.String(); !strings.Contains(list, `<option value="LAX">Los Angeles (LAX)</option>`) {
		t.Error("the search form on /admin/visits does not offer the new site LAX")
	}
	if !strings.Contains(f.logs.String(), `"changed":"site LAX"`) {
		t.Errorf("the log lacks \"changed\":\"site LAX\": %s", f.logs)
	}

	// An invalid site is rejected with an error message, and the form keeps
	// the submitted values.
	for _, test := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"add": {"1"}, "code": {"P"}, "name": {"Too short"}, "zone": {"America/New_York"}}, "Site code must be 2 to 8 uppercase letters or digits"},
		{url.Values{"add": {"1"}, "code": {"A B"}, "zone": {"America/New_York"}}, "Site code must be 2 to 8 uppercase letters or digits"},
		{url.Values{"code": {"NYC"}, "name": {"New York"}, "zone": {"America/Gotham"}}, "Unknown time zone &#34;America/Gotham&#34;."},
		{url.Values{"code": {"NYC"}, "zone": {"Local"}}, "Unknown time zone"},
		{url.Values{"code": {"NYC"}, "name": {strings.Repeat("n", 61)}, "zone": {"America/New_York"}}, "Site name must be at most 60 characters."},
	} {
		code, body := post("/admin/sites", test.form)
		if code != http.StatusBadRequest || !strings.Contains(body, test.want) || !strings.Contains(body, `name="code" value="`+test.form.Get("code")+`"`) {
			t.Errorf("adding a site with the invalid form %v: status %d; want 400, the validation message and the form with the entered code", test.form, code)
		}
	}
	if n := len(f.settings.Get().Sites); n != 3 {
		t.Errorf("sites after the rejected forms: %d, want 3", n)
	}

	// The add form never changes an existing site: an existing code is
	// rejected, and the form is returned as it was sent.
	code, body = post("/admin/sites", url.Values{"add": {"1"}, "code": {"nyc"}, "name": {"Typed Twice"}, "zone": {"America/Denver"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Site NYC already exists. Edit it in the list.`) || !strings.Contains(body, `value="Typed Twice"`) {
		t.Errorf("adding a site whose code already exists: status %d, body %s; want 400, the alert \"Site NYC already exists. Edit it in the list.\" and the form as it was sent", code, body)
	}
	if first := f.settings.Get().Sites[0]; first.Code != "NYC" || first.Name == "Typed Twice" {
		t.Errorf("the first site after the rejected add: %+v; want NYC unchanged", first)
	}

	// Editing an existing site saves its new name and time zone, and the
	// site keeps its position in the list.
	code, body = post("/admin/sites", url.Values{"code": {"NYC"}, "name": {"New York"}, "zone": {"America/Detroit"}})
	if code != http.StatusOK || !strings.Contains(body, "Successfully saved site NYC.") {
		t.Errorf("editing the site NYC: status %d, body %s; want 200 and \"Successfully saved site NYC.\"", code, body)
	}
	if first := f.settings.Get().Sites[0]; first.Code != "NYC" || first.Name != "New York" || first.Zone.String() != "America/Detroit" {
		t.Errorf("the first site after the edit: %+v; want NYC with the name \"New York\" and the zone America/Detroit", first)
	}

	// A site with a registered kiosk cannot be removed. A site without one
	// can, and its Hosts lose their assignment to it.
	there := f.local("there", store.RoleHost, "STL")
	code, body = post("/admin/sites/NYC/remove", nil)
	if code != http.StatusConflict || !strings.Contains(body, "Site NYC has a registered kiosk and cannot be removed.") {
		t.Errorf("removing a site that has a registered kiosk: status %d, body %s; want 409 and \"Site NYC has a registered kiosk and cannot be removed.\"", code, body)
	}
	code, body = post("/admin/sites/STL/remove", nil)
	if code != http.StatusOK || !strings.Contains(body, "Successfully removed site STL.") || strings.Contains(body, "<strong>STL</strong>") {
		t.Errorf("removing the site STL: status %d, body %s; want 200, \"Successfully removed site STL.\" and no <strong>STL</strong> in the list", code, body)
	}
	if _, ok := f.settings.Get().Site("STL"); ok {
		t.Error("the removed site STL is still in the settings")
	}
	if !strings.Contains(f.logs.String(), `"changed":"site STL removed"`) {
		t.Errorf("the log lacks \"changed\":\"site STL removed\": %s", f.logs)
	}
	if user, err := f.store.User(t.Context(), there.ID); err != nil || user.Allows("STL") {
		t.Errorf("the Host of the removed site: %+v, error %v; want no assignment to STL", user, err)
	}
	if code, _ := post("/admin/sites/STL/remove", nil); code != http.StatusNotFound {
		t.Errorf("removing a site that was already removed: status %d, want 404", code)
	}
	// A page that was loaded before the removal still has the site's row.
	// Saving that row does not add the site again.
	code, body = post("/admin/sites", url.Values{"code": {"STL"}, "name": {"St. Louis"}, "zone": {"America/Chicago"}})
	if _, ok := f.settings.Get().Site("STL"); code != http.StatusNotFound || !strings.Contains(body, `role="alert">Site not found.`) || ok {
		t.Errorf("saving the row of a removed site: status %d, the site exists again = %v, body %s; want 404, \"Site not found.\" and no site STL", code, ok, body)
	}
}

func TestSettings(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	page := f.request("GET", "/admin/settings", session, nil).Body.String()
	for _, want := range []string{`name="address" value="https://visitor.example.com"`, `name="retention" value="365"`, `name="organization" value=""`,
		`<code>https://visitor.example.com/admin/callback</code>`, "<title>Settings - Belvedere</title>", "Default: Belvedere."} {
		if !strings.Contains(page, want) {
			t.Errorf("the Settings page does not contain %s", want)
		}
	}
	look := f.settings.Get().Look

	w := f.request("POST", "/admin/settings", session, url.Values{"organization": {" Example   Aerospace "}, "address": {"https://desk.example.com/"}, "retention": {"90"}})
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "Successfully saved the settings.") || !strings.Contains(body, "<title>Settings - Example Aerospace</title>") ||
		!strings.Contains(body, "<small>Example Aerospace</small>") {
		t.Errorf("saving the settings: status %d; want 200, \"Successfully saved the settings.\" and the organization name in the page title and the header", w.Code)
	}
	now := f.settings.Get()
	if now.Organization != "Example Aerospace" || now.Address.String() != "https://desk.example.com" || now.RetentionDays() != 90 || now.Callback() != "https://desk.example.com/admin/callback" {
		t.Errorf("the saved settings: %+v; want the organization \"Example Aerospace\", the address https://desk.example.com, a retention of 90 days and the callback URL at that address", now)
	}
	if now.Look == look {
		t.Error("the look name did not change when the organization name changed, so a tablet would not reload its page")
	}
	if !strings.Contains(f.logs.String(), `"changed":"settings"`) {
		t.Errorf("the log lacks \"changed\":\"settings\": %s", f.logs)
	}
	// The restore and reset confirmations ask for the new host name.
	if backups := f.request("GET", "/admin/backup", session, nil).Body.String(); !strings.Contains(backups, "<code>desk.example.com</code>") {
		t.Error("/admin/backup does not show the new host name desk.example.com for its confirmations")
	}

	for _, test := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"address": {"http://desk.example.com"}, "retention": {"90"}}, "Public address must be an HTTPS URL without a path"},
		{url.Values{"address": {"https://desk.example.com/kiosk"}, "retention": {"90"}}, "Public address must be an HTTPS URL without a path"},
		{url.Values{"address": {"https://user@desk.example.com"}}, "Public address must be an HTTPS URL without a path"},
		{url.Values{"retention": {"0"}}, "Retention period must be a whole number of days from 1 to 36500."},
		{url.Values{"retention": {"a year"}}, "Retention period must be a whole number of days"},
		{url.Values{"retention": {"36501"}}, "Retention period must be a whole number of days"},
		{url.Values{"organization": {strings.Repeat("n", 61)}}, "Organization name must be at most 60 characters."},
	} {
		w := f.request("POST", "/admin/settings", session, test.form)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), test.want) {
			t.Errorf("saving the invalid settings form %v: status %d; want 400 and the validation message", test.form, w.Code)
		}
	}
	if now := f.settings.Get(); now.Organization != "Example Aerospace" || now.RetentionDays() != 90 {
		t.Errorf("a rejected form changed the settings: %+v", now)
	}

	// Clearing the fields returns each setting to unset, and every page an
	// Administrator sees explains the effect. A Host does not see the
	// message.
	if w := f.request("POST", "/admin/settings", session, url.Values{}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="retention" value=""`) {
		t.Errorf("saving an empty settings form: status %d, body %s; want 200 and an empty retention field", w.Code, w.Body)
	}
	if now := f.settings.Get(); now.Organization != "" || now.Address != nil || now.Retention != 0 {
		t.Errorf("the settings after the empty form: %+v; want no organization, no address and no retention period", now)
	}
	undecided := "No retention period configured. Guest details are not deleted automatically."
	if page := f.request("GET", "/admin/visits", session, nil).Body.String(); !strings.Contains(page, undecided) {
		t.Error("an Administrator's page does not show the notice that no retention period is configured")
	}
	f.local("here", store.RoleHost, "NYC")
	if page := f.request("GET", "/admin/visits", f.as("here"), nil).Body.String(); strings.Contains(page, undecided) {
		t.Error("a Host's page shows the notice that no retention period is configured, which only an Administrator should see")
	}
	// Without a public address, the pages ask for the host name of the
	// request.
	if backups := f.request("GET", "/admin/backup", session, nil).Body.String(); !strings.Contains(backups, "<code>visitor.example.com</code>") {
		t.Error("without a public address, /admin/backup does not show the host name of the request, visitor.example.com")
	}
}

func TestAppearance(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	page := f.request("GET", "/admin/appearance", session, nil).Body.String()
	for _, want := range []string{`<button name="preset" value="Original" class="on" aria-pressed="true">`, `<button name="preset" value="Mono" aria-pressed="false">`,
		`name="light_accent" value="#265DFA"`, `<button name="mode" value="light" class="on" aria-pressed="true">Light mode</button>`, `<button name="mode" value="auto" aria-pressed="false">Follow device</button>`, `<option value="soft" selected>`, `fill="#69E5D0"`, `class="look-dark sample"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Appearance page does not contain %s", want)
		}
	}
	look := f.settings.Get().Look

	// A preset theme takes effect at once, and the response page already
	// uses it.
	w := f.request("POST", "/admin/appearance", session, url.Values{"preset": {"Violet"}})
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "Successfully saved the theme.") || !strings.Contains(body, `value="Violet" class="on"`) {
		t.Errorf("selecting the preset theme Violet: status %d; want 200, \"Successfully saved the theme.\" and the Violet button pressed", w.Code)
	}
	now := f.settings.Get()
	if now.Theme != web.Presets[3].Theme || now.Look == look || !strings.Contains(body, `href="/look/`+now.Look+`/admin.css"`) {
		t.Errorf("the theme after the preset Violet was selected: %+v; want the preset's theme, a new look name, and a response page that links the new stylesheet", now.Theme)
	}
	if w := f.request("POST", "/admin/appearance", session, url.Values{"preset": {"Neon"}}); w.Code != http.StatusBadRequest {
		t.Errorf("selecting the unknown preset theme \"Neon\": status %d, want 400", w.Code)
	}

	// The mode is a separate setting: its button saves only the mode, the
	// theme stays the same, and a theme chosen later keeps the mode.
	w = f.request("POST", "/admin/appearance", session, url.Values{"mode": {"dark"}})
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, `value="dark" class="on"`) || !strings.Contains(body, `value="Violet" class="on"`) {
		t.Errorf("selecting the dark mode: status %d; want 200, the dark button pressed and the Violet preset still selected", w.Code)
	}
	if now := f.settings.Get(); now.Mode != web.ModeDark || now.Theme != web.Presets[3].Theme {
		t.Errorf("after the dark mode was selected: mode %s, theme %+v; want the mode dark and the Violet theme", now.Mode, now.Theme)
	}
	f.request("POST", "/admin/appearance", session, url.Values{"preset": {"Teal"}})
	if now := f.settings.Get(); now.Mode != web.ModeDark || now.Theme != web.Presets[1].Theme {
		t.Errorf("after the preset theme Teal was selected: mode %s, theme %+v; want the mode dark and the Teal theme", now.Mode, now.Theme)
	}
	// The first preset of the list can be selected like any other.
	if w := f.request("POST", "/admin/appearance", session, url.Values{"preset": {web.Presets[0].Name}}); w.Code != http.StatusOK || f.settings.Get().Theme != web.Presets[0].Theme {
		t.Errorf("selecting the first preset theme, %s: status %d, theme %+v; want 200 and the preset's theme", web.Presets[0].Name, w.Code, f.settings.Get().Theme)
	}

	own := url.Values{"corners": {"square"}, "icons": {"mono"}, "tint": {"30"},
		"light_ink": {"#101010"}, "light_accent": {"#0a5c36"}, "light_surface": {"#ffffff"},
		"dark_ink": {"#f0f0f0"}, "dark_accent": {"#7ee0a8"}, "dark_surface": {"#101414"}}
	if w := f.request("POST", "/admin/appearance", session, own); w.Code != http.StatusOK {
		t.Errorf("saving a custom theme: status %d, body %s; want 200", w.Code, w.Body)
	}
	want := web.Theme{Light: web.Palette{Ink: "#101010", Accent: "#0A5C36", Surface: "#FFFFFF"},
		Dark: web.Palette{Ink: "#F0F0F0", Accent: "#7EE0A8", Surface: "#101414"}, Tint: 30, Corners: "square", Icons: "mono"}
	if now := f.settings.Get(); now.Mode != web.ModeDark || now.Theme != want {
		t.Errorf("after the custom theme was saved: mode %s, theme %+v; want the mode dark and the submitted theme with its colors in uppercase", now.Mode, now.Theme)
	}
	if !strings.Contains(f.logs.String(), `"changed":"appearance"`) {
		t.Errorf("the log lacks \"changed\":\"appearance\": %s", f.logs)
	}

	// A theme with unreadable contrast, and a form with values the page
	// cannot send, change nothing.
	edit := func(key, value string) url.Values {
		form := url.Values{}
		for k, v := range own {
			form[k] = v
		}
		form.Set(key, value)
		return form
	}
	for _, test := range []struct {
		form url.Values
		want string
	}{
		{edit("light_ink", "#EEEEEE"), "Light ink has insufficient contrast with the surface"},
		{edit("dark_accent", "#202424"), "Dark accent has insufficient contrast with the surface"},
		{edit("dark_surface", "red"), "Dark colors must be in the format #RRGGBB"},
		{edit("dark_surface", "#12345G"), "Dark colors must be in the format #RRGGBB"},
		{edit("mode", "sepia"), "Mode must be Light mode, Dark mode, or Follow device"},
		{edit("corners", "9px;background:url(//example.com)"), "Corners must be Square, Soft, or Round"},
		{edit("icons", "none"), "Icons must be Two colors or One color"},
		{edit("tint", "41"), "Icon fill opacity must be between 0 and 40 percent"},
		{edit("tint", ""), "Icon fill opacity must be between 0 and 40 percent"},
	} {
		w := f.request("POST", "/admin/appearance", session, test.form)
		if body := w.Body.String(); w.Code != http.StatusBadRequest || !strings.Contains(body, test.want) {
			t.Errorf("saving an invalid theme: status %d, body %s; want 400 and the message %q", w.Code, body, test.want)
		}
	}
	if got := f.settings.Get().Theme; got != want {
		t.Errorf("a rejected theme form changed the saved theme: %+v", got)
	}
}

func TestHomePage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", f.now)
	f.local("here", store.RoleHost, "NYC")
	f.local("there", store.RoleHost, "STL")
	f.local("nowhere", store.RoleHost)

	page := f.request("GET", "/admin/", session, nil).Body.String()
	for _, want := range []string{"<strong>1</strong><span>Currently on site</span>", "<strong>1</strong><span>Checked in today</span>", "<strong>0</strong><span>Expected today</span>",
		"Jane Doe", `<span class="tag">On site</span>`, "Dec 10, 2026", "<td>NYC</td><td>1</td><td>1</td><td>0</td>", "<td>STL</td><td>0</td><td>0</td><td>0</td>",
		// An Administrator sees the setup checklist and its progress.
		"Setup Checklist", "4 of 6 steps completed.", "Configure external backups", `action="/admin/setup/dismiss"`, `<a href="/admin/settings">Settings</a>`, `<a href="/admin/" aria-current="page">`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Administrator's home page does not contain %s", want)
		}
	}

	// A Host sees only their own sites and no setup checklist.
	here := f.request("GET", "/admin/", f.as("here"), nil).Body.String()
	for _, want := range []string{"Jane Doe", "<span>Currently on site</span>"} {
		if !strings.Contains(here, want) {
			t.Errorf("the home page of the NYC Host does not contain %s", want)
		}
	}
	for _, other := range []string{"STL", "Setup Checklist"} {
		if strings.Contains(here, other) {
			t.Errorf("the home page of the NYC Host contains %s, want it absent", other)
		}
	}
	there := f.request("GET", "/admin/", f.as("there"), nil).Body.String()
	for _, other := range []string{"Jane Doe", "NYC"} {
		if strings.Contains(there, other) {
			t.Errorf("the home page of the STL Host contains %s, want it absent", other)
		}
	}
	for _, want := range []string{"<strong>0</strong><span>Currently on site</span>", "No visits or expected guests."} {
		if !strings.Contains(there, want) {
			t.Errorf("the home page of the STL Host does not contain %s", want)
		}
	}
	nowhere := f.request("GET", "/admin/", f.as("nowhere"), nil).Body.String()
	if strings.Contains(nowhere, "Jane Doe") {
		t.Error("the home page of a Host without a site contains Jane Doe, want the guest absent")
	}
	if !strings.Contains(nowhere, "No sites are assigned to your account.") {
		t.Errorf("the home page of a Host without a site does not contain \"No sites are assigned to your account.\":\n%s", nowhere)
	}
}

// The home page list shows every guest on site and every guest expected
// today. A short list is filled with guests expected on later days and the
// most recent ended visits. A long list drops only those extra rows.
func TestHomePageGuestList(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	for n, name := range strings.Fields("One Two Three Four Five") {
		f.checkIn(n+1, "Guest "+name, "Acme", f.now)
	}
	for _, n := range []int{1, 2} {
		if err := f.store.CheckOut(t.Context(), f.kiosk, storetest.VisitID(n), f.now.AddDate(0, 0, -1), f.now); err != nil {
			t.Fatal(err)
		}
	}
	for name, ahead := range map[string]int{"Ada Lovelace": 0, "Bea Arthur": 0, "Cy Young": 1, "Di Lane": 1, "Ed Wynn": 1, "Flo Reed": 1, "Gus Hall": 1} {
		guest := store.Expected{Site: "NYC", Day: f.day(ahead), Name: name, Host: "Sam Host", Purpose: "Meeting", EnteredBy: "admin@example.com"}
		if _, err := f.store.Expect(t.Context(), guest, f.now); err != nil {
			t.Fatal(err)
		}
	}

	page := f.request("GET", "/admin/", session, nil).Body.String()
	for want, times := range map[string]int{
		// The three on site and the two expected today.
		`<span class="tag">On site</span>`: 3, "Guest Five": 1, "Guest Three": 1, "<td>Today</td>": 2,
		// Four of the five expected on a later day, and the two that ended.
		"<td>Expected</td>": 6, "<td>Dec 11, 2026</td>": 4, "Gus Hall": 0,
		"<td>Checked out</td>": 2, "Guest One": 1, "Guest Two": 1,
		"additional guest": 0,
	} {
		if got := strings.Count(page, want); got != times {
			t.Errorf("the home page list contains %q %d times, want %d", want, got, times)
		}
	}
	if on, expected, ended := strings.Index(page, "Guest Four"), strings.Index(page, "Ada Lovelace"), strings.Index(page, "Guest Two"); on > expected || expected > ended {
		t.Errorf("the home page list is out of order: on site at offset %d, expected at offset %d, ended at offset %d; want on site first, then expected, then ended", on, expected, ended)
	}

	// A full day: guests on site and guests expected today are never dropped
	// for other rows. Only guests beyond the list's maximum are counted
	// instead of listed.
	for n := 6; n <= 53; n++ {
		f.checkIn(n, "Crowd Member", "Acme", f.now)
	}
	page = f.request("GET", "/admin/", session, nil).Body.String()
	for want, times := range map[string]int{
		`<span class="tag">On site</span>`: 50, "<td>Today</td>": 2, "<td>Expected</td>": 2,
		"<td>Checked out</td>": 0, "1 additional guest on site.": 1,
	} {
		if got := strings.Count(page, want); got != times {
			t.Errorf("the home page list with more guests on site than it shows contains %q %d times, want %d", want, got, times)
		}
	}
}

func TestSetupChecklistDismissal(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.local("here", store.RoleHost, "NYC")
	if w := f.request("POST", "/admin/setup/dismiss", f.as("here"), nil); w.Code != http.StatusForbidden {
		t.Errorf("POST /admin/setup/dismiss as a Host: status %d, want 403", w.Code)
	}
	if page := f.request("GET", "/admin/", session, nil).Body.String(); !strings.Contains(page, "Setup Checklist") {
		t.Fatal("the home page lacks the Setup Checklist before an Administrator dismissed it")
	}
	if w := f.request("POST", "/admin/setup/dismiss", session, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully dismissed the setup checklist.`) {
		t.Fatalf("dismissing the checklist as an Administrator: status %d; want 200 and the status \"Successfully dismissed the setup checklist.\"", w.Code)
	}
	page := f.request("GET", "/admin/", session, nil).Body.String()
	if strings.Contains(page, "Setup Checklist") {
		t.Error("the home page after the dismissal still contains \"Setup Checklist\"")
	}
	if !strings.Contains(page, "Currently on site") {
		t.Errorf("the home page after the dismissal does not contain \"Currently on site\":\n%s", page)
	}
}
