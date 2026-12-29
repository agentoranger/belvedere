package admin

import (
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/system"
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
	for _, want := range []string{`<strong>NYC</strong> <span class="tag">Primary</span>`, `<strong>STL</strong>`, `value="America/Chicago"`, `<option value="Europe/London">`, "Thu 12:00 PM"} {
		if !strings.Contains(page, want) {
			t.Errorf("the Sites page does not contain %s", want)
		}
	}
	// Each site's row shows its local time, then the number of its kiosks.
	for site, row := range map[string]string{"NYC": `Local time Thu 12:00 PM</small></td>\s*<td><input[^>]*></td>\s*<td>1</td>`, "STL": `Local time Thu 11:00 AM</small></td>\s*<td><input[^>]*></td>\s*<td>0</td>`} {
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

	// An invalid site is rejected, keeping the submitted values.
	for _, test := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"add": {"1"}, "code": {"P"}, "name": {"Too short"}, "zone": {"America/New_York"}}, "Site code must be 2 to 8 letters or digits"},
		{url.Values{"add": {"1"}, "code": {"A B"}, "zone": {"America/New_York"}}, "Site code must be 2 to 8 letters or digits"},
		{url.Values{"code": {"NYC"}, "name": {"New York"}, "zone": {"America/Gotham"}}, "Unknown time zone &#34;America/Gotham&#34;."},
		{url.Values{"code": {"NYC"}, "zone": {"Local"}}, "Unknown time zone"},
		{url.Values{"code": {"NYC"}, "name": {strings.Repeat("n", 61)}, "zone": {"America/New_York"}}, "Site name must be at most 60 characters."},
	} {
		code, body := post("/admin/sites", test.form)
		if code != http.StatusBadRequest || !strings.Contains(body, test.want) {
			t.Errorf("saving a site with the invalid form %v: status %d; want 400 and the validation message", test.form, code)
		}
		for field, values := range test.form {
			if field != "add" && !strings.Contains(body, `name="`+field+`" value="`+values[0]+`"`) {
				t.Errorf("saving a site with the invalid form %v: the page does not hold its %s as it was sent", test.form, field)
			}
		}
	}
	if n := len(f.settings.Get().Sites); n != 3 {
		t.Errorf("sites after the rejected forms: %d, want 3", n)
	}

	// Neither a rejected add nor an edit touches a site's suggestion groups.
	groups := f.sources.Settings()
	groups.OIDC.Suggest = map[string]string{"NYC": hostGroup, "STL": hostGroup}
	groups.LDAP.Suggest = map[string]string{"STL": "CN=Staff,DC=example,DC=com"}
	if err := f.sources.Save(groups, ""); err != nil {
		t.Fatal(err)
	}
	// The add form never changes an existing site: its code is rejected.
	code, body = post("/admin/sites", url.Values{"add": {"1"}, "code": {"nyc"}, "name": {"Typed Twice"}, "zone": {"America/Denver"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Site NYC already exists. Edit it in the list.`) || !strings.Contains(body, `value="Typed Twice"`) {
		t.Errorf("adding a site whose code already exists: status %d, body %s; want 400, the alert \"Site NYC already exists. Edit it in the list.\" and the form as it was sent", code, body)
	}
	if first := f.settings.Get().Sites[0]; first.Code != "NYC" || first.Name == "Typed Twice" {
		t.Errorf("the first site after the rejected add: %+v; want NYC unchanged", first)
	}

	// An edited site keeps its position in the list.
	code, body = post("/admin/sites", url.Values{"code": {"NYC"}, "name": {"New York"}, "zone": {"America/Detroit"}})
	if code != http.StatusOK || !strings.Contains(body, "Successfully saved site NYC.") {
		t.Errorf("editing the site NYC: status %d, body %s; want 200 and \"Successfully saved site NYC.\"", code, body)
	}
	if first := f.settings.Get().Sites[0]; first.Code != "NYC" || first.Name != "New York" || first.Zone.String() != "America/Detroit" {
		t.Errorf("the first site after the edit: %+v; want NYC with the name \"New York\" and the zone America/Detroit", first)
	}
	if now := f.sources.Settings(); now.OIDC.Suggest["NYC"] != hostGroup {
		t.Errorf("suggestion groups after NYC was typed as a new site and edited: %v, want its own unchanged", now.OIDC.Suggest)
	}

	// Only a site without a kiosk can be removed; its Hosts lose it, and its
	// suggestion groups are deleted.
	there := f.local("there", store.RoleHost, "STL")
	code, body = post("/admin/sites/NYC/remove", nil)
	if code != http.StatusConflict || !strings.Contains(body, "Failed to remove site NYC: it has a registered kiosk.") {
		t.Errorf("removing a site that has a registered kiosk: status %d, body %s; want 409 and \"Failed to remove site NYC: it has a registered kiosk.\"", code, body)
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
	if now := f.sources.Settings(); len(now.OIDC.Suggest) != 1 || now.OIDC.Suggest["NYC"] != hostGroup || len(now.LDAP.Suggest) != 0 {
		t.Errorf("suggestion groups after STL was removed: Entra ID %v, Active Directory %v; want only that of NYC", now.OIDC.Suggest, now.LDAP.Suggest)
	}
	if code, _ := post("/admin/sites/STL/remove", nil); code != http.StatusNotFound {
		t.Errorf("removing a site that was already removed: status %d, want 404", code)
	}
	// Saving the row from a page loaded before the removal does not re-add.
	code, body = post("/admin/sites", url.Values{"code": {"STL"}, "name": {"St. Louis"}, "zone": {"America/Chicago"}})
	if _, ok := f.settings.Get().Site("STL"); code != http.StatusNotFound || !strings.Contains(body, `role="alert">Failed to save site STL: it was not found.`) || ok {
		t.Errorf("saving the row of a removed site: status %d, the site exists again = %v, body %s; want 404, \"Failed to save site STL: it was not found.\" and no site STL", code, ok, body)
	}
	// Added again under the code, it has no group until one is entered.
	if code, body := post("/admin/sites", url.Values{"add": {"1"}, "code": {"STL"}, "zone": {"America/Chicago"}}); code != http.StatusOK {
		t.Fatalf("adding the removed site again: status %d, body %s; want 200", code, body)
	}
	page = f.request("GET", "/admin/sources", session, nil).Body.String()
	for _, field := range []string{`name="oidc_suggest_STL" value=""`, `name="ldap_suggest_STL" value=""`, `name="oidc_suggest_NYC" value="` + hostGroup + `"`} {
		if !strings.Contains(page, field) {
			t.Errorf("the Authentication page after the removed site was added again does not contain %s", field)
		}
	}
	// A deletion that cannot be stored is reported, and the site is gone.
	groups = f.sources.Settings()
	groups.OIDC.Suggest = map[string]string{"STL": hostGroup}
	if err := f.sources.Save(groups, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(f.dir, "auth", "settings.json.new"), 0o700); err != nil {
		t.Fatal(err)
	}
	code, _ = post("/admin/sites/STL/remove", nil)
	if _, ok := f.settings.Get().Site("STL"); code != http.StatusInternalServerError || ok || strings.Count(f.logs.String(), `"changed":"site STL removed"`) != 2 {
		t.Errorf("removing a site whose groups cannot be deleted: status %d, the site exists %v, log %s; want 500, no site and its removal in the log", code, ok, f.logs)
	}
	// A new site never starts with the group that an earlier one left.
	again := url.Values{"add": {"1"}, "code": {"stl"}, "zone": {"America/Chicago"}}
	code, _ = post("/admin/sites", again)
	if _, ok := f.settings.Get().Site("STL"); code != http.StatusInternalServerError || ok {
		t.Errorf("adding a site while the group left under its code cannot be deleted: status %d, the site exists %v; want 500 and no site", code, ok)
	}
	if err := os.Remove(filepath.Join(f.dir, "auth", "settings.json.new")); err != nil {
		t.Fatal(err)
	}
	code, _ = post("/admin/sites", again)
	if _, ok := f.settings.Get().Site("STL"); code != http.StatusOK || !ok || len(f.sources.Settings().OIDC.Suggest) != 0 {
		t.Errorf("adding the site after that: status %d, the site exists %v, groups %v; want 200, the site and no group", code, ok, f.sources.Settings().OIDC.Suggest)
	}
}

// The visits of a removed site stay with the Administrators: on the Dashboard,
// in the list and as the whole record with the accepted Agreement. A Host
// loses them with the site, and a site added again under the same code does
// not give them back until it is assigned.
func TestVisitsOfARemovedSiteStayWithAdministratorsAlone(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("here", store.RoleHost, "NYC")
	f.checkIn(1, "Jane Doe", "Acme", f.now)
	administrator, host := f.signIn(), f.as("here")
	record := "/admin/visits/" + storetest.VisitID(1)
	if w := f.request("GET", record, host, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Jane Doe") {
		t.Fatalf("the record for the site's Host before the removal: status %d, body %s; want 200 and the guest", w.Code, w.Body)
	}
	post := func(path string, form url.Values) {
		t.Helper()
		if w := f.request("POST", path, administrator, form); w.Code != http.StatusOK {
			t.Fatalf("POST %s: status %d, body %s; want 200", path, w.Code, w.Body)
		}
	}

	if err := f.store.RevokeKiosk(t.Context(), f.kiosk.ID, f.now); err != nil {
		t.Fatal(err)
	}
	post("/admin/sites/NYC/remove", nil)
	// Without a browser's time zone, the pages now use that of STL.
	for path, wants := range map[string][]string{
		"/admin/":       {"Jane Doe", "<td>Closed by system</td>"},
		"/admin/visits": {"Jane Doe", "<td>Closed by system</td>"},
		record: {"Jane Doe of Acme accepted Agreement version 1 at NYC on Dec 10, 2026, 11:00:00 AM.", "<p>Keep it confidential.</p>",
			"<dd>Front lobby (Kiosk 1)</dd>", "<dd>Closed by system, Dec 10, 2026, 11:00:00 AM</dd>"},
	} {
		w := f.request("GET", path, administrator, nil)
		for _, want := range wants {
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
				t.Errorf("GET %s as an Administrator after the removal: status %d, want 200 and %q; body %s", path, w.Code, want, w.Body)
			}
		}
	}

	post("/admin/sites", url.Values{"add": {"1"}, "code": {"NYC"}, "name": {"Another office"}, "zone": {"America/New_York"}})
	if w := f.request("GET", "/admin/visits?site=NYC", administrator, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Jane Doe") {
		t.Errorf("the visits of NYC for an Administrator after it was added again: status %d, body %s; want 200 and the guest", w.Code, w.Body)
	}
	for path, want := range map[string]int{"/admin/visits": http.StatusOK, record: http.StatusNotFound} {
		if w := f.request("GET", path, host, nil); w.Code != want || strings.Contains(w.Body.String(), "Jane Doe") {
			t.Errorf("GET %s as the former Host after NYC was added again: status %d, body %s; want %d without the guest", path, w.Code, w.Body, want)
		}
	}
}

// The period of the logs is a request to the root job, made only when it
// changes and never without the field, which the form has once the root job
// has reported the period in force.
func TestLogRetentionPeriodIsRequestedOfTheRootJob(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	get := func(path string) string {
		return f.request("GET", path, session, nil).Body.String()
	}
	if page := get("/admin/settings"); strings.Contains(page, `name="log_days"`) || !strings.Contains(page, "The current period is reported within one minute.") {
		t.Error("before the root job's first report, the Settings page has the field of the logs' period or lacks the note in its place")
	}
	if page := get("/admin/log"); strings.Contains(page, "Lines are retained for") {
		t.Error("before the root job's first report, the Service Log page names a period")
	}
	if w := f.request("POST", "/admin/settings", session, url.Values{"organization": {"Example Aerospace"}}); w.Code != http.StatusOK || f.system.Request().Serial != 0 {
		t.Errorf("saving a form without the field: status %d, request %+v; want 200 and no request", w.Code, f.system.Request())
	}

	f.rootStatus(system.Status{LogDays: 1095})
	if page := get("/admin/settings"); !strings.Contains(page, `name="log_days" value="1095"`) || strings.Contains(page, "The current period is reported") {
		t.Error("the Settings page does not show the reported period of 1095 days in its field")
	}
	if page := get("/admin/log"); !strings.Contains(page, `Lines are retained for 1,095 days, as configured on the <a href="/admin/settings">Settings</a> page.`) {
		t.Error("the Service Log page does not name the reported period of 1,095 days")
	}
	save := func(organization, days string) (int, string) {
		t.Helper()
		w := f.request("POST", "/admin/settings", session, url.Values{"organization": {organization}, "log_days": {days}})
		return w.Code, w.Body.String()
	}
	if code, _ := save("Example Works", "1095"); code != http.StatusOK || f.system.Request().Serial != 0 || f.settings.Get().Organization != "Example Works" {
		t.Errorf("saving the form with the period unchanged: status %d, request %+v; want 200, the name stored and no request", code, f.system.Request())
	}
	for _, days := range []string{"", "0", "29", "3651", "a year"} {
		if code, page := save("Mallory and Co", days); code != http.StatusBadRequest || !strings.Contains(page, "Log retention period must be a whole number of days from 30 to 3,650.") ||
			!strings.Contains(page, `name="log_days" value="`+days+`"`) || f.system.Request().Serial != 0 || f.settings.Get().Organization != "Example Works" {
			t.Errorf("saving a period of %q: status %d, request %+v, organization %q; want 400, the problem, the form as submitted and nothing stored", days, code, f.system.Request(), f.settings.Get().Organization)
		}
	}
	if code, _ := save(strings.Repeat("n", 61), "90"); code != http.StatusBadRequest || f.system.Request().Serial != 0 {
		t.Errorf("a valid period with a name that is too long: status %d, request %+v; want 400 and no request", code, f.system.Request())
	}
	// The period was reported after the reader opened a form without its field.
	if w := f.request("POST", "/admin/settings", session, url.Values{"retention": {"a year"}}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `name="log_days" value="1095"`) {
		t.Errorf("a rejected form without the field: status %d, want 400 and the reported period in the field: %s", w.Code, w.Body)
	}
	if code, page := save("Example Works", " 30 "); code != http.StatusOK || !strings.Contains(page, `name="log_days" value="30"`) || f.system.Request().LogDays != 30 || !strings.Contains(f.logs.String(), `"log_days":30,"changed":"settings"`) {
		t.Errorf("saving a period of 30 days: status %d, request %+v; want 200, the period requested, shown and logged: %s", code, f.system.Request(), f.logs)
	}
	if page := get("/admin/log"); !strings.Contains(page, "Lines are retained for 30 days,") {
		t.Error("the Service Log page does not name the requested period of 30 days")
	}

	// While the request cannot be stored, nothing of the form is.
	if err := os.WriteFile(filepath.Join(f.dir, system.Folder, system.RequestFile), []byte(`{"version":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, page := save("Mallory and Co", "90"); code != http.StatusBadRequest || !strings.Contains(page, "These settings were saved by a newer release of Belvedere") || f.settings.Get().Organization != "Example Works" {
		t.Errorf("a period over a request of a newer release: status %d, organization %q; want 400, the reason and nothing stored", code, f.settings.Get().Organization)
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
		{url.Values{"retention": {"0"}}, "Retention period must be a whole number of days from 1 to 36,500."},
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

	// Cleared fields unset each setting, and every Administrator page (not a
	// Host's) explains the effect.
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
	// Without a public address, the pages ask for the request's host name.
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

	// A preset takes effect at once, in the response page too.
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

	// Mode is separate: its button keeps the theme, a later theme keeps it.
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

	// Unreadable contrast, or values the page cannot send, change nothing.
	edit := func(key, value string) url.Values {
		form := url.Values{}
		maps.Copy(form, own)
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
		"Jane Doe", `<span class="tag">On site</span>`, "Dec 10, 2026", "<h2>Site Summary</h2>", "<td>NYC</td><td>1</td><td>1</td><td>0</td>", "<td>STL</td><td>0</td><td>0</td><td>0</td>",
		// An Administrator sees the setup checklist and its progress.
		"Setup Checklist", "4 of 6 steps completed.", "Configure external backups", `action="/admin/setup/dismiss"`, `<a href="/admin/settings">Settings</a>`, `<a href="/admin/" aria-current="page">`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Administrator's home page does not contain %s", want)
		}
	}

	// Register guest is once on the page, in the card that every user with a
	// site has.
	if n := strings.Count(page, "<span>Register guest</span>"); n != 1 {
		t.Errorf("the Administrator's home page has %d buttons Register guest, want 1", n)
	}

	// A Host sees only their own sites and no setup checklist. The numbers of
	// a single site are those at the top.
	here := f.request("GET", "/admin/", f.as("here"), nil).Body.String()
	for _, want := range []string{"Jane Doe", "<span>Currently on site</span>", "<span>Register guest</span>"} {
		if !strings.Contains(here, want) {
			t.Errorf("the home page of the NYC Host does not contain %s", want)
		}
	}
	for _, other := range []string{"STL", "Setup Checklist", "Site Summary"} {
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
	for _, want := range []string{"<strong>0</strong><span>Currently on site</span>", "No visits or expected guests.", "<span>Register guest</span>"} {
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

// The home list shows every guest on site and expected today, filled out
// with later expected guests and recent ended visits; a long list drops only
// those extra rows.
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

	// A full day: today's guests are never dropped for other rows; only
	// those beyond the maximum are counted instead of listed.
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
