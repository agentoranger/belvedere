package admin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/ldaptest"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
	frontend "github.com/agentoranger/belvedere/web"
)

// The test directory: two groups whose members may sign in, each with a
// nested group, and the service account used to read the directory.
const (
	base       = "DC=lab,DC=test"
	reader     = "CN=svc-visitor,OU=Service," + base
	readerPass = "the reader's password"
	admins     = "CN=Kiosk Admins,OU=Groups," + base
	hosts      = "CN=Kiosk Hosts,OU=Groups," + base
	itStaff    = "CN=IT Staff,OU=Groups," + base
	reception  = "CN=Reception,OU=Groups," + base
	dirPass    = "a directory password"
)

func person(account, display string, groups ...string) ldaptest.Entry {
	return ldaptest.User("CN="+display+",OU=People,"+base, account, display, dirPass, groups...)
}

func directoryEntries() []ldaptest.Entry {
	return []ldaptest.Entry{
		ldaptest.User(reader, "svc-visitor", "The reader", readerPass),
		ldaptest.Group(admins),
		ldaptest.Group(hosts),
		ldaptest.Group(itStaff, admins),
		ldaptest.Group(reception, hosts),
		person("ann", "Ann Admin", itStaff),
		person("hal", "Hal Host", reception),
		person("holly", "Holly Host", hosts),
		person("both", "Bo Both", hosts, admins),
		person("nobody", "Nora Nobody"),
		person("left", "Lee Left", hosts).Disabled(),
		// Two people with the same sign-in name: neither can sign in.
		ldaptest.User("CN=Twin One,OU=People,"+base, "twin", "Twin One", dirPass),
		ldaptest.User("CN=Twin Two,OU=Elsewhere,"+base, "twin", "Twin Two", dirPass),
	}
}

// directoryForm returns the sources page form with Active Directory enabled
// against the test LDAP server, and Entra ID configured as in the fixture.
func (f *fixture) directoryForm(port int, authority string) url.Values {
	return url.Values{
		"oidc_on": {"on"}, "oidc_admins": {adminGroup}, "oidc_hosts": {hostGroup},
		"ldap_on": {"on"}, "ldap_host": {"127.0.0.1"}, "ldap_port": {strconv.Itoa(port)}, "ldap_security": {"ldaps"}, "ldap_ca": {authority},
		"ldap_bind": {reader}, "ldap_password": {readerPass}, "ldap_base": {base},
		"ldap_admins": {admins}, "ldap_hosts": {hosts},
	}
}

// directory starts the test LDAP server and enables Active Directory through
// the sources page, as an Administrator would. It returns the server and the
// Administrator's session.
func (f *fixture) directory() (*ldaptest.Server, map[string]string) {
	f.t.Helper()
	return f.directoryOf(directoryEntries()...)
}

// directoryOf does what directory does, for a directory with the given
// entries.
func (f *fixture) directoryOf(entries ...ldaptest.Entry) (*ldaptest.Server, map[string]string) {
	f.t.Helper()
	server, authority, err := ldaptest.Start(entries...)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(server.Close)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	w := f.request("POST", "/admin/sources", session, f.directoryForm(server.Port(), authority))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully synchronized 2 administrators and 2 hosts from Active Directory.") {
		f.t.Fatalf("enabling Active Directory with POST /admin/sources: status %d, body %s, want 200 and the result of the first sync", w.Code, w.Body)
	}
	return server, session
}

// readOf returns the result of a directory sync for one source.
func readOf(read Directory, source string) SourceRead {
	for _, of := range read.Sources {
		if of.Source == source {
			return of
		}
	}
	return SourceRead{}
}

// A display name from a directory follows the same rules as any line of
// text typed into the service.
func TestNamedNormalizesDisplayNameOrUsesFallback(t *testing.T) {
	t.Parallel()
	for _, tt := range [][2]string{
		{"Ada Lovelace", "Ada Lovelace"},
		{"  Ada \t Lovelace ", "Ada Lovelace"},
		{"Ada\u200bLovelace", "the subject"},
		{"bad \xff text", "the subject"},
		{"", "the subject"},
		{strings.Repeat("a b ", 60), strings.TrimSpace(strings.Repeat("a b ", 25))},
	} {
		if got := named(tt[0], "the subject"); got != tt[1] {
			t.Errorf("named(%q): %q, want %q", tt[0], got, tt[1])
		}
	}
}

// The values that link a person's identities are stored whole or not at
// all: a user principal name of up to 254 characters, and an earlier
// subject of up to 255. A person of a site is keyed by the user principal
// name, or without one by the directory's own identifier.
func TestDirectoryLinkValuesAreKeptWholeOrDropped(t *testing.T) {
	t.Parallel()
	for _, n := range []int{254, 255} {
		upn := strings.Repeat("u", n-len("@example.com")) + "@example.com"
		want, key := upn, upn
		if n > 254 {
			want, key = "", store.SourceLDAP+":guid-1"
		}
		if got := known(auth.Person{Subject: "guid-1", Name: "Ada Lovelace", UPN: upn}, store.RoleHost).UPN; got != want {
			t.Errorf("known with a user principal name of %d characters: stored a UPN of %d characters, want %d", n, len(got), len(want))
		}
		if got := sitePerson(store.SourceLDAP, auth.Person{Subject: "guid-1", Name: "Ada Lovelace", UPN: upn}); got.UPN != want || got.Key != key {
			t.Errorf("sitePerson with a user principal name of %d characters: key of %d characters, UPN of %d characters; want %d and %d", n, len(got.Key), len(got.UPN), len(key), len(want))
		}
	}
	for _, n := range []int{255, 256} {
		was, want := strings.Repeat("w", n), strings.Repeat("w", n)
		if n > 255 {
			want = ""
		}
		if got := known(auth.Person{Subject: "guid-1", Name: "Ada Lovelace", Was: was}, store.RoleHost).Was; got != want {
			t.Errorf("known with an earlier subject of %d characters: stored one of %d characters, want %d", n, len(got), len(want))
		}
	}
	// The key is the user principal name in lower case, which is the same in
	// both directories.
	if got := sitePerson(store.SourceOIDC, auth.Person{Subject: "object-1", Name: "Ada Lovelace", UPN: "Ada@Example.com"}); got.Key != "ada@example.com" || got.UPN != "Ada@Example.com" || got.Entra != "object-1" {
		t.Errorf("sitePerson for an Entra ID person with the UPN Ada@Example.com: %+v, want the key ada@example.com, the UPN as given and the object ID", got)
	}
	if got := sitePerson(store.SourceOIDC, auth.Person{Subject: "object-1", Name: "Ada Lovelace"}); got.Key != store.SourceOIDC+":object-1" || got.UPN != "" {
		t.Errorf("sitePerson for a person without a user principal name: %+v, want the key %s:object-1 and no UPN", got, store.SourceOIDC)
	}
}

func TestSourcesPage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	server, authority, err := ldaptest.Start(directoryEntries()...)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	page := f.request("GET", "/admin/sources", session, nil).Body.String()
	for _, want := range []string{`href="/admin/m365"`, "LDAPS (port 636, recommended)", `name="oidc_admins" value="` + adminGroup + `"`, `name="oidc_hosts" value="` + hostGroup + `"`,
		`name="oidc_suggest_NYC" value=""`, `name="oidc_on" checked`, "Local accounts can always sign in and are matched first.",
		// No port is saved, so the field is empty and the default applies.
		`name="ldap_port" value=""`} {
		if !strings.Contains(page, want) {
			t.Errorf("the /admin/sources page does not contain %q", want)
		}
	}
	// The registration and the public address both exist, so the page asks
	// for neither.
	for _, notice := range []string{"Configure the app registration on the", "Configure the public address on the"} {
		if strings.Contains(page, notice) {
			t.Errorf("the /admin/sources page contains the notice %q although the registration and the public address are configured", notice)
		}
	}
	if strings.Contains(page, "app registration is not configured") || strings.Contains(page, "The public address is not configured") || strings.Contains(page, `name="ldap_on" checked`) || strings.Contains(page, "in plain text") {
		t.Errorf("the /admin/sources page reports the app registration or the public address as not configured, shows Active Directory as enabled, or warns about plain text: %s", page)
	}

	// An enabled source must be fully configured, and a rejected form
	// stores nothing.
	before := f.sources.Settings()
	good := func() url.Values { return f.directoryForm(server.Port(), authority) }
	for want, edit := range map[string]func(url.Values){
		"Administrators group object ID is required, in the form":                 func(v url.Values) { v.Set("oidc_admins", "Kiosk Admins") },
		"Entra ID: Administrators group object ID is required":                    func(v url.Values) { v.Set("oidc_admins", "") },
		"Entra ID: Hosts group object ID must be a valid object ID":               func(v url.Values) { v.Set("oidc_hosts", "Kiosk Hosts") },
		"Entra ID: Administrators group and Hosts group must be different groups": func(v url.Values) { v.Set("oidc_hosts", strings.ToUpper(adminGroup)) },
		"Entra ID: Suggestion group object ID for NYC must be a valid object ID":  func(v url.Values) { v.Set("oidc_suggest_NYC", "New York Staff") },
		"A valid hostname is required":                                            func(v url.Values) { v.Set("ldap_host", "dc1 example") },
		"Port must be between 1 and 65535":                                        func(v url.Values) { v.Set("ldap_port", "ldaps") },
		"CA certificate (PEM) is required for LDAPS":                              func(v url.Values) { v.Set("ldap_ca", "") },
		"Invalid CA certificate":                                                  func(v url.Values) { v.Set("ldap_ca", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----") },
		"Bind DN is required":                                                     func(v url.Values) { v.Set("ldap_bind", "svc-visitor") },
		"Bind password is required":                                               func(v url.Values) { v.Set("ldap_password", "") },
		"Base DN is required":                                                     func(v url.Values) { v.Set("ldap_base", "") },
		"Administrators group DN must be a valid distinguished name":              func(v url.Values) { v.Set("ldap_admins", "Kiosk Admins") },
		"Hosts group DN must be a valid distinguished name":                       func(v url.Values) { v.Set("ldap_hosts", "Kiosk Hosts") },
		"Administrators group and Hosts group must be different groups":           func(v url.Values) { v.Set("ldap_hosts", strings.ToLower(admins)) },
		"Bind password must be a single line":                                     func(v url.Values) { v.Set("ldap_password", "two\nlines") },
	} {
		form := good()
		edit(form)
		w := f.request("POST", "/admin/sources", session, form)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("a form that must be rejected with %q: status %d, body %s, want 400 and that message", want, w.Code, w.Body)
		}
		// The form is returned as sent, so that only the wrong field needs
		// correcting.
		if !strings.Contains(w.Body.String(), `name="ldap_on" checked`) || strings.Contains(w.Body.String(), readerPass) {
			t.Errorf("the form rejected with %q was not returned with its values, or the response contains the bind password", want)
		}
	}
	if !reflect.DeepEqual(f.sources.Settings(), before) || f.sources.HasPassword() {
		t.Fatalf("a rejected form changed the stored settings or stored a password: %+v", f.sources.Settings())
	}

	// A valid form is stored, and both sources are tested immediately.
	w := f.request("POST", "/admin/sources", session, good())
	body := w.Body.String()
	for _, want := range []string{"Successfully saved the settings.\nSuccessfully synchronized 1 administrator and 0 hosts from Entra ID.\nSuccessfully synchronized 2 administrators and 2 hosts from Active Directory.",
		`name="ldap_on" checked`, `name="ldap_port" value="` + strconv.Itoa(server.Port()) + `"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page after the save does not contain %q: %s", want, body)
		}
	}
	if w.Code != http.StatusOK || strings.Contains(body, readerPass) || strings.Contains(f.logs.String(), readerPass) {
		t.Errorf("saving a valid form: status %d, want 200; or the page or the log contains the bind password", w.Code)
	}
	if !strings.Contains(f.logs.String(), `"sources":"save","entra_id":true,"active_directory":true,"plain_ldap":false,"require_factor":false`) {
		t.Errorf("the log does not record the save: %s", f.logs)
	}
	if !strings.Contains(f.logs.String(), `"changed":"authentication"`) {
		t.Errorf("the log does not record the save as a settings change (\"changed\":\"authentication\"): %s", f.logs)
	}
	// No site has a suggestion group, so the result names none.
	if strings.Contains(body, "Successfully synchronized suggestion group members") {
		t.Errorf("the result of a save without suggestion groups contains \"Successfully synchronized suggestion group members\": %s", body)
	}
	// The files are accessible only to the service user, and no secret is
	// stored where a database snapshot would include it.
	err = filepath.WalkDir(filepath.Join(f.dir, "auth"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err == nil && info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
			t.Errorf("%s has the mode %v, want no access for the group or for others", path, info.Mode().Perm())
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if settings, _ := os.ReadFile(filepath.Join(f.dir, "auth", "settings.json")); strings.Contains(string(settings), readerPass) {
		t.Error("auth/settings.json contains the bind password")
	}

	// The members of the directory's two groups become users immediately,
	// before any of them signs in: a Host can be assigned sites, and a
	// member of both groups is an Administrator. A user disabled in the
	// directory is not listed.
	users, _ := f.store.Users(t.Context(), "", 0)
	var known []string
	for _, user := range users {
		if user.Source == store.SourceLDAP {
			known = append(known, user.Name+" "+user.Role+" "+user.SignIn)
			if !user.SeenAt.IsZero() || user.Password != "" {
				t.Errorf("a user created by the directory sync has a sign-in time or a password: %+v", user)
			}
		}
	}
	slices.Sort(known)
	if want := []string{"Ann Admin administrator ann", "Bo Both administrator both", "Hal Host host hal", "Holly Host host holly"}; !slices.Equal(known, want) {
		t.Errorf("users from Active Directory after the save: %v, want Ann and Bo as administrators and Hal and Holly as hosts", known)
	}
	// The Users page shows each user's sign-in name under the display name,
	// which distinguishes two people with the same name.
	if page := f.request("GET", "/admin/users", session, nil).Body.String(); !strings.Contains(page, `<strong>Hal Host</strong><small class="facts"><span>hal</span><span>Active Directory</span>`) ||
		!strings.Contains(page, `<strong>Ann Admin</strong><small class="facts"><span>ann</span><span>Active Directory</span>`) {
		t.Errorf("the Users page does not show the sign-in names of the Active Directory users under their display names: %s", page)
	}

	// A stored secret is kept when the form omits it, and the service loads
	// the saved settings again at startup.
	again := good()
	again.Del("ldap_password")
	again.Set("factor", "on")
	if w := f.request("POST", "/admin/sources", session, again); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "from Active Directory.") {
		t.Errorf("saving without the bind password: status %d, body %s, want 200 and \"from Active Directory.\"", w.Code, w.Body)
	}
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	started, err := auth.New(auth.Options{Root: root, M365: f.m365, Redirect: func() string { return origin + "/admin/callback" }})
	if err != nil || started.Fault() != nil || !reflect.DeepEqual(started.Settings(), f.sources.Settings()) || !started.Settings().RequireFactor || !started.HasPassword() {
		t.Errorf("the sources loaded at startup: %+v, error %v, want the saved settings with the second factor required and a stored password", started, err)
	}
}

// Saved settings that a start rejects leave both directories disabled.
// The Authentication page says so, with the reason where a setting failed
// its check, until the page is saved.
func TestAuthenticationPageSaysThatSavedSettingsWereRejected(t *testing.T) {
	t.Parallel()
	const said = `<p class="problem">The stored settings were rejected at startup, and both directories are disabled.`
	for _, test := range []struct{ name, stored, want string }{
		{"a file that is not JSON", "{not json", said + "</p>"},
		{"a group that is not an object ID", `{"oidc":{"on":true,"admin_group":"Kiosk Admins"}}`,
			said + " Entra ID: Administrators group object ID is required, in the form 00000000-0000-0000-0000-000000000000.</p>"},
	} {
		f := setup(t)
		f.local("boss", store.RoleAdministrator)
		session := f.as("boss")
		if page := f.request("GET", "/admin/sources", session, nil).Body.String(); strings.Contains(page, "rejected at startup") {
			t.Fatalf("the Authentication page reports rejected settings on an installation whose settings loaded: %s", page)
		}
		if err := os.WriteFile(filepath.Join(f.dir, "auth", "settings.json"), []byte(test.stored), 0o600); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { root.Close() })
		started, err := auth.New(auth.Options{Root: root, M365: f.m365, Redirect: func() string { return origin + "/admin/callback" }})
		if err != nil || started.Fault() == nil {
			t.Fatalf("a start with %s as the saved settings: error %v, fault %v; want no error and a fault", test.name, err, started.Fault())
		}
		f.admin.sources = started

		if page := f.request("GET", "/admin/sources", session, nil).Body.String(); !strings.Contains(page, test.want) {
			t.Errorf("the Authentication page after a start with %s does not contain %s: %s", test.name, test.want, page)
		}
		// A save that is rejected leaves the line on the page.
		w := f.request("POST", "/admin/sources", session, url.Values{"oidc_on": {"on"}, "oidc_admins": {"Kiosk Admins"}})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), test.want) {
			t.Errorf("a rejected save after a start with %s: status %d, want 400 and a page that still contains %s: %s", test.name, w.Code, test.want, w.Body)
		}
		w = f.request("POST", "/admin/sources", session, url.Values{"oidc_on": {"on"}, "oidc_admins": {adminGroup}, "oidc_hosts": {hostGroup}})
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "rejected at startup") {
			t.Errorf("a save after a start with %s: status %d, want 200 and a page without the line about rejected settings: %s", test.name, w.Code, w.Body)
		}
		if page := f.request("GET", "/admin/sources", session, nil).Body.String(); strings.Contains(page, "rejected at startup") {
			t.Errorf("the Authentication page after the save still reports rejected settings: %s", page)
		}
	}
}

func TestSourcesSaveReportsDirectoryFailure(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	server, authority, err := ldaptest.Start(directoryEntries()...)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	other, otherAuthority, err := ldaptest.Start()
	if err != nil {
		t.Fatal(err)
	}
	other.Close()

	// The settings are saved whatever the sources return. A save that finds
	// a source misconfigured is still reported as a problem: one notice
	// reports both the save and the failure.
	save := func(code int, edit func(url.Values)) string {
		t.Helper()
		form := f.directoryForm(server.Port(), authority)
		edit(form)
		w := f.request("POST", "/admin/sources", session, form)
		said := map[int]string{http.StatusOK: "<p class=\"ok\" role=\"status\">Successfully saved the settings.\n", http.StatusBadGateway: "<p class=\"problem\" role=\"alert\">Successfully saved the settings.\n"}[code]
		if w.Code != code || !strings.Contains(w.Body.String(), said) {
			t.Fatalf("POST /admin/sources: status %d, body %s, want the status the caller expects and a notice whose first line is \"Successfully saved the settings.\"", w.Code, w.Body)
		}
		return w.Body.String()
	}
	for want, edit := range map[string]func(url.Values){
		"the server rejected the Bind DN or Bind password":                   func(v url.Values) { v.Set("ldap_password", "not the password") },
		"the server&#39;s certificate is not issued by the configured CA":    func(v url.Values) { v.Set("ldap_ca", otherAuthority) },
		"the server is unreachable or rejected the connection":               func(v url.Values) { v.Set("ldap_port", strconv.Itoa(other.Port())) },
		"the server&#39;s certificate is not issued by the configured CA or": func(v url.Values) { v.Set("ldap_host", "localhost") },
	} {
		body := save(http.StatusBadGateway, edit)
		if !strings.Contains(body, want) {
			t.Errorf("the page after the save does not contain %q: %s", want, body)
		}
		if !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
			t.Errorf("after the save that reports %q, the web.DirectoryFailed alert is not raised: alerts %v", want, f.alerts.List())
		}
		// The alert appears on an Administrator's pages and names the
		// directory. The other directory was still synced.
		if page := f.request("GET", "/admin/visits", session, nil).Body.String(); !strings.Contains(page, `role="alert">The last synchronization of Active Directory failed, or a server did not respond. Select Sync directories on the Authentication page to retry.`) {
			t.Errorf("after the save that reports %q, /admin/visits does not show the alert banner for Active Directory", want)
		}
		if !strings.Contains(body, "Successfully synchronized 1 administrator and 0 hosts from Entra ID.") {
			t.Errorf("the save that reports %q did not sync Entra ID: %s", want, body)
		}
	}
	// A wrong setting locks nobody out: the local Administrator can still
	// sign in.
	if w := f.post("boss", chosen, ""); w.Code != http.StatusSeeOther {
		t.Errorf("sign-in of the local Administrator while the directory settings are wrong: status %d, want 303", w.Code)
	}
	// Once the settings are corrected, the alert clears.
	save(http.StatusOK, func(url.Values) {})
	if slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("the web.DirectoryFailed alert is still raised after the settings were corrected: alerts %v", f.alerts.List())
	}

	// A group over the member limit is a failure, and no member is synced.
	crowd := directoryEntries()
	for i := range auth.MaxPeople {
		crowd = append(crowd, person(fmt.Sprintf("extra%d", i), fmt.Sprintf("Extra %d", i), hosts))
	}
	server.Set(crowd...)
	if body := save(http.StatusBadGateway, func(url.Values) {}); !strings.Contains(body, "Failed to synchronize the Hosts group from Active Directory: the group has more than 1,000 members") {
		t.Errorf("saving while a group is over the member limit: body %s, want \"Failed to synchronize the Hosts group from Active Directory: the group has more than 1,000 members\"", body)
	}
	if users, _ := f.store.Users(t.Context(), "", 0); len(users) > 10 {
		t.Errorf("users after the sync of a group over the member limit failed: %d, want at most 10", len(users))
	}
}

// A directory user can sign in with a short name or with a name that
// includes the domain. Failed attempts for that user share one counter, not
// one per name.
func TestDirectoryUserHasOneSignInAttemptCounter(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.directory()
	for try, name := range []string{"hal", "hal", "hal", "Hal@lab.test", "Hal@lab.test"} {
		if w := f.post(name, "not the password", ""); w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d, as %s with a wrong password: status %d, body %s, want 401", try+1, name, w.Code, w.Body)
		}
	}
	// Neither name has reached the limit on its own, but the user has, so
	// the sixth attempt is refused whatever it contains.
	for _, name := range []string{"hal", "Hal@lab.test"} {
		if w := f.post(name, dirPass, ""); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "Too many attempts. Try again in 10 minutes.") {
			t.Errorf("a sixth attempt, as %s with the correct password: status %d, body %s, want 429 and \"Too many attempts. Try again in 10 minutes.\"", name, w.Code, w.Body)
		}
	}
	// The log names the person for the five wrong passwords and for the two
	// attempts that the limit refused.
	wrong, limited := 0, 0
	for line := range strings.Lines(f.logs.String()) {
		if !strings.Contains(line, `"admin":"Hal Host"`) {
			continue
		}
		if strings.Contains(line, `"refused":"the directory refused the name or the password"`) {
			wrong++
		}
		if strings.Contains(line, `"refused":"too many sign-in attempts"`) {
			limited++
		}
	}
	if wrong != 5 || limited != 2 {
		t.Errorf("log lines that name Hal Host: %d of a wrong password and %d of the limit, want 5 and 2: %s", wrong, limited, f.logs)
	}
	if w := f.post("ann", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Errorf("sign-in of another user while Hal is rate limited: status %d, body %s, want 303", w.Code, w.Body)
	}
	f.now = f.now.Add(signInWindow)
	if w := f.post("hal", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Errorf("Hal's sign-in after the rate limit window: status %d, body %s, want 303", w.Code, w.Body)
	}
}

func TestDirectorySignIn(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, admin := f.directory()
	ctx := t.Context()

	// An Administrator through a nested group.
	w := f.post("ann", dirPass, "")
	if w.Code != http.StatusSeeOther || cookie(w, "__Host-admin") == nil {
		t.Fatalf("Ann's sign-in: status %d, body %s, want 303 and a __Host-admin cookie", w.Code, w.Body)
	}
	ann := map[string]string{"__Host-admin": cookie(w, "__Host-admin").Value}
	if page := f.request("GET", "/admin/users", ann, nil); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Active Directory") {
		t.Errorf("GET /admin/users as an Administrator from the directory: status %d, want 200 and \"Active Directory\"", page.Code)
	}
	if !strings.Contains(f.logs.String(), `"admin":"Ann Admin","user":`) || !strings.Contains(f.logs.String(), `"signed_in":"ldap"`) {
		t.Errorf("the log does not record the sign-in with \"admin\":\"Ann Admin\" and \"signed_in\":\"ldap\": %s", f.logs)
	}

	// A Host, signed in with the domain-qualified name, sees nothing until
	// an Administrator assigns a site, and keeps the site at the next
	// sign-in.
	f.checkIn(1, "Jane Doe", "Acme", f.now)
	w = f.post("Hal@lab.test", dirPass, "")
	if w.Code != http.StatusSeeOther {
		t.Fatalf("Hal's sign-in as Hal@lab.test: status %d, body %s, want 303", w.Code, w.Body)
	}
	hal := map[string]string{"__Host-admin": cookie(w, "__Host-admin").Value}
	if page := f.request("GET", "/admin/visits", hal, nil).Body.String(); strings.Contains(page, "Jane Doe") || strings.Contains(page, `href="/admin/users"`) {
		t.Errorf("the visits page of a Host without a site shows a visit or a link to /admin/users: %s", page)
	}
	if w := f.request("GET", "/admin/sources", hal, nil); w.Code != http.StatusForbidden {
		t.Errorf("GET /admin/sources as a Host: status %d, want 403", w.Code)
	}
	var halUser store.User
	users, _ := f.store.Users(ctx, "", 0)
	for _, user := range users {
		if user.Name == "Hal Host" {
			halUser = user
		}
	}
	if halUser.Source != store.SourceLDAP || halUser.Role != store.RoleHost || halUser.Password != "" || halUser.SeenAt.IsZero() {
		t.Fatalf("Hal's user after his sign-in: %+v, want the source LDAP, the role host, no password and a sign-in time", halUser)
	}
	if w := f.request("POST", fmt.Sprintf("/admin/users/%d", halUser.ID), admin, url.Values{"action": {"edit"}, "host": {"1"}, "site": {"NYC"}}); w.Code != http.StatusOK {
		t.Fatalf("assigning the site NYC to Hal: status %d, want 200", w.Code)
	}
	if page := f.request("GET", "/admin/visits", hal, nil).Body.String(); !strings.Contains(page, "Jane Doe") {
		t.Error("a Host assigned to the site does not see the visit at that site")
	}
	// The directory manages the password and the role of such an account.
	if w := f.request("POST", fmt.Sprintf("/admin/users/%d", halUser.ID), admin, url.Values{"action": {"edit"}, "role": {"administrator"}}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "is managed by the directory") {
		t.Errorf("changing the role of a directory account: status %d, want 400 and \"is managed by the directory\"", w.Code)
	}
	for want, form := range map[string]url.Values{
		"password of this account is managed by the directory": {"action": {"password"}, "password": {"a password from here"}},
	} {
		if w := f.request("POST", fmt.Sprintf("/admin/users/%d", halUser.ID), admin, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("a request that must be rejected with %q: status %d, want 400 and that message", want, w.Code)
		}
	}

	// Every sign-in the directory rejects gets the same error page.
	refused := map[string][2]string{
		"wrong password":                    {"hal", "not the password"},
		"user in neither group":             {"nobody", dirPass},
		"user disabled in the directory":    {"left", dirPass},
		"sign-in name shared by two users":  {"twin", dirPass},
		"unknown sign-in name":              {"stranger", dirPass},
		"wildcard pattern as the name":      {"an*", dirPass},
		"LDAP filter syntax in the name":    {"ann)(objectClass=*", dirPass},
		"service account, in neither group": {"svc-visitor", readerPass},
	}
	for name, try := range refused {
		w := f.post(try[0], try[1], "")
		if w.Code != http.StatusUnauthorized || cookie(w, "__Host-admin") != nil || !strings.Contains(w.Body.String(), "Incorrect username, password, or verification code.") {
			t.Errorf("sign-in, %s: status %d, body %s, want 401, no session cookie and \"Incorrect username, password, or verification code.\"", name, w.Code, w.Body)
		}
	}
	for _, why := range []string{"the directory refused the name or the password", "in neither group of the directory"} {
		if !strings.Contains(f.logs.String(), `"refused":"`+why+`"`) {
			t.Errorf("the log does not contain the \"refused\" reason %q", why)
		}
	}
	// A rejected password for a person the directory found names the
	// person, which is what the log of a guessing attack is read for. A
	// name that matched no person, or two, names nobody.
	named := 0
	for line := range strings.Lines(f.logs.String()) {
		if !strings.Contains(line, `"refused":"the directory refused the name or the password"`) || !strings.Contains(line, `"admin":`) {
			continue
		}
		named++
		if !strings.Contains(line, `"admin":"Hal Host"`) {
			t.Errorf("the log line of a sign-in that the directory refused names an account other than Hal Host, the one person whose password was wrong: %s", line)
		}
	}
	if named != 1 {
		t.Errorf("%d log lines of a sign-in that the directory refused name an account, want 1: Hal Host's wrong password", named)
	}
	for _, name := range []string{"stranger", "twin"} {
		if strings.Contains(f.logs.String(), name) {
			t.Errorf("the log contains %q, a typed name that matched no single person", name)
		}
	}
	// An empty password is rejected before anything is sent: a directory
	// treats it as an anonymous bind and returns success.
	binds := len(server.Binds())
	if w := f.post("hal", "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("a sign-in with an empty password: status %d, want 401", w.Code)
	}
	if after := server.Binds(); len(after) != binds || slices.ContainsFunc(after, func(bind string) bool { return strings.Contains(bind, "empty") }) {
		t.Errorf("a sign-in with an empty password was sent to the directory: binds %v", after[binds:])
	}
	if strings.Contains(f.logs.String(), dirPass) || strings.Contains(f.logs.String(), readerPass) {
		t.Error("the log contains a password")
	}

	// A local account with the same name is checked first, and the
	// directory is not tried.
	f.local("holly", store.RoleHost)
	if w := f.post("holly", dirPass, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("a sign-in with a local account's name and the directory password: status %d, want 401", w.Code)
	}
	if w := f.post("holly", chosen, ""); w.Code != http.StatusSeeOther {
		t.Errorf("a sign-in of the local account with its own password: status %d, want 303", w.Code)
	}

	// The role follows the directory at the next sign-in; the sites are
	// kept.
	entries := directoryEntries()
	for i, entry := range entries {
		if strings.HasPrefix(entry.DN, "CN=Hal Host,") {
			// The same entry, with a different name and in a different group.
			entries[i] = ldaptest.User(entry.DN, "hal", "Hal Host-Smith", dirPass, itStaff)
		}
	}
	server.Set(entries...)
	f.now = f.now.Add(10 * time.Minute)
	if w := f.post("hal", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Fatalf("Hal's second sign-in: status %d, want 303", w.Code)
	}
	if now, _ := f.store.User(ctx, halUser.ID); !now.Administrator() || now.Name != "Hal Host-Smith" || !slices.Equal(now.Sites, []string{"NYC"}) {
		t.Errorf("Hal's user after his directory entry changed: %+v, want an Administrator named Hal Host-Smith who keeps the site NYC", now)
	}

	// A directory account disabled in the service is rejected whatever the
	// directory returns, and its sessions end.
	if w := f.request("POST", fmt.Sprintf("/admin/users/%d", halUser.ID), admin, url.Values{"action": {"disable"}}); w.Code != http.StatusOK {
		t.Fatalf("disabling Hal's account: status %d, want 200", w.Code)
	}
	if w := f.request("GET", "/admin/visits", hal, nil); w.Code != http.StatusSeeOther {
		t.Errorf("GET /admin/visits with Hal's session after his account was disabled: status %d, want 303", w.Code)
	}
	if w := f.post("hal", dirPass, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("Hal's sign-in after his account was disabled: status %d, want 401", w.Code)
	}

	// The directory goes down: its users see that it is unavailable, a
	// local account can sign in, and existing sessions keep working.
	server.Close()
	f.now = f.now.Add(10 * time.Minute)
	w = f.post("ann", dirPass, "")
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "Active Directory is unavailable") || cookie(w, "__Host-admin") != nil {
		t.Errorf("a directory sign-in while the directory is down: status %d, body %s, want 503, \"Active Directory is unavailable\" and no session cookie", w.Code, w.Body)
	}
	if w := f.post("boss", chosen, ""); w.Code != http.StatusSeeOther {
		t.Errorf("sign-in of the local Administrator while the directory is down: status %d, want 303", w.Code)
	}
	if w := f.request("GET", "/admin/visits", ann, nil); w.Code != http.StatusOK {
		t.Errorf("GET /admin/visits with a directory user's session while the directory is down: status %d, want 200", w.Code)
	}
}

func TestPlainLDAPIsAllowedWithWarning(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	server, err := ldaptest.StartPlain(directoryEntries()...)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	form := f.directoryForm(server.Port(), "")
	form.Set("ldap_security", "plain")
	w := f.request("POST", "/admin/sources", session, form)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "from Active Directory.") {
		t.Fatalf("saving with plain LDAP: status %d, body %s, want 200 and \"from Active Directory.\"", w.Code, w.Body)
	}
	for _, target := range []string{"POST", "GET"} {
		page := w.Body.String()
		if target == "GET" {
			page = f.request("GET", "/admin/sources", session, nil).Body.String()
		}
		if !strings.Contains(page, "are sent in plain text") || !strings.Contains(page, `<option value="plain" selected>`) {
			t.Errorf("%s /admin/sources: the page does not warn that credentials are sent in plain text, or does not show the plain option as selected", target)
		}
	}
	if !strings.Contains(f.logs.String(), `"plain_ldap":true`) {
		t.Errorf("the log does not contain \"plain_ldap\":true: %s", f.logs)
	}
	if w := f.post("ann", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Errorf("a sign-in over plain LDAP: status %d, want 303", w.Code)
	}

	// Each connection type has a default port: with no port given, LDAPS
	// uses 636 and plain LDAP uses 389. Nothing listens on either port here,
	// so the save stores the settings and reports the connection failure.
	form.Del("ldap_port")
	// The page shows a port only when it differs from the default.
	const noPort = `name="ldap_port" value=""`
	if w := f.request("POST", "/admin/sources", session, form); w.Code != http.StatusBadGateway || f.sources.Settings().LDAP.Port != auth.PortLDAP || !strings.Contains(w.Body.String(), noPort) {
		t.Errorf("saving plain LDAP without a port: status %d, stored port %d, want 502, port 389 and an empty port field; body %s", w.Code, f.sources.Settings().LDAP.Port, w.Body)
	}
	form.Set("ldap_security", "ldaps")
	form.Set("ldap_ca", mustAuthority(t))
	if w := f.request("POST", "/admin/sources", session, form); w.Code != http.StatusBadGateway || f.sources.Settings().LDAP.Port != auth.PortLDAPS || strings.Contains(w.Body.String(), "in plain text") || !strings.Contains(w.Body.String(), noPort) {
		t.Errorf("saving LDAPS without a port: status %d, stored port %d, want 502, port 636, an empty port field and no plain text warning; body %s", w.Code, f.sources.Settings().LDAP.Port, w.Body)
	}
}

func mustAuthority(t *testing.T) string {
	t.Helper()
	_, authority, err := ldaptest.Authority("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return authority
}

func TestRequiredSecondFactorRedirectsToAccountPage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	_, admin := f.directory()
	ctx := t.Context()
	entra := f.signIn()
	hal := map[string]string{"__Host-admin": cookie(f.post("hal", dirPass, ""), "__Host-admin").Value}

	// A directory account sets up a second factor like a local account. The
	// service cannot change its password, so the form asks for the name and
	// the password the account signs in with.
	page := f.request("GET", "/admin/account", hal, nil).Body.String()
	shown := keyOnPage.FindStringSubmatch(page)
	if shown == nil || !qrOnPage.MatchString(page) || strings.Contains(page, "<h2>Change Password</h2>") || !strings.Contains(page, `<label>Username <input name="name" required`) || strings.Contains(page, "Two-factor authentication is required. Set it up to continue.") {
		t.Fatalf("the account page of a directory account must show a second factor key, its QR code and a Username field, and must not show Change Password or the notice that the factor is required: %s", page)
	}

	// The Administrator requires a second factor for everyone who signs in
	// with a password.
	form := f.directoryForm(f.sources.Settings().LDAP.Port, f.sources.Settings().LDAP.CA)
	form.Del("ldap_password")
	form.Set("factor", "on")
	if w := f.request("POST", "/admin/sources", admin, form); w.Code != http.StatusOK {
		t.Fatalf("requiring a second factor with POST /admin/sources: status %d, body %s, want 200", w.Code, w.Body)
	}
	for who, session := range map[string]map[string]string{"the local Administrator": admin, "the directory Host": hal} {
		if w := f.request("GET", "/admin/visits", session, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/account" {
			t.Errorf("GET /admin/visits as %s without a second factor: status %d, Location %q, want 303 to /admin/account", who, w.Code, w.Header().Get("Location"))
		}
		page := f.request("GET", "/admin/account", session, nil).Body.String()
		if !strings.Contains(page, "Two-factor authentication is required. Set it up to continue.") || strings.Contains(page, "<nav") || !keyOnPage.MatchString(page) {
			t.Errorf("%s: the account page does not show the notice that the factor is required and a setup key, or shows the navigation: %s", who, page)
		}
	}
	// Entra ID accounts use Entra ID's own second factor.
	if w := f.request("GET", "/admin/visits", entra, nil); w.Code != http.StatusOK {
		t.Errorf("GET /admin/visits as an Entra ID account while a second factor is required: status %d, want 200", w.Code)
	}

	// Once the factor is set up, the account can continue, and its next
	// sign-in requires the code.
	key, _ := auth.ParseKey(shown[1])
	// A directory account enables it with the name and the password it signs
	// in with. Another person's credentials are rejected, even if valid.
	on := func(name, password string) (int, string) {
		w := f.request("POST", "/admin/account", hal, url.Values{"action": {"factor-on"}, "key": {shown[1]}, "code": {auth.Code(key, f.now)}, "name": {name}, "current": {password}})
		return w.Code, w.Body.String()
	}
	for _, try := range [][2]string{{"hal", "not the password"}, {"hal", ""}, {"", dirPass}, {"ann", dirPass}} {
		if code, body := on(try[0], try[1]); code != http.StatusBadRequest || !strings.Contains(body, "Incorrect username or password.") {
			t.Errorf("enabling Hal's second factor with the name %q and the password %q: status %d, body %s, want 400 and \"Incorrect username or password.\"", try[0], try[1], code, body)
		}
	}
	if code, body := on("Hal@lab.test", dirPass); code != http.StatusOK {
		t.Fatalf("enabling Hal's second factor with his own name and password: status %d, body %s, want 200", code, body)
	}
	if w := f.request("GET", "/admin/visits", hal, nil); w.Code != http.StatusOK {
		t.Errorf("GET /admin/visits as Hal after he set up the second factor: status %d, want 200", w.Code)
	}
	f.now = f.now.Add(10 * time.Minute)
	if w := f.post("hal", dirPass, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("Hal's sign-in without the verification code: status %d, want 401", w.Code)
	}
	if w := f.post("hal", dirPass, auth.Code(key, f.now)); w.Code != http.StatusSeeOther {
		t.Errorf("Hal's sign-in with the verification code: status %d, want 303", w.Code)
	}
	// The store keeps the key on the directory user across sign-ins.
	users, _ := f.store.Users(ctx, "", 0)
	if !slices.ContainsFunc(users, func(u store.User) bool { return u.Name == "Hal Host" && string(u.TOTPKey) == string(key) }) {
		t.Error("the store did not keep the directory user's second factor key across sign-ins")
	}
}

// Two servers of one directory: either one can serve a sign-in and a sync,
// and a sync reports the server that is down.
func TestSecondaryLDAPServerFailover(t *testing.T) {
	t.Parallel()
	f := setup(t)
	certificate, authority, err := ldaptest.Authority("127.0.0.1", "127.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	listen := func(address string) *ldaptest.Server {
		t.Helper()
		server, err := ldaptest.Listen(address, certificate, directoryEntries()...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(server.Close)
		return server
	}
	first := listen("127.0.0.1:0")
	port := strconv.Itoa(first.Port())
	second := listen("127.0.0.2:" + port)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	form := f.directoryForm(first.Port(), authority)
	save := func(secondary string) (int, string) {
		form.Set("ldap_secondary", secondary)
		w := f.request("POST", "/admin/sources", session, form)
		return w.Code, w.Body.String()
	}
	for secondary, want := range map[string]string{
		"127.0.0.1": "Secondary hostname must differ from the hostname",
		"dc 2":      "Secondary hostname must be a valid hostname",
	} {
		if code, body := save(secondary); code != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Errorf("saving the secondary hostname %q: status %d, body %s, want 400 and the error message for this hostname", secondary, code, body)
		}
	}
	const found = "Successfully synchronized 2 administrators and 2 hosts from Active Directory."
	if code, body := save("127.0.0.2"); code != http.StatusOK || !strings.Contains(body, found) || strings.Contains(body, "did not respond") ||
		!strings.Contains(body, `name="ldap_secondary" value="127.0.0.2"`) {
		t.Fatalf("saving two servers: status %d, body %s, want 200, the sync result and no \"did not respond\"", code, body)
	}
	// Both servers were contacted: the sync used the first, and each was
	// also tested on its own.
	if len(first.Binds()) == 0 || len(second.Binds()) == 0 {
		t.Errorf("binds after the save: first server %v, second server %v, want at least one on each", first.Binds(), second.Binds())
	}
	sync := func() (int, string) {
		w := f.request("POST", "/admin/users", session, url.Values{"action": {"sync"}})
		return w.Code, w.Body.String()
	}

	// The first server goes down. The second serves a sign-in and a sync,
	// and the sync reports that the first is down and raises the alert.
	first.Close()
	if w := f.post("hal", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Fatalf("a sign-in while the first server is down: status %d, want 303", w.Code)
	}
	second.Set(append(directoryEntries(), person("hana", "Hana Host", reception))...)
	code, body := sync()
	if code != http.StatusBadGateway || !strings.Contains(body, "Successfully synchronized 2 administrators and 3 hosts from Active Directory.") ||
		!strings.Contains(body, "Failed to connect to server 127.0.0.1: the server is unreachable") || !strings.Contains(body, "<strong>Hana Host</strong>") {
		t.Errorf("a sync while the first server is down: status %d, body %s, want 502, 3 Hosts found through the second server and \"Failed to connect to server 127.0.0.1: the server is unreachable\"", code, body)
	}
	if !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Error("the web.DirectoryFailed alert is not raised while one server is down")
	}

	// The first server is back and the second goes down: the first serves
	// again.
	first = listen("127.0.0.1:" + port)
	if code, body := sync(); code != http.StatusOK || strings.Contains(body, "did not respond") || slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("a sync with both servers up again: status %d, alerts %v, body %s, want 200, no \"did not respond\" and no web.DirectoryFailed alert", code, f.alerts.List(), body)
	}
	second.Close()
	if w := f.post("holly", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Errorf("a sign-in while the second server is down: status %d, want 303", w.Code)
	}
	if code, body := sync(); code != http.StatusBadGateway || !strings.Contains(body, "Failed to connect to server 127.0.0.2") {
		t.Errorf("a sync while the second server is down: status %d, body %s, want 502 and \"Failed to connect to server 127.0.0.2\"", code, body)
	}

	// Both servers down: no directory user can sign in, and the sync
	// reports it.
	first.Close()
	if w := f.post("hal", dirPass, ""); w.Code == http.StatusSeeOther {
		t.Error("a directory sign-in succeeded while both servers are down")
	}
	// The directory as a whole failed, which the result says once: the two
	// servers are not also reported one by one.
	if code, body := sync(); code != http.StatusBadGateway || !strings.Contains(body, "Failed to connect to Active Directory") || strings.Contains(body, "Server 127.0.0.") {
		t.Errorf("a sync while both servers are down: status %d, body %s, want 502, \"Failed to connect to Active Directory\" and no line for a single server", code, body)
	}
}

// Sync directories, on the Users and the Authentication page, runs the daily
// directory sync on demand. It saves nothing from either page.
func TestSyncButtonRunsDirectorySync(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, session := f.directory()
	pages := []string{"/admin/users", "/admin/sources"}
	const button = `<button name="action" value="sync" form="sync">`
	before := f.sources.Settings()
	for i, path := range pages {
		if page := f.request("GET", path, session, nil).Body.String(); !strings.Contains(page, button) || !strings.Contains(page, `<form id="sync" method="post" action="`+path+`" hidden>`) {
			t.Errorf("%s does not show the Sync button and its form: %s", path, page)
		}
		// A user joins the Hosts group in the directory, and the sync finds
		// them.
		joined := fmt.Sprintf("Joined %d", i)
		server.Set(append(directoryEntries(), person(strings.ToLower(strings.ReplaceAll(joined, " ", "")), joined, reception))...)
		w := f.request("POST", path, session, url.Values{"action": {"sync"}})
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully synchronized 2 administrators and 3 hosts from Active Directory.") {
			t.Errorf("a sync from %s: status %d, body %s, want 200 and 2 administrators and 3 hosts", path, w.Code, w.Body)
		}
		if page := f.request("GET", "/admin/users", session, nil).Body.String(); !strings.Contains(page, "<strong>"+joined+"</strong>") {
			t.Errorf("after a sync from %s the Users page does not list %s", path, joined)
		}
	}
	if !reflect.DeepEqual(f.sources.Settings(), before) || !f.sources.HasPassword() {
		t.Errorf("a sync changed the stored settings or removed the stored password: %+v", f.sources.Settings())
	}
	if !strings.Contains(f.logs.String(), `"sources":"sync"`) {
		t.Error("the log does not contain \"sources\":\"sync\"")
	}

	// A directory that does not respond is reported as a problem on the page
	// that started the sync, and raises the alert.
	server.Close()
	for _, path := range pages {
		w := f.request("POST", path, session, url.Values{"action": {"sync"}})
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "Failed to connect to Active Directory") || !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
			t.Errorf("a sync from %s while the directory is down: status %d, alerts %v, want 502, \"Failed to connect to Active Directory\" and the web.DirectoryFailed alert", path, w.Code, f.alerts.List())
		}
	}

	// With the directory disabled there is no button, and a sync request
	// sent anyway syncs nothing.
	if w := f.request("POST", "/admin/sources", session, url.Values{}); w.Code != http.StatusOK || f.sources.Settings().LDAP.On {
		t.Fatalf("disabling both sources: status %d, body %s, want 200 and Active Directory disabled", w.Code, w.Body)
	}
	for _, path := range pages {
		if page := f.request("GET", path, session, nil).Body.String(); strings.Contains(page, `value="sync"`) || strings.Contains(page, `id="sync"`) {
			t.Errorf("%s shows the Sync button while no directory is enabled", path)
		}
		w := f.request("POST", path, session, url.Values{"action": {"sync"}})
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "No directory is enabled.") {
			t.Errorf("a sync from %s while no directory is enabled: status %d, body %s, want 409 and \"No directory is enabled.\"", path, w.Code, w.Body)
		}
	}
}

// One directory sync runs at a time. Sync directories and the sync of a save
// that arrive while a sync is in progress are refused with a notice: they
// read nothing, leave the alert as it was and do not disturb the sync in
// progress. Once that sync has ended, the next one runs.
func TestSyncWhileASyncIsInProgressIsRefused(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, session := f.directory()
	// A server that accepts connections and never answers holds a sync at
	// Active Directory until the sync is canceled.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	reached := make(chan struct{}, 1)
	go func() {
		var held []net.Conn
		defer func() {
			for _, conn := range held {
				conn.Close()
			}
		}()
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			held = append(held, conn)
			select {
			case reached <- struct{}{}:
			default:
			}
		}
	}()
	settings := f.sources.Settings()
	authority := settings.LDAP.CA
	settings.LDAP.Port = silent.Addr().(*net.TCPAddr).Port
	if err := f.sources.Save(settings, ""); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := make(chan error, 1)
	go func() {
		_, err := f.admin.ReadDirectory(ctx)
		first <- err
	}()
	select {
	case <-reached:
	case err := <-first:
		t.Fatalf("the sync that the silent server should hold ended with the error %v", err)
	}

	alerts := f.alerts.List()
	const busy = "Failed to synchronize the directories: a synchronization is already in progress."
	for _, path := range []string{"/admin/users", "/admin/sources"} {
		w := f.request("POST", path, session, url.Values{"action": {"sync"}})
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), busy) || strings.Contains(w.Body.String(), "Successfully synchronized") {
			t.Errorf("Sync directories on %s while a sync is in progress: status %d, body %s; want 409, %q and no result", path, w.Code, w.Body, busy)
		}
	}
	// The save itself is stored; only its sync is refused.
	w := f.request("POST", "/admin/sources", session, f.directoryForm(server.Port(), authority))
	if body := w.Body.String(); w.Code != http.StatusConflict || !strings.Contains(body, "Successfully saved the settings.") || !strings.Contains(body, busy) ||
		f.sources.Settings().LDAP.Port != server.Port() {
		t.Errorf("a save of the Authentication page while a sync is in progress: status %d, port %d, body %s; want 409, the settings saved with the port %d, and %q",
			w.Code, f.sources.Settings().LDAP.Port, body, server.Port(), busy)
	}
	if now := f.alerts.List(); !slices.Equal(now, alerts) {
		t.Errorf("the refused syncs changed the alerts from %v to %v", alerts, now)
	}
	if !strings.Contains(f.logs.String(), ErrSyncInProgress.Error()) {
		t.Errorf("the log does not record why the sync was refused: %s", f.logs)
	}

	select {
	case err := <-first:
		t.Fatalf("the sync in progress ended with the error %v before it was canceled", err)
	default:
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Errorf("the canceled sync returned %v, want context.Canceled", err)
	}
	w = f.request("POST", "/admin/users", session, url.Values{"action": {"sync"}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully synchronized 2 administrators and 2 hosts from Active Directory.") {
		t.Errorf("Sync directories after the sync in progress ended: status %d, body %s; want 200 and 2 administrators and 2 hosts", w.Code, w.Body)
	}
}

func TestDirectorySyncRemovesUsersWhoNeverSignedIn(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, _ := f.directory()
	ctx := t.Context()
	names := func() []string {
		var list []string
		users, _ := f.store.Users(ctx, "", 0)
		for _, user := range users {
			if user.Source == store.SourceLDAP {
				list = append(list, user.Name+" "+user.Role)
			}
		}
		slices.Sort(list)
		return list
	}
	if got := names(); !slices.Equal(got, []string{"Ann Admin administrator", "Bo Both administrator", "Hal Host host", "Holly Host host"}) {
		t.Fatalf("directory users after the first sync: %v, want Ann and Bo as administrators and Hal and Holly as hosts", got)
	}
	// Hal signs in; Holly never does. Both leave the group, and Hana joins.
	// Ann also signs in, and then becomes a Host in the directory. So does
	// Bo, who never signed in.
	for _, name := range []string{"hal", "ann"} {
		if w := f.post(name, dirPass, ""); w.Code != http.StatusSeeOther {
			t.Fatalf("sign-in of the directory user %s: status %d, body %s; want 303", name, w.Code, w.Body)
		}
	}
	var entries []ldaptest.Entry
	for _, entry := range directoryEntries() {
		if !slices.ContainsFunc([]string{"Hal Host", "Holly Host", "Ann Admin", "Bo Both"}, func(name string) bool { return strings.HasPrefix(entry.DN, "CN="+name+",") }) {
			entries = append(entries, entry)
		}
	}
	server.Set(append(entries, person("hal", "Hal Host"), person("holly", "Holly Host"), person("hana", "Hana Host", reception),
		person("ann", "Ann Admin", hosts), person("both", "Bo Both", hosts))...)
	if read, err := f.admin.ReadDirectory(ctx); err != nil || readOf(read, store.SourceLDAP).Hosts != 3 || readOf(read, store.SourceLDAP).Administrators != 0 {
		t.Fatalf("the directory sync: %+v, error %v, want 3 Hosts and 0 Administrators from Active Directory", read, err)
	}
	// Everyone listed has the role of the directory's list, whether or not
	// they have signed in. Users who signed in and are no longer listed
	// keep their row.
	if got := names(); !slices.Equal(got, []string{"Ann Admin host", "Bo Both host", "Hal Host host", "Hana Host host"}) {
		t.Errorf("directory users after the second sync: %v, want Ann and Bo as hosts, Hal kept, Holly removed and Hana added", got)
	}
	// A failed sync changes nothing and raises the alert.
	server.Close()
	if _, err := f.admin.ReadDirectory(ctx); err == nil || !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("a sync while the directory is down: error %v, alerts %v, want an error and the web.DirectoryFailed alert", err, f.alerts.List())
	}
	if got := names(); len(got) != 4 {
		t.Errorf("directory users after a failed sync: %v, want the same 4", got)
	}
}

// A canceled sync, as when a browser leaves the page before the answer,
// learns nothing about the directories. The alert and the directories it
// names stay as the last complete sync set them.
func TestCanceledSyncLeavesTheAlertAsItWas(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, session := f.directory()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	banner := func() string {
		t.Helper()
		page := f.request("GET", "/admin/visits", session, nil).Body.String()
		_, after, found := strings.Cut(page, `role="alert">The last synchronization of `)
		if !found {
			return ""
		}
		names, _, _ := strings.Cut(after, " failed")
		return names
	}

	if _, err := f.admin.ReadDirectory(canceled); !errors.Is(err, context.Canceled) || slices.Contains(f.alerts.List(), web.DirectoryFailed) || banner() != "" {
		t.Errorf("a canceled sync after a sync that succeeded: error %v, alerts %v, banner names %q; want context.Canceled and no web.DirectoryFailed alert", err, f.alerts.List(), banner())
	}
	users, err := f.store.Users(t.Context(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(users, func(user store.User) bool { return user.Name == "Holly Host" }) {
		t.Errorf("after a canceled sync, Holly Host, who never signed in, is not a user any more: %+v", users)
	}

	// Only Active Directory fails. A canceled sync after that neither
	// clears the alert nor adds Entra ID to what it names.
	server.Close()
	if _, err := f.admin.ReadDirectory(t.Context()); err == nil || banner() != "Active Directory" {
		t.Fatalf("a sync while Active Directory is down: error %v, banner names %q; want an error and a banner that names Active Directory", err, banner())
	}
	if _, err := f.admin.ReadDirectory(canceled); !errors.Is(err, context.Canceled) || !slices.Contains(f.alerts.List(), web.DirectoryFailed) || banner() != "Active Directory" {
		t.Errorf("a canceled sync after a sync that failed: error %v, alerts %v, banner names %q; want context.Canceled, the web.DirectoryFailed alert and a banner that still names Active Directory alone", err, f.alerts.List(), banner())
	}
}

// renamed returns the directory's entries after a group is renamed or moved
// to another organizational unit: its members belong to it under the new
// distinguished name, and the old name names nothing.
func renamed(entries []ldaptest.Entry, group, to string) []ldaptest.Entry {
	after := slices.Clone(entries)
	for i, entry := range after {
		if entry.DN == group {
			after[i].DN = to
		}
		after[i].MemberOf = slices.Clone(entry.MemberOf)
		for at, of := range after[i].MemberOf {
			if of == group {
				after[i].MemberOf[at] = to
			}
		}
	}
	return after
}

// The Hosts group is moved in Active Directory, so the distinguished name on
// the Authentication page names nothing. A search for the members of such a
// name answers as it does for an empty group. The sync must not read that as
// an empty list: it would delete every Host who has not signed in yet, with
// the sites assigned to them.
func TestSyncKeepsAccountsWhenASignInGroupNoLongerExists(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, session := f.directory()
	ctx := t.Context()
	const (
		staff = "CN=New York Staff,OU=Groups," + base
		moved = "CN=Kiosk Hosts,OU=Moved," + base
	)
	entries := append(directoryEntries(), ldaptest.Group(staff), person("grace", "Grace Hopper", staff))
	server.Set(entries...)
	form := f.directoryForm(server.Port(), mustAuthorityOf(t, f))
	form.Set("ldap_suggest_NYC", staff)
	if w := f.request("POST", "/admin/sources", session, form); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully synchronized suggestion group members: NYC 1.") {
		t.Fatalf("saving a suggestion group for NYC: status %d, body %s, want 200 and \"Successfully synchronized suggestion group members: NYC 1.\"", w.Code, w.Body)
	}
	// Holly is a Host who has never signed in, and an Administrator assigned
	// her a site in advance.
	holly, err := f.store.UserBySubject(ctx, store.SourceLDAP, subjectOf(t, f, "Holly Host"))
	if err != nil || !holly.SeenAt.IsZero() {
		t.Fatalf("Holly's account after the first sync: %+v, error %v, want an account that has never signed in", holly, err)
	}
	if err := f.store.SetUserSites(ctx, holly.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	accounts := func() string {
		t.Helper()
		var list []string
		users, err := f.store.Users(ctx, "", 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, user := range users {
			if user.Source == store.SourceLDAP {
				list = append(list, user.Name+" "+user.Role)
			}
		}
		slices.Sort(list)
		return strings.Join(list, "; ")
	}
	const before = "Ann Admin administrator; Bo Both administrator; Hal Host host; Holly Host host"
	if got := accounts(); got != before {
		t.Fatalf("directory accounts after the first sync: %q, want %q", got, before)
	}

	// The group is moved, and the site's group gets a member.
	server.Set(append(renamed(entries, hosts, moved), person("katherine", "Katherine Johnson", staff))...)
	w := f.request("POST", "/admin/users", session, url.Values{"action": {"sync"}})
	const gone = "Failed to synchronize the Hosts group from Active Directory: the group does not exist. The previous list is kept."
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), gone) {
		t.Errorf("a sync after the Hosts group was moved: status %d, body %s, want 502 and %q", w.Code, w.Body, gone)
	}
	// Nobody is deleted, and nobody loses a site.
	if got := accounts(); got != before {
		t.Errorf("directory accounts after the Hosts group was moved: %q, want the same accounts, %q", got, before)
	}
	if now, err := f.store.User(ctx, holly.ID); err != nil || !slices.Equal(now.Sites, []string{"NYC"}) {
		t.Errorf("Holly's account after the Hosts group was moved: %+v, error %v, want the account with its site NYC", now, err)
	}
	// The alert is raised and names the directory, and the log names the
	// group.
	if !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("alerts after the Hosts group was moved: %v, want web.DirectoryFailed", f.alerts.List())
	}
	if page := f.request("GET", "/admin/visits", session, nil).Body.String(); !strings.Contains(page, `role="alert">The last synchronization of Active Directory failed, or a server did not respond.`) {
		t.Errorf("the alert banner on /admin/visits does not name Active Directory: %s", page)
	}
	if !strings.Contains(f.logs.String(), "Active Directory: the Hosts group: the group does not exist") {
		t.Errorf("the log does not name the group that does not exist: %s", f.logs)
	}
	// Every other group is still read: the site's group, with its new
	// member, and the other directory.
	if !strings.Contains(w.Body.String(), "Successfully synchronized suggestion group members: NYC 2.") || !strings.Contains(w.Body.String(), "Successfully synchronized 1 administrator and 0 hosts from Entra ID.") {
		t.Errorf("the sync after the Hosts group was moved did not read the site's group or Entra ID: %s", w.Body)
	}
	if names, err := f.store.Suggestions(ctx, "NYC"); err != nil || strings.Join(names, "; ") != "Grace Hopper; Holly Host; Katherine Johnson" {
		t.Errorf("suggestions for NYC after the Hosts group was moved: %v, error %v, want Grace Hopper, Holly Host and Katherine Johnson", names, err)
	}

	// With the group's new name on the page, the sync succeeds and the alert
	// clears.
	form.Set("ldap_hosts", moved)
	form.Set("ldap_password", "")
	if w := f.request("POST", "/admin/sources", session, form); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully synchronized 2 administrators and 2 hosts from Active Directory.") || slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("saving the Hosts group's new name: status %d, alerts %v, body %s, want 200, 2 administrators and 2 hosts, and no web.DirectoryFailed alert", w.Code, f.alerts.List(), w.Body)
	}
	if now, err := f.store.User(ctx, holly.ID); err != nil || !slices.Equal(now.Sites, []string{"NYC"}) {
		t.Errorf("Holly's account after the group's new name was saved: %+v, error %v, want the account with its site NYC", now, err)
	}
}

// A site's suggestion group that does not exist in Active Directory is
// skipped: the site keeps the names of the last sync, and the next site's
// group is still read.
func TestSyncKeepsSuggestionsWhenASiteGroupNoLongerExists(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, session := f.directory()
	ctx := t.Context()
	const (
		newYork = "CN=New York Staff,OU=Groups," + base
		stLouis = "CN=St. Louis Staff,OU=Groups," + base
	)
	entries := append(directoryEntries(), ldaptest.Group(newYork), ldaptest.Group(stLouis),
		person("grace", "Grace Hopper", newYork), person("alan", "Alan Turing", stLouis))
	server.Set(entries...)
	form := f.directoryForm(server.Port(), mustAuthorityOf(t, f))
	form.Set("ldap_suggest_NYC", newYork)
	form.Set("ldap_suggest_STL", stLouis)
	if w := f.request("POST", "/admin/sources", session, form); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully synchronized suggestion group members: NYC 1, STL 1.") {
		t.Fatalf("saving a suggestion group for each site: status %d, body %s, want 200 and \"Successfully synchronized suggestion group members: NYC 1, STL 1.\"", w.Code, w.Body)
	}
	suggested := func(site string) string {
		t.Helper()
		names, err := f.store.Suggestions(ctx, site)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, "; ")
	}

	// The group of NYC is renamed, and the group of STL gets a member.
	server.Set(append(renamed(entries, newYork, "CN=NYC Staff,OU=Groups,"+base), person("katherine", "Katherine Johnson", stLouis))...)
	w := f.request("POST", "/admin/sources", session, url.Values{"action": {"sync"}})
	const gone = "Failed to synchronize the suggestion group for NYC from Active Directory: the group does not exist. The previous list is kept."
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), gone) || !strings.Contains(w.Body.String(), "Successfully synchronized suggestion group members: STL 2.") {
		t.Errorf("a sync after the group of NYC was renamed: status %d, body %s, want 502, %q and \"Successfully synchronized suggestion group members: STL 2.\"", w.Code, w.Body, gone)
	}
	if nyc, stl := suggested("NYC"), suggested("STL"); nyc != "Grace Hopper" || stl != "Alan Turing; Katherine Johnson" {
		t.Errorf("suggestions after the group of NYC was renamed: NYC %q, STL %q, want NYC unchanged (Grace Hopper) and Katherine Johnson added for STL", nyc, stl)
	}
	if _, err := f.admin.ReadDirectory(ctx); !errors.Is(err, auth.ErrNoGroup) || errors.Is(err, auth.ErrUnavailable) || !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("the sync after the group of NYC was renamed: error %v, alerts %v, want auth.ErrNoGroup, not auth.ErrUnavailable, and the web.DirectoryFailed alert", err, f.alerts.List())
	}
}

func TestEntraIDAssignsRoleAndCanBeDisabled(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.local("boss", store.RoleAdministrator)
	f.checkIn(1, "Jane Doe", "Acme", f.now)

	// Membership of the Hosts group makes a user a Host, with no site yet,
	// identified by the account's object ID in the tenant. The token's
	// display name becomes the Host's name, not the email address.
	f.plays("host@example.com", "Hedy Host", hostGroup)
	host := f.signIn()
	user, err := f.store.UserBySubject(ctx, store.SourceOIDC, oidctest.ObjectID("host@example.com"))
	if err != nil || user.Role != store.RoleHost || user.Name != "Hedy Host" || user.SignIn != "host@example.com" {
		t.Fatalf("the user after a sign-in as a member of the Hosts group: %+v, error %v, want a host named Hedy Host with the sign-in name host@example.com", user, err)
	}
	if w := f.request("GET", "/admin/nda", host, nil); w.Code != http.StatusForbidden {
		t.Errorf("GET /admin/nda as a Host from Entra ID: status %d, want 403", w.Code)
	}
	if err := f.store.SetUserSites(ctx, user.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	// The site's tablet suggests its Host by that name.
	if names, err := f.store.Suggestions(ctx, "NYC"); err != nil || !slices.Equal(names, []string{"Hedy Host"}) {
		t.Errorf("suggestions for NYC: %v, error %v, want only Hedy Host", names, err)
	}
	// Membership of both groups makes an Administrator, and the sites are
	// kept in case the role is removed again.
	f.plays("host@example.com", "Hedy Host", hostGroup, adminGroup)
	f.signIn()
	if now, _ := f.store.User(ctx, user.ID); !now.Administrator() || !slices.Equal(now.Sites, []string{"NYC"}) {
		t.Errorf("the user after a sign-in as a member of both groups: %+v, want an Administrator who keeps the site NYC", now)
	}
	if asked := f.provider.Asked("membership"); asked != 2 {
		t.Errorf("group membership requests to Microsoft Graph for two sign-ins: %d, want 2", asked)
	}
	if names, err := f.store.Suggestions(ctx, "NYC"); err != nil || len(names) != 0 {
		t.Errorf("suggestions for NYC after its Host became an Administrator: %v, error %v, want none", names, err)
	}

	// With Entra ID disabled, the sign-in page offers no Microsoft sign-in
	// and the route starts none. Existing sessions stay signed in.
	session := f.as("boss")
	if w := f.request("POST", "/admin/sources", session, url.Values{"oidc_admins": {adminGroup}, "oidc_hosts": {hostGroup}}); w.Code != http.StatusOK {
		t.Fatalf("disabling Entra ID: status %d, body %s, want 200", w.Code, w.Body)
	}
	if page := f.request("GET", "/admin/login", nil, nil).Body.String(); strings.Contains(page, "Microsoft") {
		t.Error("the sign-in page still offers Microsoft sign-in while Entra ID is disabled")
	}
	if w := f.request("GET", "/admin/login/oidc", nil, nil); w.Code != http.StatusNotFound || cookie(w, "__Host-login") != nil {
		t.Errorf("GET /admin/login/oidc while Entra ID is disabled: status %d, want 404 and no __Host-login cookie", w.Code)
	}
	if w := f.request("GET", "/admin/visits", host, nil); w.Code != http.StatusOK {
		t.Errorf("GET /admin/visits with a session created before Entra ID was disabled: status %d, want 200", w.Code)
	}
}

func TestSiteSuggestionsComeFromSuggestionGroup(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, session := f.directory()
	ctx := t.Context()
	const (
		staff     = "CN=New York Staff,OU=Groups," + base
		engineers = "CN=Engineers,OU=Groups," + base
	)
	people := append(directoryEntries(),
		ldaptest.Group(staff),
		ldaptest.Group(engineers, staff),
		person("grace", "Grace Hopper", staff),
		person("alan", "Alan Turing", engineers),
		person("retired", "Rhea Tired", staff).Disabled(),
	)
	server.Set(people...)
	form := func(group string) url.Values {
		v := f.directoryForm(server.Port(), mustAuthorityOf(t, f))
		v.Set("ldap_password", "")
		v.Set("ldap_suggest_NYC", group)
		v.Set("ldap_suggest_XXX", staff)
		return v
	}
	suggested := func(site string) string {
		t.Helper()
		names, err := f.store.Suggestions(ctx, site)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, "; ")
	}

	// A group that is not a distinguished name is rejected, and the error
	// names its site.
	if w := f.request("POST", "/admin/sources", session, form("New York Staff")); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "Suggestion group DN for NYC must be a valid distinguished name") ||
		!strings.Contains(w.Body.String(), `name="ldap_suggest_NYC" value="New York Staff"`) {
		t.Fatalf("saving a suggestion group that is not a distinguished name: status %d, body %s, want 400, an error that names NYC and the form returned with the value", w.Code, w.Body)
	}

	// Once saved, the group is read immediately: its enabled members,
	// including nested groups, by display name. A site without a configured
	// group gets no suggestions.
	w := f.request("POST", "/admin/sources", session, form(staff))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully synchronized suggestion group members: NYC 2.") ||
		!strings.Contains(w.Body.String(), `name="ldap_suggest_NYC" value="`+staff+`"`) || !strings.Contains(w.Body.String(), `name="ldap_suggest_STL" value=""`) {
		t.Fatalf("saving a suggestion group for NYC: status %d, body %s, want 200 and \"Successfully synchronized suggestion group members: NYC 2.\"", w.Code, w.Body)
	}
	if got := f.sources.Settings().LDAP.Suggest; len(got) != 1 || got["NYC"] != staff {
		t.Errorf("the stored suggestion groups: %v, want only the group for NYC", got)
	}
	if got := suggested("NYC"); got != "Alan Turing; Grace Hopper" {
		t.Errorf("suggestions for NYC: %q, want \"Alan Turing; Grace Hopper\"", got)
	}
	if got := suggested("STL"); got != "" {
		t.Errorf("suggestions for STL: %q, want none", got)
	}
	// A Host of the site is also suggested, whatever groups the Host is in.
	hal, err := f.store.UserBySubject(ctx, store.SourceLDAP, subjectOf(t, f, "Hal Host"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetUserSites(ctx, hal.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	if got := suggested("NYC"); got != "Alan Turing; Grace Hopper; Hal Host" {
		t.Errorf("suggestions for NYC after Hal was assigned to the site: %q, want the two group members and Hal Host", got)
	}

	// The daily sync picks up changes to the group.
	server.Set(append(people, person("katherine", "Katherine Johnson", staff))...)
	if read, err := f.admin.ReadDirectory(ctx); err != nil || len(read.Suggested) != 1 || read.Suggested[0] != (SitePeople{Site: "NYC", People: 3}) {
		t.Fatalf("the directory sync: %+v, error %v, want 3 suggested people for NYC", read, err)
	}
	if got := suggested("NYC"); got != "Alan Turing; Grace Hopper; Hal Host; Katherine Johnson" {
		t.Errorf("suggestions for NYC after the next sync: %q, want Katherine Johnson added", got)
	}

	// A group with more than a thousand members is not read: the names from
	// the last sync are kept, and the alert reports that the sync failed.
	crowd := slices.Clone(people)
	for i := range auth.MaxPeople + 1 {
		crowd = append(crowd, person(fmt.Sprintf("p%d", i), fmt.Sprintf("Person %04d", i), staff))
	}
	server.Set(crowd...)
	if _, err := f.admin.ReadDirectory(ctx); !errors.Is(err, auth.ErrTooMany) || !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("a sync of a suggestion group with more than 1000 members: error %v, alerts %v, want auth.ErrTooMany and the web.DirectoryFailed alert", err, f.alerts.List())
	}
	if got := suggested("NYC"); got != "Alan Turing; Grace Hopper; Hal Host; Katherine Johnson" {
		t.Errorf("suggestions for NYC after a failed sync: %q, want the list of the last successful sync", got)
	}
	if w := f.request("POST", "/admin/sources", session, form(staff)); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "the suggestion group for NYC from Active Directory: the group has more than 1,000 members") || strings.Contains(w.Body.String(), "Failed to connect to Active Directory") {
		t.Errorf("saving while the suggestion group has more than 1000 members: status %d, body %s, want 502, \"the suggestion group for NYC from Active Directory: the group has more than 1,000 members\" and no \"Failed to connect to Active Directory\"", w.Code, w.Body)
	}

	// Without a group the site suggests only its Hosts, and the alert clears.
	if w := f.request("POST", "/admin/sources", session, form("")); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "The tablet at") {
		t.Fatalf("saving without a suggestion group: status %d, body %s, want 200 and no \"The tablet at\"", w.Code, w.Body)
	}
	if got := suggested("NYC"); got != "Hal Host" || slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("suggestions for NYC without a suggestion group: %q, alerts %v, want only Hal Host and no web.DirectoryFailed alert", got, f.alerts.List())
	}

	// Disabling a directory removes all of its people from the suggestions.
	server.Set(people...)
	if w := f.request("POST", "/admin/sources", session, form(staff)); w.Code != http.StatusOK || suggested("NYC") != "Alan Turing; Grace Hopper; Hal Host" {
		t.Fatalf("saving the suggestion group again: status %d, suggestions for NYC %q, want 200 and \"Alan Turing; Grace Hopper; Hal Host\"", w.Code, suggested("NYC"))
	}
	off := form(staff)
	off.Del("ldap_on")
	if w := f.request("POST", "/admin/sources", session, off); w.Code != http.StatusOK {
		t.Fatalf("disabling Active Directory: status %d, body %s, want 200", w.Code, w.Body)
	}
	if got := suggested("NYC"); got != "Hal Host" {
		t.Errorf("suggestions for NYC while Active Directory is disabled: %q, want only Hal Host", got)
	}
}

// subjectOf returns the subject (the directory's own identifier) of the user
// with the given display name.
func subjectOf(t *testing.T, f *fixture, name string) string {
	t.Helper()
	users, err := f.store.Users(t.Context(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range users {
		if user.Name == name {
			return user.Subject
		}
	}
	t.Fatalf("no user named %s", name)
	return ""
}

// mustAuthorityOf returns the CA certificate the fixture's directory was
// enabled with.
func mustAuthorityOf(t *testing.T, f *fixture) string {
	t.Helper()
	return f.sources.Settings().LDAP.CA
}

func TestOversizedSourcesFormChangesNothing(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	before := f.sources.Settings()
	// If the parse error were ignored, a form over the limit would read as
	// one with every box empty, and would be saved with both sources off.
	w := f.request("POST", "/admin/sources", session, url.Values{"ldap_ca": {strings.Repeat("A", web.MaxBody)}})
	if w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "No Changes Saved") {
		t.Errorf("POST /admin/sources with a form over the request size limit: status %d, want 413 and \"No Changes Saved\"", w.Code)
	}
	if !reflect.DeepEqual(f.sources.Settings(), before) || !before.OIDC.On {
		t.Error("the oversized form changed the stored settings, or Entra ID was not enabled before it was sent")
	}
}

// The check of a form before its handler runs does not read a multipart
// body, and a handler that read the fields of one that is cut short would
// see every field empty. Only the routes that take a file accept such a
// form.
func TestMultipartFormIsRefusedOnARouteThatTakesNoFile(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	before, general := f.sources.Settings(), f.settings.Get()
	refused := func(what string, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusUnsupportedMediaType || !strings.Contains(w.Body.String(), "No Changes Saved") ||
			!strings.Contains(w.Body.String(), "The form was submitted in a format that this page does not accept.") {
			t.Errorf("%s: status %d, body %s; want 415, \"No Changes Saved\" and \"The form was submitted in a format that this page does not accept.\"", what, w.Code, w.Body)
		}
	}
	// A complete multipart form, and one that is cut off after its headers.
	refused("POST /admin/sources with a multipart form", f.sendForm("/admin/sources", session, field("factor", "on")))
	refused("POST /admin/settings with a multipart form", f.sendForm("/admin/settings", session, field("organization", "Example Aerospace")))
	refused("POST /admin/sources with a multipart form that is cut off", f.request("POST", "/admin/sources", session, nil, func(r *http.Request) {
		const cut = "--BOUNDARY\r\nContent-Disposition: form-data; name=\"oidc_on\"\r\n\r\no"
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(cut)), int64(len(cut))
		r.Header.Set("Content-Type", "Multipart/Form-Data; boundary=BOUNDARY")
	}))
	if !reflect.DeepEqual(f.sources.Settings(), before) || !before.OIDC.On {
		t.Errorf("a multipart form changed the sign-in settings, or Entra ID was not enabled before it was sent: %+v", f.sources.Settings())
	}
	if now := f.settings.Get(); now.Organization != general.Organization {
		t.Errorf("a multipart form changed the organization from %q to %q", general.Organization, now.Organization)
	}
	if !strings.Contains(f.logs.String(), `"refused":"a multipart form on a route that takes no file"`) {
		t.Errorf("the log does not record the refused multipart form: %s", f.logs)
	}

	// The routes that take a file are the ones whose form a page sends as
	// multipart.
	pages, err := fs.Glob(frontend.Templates, "admin_*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("the staff templates: %v, error %v", pages, err)
	}
	var sent, marked []string
	multipartForm := regexp.MustCompile(`<form method="post" action="([^"]+)" enctype="multipart/form-data"`)
	for _, page := range pages {
		text, err := fs.ReadFile(frontend.Templates, page)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(text), "enctype=") != len(multipartForm.FindAllSubmatch(text, -1)) {
			t.Errorf("%s has a form with an enctype that this test does not read", page)
		}
		for _, form := range multipartForm.FindAllSubmatch(text, -1) {
			sent = append(sent, "POST "+string(form[1]))
		}
	}
	for _, route := range f.admin.routes() {
		if route.body != 0 {
			marked = append(marked, route.pattern)
		}
	}
	slices.Sort(sent)
	slices.Sort(marked)
	if !slices.Equal(sent, marked) || len(marked) != 4 {
		t.Errorf("the routes marked as taking a file are %v, and the pages send a multipart form to %v; want the same four", marked, sent)
	}
	// The server gives each of them a body limit of its own, above that of
	// a plain form, and no other path. Without one, the route would cut a
	// file off at the size of a form.
	limits := Bodies()
	for _, pattern := range sent {
		if path := strings.TrimPrefix(pattern, "POST "); limits[path] <= web.MaxBody {
			t.Errorf("the body limit of %s is %d, want more than the %d of a plain form", path, limits[path], web.MaxBody)
		}
	}
	if len(limits) != len(sent) {
		t.Errorf("the paths with a body limit of their own are %v, want one for each of %v", limits, sent)
	}
}

// rowsOf returns the users with the given display name. One person should
// have one row.
func rowsOf(t *testing.T, f *fixture, name string) []store.User {
	t.Helper()
	all, err := f.store.Users(t.Context(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(all, func(u store.User) bool { return u.Name != name })
}

// A name links Hal's two accounts while one of them has no security
// identifier. As soon as both have one and the two differ, the accounts
// are unlinked: at the sign-in through Entra ID whose token brings the
// identifier, and at the directory sync that reads it.
func TestSecurityIdentifierUnlinksAccountsLinkedByName(t *testing.T) {
	t.Parallel()
	// The Entra ID account is synchronized from another Active Directory
	// account than the one that has its user principal name.
	other := ldaptest.SID("CN=Hal Elsewhere,OU=People," + base)
	sources := func(rows []store.User) (list []string) {
		for _, row := range rows {
			for _, id := range row.Identities {
				list = append(list, id.Source)
			}
		}
		return list
	}

	t.Run("at a sign-in", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		f.directory()
		f.plays("hal@lab.test", "Hal Host", hostGroup)
		f.signIn()
		if rows := rowsOf(t, f, "Hal Host"); len(rows) != 1 || len(rows[0].Identities) != 2 {
			t.Fatalf("Hal's rows after a sign-in through Entra ID without an identifier: %+v, want one row with both accounts", rows)
		}
		if strings.Contains(f.logs.String(), `"unlinked_user"`) {
			t.Error("the log contains \"unlinked_user\" before any account was unlinked")
		}
		f.provider.SID = other
		hal := f.signIn()
		if rows := rowsOf(t, f, "Hal Host"); len(rows) != 2 || !slices.Equal(sources(rows), []string{store.SourceLDAP, store.SourceOIDC}) {
			t.Errorf("Hal's rows after a sign-in whose token carried another account's identifier: %+v, want the two accounts in a row each", rows)
		}
		if !strings.Contains(f.logs.String(), `"unlinked_user":`) {
			t.Error("the log does not contain \"unlinked_user\" for the row that the account left")
		}
		// The session is the Entra ID account's own, which no site was
		// assigned to.
		if home := f.request("GET", "/admin/", hal, nil); home.Code != http.StatusOK {
			t.Errorf("the home page for the session of that sign-in: status %d, want 200", home.Code)
		}
	})

	t.Run("at a directory sync", func(t *testing.T) {
		t.Parallel()
		f := setup(t)
		// The directory first lists Hal without a security identifier, as a
		// row of an earlier release has him.
		entries := directoryEntries()
		at := slices.IndexFunc(entries, func(e ldaptest.Entry) bool { return e.DN == "CN=Hal Host,OU=People,"+base })
		early := maps.Clone(entries[at].Attributes)
		delete(early, "objectsid")
		entries[at].Attributes = early
		server, session := f.directoryOf(entries...)
		f.plays("hal@lab.test", "Hal Host", hostGroup)
		f.provider.SID = other
		f.signIn()
		if rows := rowsOf(t, f, "Hal Host"); len(rows) != 1 || len(rows[0].Identities) != 2 {
			t.Fatalf("Hal's rows while the directory's account has no identifier: %+v, want one row with both accounts", rows)
		}
		server.Set(directoryEntries()...)
		w := f.request("POST", "/admin/users", session, url.Values{"action": {"sync"}})
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully unlinked 1 account with different security identifiers.") ||
			!strings.Contains(f.logs.String(), `"unlinked_users":1`) {
			t.Errorf("the sync that reads the identifier: status %d, body %s, want 200, \"Successfully unlinked 1 account with different security identifiers.\" and \"unlinked_users\":1 in the log", w.Code, w.Body)
		}
		if rows := rowsOf(t, f, "Hal Host"); len(rows) != 2 {
			t.Errorf("Hal's rows after that sync: %+v, want the two accounts in a row each", rows)
		}
		if w := f.request("POST", "/admin/users", session, url.Values{"action": {"sync"}}); strings.Contains(w.Body.String(), "Successfully unlinked") {
			t.Errorf("the next sync: body %s, want no \"Successfully unlinked\"", w.Body)
		}
	})
}

func TestUserInBothDirectoriesHasOneRow(t *testing.T) {
	t.Parallel()
	f := setup(t)
	_, session := f.directory()
	both := func(rows []store.User) bool {
		return len(rows) == 1 && len(rows[0].Identities) == 2 &&
			rows[0].Identities[0].Source == store.SourceLDAP && rows[0].Identities[1].Source == store.SourceOIDC
	}

	// The directory sync listed Hal. He signs in through Entra ID, which
	// identifies him by the same user principal name as the directory: one
	// row, which the Users page shows with both sources and both of his
	// sign-in names.
	f.plays("hal@lab.test", "Hal Host", hostGroup)
	hal := f.signIn()
	if rows := rowsOf(t, f, "Hal Host"); !both(rows) || rows[0].SeenAt.IsZero() {
		t.Fatalf("Hal's rows after a sign-in through Entra ID: %+v, want one row with an LDAP identity, an OIDC identity and a sign-in time", rows)
	}
	page := f.request("GET", "/admin/users", session, nil).Body.String()
	if !strings.Contains(page, `<strong>Hal Host</strong><small class="facts"><span>hal, hal@lab.test</span><span>Active Directory, Entra ID</span><span>Last sign-in `) {
		t.Errorf("the Users page does not show Hal as one user with both sources and both sign-in names: %s", page)
	}
	// That session did not use a password here, so the account page offers
	// it no second factor, even though the same person has a directory
	// password.
	if account := f.request("GET", "/admin/account", hal, nil).Body.String(); strings.Contains(account, `value="factor-on"`) {
		t.Errorf("the account page offers a second factor to a session that signed in through Entra ID: %s", account)
	}

	// Entra ID knows Ann by a different name. Her token carries the
	// identifier of her directory account, which links her to the same
	// person.
	f.plays("ann.admin@example.com", "Ann Admin", adminGroup)
	f.provider.SID = ldaptest.SID("CN=Ann Admin,OU=People," + base)
	f.signIn()
	if rows := rowsOf(t, f, "Ann Admin"); !both(rows) {
		t.Errorf("Ann's rows after an Entra ID sign-in whose token carried the SID of her directory account: %+v, want one row with both identities", rows)
	}

	// Holly's token has a different name and no identifier: she gets a
	// separate row until a sign-in provides the identifier and the two rows
	// are merged.
	f.plays("holly.host@example.com", "Holly Host", hostGroup)
	f.provider.SID = ""
	f.signIn()
	if rows := rowsOf(t, f, "Holly Host"); len(rows) != 2 {
		t.Fatalf("Holly's rows after an Entra ID sign-in with a different name and no SID: %+v, want 2 separate rows", rows)
	}
	f.provider.SID = ldaptest.SID("CN=Holly Host,OU=People," + base)
	f.signIn()
	if rows := rowsOf(t, f, "Holly Host"); !both(rows) {
		t.Errorf("Holly's rows after an Entra ID sign-in whose token carried the SID of her directory account: %+v, want one merged row with both identities", rows)
	}
	if !strings.Contains(f.logs.String(), `"joined_user":`) {
		t.Error("the log does not contain \"joined_user\" for the row that was merged")
	}
	// The next directory sync finds each of them as before and merges
	// nobody.
	if w := f.request("POST", "/admin/users", session, url.Values{"action": {"sync"}}); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "across directories") {
		t.Errorf("a sync after the rows were merged: status %d, body %s, want 200 and no \"across directories\"", w.Code, w.Body)
	}
	for _, name := range []string{"Hal Host", "Ann Admin", "Holly Host"} {
		if rows := rowsOf(t, f, name); !both(rows) {
			t.Errorf("rows of %s after the sync: %+v, want one row with both identities", name, rows)
		}
	}
}

// Both directories are synced together. A person listed by both is one
// account, a site's people are the members of its group in each directory,
// and a directory that fails affects neither the other directory nor the
// site's existing names.
func TestDirectorySyncCombinesBothDirectories(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	const (
		staff    = "CN=New York Staff,OU=Groups," + base
		nycGroup = "7e57ab1e-0000-4000-8000-0000000000c1"
	)
	entries := append(directoryEntries(), ldaptest.Group(staff), person("alan", "Alan Turing", staff), person("grace", "Grace Hopper", staff))
	server, authority, err := ldaptest.Start(entries...)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	// In the tenant, Hal is a Host, as he is in the directory under the same
	// user principal name, and so is Erin, who is not in the directory.
	// The site's group has Alan, as the directory's group does, and Dorothy.
	hal, erin := oidctest.Person("hal@lab.test", "Hal Host"), oidctest.Person("erin@example.com", "Erin Entra")
	nyc := []oidctest.Member{oidctest.Person("alan@lab.test", "Alan Turing"), oidctest.Person("dorothy@example.com", "Dorothy Vaughan")}
	// The tenant has no email address for Alan; the directory does.
	nyc[0].Mail = ""
	f.provider.Groups[hostGroup], f.provider.Groups[nycGroup] = []oidctest.Member{hal, erin}, nyc
	form := f.directoryForm(server.Port(), authority)
	form.Set("oidc_suggest_NYC", strings.ToUpper(nycGroup))
	form.Set("ldap_suggest_NYC", staff)
	suggested := func() string {
		t.Helper()
		names, err := f.store.Suggestions(ctx, "NYC")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, "; ")
	}
	sync := func() (int, string) {
		w := f.request("POST", "/admin/users", session, url.Values{"action": {"sync"}})
		return w.Code, w.Body.String()
	}

	w := f.request("POST", "/admin/sources", session, form)
	const entra, directory = "Successfully synchronized 1 administrator and 2 hosts from Entra ID.", "Successfully synchronized 2 administrators and 2 hosts from Active Directory."
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, "Successfully saved the settings.\n"+entra+"\n"+directory+"\nSuccessfully synchronized suggestion group members: NYC 3.") ||
		!strings.Contains(body, `name="oidc_suggest_NYC" value="`+nycGroup+`"`) || strings.Contains(body, "across directories") {
		t.Fatalf("saving with both directories enabled: status %d, body %s, want 200, both sync results, \"Successfully synchronized suggestion group members: NYC 3.\" and no \"across directories\"", w.Code, body)
	}
	// A person in two directories is one row and one suggestion.
	if rows := rowsOf(t, f, "Hal Host"); len(rows) != 1 || len(rows[0].Identities) != 2 || !rows[0].SeenAt.IsZero() {
		t.Errorf("rows of Hal, who is listed by both directories: %+v, want one row with two identities and no sign-in time", rows)
	}
	page := f.request("GET", "/admin/users", session, nil).Body.String()
	for _, want := range []string{`<strong>Hal Host</strong><small class="facts"><span>hal, hal@lab.test</span><span>Active Directory, Entra ID</span><span>Never signed in</span>`, `<strong>Erin Entra</strong><small class="facts"><span>erin@example.com</span><span>Entra ID</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Users page does not contain %s", want)
		}
	}
	if got := suggested(); got != "Alan Turing; Dorothy Vaughan; Grace Hopper" {
		t.Errorf("suggestions for NYC: %q, want \"Alan Turing; Dorothy Vaughan; Grace Hopper\"", got)
	}
	// Each of the site's people has the data a notification needs: Alan
	// appears once, combining what each directory returned for him.
	people, err := f.store.People(ctx, "NYC")
	want := []store.Person{
		{Key: "alan@lab.test", Name: "Alan Turing", Mail: "alan@lab.test", UPN: "alan@lab.test", Entra: oidctest.ObjectID("alan@lab.test")},
		{Key: "dorothy@example.com", Name: "Dorothy Vaughan", Mail: "dorothy@example.com", UPN: "dorothy@example.com", Entra: oidctest.ObjectID("dorothy@example.com")},
		{Key: "grace@lab.test", Name: "Grace Hopper", Mail: "grace@lab.test", UPN: "grace@lab.test"},
	}
	if err != nil || !slices.Equal(people, want) {
		t.Errorf("people of NYC: %+v, error %v, want Alan once with the data from both directories, then Dorothy and Grace", people, err)
	}
	// The same applies to users who may sign in. The Users page shows the
	// address once, because here it is also one of Hal's sign-in names.
	if rows := rowsOf(t, f, "Hal Host"); len(rows) != 1 || rows[0].Mail != "hal@lab.test" || strings.Count(page, "hal@lab.test") != 1 {
		t.Errorf("Hal's rows: %+v, want one row with the email address hal@lab.test, which the Users page shows exactly once", rows)
	}

	// A group is listed page by page, however many pages it takes.
	f.provider.PageSize = 1
	asked := f.provider.Asked("members")
	if code, body := sync(); code != http.StatusOK || !strings.Contains(body, entra) || f.provider.Asked("members")-asked != 5 {
		t.Errorf("a sync with a page size of 1: status %d, %d member requests to the provider, body %s, want 200 and 5 requests", code, f.provider.Asked("members")-asked, body)
	}
	f.provider.PageSize = 0

	// A user who leaves a group before ever signing in follows the list:
	// Erin is removed, and Hal keeps only his Active Directory identity.
	f.provider.Groups[hostGroup] = nil
	if code, body := sync(); code != http.StatusOK || !strings.Contains(body, "Successfully synchronized 1 administrator and 0 hosts from Entra ID.") {
		t.Errorf("a sync after both members left the tenant's Hosts group: status %d, body %s, want 200 and 1 administrator and 0 hosts", code, body)
	}
	if rows := rowsOf(t, f, "Hal Host"); len(rows) != 1 || len(rows[0].Identities) != 1 || rows[0].Identities[0].Source != store.SourceLDAP || len(rowsOf(t, f, "Erin Entra")) != 0 {
		t.Errorf("after both members left the tenant's Hosts group: Hal's rows %+v, Erin's rows %+v, want Hal with only his LDAP identity and no row for Erin", rows, rowsOf(t, f, "Erin Entra"))
	}
	f.provider.Groups[hostGroup] = []oidctest.Member{hal, erin}

	// The site's group in the tenant is deleted. The directory is still
	// synced, the site keeps its existing names, and the alert names
	// Entra ID.
	delete(f.provider.Groups, nycGroup)
	code, body := sync()
	const gone = "Failed to synchronize the suggestion group for NYC from Entra ID: the group does not exist. The previous list is kept."
	if code != http.StatusBadGateway || !strings.Contains(body, gone) || !strings.Contains(body, directory) {
		t.Errorf("a sync after the site's group was deleted in the tenant: status %d, body %s, want 502, %q and the Active Directory result", code, body, gone)
	}
	if got := suggested(); got != "Alan Turing; Dorothy Vaughan; Grace Hopper" || !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("suggestions for NYC after a failed sync: %q, alerts %v, want the previous list and the web.DirectoryFailed alert", got, f.alerts.List())
	}
	if page := f.request("GET", "/admin/visits", session, nil).Body.String(); !strings.Contains(page, `role="alert">The last synchronization of Entra ID failed, or a server did not respond.`) {
		t.Errorf("the alert banner on /admin/visits does not name Entra ID: %s", page)
	}
	// The members of the two role groups were read before the failure, and
	// are kept.
	if len(rowsOf(t, f, "Erin Entra")) != 1 {
		t.Error("the sync that failed on the site's group did not keep the members of the two role groups: Erin Entra does not have exactly one row")
	}

	// A registration that lost a permission is reported as such.
	f.provider.Groups[nycGroup] = nyc
	f.provider.Permissions = []string{oidctest.UserReadBasicAll}
	if err := f.m365.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if code, body := sync(); code != http.StatusBadGateway || !strings.Contains(body, "Failed to synchronize from Entra ID: the app registration is missing a permission. See the Microsoft 365 page.") || !strings.Contains(body, directory) {
		t.Errorf("a sync after the app registration lost a permission: status %d, body %s, want 502, the message about the missing permission and the Active Directory result", code, body)
	}
	if len(rowsOf(t, f, "Erin Entra")) != 1 || suggested() != "Alan Turing; Dorothy Vaughan; Grace Hopper" {
		t.Error("a sync that Microsoft Graph rejected changed the users or the suggestions from the previous sync")
	}
	f.provider.Permissions = []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll}
	if err := f.m365.Check(ctx); err != nil {
		t.Fatal(err)
	}

	// A group with more than a thousand members is not read.
	var crowd []oidctest.Member
	for i := range auth.MaxPeople + 1 {
		crowd = append(crowd, oidctest.Person(fmt.Sprintf("p%d@example.com", i), fmt.Sprintf("Person %04d", i)))
	}
	f.provider.Groups[nycGroup] = crowd
	if code, body := sync(); code != http.StatusBadGateway || !strings.Contains(body, "Failed to synchronize the suggestion group for NYC from Entra ID: the group has more than 1,000 members. The previous list is kept.") {
		t.Errorf("a sync of a tenant group with more than 1000 members: status %d, body %s, want 502 and the message that the group was not synchronized and the previous list is kept", code, body)
	}
	if got := suggested(); got != "Alan Turing; Dorothy Vaughan; Grace Hopper" {
		t.Errorf("suggestions for NYC after a sync of a group with more than 1000 members: %q, want the previous list", got)
	}
	// Neither are two groups that are each within the limit but exceed it
	// together: a tablet would suggest the first thousand by name and
	// silently leave out the rest.
	many := slices.Clone(entries)
	for i := range 600 {
		many = append(many, person(fmt.Sprintf("d%d", i), fmt.Sprintf("Directory %04d", i), staff))
	}
	server.Set(many...)
	f.provider.Groups[nycGroup] = crowd[:600]
	if code, body := sync(); code != http.StatusBadGateway || strings.Count(body, "Failed to synchronize the suggestion groups for NYC from ") != 2 || strings.Count(body, ": the groups have more than 1,000 members combined. The previous list is kept.") != 2 {
		t.Errorf("a sync of two suggestion groups with more than 1000 members combined: status %d, body %s, want 502 and the message about the combined limit twice", code, body)
	}
	if got := suggested(); got != "Alan Turing; Dorothy Vaughan; Grace Hopper" {
		t.Errorf("suggestions for NYC after a sync of two groups with more than 1000 members combined: %q, want the previous list", got)
	}
	// Exactly as many as a tablet suggests are accepted: the directory's
	// group has Alan and Grace, and the tenant's group the others.
	server.Set(entries...)
	f.provider.Groups[nycGroup] = crowd[:store.MaxSuggested-2]
	if code, body := sync(); code != http.StatusOK || !strings.Contains(body, fmt.Sprintf("Successfully synchronized suggestion group members: NYC %d.", store.MaxSuggested)) {
		t.Errorf("a sync of two suggestion groups with %d members combined: status %d, body %s, want 200 and that number of suggestion group members for NYC", store.MaxSuggested, code, body)
	}
	f.provider.Groups[nycGroup] = nyc

	// Both fail, and the alert names both. The tenant's Administrators group
	// is deleted: the notice names it, and the accounts of both groups stay
	// as they are, Erin's among them, who is a Host and has never signed in.
	server.Close()
	delete(f.provider.Groups, adminGroup)
	const noAdmins = "Failed to synchronize the Administrators group from Entra ID: the group does not exist. The previous list is kept."
	if code, body := sync(); code != http.StatusBadGateway || !strings.Contains(body, noAdmins) || !strings.Contains(body, "Failed to connect to Active Directory") {
		t.Errorf("a sync while both directories fail: status %d, body %s, want 502, %q and \"Failed to connect to Active Directory\"", code, body, noAdmins)
	}
	if page := f.request("GET", "/admin/visits", session, nil).Body.String(); !strings.Contains(page, `role="alert">The last synchronization of Active Directory and Entra ID failed`) {
		t.Errorf("the alert banner on /admin/visits does not name both Active Directory and Entra ID: %s", page)
	}
	if len(rowsOf(t, f, "Erin Entra")) != 1 {
		t.Error("a sync while the tenant's Administrators group does not exist removed Erin Entra, a Host who has never signed in")
	}
	f.provider.Groups[adminGroup] = []oidctest.Member{oidctest.Person("admin@example.com", "")}

	// Entra ID alone is still a directory to sync: the button remains, the
	// sync finds its people, and the site suggests only the tenant's group.
	form.Del("ldap_on")
	if w := f.request("POST", "/admin/sources", session, form); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully saved the settings.\n"+entra+"\nSuccessfully synchronized suggestion group members: NYC 2.") ||
		!strings.Contains(w.Body.String(), `<button name="action" value="sync" form="sync">`) || !strings.Contains(w.Body.String(), "<span>Sync directories</span>") {
		t.Fatalf("saving with only Entra ID enabled: status %d, body %s, want 200, \"Successfully synchronized suggestion group members: NYC 2.\" and the Sync directories button", w.Code, w.Body)
	}
	if got := suggested(); got != "Alan Turing; Dorothy Vaughan" || slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("suggestions for NYC with only Entra ID enabled: %q, alerts %v, want \"Alan Turing; Dorothy Vaughan\" and no web.DirectoryFailed alert", got, f.alerts.List())
	}
	if code, body := sync(); code != http.StatusOK || !strings.Contains(body, entra) || strings.Contains(body, "from Active Directory.") {
		t.Errorf("a sync with only Entra ID enabled: status %d, body %s, want 200, the Entra ID result and no \"from Active Directory.\"", code, body)
	}
}

// A sync reads the suggestion group of each site in turn. A group that has
// too many members or does not exist does not stop the sync of the next
// site's group, because the directory answered. A directory that does not
// answer is not asked again for the remaining sites.
func TestDirectorySyncAfterOneSuggestionGroupFails(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	const (
		nycGroup = "7e57ab1e-0000-4000-8000-0000000000c1"
		stlGroup = "7e57ab1e-0000-4000-8000-0000000000c2"
	)
	alan, grace, katherine := oidctest.Person("alan@example.com", "Alan Turing"), oidctest.Person("grace@example.com", "Grace Hopper"), oidctest.Person("katherine@example.com", "Katherine Johnson")
	f.provider.Groups[nycGroup], f.provider.Groups[stlGroup] = []oidctest.Member{alan}, []oidctest.Member{grace}
	settings := f.sources.Settings()
	settings.OIDC.Suggest = map[string]string{"NYC": nycGroup, "STL": stlGroup}
	if err := f.sources.Save(settings, ""); err != nil {
		t.Fatal(err)
	}
	suggested := func(site string) string {
		t.Helper()
		names, err := f.store.Suggestions(ctx, site)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, "; ")
	}
	if _, err := f.admin.ReadDirectory(ctx); err != nil || suggested("NYC") != "Alan Turing" || suggested("STL") != "Grace Hopper" {
		t.Fatalf("the first sync: error %v, suggestions for NYC %q and for STL %q, want no error, Alan Turing and Grace Hopper", err, suggested("NYC"), suggested("STL"))
	}

	// The group of NYC, the first site, grows over the limit. The tenant
	// still answers, so the group of STL is read, with its new member.
	crowd := make([]oidctest.Member, auth.MaxPeople+1)
	for i := range crowd {
		crowd[i] = oidctest.Person(fmt.Sprintf("p%d@example.com", i), fmt.Sprintf("Person %04d", i))
	}
	f.provider.Groups[nycGroup], f.provider.Groups[stlGroup] = crowd, []oidctest.Member{grace, katherine}
	if _, err := f.admin.ReadDirectory(ctx); !errors.Is(err, auth.ErrTooMany) || suggested("NYC") != "Alan Turing" || suggested("STL") != "Grace Hopper; Katherine Johnson" {
		t.Errorf("a sync while the group of NYC is over the limit: error %v, suggestions for NYC %q and for STL %q, want auth.ErrTooMany, NYC unchanged and Katherine Johnson added for STL", err, suggested("NYC"), suggested("STL"))
	}

	// The tenant no longer has the group of NYC. The tenant answered, so the
	// sync skips that one group and still reads the group of STL: NYC keeps
	// its names, STL follows its group, and the alert is raised.
	delete(f.provider.Groups, nycGroup)
	f.provider.Groups[stlGroup] = []oidctest.Member{grace}
	asked := f.provider.Asked("members")
	_, err := f.admin.ReadDirectory(ctx)
	if got := f.provider.Asked("members") - asked; !errors.Is(err, auth.ErrNoGroup) || errors.Is(err, auth.ErrUnavailable) || got != 4 || suggested("NYC") != "Alan Turing" || suggested("STL") != "Grace Hopper" {
		t.Errorf("a sync after the group of NYC was deleted: error %v, %d member requests to the tenant, suggestions for NYC %q and for STL %q; want auth.ErrNoGroup, 4 requests, NYC unchanged and STL as its group is", err, got, suggested("NYC"), suggested("STL"))
	}
	if !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("alerts after the sync that skipped a group: %v, want web.DirectoryFailed", f.alerts.List())
	}

	// The tenant does not answer for the group of NYC. After the two sign-in
	// groups and that group, the sync asks the tenant nothing more, and STL
	// keeps its names.
	f.provider.Groups[nycGroup], f.provider.Groups[stlGroup] = []oidctest.Member{alan}, []oidctest.Member{grace, katherine}
	f.provider.GroupDown = nycGroup
	asked = f.provider.Asked("members")
	_, err = f.admin.ReadDirectory(ctx)
	if got := f.provider.Asked("members") - asked; !errors.Is(err, auth.ErrUnavailable) || got != 3 || suggested("STL") != "Grace Hopper" {
		t.Errorf("a sync while the tenant does not answer for the group of NYC: error %v, %d member requests to the tenant, suggestions for STL %q; want auth.ErrUnavailable, 3 requests and STL unchanged", err, got, suggested("STL"))
	}
	if !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("alerts after the failed sync: %v, want web.DirectoryFailed", f.alerts.List())
	}
}

// Two sites share a suggestion group. A sync asks the directory for the
// group once, also when the group cannot be read: both sites then keep
// their names, and the error names both.
func TestSyncAsksOnceForAGroupThatSitesShare(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	const shared = "7e57ab1e-0000-4000-8000-0000000000c3"
	f.provider.Groups[shared] = []oidctest.Member{oidctest.Person("alan@example.com", "Alan Turing")}
	settings := f.sources.Settings()
	settings.OIDC.Suggest = map[string]string{"NYC": shared, "STL": shared}
	if err := f.sources.Save(settings, ""); err != nil {
		t.Fatal(err)
	}
	suggested := func() string {
		t.Helper()
		var all []string
		for _, site := range []string{"NYC", "STL"} {
			names, err := f.store.Suggestions(ctx, site)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, site+": "+strings.Join(names, "; "))
		}
		return strings.Join(all, ", ")
	}
	const both = "NYC: Alan Turing, STL: Alan Turing"
	asked := f.provider.Asked("members")
	_, err := f.admin.ReadDirectory(ctx)
	if got := f.provider.Asked("members") - asked; err != nil || got != 3 || suggested() != both {
		t.Fatalf("a sync of a group that two sites share: error %v, %d member requests to the tenant, suggestions %q; want no error, 3 requests (the two sign-in groups and the shared group once) and %q", err, got, suggested(), both)
	}

	delete(f.provider.Groups, shared)
	asked = f.provider.Asked("members")
	_, err = f.admin.ReadDirectory(ctx)
	if got := f.provider.Asked("members") - asked; !errors.Is(err, auth.ErrNoGroup) || got != 3 || suggested() != both {
		t.Errorf("a sync after the shared group was deleted: error %v, %d member requests to the tenant, suggestions %q; want auth.ErrNoGroup, 3 requests and %q", err, got, suggested(), both)
	}
	for _, site := range []string{"the suggestion group for NYC", "the suggestion group for STL"} {
		if err == nil || !strings.Contains(err.Error(), site) {
			t.Errorf("the error of the sync after the shared group was deleted does not name %s: %v", site, err)
		}
	}
}

// A person who signed in through Entra ID under an earlier version is
// identified by that token's subject. The next sign-in finds that account
// and keeps its sites, under the current ID.
func TestEntraIDSignInKeepsAccountFromEarlierVersion(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.plays("host@example.com", "Hedy Host", hostGroup)
	earlier, _, err := f.store.SeeSourceUser(ctx, store.SourceOIDC, "stand-in-host@example.com",
		store.Listed{Name: "Hedy Host", SignIn: "host@example.com", Role: store.RoleHost, UPN: "host@example.com"}, f.now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetUserSites(ctx, earlier.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.CreateSession(ctx, earlier, f.now.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// The daily directory sync runs first, and lists the account in a
	// separate row.
	if _, err := f.admin.ReadDirectory(ctx); err != nil || len(rowsOf(t, f, "Hedy Host")) != 2 {
		t.Fatalf("the directory sync before the sign-in: error %v, rows of Hedy Host %+v, want 2 rows", err, rowsOf(t, f, "Hedy Host"))
	}
	f.signIn()
	rows := rowsOf(t, f, "Hedy Host")
	if len(rows) != 1 || rows[0].ID != earlier.ID || !slices.Equal(rows[0].Sites, []string{"NYC"}) ||
		len(rows[0].Identities) != 1 || rows[0].Identities[0].Subject != oidctest.ObjectID("host@example.com") {
		t.Errorf("rows of Hedy Host after the sign-in: %+v, want only the earlier account, with the site NYC and the object ID as the subject of its one identity", rows)
	}
	if !strings.Contains(f.logs.String(), `"joined_user":`) {
		t.Error("the log does not contain \"joined_user\" for the row that was merged")
	}
	// The next sync and the next sign-in find the single row.
	f.signIn()
	if _, err := f.admin.ReadDirectory(ctx); err != nil || len(rowsOf(t, f, "Hedy Host")) != 1 {
		t.Errorf("the directory sync after the next sign-in: error %v, rows of Hedy Host %+v, want 1 row", err, rowsOf(t, f, "Hedy Host"))
	}
}

// A sync that finds no Microsoft 365 registration gives the reason in the
// words every page uses for it, as the reason of a notice.
func TestSyncNamesTheMissingRegistration(t *testing.T) {
	t.Parallel()
	const want = "the Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page."
	if got := whyNotMicrosoft(auth.ErrOff); got != want {
		t.Errorf("the reason of a sync without a registration: %q, want %q", got, want)
	}
}
