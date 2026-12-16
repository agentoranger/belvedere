package admin

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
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
)

// The stand-in directory of these tests: two groups that may sign in, each
// with a group inside it, and the account the service reads with.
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
		// Two people with one name: nobody signs in as either.
		ldaptest.User("CN=Twin One,OU=People,"+base, "twin", "Twin One", dirPass),
		ldaptest.User("CN=Twin Two,OU=Elsewhere,"+base, "twin", "Twin Two", dirPass),
	}
}

// directoryForm is the sources page's form with Active Directory turned on
// against a stand-in, and Entra ID as the fixture has it.
func (f *fixture) directoryForm(port int, authority string) url.Values {
	return url.Values{
		"oidc_on": {"on"}, "oidc_admins": {adminGroup}, "oidc_hosts": {hostGroup},
		"ldap_on": {"on"}, "ldap_host": {"127.0.0.1"}, "ldap_port": {strconv.Itoa(port)}, "ldap_security": {"ldaps"}, "ldap_ca": {authority},
		"ldap_bind": {reader}, "ldap_password": {readerPass}, "ldap_base": {base},
		"ldap_admins": {admins}, "ldap_hosts": {hosts},
	}
}

// directory starts the stand-in and turns Active Directory on through the
// page, as an Administrator would. It returns the directory and the
// Administrator's session.
func (f *fixture) directory() (*ldaptest.Server, map[string]string) {
	f.t.Helper()
	server, authority, err := ldaptest.Start(directoryEntries()...)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(server.Close)
	f.local("boss", store.RoleAdministrator)
	session := f.as("boss")
	w := f.request("POST", "/admin/sources", session, f.directoryForm(server.Port(), authority))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Connected to Active Directory. Found under the Base DN: Administrators 2, Hosts 2.") {
		f.t.Fatalf("turning the directory on: %d %s", w.Code, w.Body)
	}
	return server, session
}

// readOf is what a read came to for one of the directories.
func readOf(read Directory, source string) SourceRead {
	for _, of := range read.Sources {
		if of.Source == source {
			return of
		}
	}
	return SourceRead{}
}

// What a directory calls a person is a line of text like any typed here.
func TestANameFromASourceIsALineOfText(t *testing.T) {
	for _, tt := range [][2]string{
		{"Ada Lovelace", "Ada Lovelace"},
		{"  Ada \t Lovelace ", "Ada Lovelace"},
		{"Ada\u200bLovelace", "the subject"},
		{"bad \xff text", "the subject"},
		{"", "the subject"},
		{strings.Repeat("a b ", 60), strings.TrimSpace(strings.Repeat("a b ", 25))},
	} {
		if got := named(tt[0], "the subject"); got != tt[1] {
			t.Errorf("%q: %q, want %q", tt[0], got, tt[1])
		}
	}
}

func TestTheSourcesPage(t *testing.T) {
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
		`name="oidc_suggest_NYC" value=""`, `name="oidc_on" checked`, "Local accounts can always sign in and are matched first."} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, "app registration is not configured") || strings.Contains(page, "The public address is not configured") || strings.Contains(page, `name="ldap_on" checked`) || strings.Contains(page, "in plain text") {
		t.Errorf("the page says of a registration that is set up that it is not, or shows a directory that is not set up: %s", page)
	}

	// What is turned on has to be whole, and a refusal stores nothing.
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
			t.Errorf("%q: %d %s", want, w.Code, w.Body)
		}
		// The form comes back as it was sent, so that one field is corrected.
		if !strings.Contains(w.Body.String(), `name="ldap_on" checked`) || strings.Contains(w.Body.String(), readerPass) {
			t.Errorf("%q: the form did not come back, or came back with the password", want)
		}
	}
	if !reflect.DeepEqual(f.sources.Settings(), before) || f.sources.HasPassword() {
		t.Fatalf("a refused form was stored: %+v", f.sources.Settings())
	}

	// A good form is stored, and both sources are tried at once.
	w := f.request("POST", "/admin/sources", session, good())
	body := w.Body.String()
	for _, want := range []string{"Settings saved. Connected to Entra ID. Found in the groups: Administrators 1, Hosts 0. Connected to Active Directory. Found under the Base DN: Administrators 2, Hosts 2.",
		`name="ldap_on" checked`, `name="ldap_port" value="` + strconv.Itoa(server.Port()) + `"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the saved page lacks %q: %s", want, body)
		}
	}
	if w.Code != http.StatusOK || strings.Contains(body, readerPass) || strings.Contains(f.logs.String(), readerPass) {
		t.Errorf("the save: %d, or a secret on the page or in the log", w.Code)
	}
	if !strings.Contains(f.logs.String(), `"sources":"save","entra_id":true,"active_directory":true,"plain_ldap":false,"require_factor":false`) {
		t.Errorf("the log does not record the save: %s", f.logs)
	}
	// The files are the service's alone, and the secrets are in none that a
	// snapshot of the database is.
	err = filepath.WalkDir(filepath.Join(f.dir, "auth"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err == nil && info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
			t.Errorf("%s has the mode %v", path, info.Mode().Perm())
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if settings, _ := os.ReadFile(filepath.Join(f.dir, "auth", "settings.json")); strings.Contains(string(settings), readerPass) {
		t.Error("the settings file holds a secret")
	}

	// The people of the directory's two groups are users now, before any
	// signed in: a Host can be given their sites, and someone in both groups
	// is an Administrator. Someone disabled in the directory is not listed.
	users, _ := f.store.Users(t.Context())
	var known []string
	for _, user := range users {
		if user.Source == store.SourceLDAP {
			known = append(known, user.Name+" "+user.Role+" "+user.SignIn)
			if !user.SeenAt.IsZero() || user.Password != "" {
				t.Errorf("a user the directory listed: %+v", user)
			}
		}
	}
	slices.Sort(known)
	if want := []string{"Ann Admin administrator ann", "Bo Both administrator both", "Hal Host host hal", "Holly Host host holly"}; !slices.Equal(known, want) {
		t.Errorf("the directory's people: %v", known)
	}
	// The Users page says the name each signs in with under the name they
	// are called by, which tells two people of one name apart.
	if page := f.request("GET", "/admin/users", session, nil).Body.String(); !strings.Contains(page, `<strong>Hal Host</strong><small class="facts"><span>hal</span><span>Active Directory</span>`) ||
		!strings.Contains(page, `<strong>Ann Admin</strong><small class="facts"><span>ann</span><span>Active Directory</span>`) {
		t.Errorf("the Users page does not name the directory's sign-in names: %s", page)
	}

	// A stored secret stays when the form brings none, and the settings are
	// read again by a service that starts.
	again := good()
	again.Del("ldap_password")
	again.Set("factor", "on")
	if w := f.request("POST", "/admin/sources", session, again); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Connected to Active Directory") {
		t.Errorf("a save without the password: %d %s", w.Code, w.Body)
	}
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	started, err := auth.New(auth.Options{Root: root, M365: f.m365, Redirect: func() string { return origin + "/admin/callback" }})
	if err != nil || started.Fault() != nil || !reflect.DeepEqual(started.Settings(), f.sources.Settings()) || !started.Settings().RequireFactor || !started.HasPassword() {
		t.Errorf("the settings a start reads: %+v, %v", started, err)
	}
}

func TestSourcesThatDoNotAnswerAreSavedAndSaidSo(t *testing.T) {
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

	// A save is stored whatever the sources answer. One that found a source
	// wrong is a problem all the same: the notice is the one place for both.
	save := func(code int, edit func(url.Values)) string {
		t.Helper()
		form := f.directoryForm(server.Port(), authority)
		edit(form)
		w := f.request("POST", "/admin/sources", session, form)
		said := map[int]string{http.StatusOK: `<p class="ok" role="status">Settings saved. `, http.StatusBadGateway: `<p class="problem" role="alert">Settings saved. `}[code]
		if w.Code != code || !strings.Contains(w.Body.String(), said) {
			t.Fatalf("the save: %d %s", w.Code, w.Body)
		}
		return w.Body.String()
	}
	for want, edit := range map[string]func(url.Values){
		"the server rejected the Bind DN or Bind password":                   func(v url.Values) { v.Set("ldap_password", "not the password") },
		"the server&#39;s certificate is not issued by the configured CA":    func(v url.Values) { v.Set("ldap_ca", otherAuthority) },
		"the server is unreachable or rejected the search":                   func(v url.Values) { v.Set("ldap_port", strconv.Itoa(other.Port())) },
		"the server&#39;s certificate is not issued by the configured CA or": func(v url.Values) { v.Set("ldap_host", "localhost") },
	} {
		body := save(http.StatusBadGateway, edit)
		if !strings.Contains(body, want) {
			t.Errorf("the page does not say %q: %s", want, body)
		}
		if !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
			t.Errorf("%q: no alert: %v", want, f.alerts.List())
		}
		// The alert is on an Administrator's pages, in words that name the
		// directory. The other directory was read all the same.
		if page := f.request("GET", "/admin/visits", session, nil).Body.String(); !strings.Contains(page, `role="alert">The last synchronization of Active Directory failed, or a server did not respond. Select Sync directories on the Authentication page to retry.`) {
			t.Errorf("%q: the banner is not shown", want)
		}
		if !strings.Contains(body, "Connected to Entra ID. Found in the groups: Administrators 1, Hosts 0.") {
			t.Errorf("%q: Entra ID was not read: %s", want, body)
		}
	}
	// A wrong setting locks nobody out: the local Administrator signs in.
	if w := f.post("boss", chosen, ""); w.Code != http.StatusSeeOther {
		t.Errorf("the local Administrator with a directory that does not answer: %d", w.Code)
	}
	// Set right again, the alert clears.
	save(http.StatusOK, func(url.Values) {})
	if slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("the alert stayed: %v", f.alerts.List())
	}

	// More people than are read is a failure, and reads nobody.
	crowd := directoryEntries()
	for i := range auth.MaxPeople {
		crowd = append(crowd, person(fmt.Sprintf("extra%d", i), fmt.Sprintf("Extra %d", i), hosts))
	}
	server.Set(crowd...)
	if body := save(http.StatusBadGateway, func(url.Values) {}); !strings.Contains(body, "A group has more than 1000 members") {
		t.Errorf("a group too large: %s", body)
	}
	if users, _ := f.store.Users(t.Context()); len(users) > 10 {
		t.Errorf("%d users after a group too large was refused", len(users))
	}
}

// A person of the directory answers to a short name and to one with the
// domain. The tries at that person's password are one count, not one for
// each name.
func TestAPersonOfTheDirectoryHasOneCountOfTries(t *testing.T) {
	f := setup(t)
	f.directory()
	for try, name := range []string{"hal", "hal", "hal", "Hal@lab.test", "Hal@lab.test"} {
		if w := f.post(name, "not the password", ""); w.Code != http.StatusUnauthorized {
			t.Fatalf("try %d, as %s: %d %s", try+1, name, w.Code, w.Body)
		}
	}
	// Each name alone has tries left. The person has none, whatever the
	// sixth try holds.
	for _, name := range []string{"hal", "Hal@lab.test"} {
		if w := f.post(name, dirPass, ""); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "Too many attempts. Try again in 10 minutes.") {
			t.Errorf("a sixth try, as %s: %d %s", name, w.Code, w.Body)
		}
	}
	if w := f.post("ann", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Errorf("another person meanwhile: %d %s", w.Code, w.Body)
	}
	f.now = f.now.Add(signInWindow)
	if w := f.post("hal", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Errorf("ten minutes later: %d %s", w.Code, w.Body)
	}
}

func TestSignInThroughTheDirectory(t *testing.T) {
	f := setup(t)
	server, admin := f.directory()
	ctx := t.Context()

	// An Administrator through a group inside the group.
	w := f.post("ann", dirPass, "")
	if w.Code != http.StatusSeeOther || cookie(w, "__Host-admin") == nil {
		t.Fatalf("Ann's sign-in: %d %s", w.Code, w.Body)
	}
	ann := map[string]string{"__Host-admin": cookie(w, "__Host-admin").Value}
	if page := f.request("GET", "/admin/users", ann, nil); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Active Directory") {
		t.Errorf("an Administrator of the directory on the users page: %d", page.Code)
	}
	if !strings.Contains(f.logs.String(), `"admin":"Ann Admin","user":`) || !strings.Contains(f.logs.String(), `"signed_in":"ldap"`) {
		t.Errorf("the log does not name the sign-in: %s", f.logs)
	}

	// A Host, by the name with the domain as well, sees nothing until an
	// Administrator gives a site, and keeps the site at the next sign-in.
	f.checkIn(1, "Jane Doe", "Acme", f.now)
	w = f.post("Hal@lab.test", dirPass, "")
	if w.Code != http.StatusSeeOther {
		t.Fatalf("Hal's sign-in: %d %s", w.Code, w.Body)
	}
	hal := map[string]string{"__Host-admin": cookie(w, "__Host-admin").Value}
	if page := f.request("GET", "/admin/visits", hal, nil).Body.String(); strings.Contains(page, "Jane Doe") || strings.Contains(page, `href="/admin/users"`) {
		t.Errorf("a Host without a site: %s", page)
	}
	if w := f.request("GET", "/admin/sources", hal, nil); w.Code != http.StatusForbidden {
		t.Errorf("a Host on the sources page: %d", w.Code)
	}
	var halUser store.User
	users, _ := f.store.Users(ctx)
	for _, user := range users {
		if user.Name == "Hal Host" {
			halUser = user
		}
	}
	if halUser.Source != store.SourceLDAP || halUser.Role != store.RoleHost || halUser.Password != "" || halUser.SeenAt.IsZero() {
		t.Fatalf("Hal's user: %+v", halUser)
	}
	if w := f.request("POST", fmt.Sprintf("/admin/users/%d", halUser.ID), admin, url.Values{"action": {"edit"}, "host": {"1"}, "site": {"NYC"}}); w.Code != http.StatusOK {
		t.Fatalf("Hal's sites: %d", w.Code)
	}
	if page := f.request("GET", "/admin/visits", hal, nil).Body.String(); !strings.Contains(page, "Jane Doe") {
		t.Error("a Host with the site does not see its visit")
	}
	// The password and the role of such an account are the directory's.
	if w := f.request("POST", fmt.Sprintf("/admin/users/%d", halUser.ID), admin, url.Values{"action": {"edit"}, "role": {"administrator"}}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "is managed by the directory") {
		t.Errorf("the role of a directory account: %d", w.Code)
	}
	for want, form := range map[string]url.Values{
		"password of this account is managed by the directory": {"action": {"password"}, "password": {"a password from here"}},
	} {
		if w := f.request("POST", fmt.Sprintf("/admin/users/%d", halUser.ID), admin, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%q: %d", want, w.Code)
		}
	}

	// What the directory refuses, the page refuses with its one answer.
	refused := map[string][2]string{
		"a wrong password":                      {"hal", "not the password"},
		"in neither group":                      {"nobody", dirPass},
		"disabled in the directory":             {"left", dirPass},
		"a name two people have":                {"twin", dirPass},
		"a name nobody has":                     {"stranger", dirPass},
		"a pattern in place of a name":          {"an*", dirPass},
		"a filter in place of a name":           {"ann)(objectClass=*", dirPass},
		"the reading account, in neither group": {"svc-visitor", readerPass},
	}
	for name, try := range refused {
		w := f.post(try[0], try[1], "")
		if w.Code != http.StatusUnauthorized || cookie(w, "__Host-admin") != nil || !strings.Contains(w.Body.String(), "Incorrect username, password, or verification code.") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	for _, why := range []string{"the directory refused the name or the password", "in neither group of the directory"} {
		if !strings.Contains(f.logs.String(), `"refused":"`+why+`"`) {
			t.Errorf("the log does not say %q", why)
		}
	}
	// An empty password is refused before anything is sent: a directory
	// takes it as an anonymous bind, and answers success.
	binds := len(server.Binds())
	if w := f.post("hal", "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("an empty password: %d", w.Code)
	}
	if after := server.Binds(); len(after) != binds || slices.ContainsFunc(after, func(bind string) bool { return strings.Contains(bind, "empty") }) {
		t.Errorf("an empty password reached the directory: %v", after[binds:])
	}
	if strings.Contains(f.logs.String(), dirPass) || strings.Contains(f.logs.String(), readerPass) {
		t.Error("the log holds a password")
	}

	// A local account of the same name is asked first and alone.
	f.local("holly", store.RoleHost)
	if w := f.post("holly", dirPass, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("the directory's password for a local account's name: %d", w.Code)
	}
	if w := f.post("holly", chosen, ""); w.Code != http.StatusSeeOther {
		t.Errorf("the local account: %d", w.Code)
	}

	// The role follows the directory at the next sign-in; the sites stay.
	entries := directoryEntries()
	for i, entry := range entries {
		if strings.HasPrefix(entry.DN, "CN=Hal Host,") {
			// The same entry, with another name and in another group.
			entries[i] = ldaptest.User(entry.DN, "hal", "Hal Host-Smith", dirPass, itStaff)
		}
	}
	server.Set(entries...)
	f.now = f.now.Add(10 * time.Minute)
	if w := f.post("hal", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Fatalf("Hal's second sign-in: %d", w.Code)
	}
	if now, _ := f.store.User(ctx, halUser.ID); !now.Administrator() || now.Name != "Hal Host-Smith" || !slices.Equal(now.Sites, []string{"NYC"}) {
		t.Errorf("Hal after the directory changed: %+v", now)
	}

	// Disabled here, a directory account is refused whatever the directory
	// says, and its sessions end.
	if w := f.request("POST", fmt.Sprintf("/admin/users/%d", halUser.ID), admin, url.Values{"action": {"disable"}}); w.Code != http.StatusOK {
		t.Fatalf("disabling Hal: %d", w.Code)
	}
	if w := f.request("GET", "/admin/visits", hal, nil); w.Code != http.StatusSeeOther {
		t.Errorf("Hal's session after being disabled: %d", w.Code)
	}
	if w := f.post("hal", dirPass, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("Hal's sign-in after being disabled: %d", w.Code)
	}

	// The directory goes away: its people are told so, a local account
	// signs in, and whoever is signed in goes on working.
	server.Close()
	f.now = f.now.Add(10 * time.Minute)
	w = f.post("ann", dirPass, "")
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "Active Directory is unavailable") || cookie(w, "__Host-admin") != nil {
		t.Errorf("a sign-in while the directory is down: %d %s", w.Code, w.Body)
	}
	if w := f.post("boss", chosen, ""); w.Code != http.StatusSeeOther {
		t.Errorf("the local Administrator while the directory is down: %d", w.Code)
	}
	if w := f.request("GET", "/admin/visits", ann, nil); w.Code != http.StatusOK {
		t.Errorf("a signed-in directory account while the directory is down: %d", w.Code)
	}
}

func TestPlainLDAPIsPossibleAndSaidOnThePage(t *testing.T) {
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
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Connected to Active Directory") {
		t.Fatalf("plain LDAP: %d %s", w.Code, w.Body)
	}
	for _, target := range []string{"POST", "GET"} {
		page := w.Body.String()
		if target == "GET" {
			page = f.request("GET", "/admin/sources", session, nil).Body.String()
		}
		if !strings.Contains(page, "are transmitted in plain text") || !strings.Contains(page, `<option value="plain" selected>`) {
			t.Errorf("%s: the page does not warn of plain LDAP", target)
		}
	}
	if !strings.Contains(f.logs.String(), `"plain_ldap":true`) {
		t.Errorf("the log does not record the choice: %s", f.logs)
	}
	if w := f.post("ann", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Errorf("a sign-in over plain LDAP: %d", w.Code)
	}

	// The usual port of each connection needs no typing: with none given,
	// LDAPS is 636 and plain LDAP 389. Nothing listens at either here, which
	// the save says of what it stored.
	form.Del("ldap_port")
	if w := f.request("POST", "/admin/sources", session, form); w.Code != http.StatusBadGateway || f.sources.Settings().LDAP.Port != auth.PortLDAP {
		t.Errorf("plain LDAP without a port: %d, port %d", w.Code, f.sources.Settings().LDAP.Port)
	}
	form.Set("ldap_security", "ldaps")
	form.Set("ldap_ca", mustAuthority(t))
	if w := f.request("POST", "/admin/sources", session, form); w.Code != http.StatusBadGateway || f.sources.Settings().LDAP.Port != auth.PortLDAPS || strings.Contains(w.Body.String(), "in plain text") {
		t.Errorf("LDAPS without a port: %d, port %d", w.Code, f.sources.Settings().LDAP.Port)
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

func TestARequiredSecondFactorHoldsAnAccountToItsPage(t *testing.T) {
	f := setup(t)
	_, admin := f.directory()
	ctx := t.Context()
	entra := f.signIn()
	hal := map[string]string{"__Host-admin": cookie(f.post("hal", dirPass, ""), "__Host-admin").Value}

	// A directory account sets a second factor up like a local one, and its
	// password is not the service's to change: the form asks for the name and
	// the password it signs in with.
	page := f.request("GET", "/admin/account", hal, nil).Body.String()
	shown := keyOnPage.FindStringSubmatch(page)
	if shown == nil || !qrOnPage.MatchString(page) || strings.Contains(page, "<h2>Change Password</h2>") || !strings.Contains(page, `<label>Username <input name="name" required`) || strings.Contains(page, "Two-factor authentication is required. Set it up to continue.") {
		t.Fatalf("the account page of a directory account: %s", page)
	}

	// The Administrator requires it of everyone who signs in with a password.
	form := f.directoryForm(f.sources.Settings().LDAP.Port, f.sources.Settings().LDAP.CA)
	form.Del("ldap_password")
	form.Set("factor", "on")
	if w := f.request("POST", "/admin/sources", admin, form); w.Code != http.StatusOK {
		t.Fatalf("requiring the factor: %d %s", w.Code, w.Body)
	}
	for who, session := range map[string]map[string]string{"the local Administrator": admin, "the directory Host": hal} {
		if w := f.request("GET", "/admin/visits", session, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/account" {
			t.Errorf("%s without a second factor: %d to %q", who, w.Code, w.Header().Get("Location"))
		}
		page := f.request("GET", "/admin/account", session, nil).Body.String()
		if !strings.Contains(page, "Two-factor authentication is required. Set it up to continue.") || strings.Contains(page, "<nav") || !keyOnPage.MatchString(page) {
			t.Errorf("%s: the account page does not say what is owed: %s", who, page)
		}
	}
	// Entra ID's second factor is Entra ID's.
	if w := f.request("GET", "/admin/visits", entra, nil); w.Code != http.StatusOK {
		t.Errorf("an account of Entra ID: %d", w.Code)
	}

	// Set up, the account goes on, and its next sign-in asks for the code.
	key, _ := auth.ParseKey(shown[1])
	// An account of the directory turns it on with the name and the password
	// it signs in with. Another person's, however right, are not its own.
	on := func(name, password string) (int, string) {
		w := f.request("POST", "/admin/account", hal, url.Values{"action": {"factor-on"}, "key": {shown[1]}, "code": {auth.Code(key, f.now)}, "name": {name}, "current": {password}})
		return w.Code, w.Body.String()
	}
	for _, try := range [][2]string{{"hal", "not the password"}, {"hal", ""}, {"", dirPass}, {"ann", dirPass}} {
		if code, body := on(try[0], try[1]); code != http.StatusBadRequest || !strings.Contains(body, "Incorrect username or password.") {
			t.Errorf("Hal's second factor as %q with %q: %d %s", try[0], try[1], code, body)
		}
	}
	if code, body := on("Hal@lab.test", dirPass); code != http.StatusOK {
		t.Fatalf("Hal's second factor: %d %s", code, body)
	}
	if w := f.request("GET", "/admin/visits", hal, nil); w.Code != http.StatusOK {
		t.Errorf("Hal with a second factor: %d", w.Code)
	}
	f.now = f.now.Add(10 * time.Minute)
	if w := f.post("hal", dirPass, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("Hal's sign-in without the code: %d", w.Code)
	}
	if w := f.post("hal", dirPass, auth.Code(key, f.now)); w.Code != http.StatusSeeOther {
		t.Errorf("Hal's sign-in with the code: %d", w.Code)
	}
	// The record keeps the key with the directory's user, across sign-ins.
	users, _ := f.store.Users(ctx)
	if !slices.ContainsFunc(users, func(u store.User) bool { return u.Name == "Hal Host" && string(u.TOTPKey) == string(key) }) {
		t.Error("the directory user's key is not kept")
	}
}

// Two servers of one directory: either answers a sign-in and a read, and a
// read says the one that is gone.
func TestTheSecondaryServerAnswersWhenTheFirstDoesNot(t *testing.T) {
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
			t.Errorf("a secondary server %q: %d %s", secondary, code, body)
		}
	}
	const found = "Connected to Active Directory. Found under the Base DN: Administrators 2, Hosts 2."
	if code, body := save("127.0.0.2"); code != http.StatusOK || !strings.Contains(body, found) || strings.Contains(body, "did not respond") ||
		!strings.Contains(body, `name="ldap_secondary" value="127.0.0.2"`) {
		t.Fatalf("saving two servers: %d %s", code, body)
	}
	// Both were asked: the read by the first, and each by itself.
	if len(first.Binds()) == 0 || len(second.Binds()) == 0 {
		t.Errorf("the binds: first %v, second %v", first.Binds(), second.Binds())
	}
	sync := func() (int, string) {
		w := f.request("POST", "/admin/users", session, url.Values{"action": {"sync"}})
		return w.Code, w.Body.String()
	}

	// The first goes. A sign-in is answered by the second, and so is a read,
	// which says that the first is gone and raises the alert.
	first.Close()
	if w := f.post("hal", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Fatalf("a sign-in with the first server gone: %d", w.Code)
	}
	second.Set(append(directoryEntries(), person("hana", "Hana Host", reception))...)
	code, body := sync()
	if code != http.StatusBadGateway || !strings.Contains(body, "Found under the Base DN: Administrators 2, Hosts 3.") ||
		!strings.Contains(body, "Server 127.0.0.1 failed: the server is unreachable") || !strings.Contains(body, "<strong>Hana Host</strong>") {
		t.Errorf("a read with the first server gone: %d %s", code, body)
	}
	if !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Error("a server that is gone raises no alert")
	}

	// The first is back and the second goes: the first answers again.
	first = listen("127.0.0.1:" + port)
	if code, body := sync(); code != http.StatusOK || strings.Contains(body, "did not respond") || slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("a read with both servers back: %d, alerts %v, %s", code, f.alerts.List(), body)
	}
	second.Close()
	if w := f.post("holly", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Errorf("a sign-in with the second server gone: %d", w.Code)
	}
	if code, body := sync(); code != http.StatusBadGateway || !strings.Contains(body, "Server 127.0.0.2 failed") {
		t.Errorf("a read with the second server gone: %d %s", code, body)
	}

	// Both gone: nobody of the directory signs in, and the read says so.
	first.Close()
	if w := f.post("hal", dirPass, ""); w.Code == http.StatusSeeOther {
		t.Error("a sign-in with no server")
	}
	if code, body := sync(); code != http.StatusBadGateway || !strings.Contains(body, "Active Directory sign-in is unavailable") {
		t.Errorf("a read with no server: %d %s", code, body)
	}
}

// Sync directories, on the Users and the Sign-in page, is the day's read at
// the press of a button. It stores nothing of either page.
func TestSyncReadsTheDirectoryNow(t *testing.T) {
	f := setup(t)
	server, session := f.directory()
	pages := []string{"/admin/users", "/admin/sources"}
	const button = `<button name="action" value="sync" form="sync">`
	before := f.sources.Settings()
	for i, path := range pages {
		if page := f.request("GET", path, session, nil).Body.String(); !strings.Contains(page, button) || !strings.Contains(page, `<form id="sync" method="post" action="`+path+`" hidden>`) {
			t.Errorf("%s has no Sync button: %s", path, page)
		}
		// Someone joins the Hosts in the directory, and the press finds them.
		joined := fmt.Sprintf("Joined %d", i)
		server.Set(append(directoryEntries(), person(strings.ToLower(strings.ReplaceAll(joined, " ", "")), joined, reception))...)
		w := f.request("POST", path, session, url.Values{"action": {"sync"}})
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Connected to Active Directory. Found under the Base DN: Administrators 2, Hosts 3.") {
			t.Errorf("a sync from %s: %d %s", path, w.Code, w.Body)
		}
		if page := f.request("GET", "/admin/users", session, nil).Body.String(); !strings.Contains(page, "<strong>"+joined+"</strong>") {
			t.Errorf("after a sync from %s the Users page lacks %s", path, joined)
		}
	}
	if !reflect.DeepEqual(f.sources.Settings(), before) || !f.sources.HasPassword() {
		t.Errorf("a sync changed the stored sources: %+v", f.sources.Settings())
	}
	if !strings.Contains(f.logs.String(), `"sources":"sync"`) {
		t.Error("the log does not name the sync")
	}

	// A directory that does not answer is a problem on the page that asked,
	// and the alert.
	server.Close()
	for _, path := range pages {
		w := f.request("POST", path, session, url.Values{"action": {"sync"}})
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "Active Directory sign-in is unavailable") || !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
			t.Errorf("a sync from %s of a directory that is down: %d, alerts %v", path, w.Code, f.alerts.List())
		}
	}

	// With the directory turned off there is no button, and a press that
	// comes all the same reads nothing.
	if w := f.request("POST", "/admin/sources", session, url.Values{}); w.Code != http.StatusOK || f.sources.Settings().LDAP.On {
		t.Fatalf("turning the sources off: %d %s", w.Code, w.Body)
	}
	for _, path := range pages {
		if page := f.request("GET", path, session, nil).Body.String(); strings.Contains(page, `value="sync"`) || strings.Contains(page, `id="sync"`) {
			t.Errorf("%s offers a sync of a directory that is off", path)
		}
		w := f.request("POST", path, session, url.Values{"action": {"sync"}})
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "No directory is enabled.") {
			t.Errorf("a sync from %s with the directory off: %d %s", path, w.Code, w.Body)
		}
	}
}

func TestTheDirectoryReadForgetsWhoLeftBeforeSigningIn(t *testing.T) {
	f := setup(t)
	server, _ := f.directory()
	ctx := t.Context()
	names := func() []string {
		var list []string
		users, _ := f.store.Users(ctx)
		for _, user := range users {
			if user.Source == store.SourceLDAP {
				list = append(list, user.Name+" "+user.Role)
			}
		}
		slices.Sort(list)
		return list
	}
	if got := names(); !slices.Equal(got, []string{"Ann Admin administrator", "Bo Both administrator", "Hal Host host", "Holly Host host"}) {
		t.Fatalf("after the first read: %v", got)
	}
	// Hal signs in; Holly never does. Both leave the group, and Hana joins.
	// Ann signs in as well, and is then a Host in the directory, as Bo is,
	// who never signed in.
	for _, name := range []string{"hal", "ann"} {
		if w := f.post(name, dirPass, ""); w.Code != http.StatusSeeOther {
			t.Fatal(name, w.Code)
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
		t.Fatalf("the read: %+v, %v", read, err)
	}
	// Who never signed in follows the list. Who did keeps their row, and
	// their role until the directory is asked at their next sign-in.
	if got := names(); !slices.Equal(got, []string{"Ann Admin administrator", "Bo Both host", "Hal Host host", "Hana Host host"}) {
		t.Errorf("after the second read: %v", got)
	}
	if w := f.post("ann", dirPass, ""); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	if got := names(); !slices.Equal(got, []string{"Ann Admin host", "Bo Both host", "Hal Host host", "Hana Host host"}) {
		t.Errorf("after Ann's next sign-in: %v", got)
	}
	// A read that fails changes nothing and raises the alert.
	server.Close()
	if _, err := f.admin.ReadDirectory(ctx); err == nil || !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("a read of a directory that is down: %v, alerts %v", err, f.alerts.List())
	}
	if got := names(); len(got) != 4 {
		t.Errorf("after a failed read: %v", got)
	}
}

func TestEntraIDGivesTheRoleAndCanBeTurnedOff(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	f.local("boss", store.RoleAdministrator)
	f.checkIn(1, "Jane Doe", "Acme", f.now)

	// The Hosts' group makes a Host, who has no site yet, and who is known
	// by the account's object ID in the tenant.
	// The token's display name is the Host's name here, not the address.
	f.plays("host@example.com", "Hedy Host", hostGroup)
	host := f.signIn()
	user, err := f.store.UserBySubject(ctx, store.SourceOIDC, oidctest.ObjectID("host@example.com"))
	if err != nil || user.Role != store.RoleHost || user.Name != "Hedy Host" || user.SignIn != "host@example.com" {
		t.Fatalf("the Host of Entra ID: %+v, %v", user, err)
	}
	if w := f.request("GET", "/admin/nda", host, nil); w.Code != http.StatusForbidden {
		t.Errorf("a Host of Entra ID on an Administrator's page: %d", w.Code)
	}
	if err := f.store.SetUserSites(ctx, user.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	// The site's tablet suggests its Host by that name.
	if names, err := f.store.Suggestions(ctx, "NYC"); err != nil || !slices.Equal(names, []string{"Hedy Host"}) {
		t.Errorf("NYC suggests %v, %v", names, err)
	}
	// Both groups make an Administrator, and the sites stay for the day the
	// role is taken away again.
	f.plays("host@example.com", "Hedy Host", hostGroup, adminGroup)
	f.signIn()
	if now, _ := f.store.User(ctx, user.ID); !now.Administrator() || !slices.Equal(now.Sites, []string{"NYC"}) {
		t.Errorf("after both groups: %+v", now)
	}
	if asked := f.provider.Asked("membership"); asked != 2 {
		t.Errorf("Microsoft Graph was asked %d times about the groups of two sign-ins", asked)
	}
	if names, err := f.store.Suggestions(ctx, "NYC"); err != nil || len(names) != 0 {
		t.Errorf("with its Host an Administrator, NYC suggests %v, %v", names, err)
	}

	// Turned off, the page offers no sign-in through Microsoft and the
	// route starts none. Whoever is signed in stays so.
	session := f.as("boss")
	if w := f.request("POST", "/admin/sources", session, url.Values{"oidc_admins": {adminGroup}, "oidc_hosts": {hostGroup}}); w.Code != http.StatusOK {
		t.Fatalf("turning Entra ID off: %d %s", w.Code, w.Body)
	}
	if page := f.request("GET", "/admin/login", nil, nil).Body.String(); strings.Contains(page, "Microsoft") {
		t.Error("the sign-in page still offers Microsoft")
	}
	if w := f.request("GET", "/admin/login/oidc", nil, nil); w.Code != http.StatusNotFound || cookie(w, "__Host-login") != nil {
		t.Errorf("a sign-in through a source that is off: %d", w.Code)
	}
	if w := f.request("GET", "/admin/visits", host, nil); w.Code != http.StatusOK {
		t.Errorf("a session of before: %d", w.Code)
	}
}

func TestTheNamesATabletSuggestsComeFromItsSitesGroup(t *testing.T) {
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

	// A group that is no distinguished name is refused with its site.
	if w := f.request("POST", "/admin/sources", session, form("New York Staff")); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "Suggestion group DN for NYC must be a valid distinguished name") ||
		!strings.Contains(w.Body.String(), `name="ldap_suggest_NYC" value="New York Staff"`) {
		t.Fatalf("a group that is no distinguished name: %d %s", w.Code, w.Body)
	}

	// Saved, the group is read at once: its enabled people, nested groups
	// included, by display name. A site that is not configured gets none.
	w := f.request("POST", "/admin/sources", session, form(staff))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Suggestion group members: NYC 2.") ||
		!strings.Contains(w.Body.String(), `name="ldap_suggest_NYC" value="`+staff+`"`) || !strings.Contains(w.Body.String(), `name="ldap_suggest_STL" value=""`) {
		t.Fatalf("the saved group: %d %s", w.Code, w.Body)
	}
	if got := f.sources.Settings().LDAP.Suggest; len(got) != 1 || got["NYC"] != staff {
		t.Errorf("the stored groups: %v", got)
	}
	if got := suggested("NYC"); got != "Alan Turing; Grace Hopper" {
		t.Errorf("NYC suggests %q", got)
	}
	if got := suggested("STL"); got != "" {
		t.Errorf("STL suggests %q", got)
	}
	// A Host of the site is suggested with them, whatever group they are in.
	hal, err := f.store.UserBySubject(ctx, store.SourceLDAP, subjectOf(t, f, "Hal Host"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetUserSites(ctx, hal.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	if got := suggested("NYC"); got != "Alan Turing; Grace Hopper; Hal Host" {
		t.Errorf("with its Host, NYC suggests %q", got)
	}

	// The nightly read follows the group.
	server.Set(append(people, person("katherine", "Katherine Johnson", staff))...)
	if read, err := f.admin.ReadDirectory(ctx); err != nil || len(read.Suggested) != 1 || read.Suggested[0] != (SitePeople{Site: "NYC", People: 3}) {
		t.Fatalf("the read: %+v, %v", read, err)
	}
	if got := suggested("NYC"); got != "Alan Turing; Grace Hopper; Hal Host; Katherine Johnson" {
		t.Errorf("after the next read NYC suggests %q", got)
	}

	// A group of more than a thousand is not read: the names of the last
	// read stay, and the alert says that the directory was not read.
	crowd := slices.Clone(people)
	for i := range auth.MaxPeople + 1 {
		crowd = append(crowd, person(fmt.Sprintf("p%d", i), fmt.Sprintf("Person %04d", i), staff))
	}
	server.Set(crowd...)
	if _, err := f.admin.ReadDirectory(ctx); !errors.Is(err, auth.ErrTooMany) || !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("a group of more than a thousand: %v, alerts %v", err, f.alerts.List())
	}
	if got := suggested("NYC"); got != "Alan Turing; Grace Hopper; Hal Host; Katherine Johnson" {
		t.Errorf("after a read that failed NYC suggests %q", got)
	}
	if w := f.request("POST", "/admin/sources", session, form(staff)); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "A group has more than 1000 members") || strings.Contains(w.Body.String(), "sign-in is unavailable") {
		t.Errorf("the page about the crowd: %d %s", w.Code, w.Body)
	}

	// Without a group the site suggests its Hosts alone, and the alert clears.
	if w := f.request("POST", "/admin/sources", session, form("")); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "The tablet at") {
		t.Fatalf("the group taken away: %d %s", w.Code, w.Body)
	}
	if got := suggested("NYC"); got != "Hal Host" || slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("without a group NYC suggests %q, alerts %v", got, f.alerts.List())
	}

	// A directory that is turned off leaves no name of its people behind.
	server.Set(people...)
	if w := f.request("POST", "/admin/sources", session, form(staff)); w.Code != http.StatusOK || suggested("NYC") != "Alan Turing; Grace Hopper; Hal Host" {
		t.Fatalf("the group given back: %d, %q", w.Code, suggested("NYC"))
	}
	off := form(staff)
	off.Del("ldap_on")
	if w := f.request("POST", "/admin/sources", session, off); w.Code != http.StatusOK {
		t.Fatalf("the directory turned off: %d %s", w.Code, w.Body)
	}
	if got := suggested("NYC"); got != "Hal Host" {
		t.Errorf("with the directory off NYC suggests %q", got)
	}
}

// subjectOf finds the directory's own name for one of its people among the
// users.
func subjectOf(t *testing.T, f *fixture, name string) string {
	t.Helper()
	users, err := f.store.Users(t.Context())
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

// mustAuthorityOf is the authority certificate the fixture's directory was
// turned on with.
func mustAuthorityOf(t *testing.T, f *fixture) string {
	t.Helper()
	return f.sources.Settings().LDAP.CA
}

func TestAFormLargerThanAFormGetsSwitchesNothingOff(t *testing.T) {
	f := setup(t)
	session := f.signIn()
	before := f.sources.Settings()
	// Read with its error passed over, a form over the limit is one with
	// every box empty: both sources off, and saved as that.
	w := f.request("POST", "/admin/sources", session, url.Values{"ldap_ca": {strings.Repeat("A", web.MaxBody)}})
	if w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "No Changes Saved") {
		t.Errorf("a form over the limit: %d", w.Code)
	}
	if !reflect.DeepEqual(f.sources.Settings(), before) || !before.OIDC.On {
		t.Error("the sources changed")
	}
}

// rowsOf returns the users of a name, which is one row for one person.
func rowsOf(t *testing.T, f *fixture, name string) []store.User {
	t.Helper()
	all, err := f.store.Users(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(all, func(u store.User) bool { return u.Name != name })
}

func TestAPersonOfBothSourcesIsOneRow(t *testing.T) {
	f := setup(t)
	_, session := f.directory()
	both := func(rows []store.User) bool {
		return len(rows) == 1 && len(rows[0].Identities) == 2 &&
			rows[0].Identities[0].Source == store.SourceLDAP && rows[0].Identities[1].Source == store.SourceOIDC
	}

	// The directory's read listed Hal. He signs in through Entra ID, which
	// knows him by the principal name the directory has: one row, which the
	// Users page shows with both sources and both names he signs in with.
	f.plays("hal@lab.test", "Hal Host", hostGroup)
	hal := f.signIn()
	if rows := rowsOf(t, f, "Hal Host"); !both(rows) || rows[0].SeenAt.IsZero() {
		t.Fatalf("Hal after a sign-in through Entra ID: %+v", rows)
	}
	page := f.request("GET", "/admin/users", session, nil).Body.String()
	if !strings.Contains(page, `<strong>Hal Host</strong><small class="facts"><span>hal, hal@lab.test</span><span>Active Directory, Entra ID</span><span>Last sign-in `) {
		t.Errorf("the Users page does not show Hal as one person of two sources: %s", page)
	}
	// That session typed no password here, so the account page offers it no
	// second factor, though the same person has one to type in the directory.
	if account := f.request("GET", "/admin/account", hal, nil).Body.String(); strings.Contains(account, `value="factor-on"`) {
		t.Errorf("a session through Entra ID is offered a second factor: %s", account)
	}

	// Entra ID knows Ann by another name. Her token carries the identifier of
	// her account in the directory, and that is the same person.
	f.plays("ann.admin@example.com", "Ann Admin", adminGroup)
	f.provider.SID = ldaptest.SID("CN=Ann Admin,OU=People," + base)
	f.signIn()
	if rows := rowsOf(t, f, "Ann Admin"); !both(rows) {
		t.Errorf("Ann after a sign-in with her identifier: %+v", rows)
	}

	// Holly's token has another name and no identifier: a row of its own,
	// until a sign-in brings the identifier and the two are joined.
	f.plays("holly.host@example.com", "Holly Host", hostGroup)
	f.provider.SID = ""
	f.signIn()
	if rows := rowsOf(t, f, "Holly Host"); len(rows) != 2 {
		t.Fatalf("Holly under two names nothing ties together: %+v", rows)
	}
	f.provider.SID = ldaptest.SID("CN=Holly Host,OU=People," + base)
	f.signIn()
	if rows := rowsOf(t, f, "Holly Host"); !both(rows) {
		t.Errorf("Holly after the sign-in that brought her identifier: %+v", rows)
	}
	if !strings.Contains(f.logs.String(), `"joined_user":`) {
		t.Error("the log does not name the row that went")
	}
	// The directory's next read finds each of them as before and joins nobody.
	if w := f.request("POST", "/admin/users", session, url.Values{"action": {"sync"}}); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "Accounts linked across directories") {
		t.Errorf("a read after the joins: %d %s", w.Code, w.Body)
	}
	for _, name := range []string{"Hal Host", "Ann Admin", "Holly Host"} {
		if rows := rowsOf(t, f, name); !both(rows) {
			t.Errorf("%s after the read: %+v", name, rows)
		}
	}
}

// Both directories are read as one. A person both list is one account, a
// site's people are those of its group in each, and a directory that fails
// stops neither the other nor the names a site has.
func TestBothDirectoriesAreReadAsOne(t *testing.T) {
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
	// user principal name, and so is Erin, whom the directory does not have.
	// The site's group has Alan, as the directory's has, and Dorothy.
	hal, erin := oidctest.Person("hal@lab.test", "Hal Host"), oidctest.Person("erin@example.com", "Erin Entra")
	nyc := []oidctest.Member{oidctest.Person("alan@lab.test", "Alan Turing"), oidctest.Person("dorothy@example.com", "Dorothy Vaughan")}
	// The tenant has no address for Alan. The directory has.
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
	const entra, directory = "Connected to Entra ID. Found in the groups: Administrators 1, Hosts 2.", "Connected to Active Directory. Found under the Base DN: Administrators 2, Hosts 2."
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, "Settings saved. "+entra+" "+directory+" Suggestion group members: NYC 3.") ||
		!strings.Contains(body, `name="oidc_suggest_NYC" value="`+nycGroup+`"`) || strings.Contains(body, "Accounts linked across directories") {
		t.Fatalf("saving both directories: %d %s", w.Code, body)
	}
	// One person of two directories is one row, and one suggestion.
	if rows := rowsOf(t, f, "Hal Host"); len(rows) != 1 || len(rows[0].Identities) != 2 || !rows[0].SeenAt.IsZero() {
		t.Errorf("Hal, whom both directories list: %+v", rows)
	}
	page := f.request("GET", "/admin/users", session, nil).Body.String()
	for _, want := range []string{`<strong>Hal Host</strong><small class="facts"><span>hal, hal@lab.test</span><span>Active Directory, Entra ID</span><span>Never signed in</span>`, `<strong>Erin Entra</strong><small class="facts"><span>erin@example.com</span><span>Entra ID</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Users page lacks %s", want)
		}
	}
	if got := suggested(); got != "Alan Turing; Dorothy Vaughan; Grace Hopper" {
		t.Errorf("NYC suggests %q", got)
	}
	// The site's people are people, each with what a message for them needs:
	// Alan once, with what each directory said of him.
	people, err := f.store.People(ctx, "NYC")
	want := []store.Person{
		{Key: "alan@lab.test", Name: "Alan Turing", Mail: "alan@lab.test", UPN: "alan@lab.test", Entra: oidctest.ObjectID("alan@lab.test")},
		{Key: "dorothy@example.com", Name: "Dorothy Vaughan", Mail: "dorothy@example.com", UPN: "dorothy@example.com", Entra: oidctest.ObjectID("dorothy@example.com")},
		{Key: "grace@lab.test", Name: "Grace Hopper", Mail: "grace@lab.test", UPN: "grace@lab.test"},
	}
	if err != nil || !slices.Equal(people, want) {
		t.Errorf("NYC's people: %+v, %v", people, err)
	}
	// And so are those who may sign in. The Users page shows the address once:
	// here it is also a name Hal signs in with.
	if rows := rowsOf(t, f, "Hal Host"); len(rows) != 1 || rows[0].Mail != "hal@lab.test" || strings.Count(page, "hal@lab.test") != 1 {
		t.Errorf("Hal's address: %+v", rows)
	}

	// A group is listed a page at a time, however many pages it takes.
	f.provider.PageSize = 1
	asked := f.provider.Asked("members")
	if code, body := sync(); code != http.StatusOK || !strings.Contains(body, entra) || f.provider.Asked("members")-asked != 5 {
		t.Errorf("a read a person at a time: %d, asked %d times: %s", code, f.provider.Asked("members")-asked, body)
	}
	f.provider.PageSize = 0

	// Who leaves a group before ever signing in follows the list: Erin is
	// forgotten, and Hal is the directory's alone.
	f.provider.Groups[hostGroup] = nil
	if code, body := sync(); code != http.StatusOK || !strings.Contains(body, "Connected to Entra ID. Found in the groups: Administrators 1, Hosts 0.") {
		t.Errorf("a read after two left: %d %s", code, body)
	}
	if rows := rowsOf(t, f, "Hal Host"); len(rows) != 1 || len(rows[0].Identities) != 1 || rows[0].Identities[0].Source != store.SourceLDAP || len(rowsOf(t, f, "Erin Entra")) != 0 {
		t.Errorf("after two left the tenant's group: %+v, %+v", rows, rowsOf(t, f, "Erin Entra"))
	}
	f.provider.Groups[hostGroup] = []oidctest.Member{hal, erin}

	// The tenant's group of the site is gone. The directory is read all the
	// same, the site keeps the names it had, and the alert names Entra ID.
	delete(f.provider.Groups, nycGroup)
	code, body := sync()
	if code != http.StatusBadGateway || !strings.Contains(body, "Entra ID synchronization failed: no group with that object ID exists in the tenant.") || !strings.Contains(body, directory) {
		t.Errorf("a read without the site's group: %d %s", code, body)
	}
	if got := suggested(); got != "Alan Turing; Dorothy Vaughan; Grace Hopper" || !slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("after a read that failed NYC suggests %q, alerts %v", got, f.alerts.List())
	}
	if page := f.request("GET", "/admin/visits", session, nil).Body.String(); !strings.Contains(page, `role="alert">The last synchronization of Entra ID failed, or a server did not respond.`) {
		t.Errorf("the banner does not name Entra ID: %s", page)
	}
	// The people of the two groups were read before that, and are known.
	if len(rowsOf(t, f, "Erin Entra")) != 1 {
		t.Error("the people of the two groups were not read")
	}

	// A registration that lost a permission is said as that.
	f.provider.Groups[nycGroup] = nyc
	f.provider.Permissions = []string{oidctest.UserReadBasicAll}
	if err := f.m365.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if code, body := sync(); code != http.StatusBadGateway || !strings.Contains(body, "Entra ID synchronization failed: the app registration is missing a permission. See the Microsoft 365 page.") || !strings.Contains(body, directory) {
		t.Errorf("a read without the permission: %d %s", code, body)
	}
	if len(rowsOf(t, f, "Erin Entra")) != 1 || suggested() != "Alan Turing; Dorothy Vaughan; Grace Hopper" {
		t.Error("a read that Microsoft refused changed what the last one found")
	}
	f.provider.Permissions = []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll}
	if err := f.m365.Check(ctx); err != nil {
		t.Fatal(err)
	}

	// A group of more than a thousand is not read.
	var crowd []oidctest.Member
	for i := range auth.MaxPeople + 1 {
		crowd = append(crowd, oidctest.Person(fmt.Sprintf("p%d@example.com", i), fmt.Sprintf("Person %04d", i)))
	}
	f.provider.Groups[nycGroup] = crowd
	if code, body := sync(); code != http.StatusBadGateway || !strings.Contains(body, "Connected to Entra ID. A group has more than 1000 members and was not synchronized; the previous list is kept.") {
		t.Errorf("a group of the tenant too large: %d %s", code, body)
	}
	if got := suggested(); got != "Alan Turing; Dorothy Vaughan; Grace Hopper" {
		t.Errorf("after a group too large NYC suggests %q", got)
	}
	// Nor are two groups that are each within the limit and over it together:
	// a tablet would suggest the first thousand by name, and leave the rest
	// out without a word.
	many := slices.Clone(entries)
	for i := range 600 {
		many = append(many, person(fmt.Sprintf("d%d", i), fmt.Sprintf("Directory %04d", i), staff))
	}
	server.Set(many...)
	f.provider.Groups[nycGroup] = crowd[:600]
	if code, body := sync(); code != http.StatusBadGateway || strings.Count(body, "The suggestion groups of a site have more than 1000 members combined and were not synchronized; the previous list is kept.") != 2 {
		t.Errorf("two groups too large together: %d %s", code, body)
	}
	if got := suggested(); got != "Alan Turing; Dorothy Vaughan; Grace Hopper" {
		t.Errorf("after two groups too large together NYC suggests %q", got)
	}
	server.Set(entries...)
	f.provider.Groups[nycGroup] = nyc

	// Both fail, and the alert names both.
	server.Close()
	delete(f.provider.Groups, adminGroup)
	if code, body := sync(); code != http.StatusBadGateway || !strings.Contains(body, "Entra ID synchronization failed") || !strings.Contains(body, "Active Directory sign-in is unavailable") {
		t.Errorf("a read with both directories wrong: %d %s", code, body)
	}
	if page := f.request("GET", "/admin/visits", session, nil).Body.String(); !strings.Contains(page, `role="alert">The last synchronization of Active Directory and Entra ID failed`) {
		t.Errorf("the banner does not name both: %s", page)
	}
	f.provider.Groups[adminGroup] = []oidctest.Member{oidctest.Person("admin@example.com", "")}

	// Entra ID alone is a directory to sync: the button stays, the read finds
	// its people, and the site suggests the tenant's group alone.
	form.Del("ldap_on")
	if w := f.request("POST", "/admin/sources", session, form); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Settings saved. "+entra+" Suggestion group members: NYC 2.") ||
		!strings.Contains(w.Body.String(), `<button name="action" value="sync" form="sync">`) || !strings.Contains(w.Body.String(), "<span>Sync directories</span>") {
		t.Fatalf("Entra ID alone: %d %s", w.Code, w.Body)
	}
	if got := suggested(); got != "Alan Turing; Dorothy Vaughan" || slices.Contains(f.alerts.List(), web.DirectoryFailed) {
		t.Errorf("with Entra ID alone NYC suggests %q, alerts %v", got, f.alerts.List())
	}
	if code, body := sync(); code != http.StatusOK || !strings.Contains(body, entra) || strings.Contains(body, "Connected to Active Directory") {
		t.Errorf("a sync of Entra ID alone: %d %s", code, body)
	}
}

// A person who signed in through Entra ID under an earlier version is known
// by the subject of that token. The next sign-in finds that account: its
// sites stay, under the ID of now.
func TestASignInKeepsTheAccountAnEarlierVersionMade(t *testing.T) {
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
	// The day's read comes first, and lists the account in a row of its own.
	if _, err := f.admin.ReadDirectory(ctx); err != nil || len(rowsOf(t, f, "Hedy Host")) != 2 {
		t.Fatalf("the read before the sign-in: %v, %+v", err, rowsOf(t, f, "Hedy Host"))
	}
	f.signIn()
	rows := rowsOf(t, f, "Hedy Host")
	if len(rows) != 1 || rows[0].ID != earlier.ID || !slices.Equal(rows[0].Sites, []string{"NYC"}) ||
		len(rows[0].Identities) != 1 || rows[0].Identities[0].Subject != oidctest.ObjectID("host@example.com") {
		t.Errorf("Hedy after the sign-in: %+v", rows)
	}
	if !strings.Contains(f.logs.String(), `"joined_user":`) {
		t.Error("the log does not name the row that went")
	}
	// The next read and the next sign-in find the one row.
	f.signIn()
	if _, err := f.admin.ReadDirectory(ctx); err != nil || len(rowsOf(t, f, "Hedy Host")) != 1 {
		t.Errorf("after the next read: %v, %+v", err, rowsOf(t, f, "Hedy Host"))
	}
}
