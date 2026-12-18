package auth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/ldaptest"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/oidctest"
)

// The IDs of a test tenant, an app registration in it, and two of its
// groups.
const (
	entraTenant = "7e57ab1e-0000-4000-8000-000000000001"
	entraClient = "7e57ab1e-0000-4000-8000-000000000002"
	entraAdmins = "7e57ab1e-0000-4000-8000-00000000000a"
	entraHosts  = "7e57ab1e-0000-4000-8000-00000000000b"
)

// sourcesIn creates the sources for a data directory, with a Microsoft 365
// app registration that has a tenant and a certificate, or with one in
// which nothing was entered.
func sourcesIn(t *testing.T, dir string, registered bool) *Sources {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	registration := unregistered(t)
	if registered {
		credential, err := oidctest.Credential()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "m365"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "m365", "credential.pem"), credential, 0o600); err != nil {
			t.Fatal(err)
		}
		if registration, err = m365.Open(m365.Options{Root: root}); err != nil {
			t.Fatal(err)
		}
		if err := registration.Save(m365.Settings{Cloud: m365.Commercial, Tenant: entraTenant, ClientID: entraClient}); err != nil {
			t.Fatal(err)
		}
	}
	s, err := New(Options{Root: root, M365: registration, Redirect: func() string { return "https://visitor.example.com/admin/callback" }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSourcesStartOffAndPersistSavedSettings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := sourcesIn(t, dir, false)
	if got := s.Settings(); got.OIDC.On || got.LDAP.On || got.RequireFactor || got.LDAP.Port != PortLDAPS || s.Fault() != nil || s.Registered() {
		t.Fatalf("settings of a new installation: %+v, fault %v; want both sources off, no required second factor, the LDAPS port, no fault and no app registration", got, s.Fault())
	}
	if _, err := s.Directory(t.Context(), "ann", "a password", func(string) bool { return true }); !errors.Is(err, ErrOff) {
		t.Errorf("Directory while Active Directory is off: error %v, want ErrOff", err)
	}
	if _, err := s.AuthCodeURL(t.Context(), NewLogin()); !errors.Is(err, ErrOff) {
		t.Errorf("AuthCodeURL while Entra ID is off: error %v, want ErrOff", err)
	}
	if _, err := s.EntraMembers(t.Context(), entraAdmins); !errors.Is(err, ErrOff) {
		t.Errorf("EntraMembers without an app registration: error %v, want ErrOff", err)
	}

	// A source that is off may be partly filled in, and the entered values
	// are tidied: surrounding spaces are trimmed, and object IDs are
	// lowercased, as Microsoft returns them.
	typed := map[string]string{"NYC": " CN=Staff,DC=example,DC=com ", "STL": "  "}
	objects := map[string]string{"NYC": " " + strings.ToUpper(entraHosts) + " ", "STL": ""}
	half := Settings{
		OIDC: OIDC{AdminGroup: " " + strings.ToUpper(entraAdmins) + " ", HostGroup: "the Hosts", Suggest: objects},
		LDAP: LDAP{Host: " dc1.example.com ", Secondary: " dc2.example.com ", Plain: true, Suggest: typed},
	}
	if err := s.Save(half, ""); err != nil {
		t.Fatal(err)
	}
	if got := s.Settings(); got.OIDC.AdminGroup != entraAdmins || got.OIDC.HostGroup != "the hosts" || got.LDAP.Host != "dc1.example.com" || got.LDAP.Secondary != "dc2.example.com" || got.LDAP.Port != PortLDAP {
		t.Errorf("the saved settings were not normalized: %+v; want trimmed values, lowercase groups and the plain LDAP port", got)
	}
	// A site without a group gets no entry, and the maps passed in are not
	// modified.
	if got := s.Settings().LDAP.Suggest; len(got) != 1 || got["NYC"] != "CN=Staff,DC=example,DC=com" || len(typed) != 2 {
		t.Errorf("saved Active Directory suggestion groups by site: %v, want only NYC, trimmed; the caller's map: %v, want it unchanged", got, typed)
	}
	if got := s.Settings().OIDC.Suggest; len(got) != 1 || got["NYC"] != entraHosts || len(objects) != 2 {
		t.Errorf("saved Entra ID suggestion groups by site: %v, want only NYC, trimmed and lowercase; the caller's map: %v, want it unchanged", got, objects)
	}

	// When Entra ID is on, its settings must be complete: the groups must be
	// object IDs, and the two groups must differ.
	on := Settings{
		OIDC: OIDC{On: true, AdminGroup: entraAdmins, HostGroup: entraHosts, Suggest: map[string]string{"NYC": entraHosts}},
		LDAP: LDAP{Suggest: map[string]string{"NYC": "CN=Staff,DC=example,DC=com"}},
	}
	for want, edit := range map[string]func(*OIDC){
		"Administrators group object ID is required":                    func(o *OIDC) { o.AdminGroup = "" },
		"in the form 00000000-0000-0000-0000-000000000000":              func(o *OIDC) { o.AdminGroup = "Kiosk Admins" },
		"Hosts group object ID must be a valid object ID":               func(o *OIDC) { o.HostGroup = entraHosts[1:] },
		"Administrators group and Hosts group must be different groups": func(o *OIDC) { o.HostGroup = strings.ToUpper(entraAdmins) },
		"Suggestion group object ID for NYC must be":                    func(o *OIDC) { o.Suggest = map[string]string{"NYC": "CN=Staff,DC=example,DC=com"} },
	} {
		wrong := on
		edit(&wrong.OIDC)
		var problem Problem
		if err := s.Save(wrong, ""); !errors.As(err, &problem) || !strings.Contains(string(problem), want) {
			t.Errorf("Save of invalid Entra ID settings: want a problem containing %q, got %v", want, err)
		}
	}
	// It also requires an app registration.
	var problem Problem
	if err := s.Save(on, ""); !errors.As(err, &problem) || !strings.Contains(string(problem), "the Microsoft 365 page") || s.Settings().OIDC.On {
		t.Errorf("Save with Entra ID on and no app registration: error %v; want a problem that names \"the Microsoft 365 page\", and Entra ID still off", err)
	}
	s = sourcesIn(t, dir, true)
	if err := s.Save(on, ""); err != nil || !s.Registered() {
		t.Fatalf("Save with Entra ID on and an app registration: error %v, Registered %v; want no error and Registered true", err, s.Registered())
	}
	// The Hosts group is optional. Without it, no Entra ID user is a Host.
	alone := on
	alone.OIDC.HostGroup = ""
	if err := s.Save(alone, ""); err != nil {
		t.Errorf("Save with Entra ID on and no Hosts group: %v", err)
	}
	if err := s.Save(on, ""); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "auth", "settings.json"))
	if err != nil || info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("auth/settings.json: file info %v, error %v; want a file that only its owner can access", info, err)
	}

	if again := sourcesIn(t, dir, true); !reflect.DeepEqual(again.Settings(), s.Settings()) || again.Fault() != nil {
		t.Errorf("settings loaded at the next startup: %+v, fault %v; want the saved settings and no fault", again.Settings(), again.Fault())
	}
	// A startup without the registration keeps the stored settings, and
	// Entra ID is off until the registration is back.
	without := sourcesIn(t, dir, false)
	if _, err := without.AuthCodeURL(t.Context(), NewLogin()); !without.Settings().OIDC.On || without.Fault() != nil || !errors.Is(err, ErrOff) {
		t.Errorf("startup without the app registration: settings %+v, fault %v, AuthCodeURL error %v; want Entra ID still on in the settings, no fault and ErrOff", without.Settings(), without.Fault(), err)
	}
}

func TestInvalidStoredSettingsTurnSourcesOffAtStartup(t *testing.T) {
	t.Parallel()
	// The last file has everything that Active Directory requires, and the
	// read-only account's password is stored, but one group is named by a
	// space.
	for name, damaged := range map[string]string{
		"file is not JSON":                                 "{not json",
		"group is not an object ID":                        `{"oidc":{"on":true,"admin_group":"Kiosk Admins"}}`,
		"Active Directory on with required fields missing": `{"oidc":{"on":true,"admin_group":"` + entraAdmins + `"},"ldap":{"on":true,"host":"dc1.example.com"}}`,
		"Active Directory on with a group that is a space": `{"oidc":{"on":true,"admin_group":"` + entraAdmins + `"},"ldap":{"on":true,"host":"dc1.example.com","port":389,"plain":true,"bind_dn":"` + dirReader + `","base_dn":"` + dirBase + `","admin_group":" "}}`,
	} {
		dir := t.TempDir()
		s := sourcesIn(t, dir, true)
		on := Settings{OIDC: OIDC{On: true, AdminGroup: entraAdmins}}
		if err := s.Save(on, dirSecret); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "auth", "settings.json"), []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		again := sourcesIn(t, dir, true)
		if again.Fault() == nil || again.Settings().OIDC.On || again.Settings().LDAP.On {
			t.Errorf("%s: fault %v, settings %+v; want a fault and both sources off", name, again.Fault(), again.Settings())
		}
		// A save that is rejected changes nothing, so the fault stands.
		if err := again.Save(Settings{OIDC: OIDC{On: true, AdminGroup: "Kiosk Admins"}}, ""); err == nil || again.Fault() == nil {
			t.Errorf("%s: a rejected save after the startup: error %v, fault %v; want an error and the fault still reported", name, err, again.Fault())
		}
		// Saving the page again turns the source back on, and the settings
		// in use are the saved ones: the fault is over.
		if err := again.Save(on, ""); err != nil || !again.Settings().OIDC.On || again.Fault() != nil {
			t.Errorf("%s: saving the settings again: error %v, fault %v; want Entra ID on and no fault", name, err, again.Fault())
		}
	}
}

// A stored file of which one value cannot be read is not used at all: the
// values that could be read do not stay in the settings.
func TestDamagedStoredSettingsLeaveTheDefaults(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "auth"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The port is a text where the file has a number.
	damaged := `{"require_factor":true,"ldap":{"host":"dc1.example.com","port":"389","plain":true,"bind_dn":"` + dirReader + `"}}`
	if err := os.WriteFile(filepath.Join(dir, "auth", "settings.json"), []byte(damaged), 0o600); err != nil {
		t.Fatal(err)
	}
	s := sourcesIn(t, dir, false)
	if got, unset := s.Settings(), (Settings{LDAP: LDAP{Port: PortLDAPS}}); s.Fault() == nil || !reflect.DeepEqual(got, unset) {
		t.Errorf("startup with a settings file of which one value cannot be read: fault %v, settings %+v; want a fault and the settings of a new installation", s.Fault(), got)
	}
}

// New fails if the data directory or the registration is missing, rather
// than leave the service to fail at its first use of it.
func TestNewRejectsMissingOption(t *testing.T) {
	t.Parallel()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	complete := Options{Root: root, M365: unregistered(t)}
	if _, err := New(complete); err != nil {
		t.Fatalf("New with the data directory and the registration: error %v, want none", err)
	}
	for name, drop := range map[string]func(*Options){
		"Root": func(o *Options) { o.Root = nil },
		"M365": func(o *Options) { o.M365 = nil },
	} {
		o := complete
		drop(&o)
		if s, err := New(o); err == nil || s != nil {
			t.Errorf("New without the option %s: error nil, want an error and no service", name)
		}
	}
}

// The stored settings of an earlier version name an issuer, a client secret
// and two app roles, and no group. Entra ID stays off until its groups are
// set, Active Directory keeps working, and the client secret is deleted.
func TestLegacyEntraIDSettingsStayOffAndSecretIsDeleted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "auth"), 0o700); err != nil {
		t.Fatal(err)
	}
	earlier := `{"oidc":{"on":true,"issuer":"https://login.microsoftonline.com/` + entraTenant + `/v2.0","client_id":"` + entraClient + `","admin_role":"Kiosk.Admin","host_role":"Kiosk.Host"},
"ldap":{"on":true,"host":"dc1.example.com","port":389,"plain":true,"ca":"","bind_dn":"CN=svc-visitor,DC=example,DC=com","base_dn":"DC=example,DC=com","admin_group":"CN=Kiosk Admins,DC=example,DC=com","host_group":""},
"require_factor":true}`
	for name, body := range map[string]string{"settings.json": earlier, "oidc-secret": "a client secret", "ldap-password": "the reader's password"} {
		if err := os.WriteFile(filepath.Join(dir, "auth", name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, registered := range []bool{false, true} {
		s := sourcesIn(t, dir, registered)
		got := s.Settings()
		if s.Fault() != nil || got.OIDC.On || got.OIDC.AdminGroup != "" || !got.LDAP.On || got.LDAP.Host != "dc1.example.com" || !got.RequireFactor || !s.HasPassword() {
			t.Errorf("app registration present %v: settings loaded from an earlier version's file: %+v, fault %v; want Entra ID off with no group, Active Directory on and unchanged, the second factor required, and no fault", registered, got, s.Fault())
		}
		if _, err := os.Stat(filepath.Join(dir, "auth", "oidc-secret")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("app registration present %v: auth/oidc-secret was not deleted: os.Stat returned %v", registered, err)
		}
		if _, err := s.AuthCodeURL(t.Context(), NewLogin()); !errors.Is(err, ErrOff) {
			t.Errorf("app registration present %v: AuthCodeURL with an earlier version's settings: error %v, want ErrOff", registered, err)
		}
	}
}

// The directory of the tests: the base that people are searched under, the
// read-only account with its password, and the two groups.
const (
	dirBase   = "DC=lab,DC=test"
	dirReader = "CN=svc-visitor,OU=Service," + dirBase
	dirSecret = "the reader's password"
	dirAdmins = "CN=Kiosk Admins,OU=Groups," + dirBase
	dirHosts  = "CN=Kiosk Hosts,OU=Groups," + dirBase
)

// always allows every sign-in attempt.
func always(string) bool { return true }

// directoryIn returns sources with Active Directory on, for a stand-in
// directory that listens on a port of 127.0.0.1 and, if secondary is not
// empty, on the same port of a second address.
func directoryIn(t *testing.T, port int, authority, secondary string) *Sources {
	t.Helper()
	s := sourcesIn(t, t.TempDir(), false)
	on := Settings{LDAP: LDAP{
		On: true, Host: "127.0.0.1", Secondary: secondary, Port: port, CA: authority,
		BindDN: dirReader, BaseDN: dirBase, AdminGroup: dirAdmins, HostGroup: dirHosts,
	}}
	if err := s.Save(on, dirSecret); err != nil {
		t.Fatal(err)
	}
	return s
}

// Bytes whose length does not fit their own count of subauthorities are not
// a security identifier.
func TestSIDTextReadsBinaryIdentifier(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		binary []byte
		want   string
	}{
		{"a domain account", []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0x50, 4, 0, 0}, "S-1-5-21-1-2-3-1104"},
		{"one subauthority", []byte{1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}, "S-1-1-0"},
		{"no subauthority", []byte{1, 0, 0, 0, 0, 0, 0, 5}, "S-1-5"},
		{"no bytes", nil, ""},
		{"seven bytes", []byte{1, 0, 0, 0, 0, 0, 0}, ""},
		{"fewer subauthorities than the count", []byte{1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0}, ""},
		{"more subauthorities than the count", []byte{1, 0, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0}, ""},
	} {
		if got := sidText(test.binary); got != test.want {
			t.Errorf("sidText of %s (% x): %q, want %q", test.name, test.binary, got, test.want)
		}
	}
}

// An empty name, an empty password and a name of more than 254 characters
// are refused before anything is sent to the directory. A name of 254
// characters is looked up like any other.
func TestDirectoryRefusesEmptyAndOverlongInputUnsent(t *testing.T) {
	t.Parallel()
	longest := strings.Repeat("n", 254)
	server, authority, err := ldaptest.Start(
		ldaptest.User(dirReader, "svc-visitor", "The reader", dirSecret),
		ldaptest.Group(dirAdmins), ldaptest.Group(dirHosts),
		ldaptest.User("CN=Longest Name,OU=People,"+dirBase, longest, "Longest Name", "a long password", dirHosts),
		ldaptest.User("CN=Longer Name,OU=People,"+dirBase, longest+"n", "Longer Name", "a long password", dirHosts),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	s := directoryIn(t, server.Port(), authority, "")
	id, err := s.Directory(t.Context(), longest, "a long password", always)
	if err != nil || id.Name != "Longest Name" || id.Administrator {
		t.Errorf("Directory with a sign-in name of 254 characters: identity %+v, error %v; want the Host Longest Name and no error", id, err)
	}
	sent := len(server.Binds())
	for _, typed := range [][3]string{
		{"a sign-in name of 255 characters", longest + "n", "a long password"},
		{"an empty name", "", "a long password"},
		{"an empty password", longest, ""},
	} {
		if _, err := s.Directory(t.Context(), typed[1], typed[2], always); !errors.Is(err, ErrRefused) || len(server.Binds()) != sent {
			t.Errorf("Directory with %s: error %v, binds sent to the directory %d; want ErrRefused and no bind", typed[0], err, len(server.Binds())-sent)
		}
	}
}

// A sign-in that is refused after the name matched one person still names
// that person, so that the log says whose password was guessed. A name that
// matched nobody names nobody.
func TestDirectoryNamesThePersonOfARefusedSignIn(t *testing.T) {
	t.Parallel()
	server, authority, err := ldaptest.Start(
		ldaptest.User(dirReader, "svc-visitor", "The reader", dirSecret),
		ldaptest.Group(dirAdmins), ldaptest.Group(dirHosts),
		ldaptest.User("CN=Hal Host,OU=People,"+dirBase, "hal", "Hal Host", "hal's password", dirHosts),
		ldaptest.User("CN=Nora None,OU=People,"+dirBase, "nora", "Nora None", "nora's password"),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	s := directoryIn(t, server.Port(), authority, "")
	never := func(string) bool { return false }
	for _, test := range []struct {
		what, name, password string
		try                  func(string) bool
		want                 error
		named                string
	}{
		{"a wrong password", "hal", "not the password", always, ErrRefused, "Hal Host"},
		{"a person who is out of attempts", "hal", "hal's password", never, ErrLimited, "Hal Host"},
		{"a person in neither group", "nora", "nora's password", always, ErrNoRole, "Nora None"},
		{"a name that matches nobody", "stranger", "a password", always, ErrRefused, ""},
	} {
		id, err := s.Directory(t.Context(), test.name, test.password, test.try)
		if !errors.Is(err, test.want) || id.Name != test.named || (test.named != "") != (id.Subject != "") {
			t.Errorf("Directory with %s: error %v, identity %+v; want the error %v and the name %q", test.what, err, id, test.want, test.named)
		}
	}
}

// A group of exactly MaxPeople members is read whole. With one member more,
// it is not read at all.
func TestMembersReadsGroupOfAtMostMaxPeople(t *testing.T) {
	t.Parallel()
	const staff = "CN=Staff,OU=Groups," + dirBase
	entries := []ldaptest.Entry{ldaptest.User(dirReader, "svc-visitor", "The reader", dirSecret), ldaptest.Group(staff)}
	for i := range MaxPeople {
		account := fmt.Sprintf("person%04d", i)
		entries = append(entries, ldaptest.User("CN="+account+",OU=People,"+dirBase, account, fmt.Sprintf("Person %d", i), "", staff))
	}
	server, authority, err := ldaptest.Start(entries...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	s := directoryIn(t, server.Port(), authority, "")
	people, err := s.Members(t.Context(), staff)
	if err != nil || len(people) != MaxPeople {
		t.Errorf("Members of a group of %d people: %d people, error %v; want all of them and no error", MaxPeople, len(people), err)
	}
	server.Set(append(entries, ldaptest.User("CN=one-more,OU=People,"+dirBase, "one-more", "One More", "", staff))...)
	if people, err := s.Members(t.Context(), staff); !errors.Is(err, ErrTooMany) || people != nil {
		t.Errorf("Members of a group of %d people: %d people, error %v; want none and ErrTooMany", MaxPeople+1, len(people), err)
	}
}

// A directory that sends more than a connection reads is not available:
// the search ends there, and nothing of it is used. Two members with a name
// of 9 MiB each are more than the 16 MiB of a connection.
func TestMembersStopsReadingAtTheLimitOfAConnection(t *testing.T) {
	t.Parallel()
	const staff = "CN=Staff,OU=Groups," + dirBase
	entries := []ldaptest.Entry{ldaptest.User(dirReader, "svc-visitor", "The reader", dirSecret), ldaptest.Group(staff)}
	long := strings.Repeat("A", 9<<20)
	for _, account := range []string{"first", "second"} {
		entries = append(entries, ldaptest.User("CN="+account+",OU=People,"+dirBase, account, long, "", staff))
	}
	server, authority, err := ldaptest.Start(entries...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	s := directoryIn(t, server.Port(), authority, "")
	if people, err := s.Members(t.Context(), staff); !errors.Is(err, ErrUnavailable) || people != nil {
		t.Errorf("Members from a directory that sends 18 MiB: %d people, error %v; want none and ErrUnavailable", len(people), err)
	}
	// One such member is within the limit, and is read.
	server.Set(entries[:3]...)
	if people, err := s.Members(t.Context(), staff); err != nil || len(people) != 1 || len(people[0].Name) != len(long) {
		t.Errorf("Members from a directory that sends 9 MiB: %d people, error %v; want the one member and no error", len(people), err)
	}
}

// A distinguished name that names no entry returns ErrNoGroup, not an empty
// list. A group may lie outside the Base DN.
func TestMembersTellsAMissingGroupFromAnEmptyOne(t *testing.T) {
	t.Parallel()
	const (
		empty   = "CN=Empty,OU=Groups," + dirBase
		outside = "CN=Outside,DC=other,DC=test"
		missing = "CN=Renamed,OU=Groups," + dirBase
	)
	server, authority, err := ldaptest.Start(
		ldaptest.User(dirReader, "svc-visitor", "The reader", dirSecret), ldaptest.Group(empty), ldaptest.Group(outside),
		ldaptest.User("CN=ann,OU=People,"+dirBase, "ann", "Ann", "", outside))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	s := directoryIn(t, server.Port(), authority, "")
	if people, err := s.Members(t.Context(), empty); err != nil || len(people) != 0 {
		t.Errorf("Members of a group without members: %d people, error %v; want nobody and no error", len(people), err)
	}
	if people, err := s.Members(t.Context(), outside); err != nil || len(people) != 1 {
		t.Errorf("Members of a group outside the Base DN: %d people, error %v; want its one member and no error", len(people), err)
	}
	people, err := s.Members(t.Context(), missing)
	if !errors.Is(err, ErrNoGroup) || errors.Is(err, ErrUnavailable) || people != nil {
		t.Errorf("Members of a distinguished name that names nothing: %d people, error %v; want ErrNoGroup, which is not ErrUnavailable, and no list", len(people), err)
	}
	// A directory that does not answer is unavailable, whatever the group.
	server.Close()
	if _, err := s.Members(t.Context(), missing); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNoGroup) {
		t.Errorf("Members while the directory is down: error %v, want ErrUnavailable and not ErrNoGroup", err)
	}
}

// gate is a listener that can go out of service: while shut is set, it
// closes every connection as soon as it accepts it. met counts the
// connections it accepted.
type gate struct {
	net.Listener
	shut atomic.Bool
	met  atomic.Int32
}

func (g *gate) Accept() (net.Conn, error) {
	conn, err := g.Listener.Accept()
	if err == nil {
		g.met.Add(1)
		if g.shut.Load() {
			conn.Close()
		}
	}
	return conn, err
}

// A stored CA certificate that has expired fails a connection to the
// directory with that reason, before the server is contacted. A directory
// without a stored CA certificate is never contacted over TLS: the system's
// CAs are not trusted for it.
func TestDirectoryIsNotContactedWithoutAUsableCA(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	certificate, authority, err := ldaptest.Authority("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	door := &gate{Listener: plain}
	server := ldaptest.Serve(tls.NewListener(door, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}),
		ldaptest.User(dirReader, "svc-visitor", "The reader", dirSecret), ldaptest.Group(dirAdmins))
	t.Cleanup(server.Close)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	at := time.Now()
	s, err := New(Options{Root: root, M365: unregistered(t), Now: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	on := Settings{LDAP: LDAP{On: true, Host: "127.0.0.1", Port: server.Port(), CA: authority, BindDN: dirReader, BaseDN: dirBase, AdminGroup: dirAdmins}}
	if err := s.Save(on, dirSecret); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Members(ctx, dirAdmins); err != nil || door.met.Load() != 1 {
		t.Fatalf("Members with a valid CA certificate: error %v, connections %d; want no error and 1", err, door.met.Load())
	}
	// The stand-in's certificate is valid for three days.
	at = at.AddDate(0, 0, 7)
	_, err = s.Members(ctx, dirAdmins)
	problem, named := errors.AsType[certs.Problem](err)
	if !errors.Is(err, ErrCertificate) || !errors.Is(err, ErrUnavailable) || !named || !strings.Contains(string(problem), "the stand-in directory expired on ") || door.met.Load() != 1 {
		t.Errorf("Members with a stored CA certificate that has expired: error %v, connections %d; want ErrCertificate and ErrUnavailable with the Problem that names the expired certificate, and no new connection", err, door.met.Load())
	}
	if silent := s.Silent(ctx); !errors.Is(silent["127.0.0.1"], ErrCertificate) || door.met.Load() != 1 {
		t.Errorf("Silent with a stored CA certificate that has expired: %v, connections %d; want ErrCertificate for the server and no new connection", silent, door.met.Load())
	}
	at = time.Now()
	bare := s.Settings().LDAP
	bare.CA = " \n"
	if conn, err := s.dial(ctx, bare, "127.0.0.1"); conn != nil || !errors.Is(err, ErrCertificate) || !errors.Is(err, ErrUnavailable) || door.met.Load() != 1 {
		t.Errorf("a connection over TLS without a stored CA certificate: error %v, connections %d; want ErrCertificate and ErrUnavailable, and no new connection", err, door.met.Load())
	}
}

// The end of the context ends a connection to a server that accepts it and
// then says nothing, long before the timeout of an operation: over TLS in
// the handshake, and without TLS in the bind.
func TestEndOfContextEndsConnectionToSilentServer(t *testing.T) {
	t.Parallel()
	_, authority, err := ldaptest.Authority("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	// Nothing accepts or answers: the system completes each connection, and
	// the client waits.
	mute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mute.Close() })
	for _, plain := range []bool{false, true} {
		s := sourcesIn(t, t.TempDir(), false)
		on := Settings{LDAP: LDAP{On: true, Host: "127.0.0.1", Port: mute.Addr().(*net.TCPAddr).Port, Plain: plain, CA: authority,
			BindDN: dirReader, BaseDN: dirBase, AdminGroup: dirAdmins}}
		if err := s.Save(on, dirSecret); err != nil {
			t.Fatal(err)
		}
		for name, ask := range map[string]func(ctx context.Context) error{
			"Members": func(ctx context.Context) error { _, err := s.Members(ctx, dirAdmins); return err },
			"Directory": func(ctx context.Context) error {
				_, err := s.Directory(ctx, "ann", "ann's password", always)
				return err
			},
		} {
			ctx, cancel := context.WithCancel(t.Context())
			timer := time.AfterFunc(50*time.Millisecond, cancel)
			began := time.Now()
			err := ask(ctx)
			took := time.Since(began)
			timer.Stop()
			cancel()
			if !errors.Is(err, ErrUnavailable) || took >= ldapTimeout/2 {
				t.Errorf("%s without TLS %v, with a context that ended after 50 ms: error %v after %v; want ErrUnavailable in well under the %v of an operation", name, plain, err, took, ldapTimeout)
			}
		}
	}
}

// Of a directory's two servers, the one that responded last is tried first,
// so that a server that is out of service does not delay every sign-in.
func TestDirectoryTriesServerThatRespondedLastFirst(t *testing.T) {
	t.Parallel()
	certificate, authority, err := ldaptest.Authority("127.0.0.1", "127.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	entries := []ldaptest.Entry{
		ldaptest.User(dirReader, "svc-visitor", "The reader", dirSecret),
		ldaptest.Group(dirAdmins), ldaptest.Group(dirHosts),
		ldaptest.User("CN=Ann Admin,OU=People,"+dirBase, "ann", "Ann Admin", "ann's password", dirAdmins),
	}
	listen := func(address string) (*gate, *ldaptest.Server) {
		t.Helper()
		plain, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		door := &gate{Listener: plain}
		server := ldaptest.Serve(tls.NewListener(door, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}), entries...)
		t.Cleanup(server.Close)
		return door, server
	}
	firstDoor, first := listen("127.0.0.1:0")
	secondDoor, second := listen("127.0.0.2:" + strconv.Itoa(first.Port()))
	s := directoryIn(t, first.Port(), authority, "127.0.0.2")

	// A sign-in binds three times, all on the server that serves it: as the
	// read-only account, as the person, and as the read-only account again.
	signIn := func(when string, wantFirst, wantSecond int) {
		t.Helper()
		if id, err := s.Directory(t.Context(), "ann", "ann's password", always); err != nil || !id.Administrator {
			t.Fatalf("a sign-in %s: identity %+v, error %v; want the Administrator and no error", when, id, err)
		}
		if onFirst, onSecond := len(first.Binds()), len(second.Binds()); onFirst != wantFirst || onSecond != wantSecond {
			t.Fatalf("a sign-in %s: binds so far on the first server %d and on the second %d; want %d and %d", when, onFirst, onSecond, wantFirst, wantSecond)
		}
	}
	signIn("with both servers in service", 3, 0)
	signIn("with both servers in service, a second time", 6, 0)
	firstDoor.shut.Store(true)
	signIn("while the first server is out of service", 6, 3)
	firstDoor.shut.Store(false)
	signIn("after the first server came back", 6, 6)
	secondDoor.shut.Store(true)
	signIn("while the second server is out of service", 9, 6)
	secondDoor.shut.Store(false)
	signIn("after the second server came back", 12, 6)
}

// callback is the redirect URI registered in the test tenant.
const callback = "https://visitor.example.com/admin/callback"

// tenant starts the stand-in for Entra ID, behind wrap if it is not nil. It
// returns the stand-in with its server, and the sources that sign in through
// it with their registration, which holds the certificate uploaded to the
// stand-in. redirect is the sources' Redirect option.
func tenant(t *testing.T, wrap func(http.Handler) http.Handler, redirect func() string) (*oidctest.Provider, *httptest.Server, *m365.Service, *Sources) {
	t.Helper()
	provider, err := oidctest.New(entraTenant, entraClient, callback)
	if err != nil {
		t.Fatal(err)
	}
	routes := provider.Handler()
	if wrap != nil {
		routes = wrap(routes)
	}
	idp := httptest.NewTLSServer(routes)
	t.Cleanup(idp.Close)
	provider.Base = idp.URL

	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	credential, err := oidctest.Credential()
	if err != nil {
		t.Fatal(err)
	}
	provider.Certificate = func() []byte { return credential }
	if err := os.MkdirAll(filepath.Join(dir, "m365"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "m365", "credential.pem"), credential, 0o600); err != nil {
		t.Fatal(err)
	}
	registration, err := m365.Open(m365.Options{Root: root, Client: idp.Client()})
	if err != nil {
		t.Fatal(err)
	}
	entered := m365.Settings{Cloud: m365.Other, Tenant: entraTenant, ClientID: entraClient, Login: provider.Login(), Graph: provider.Graph()}
	if err := registration.Save(entered); err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Root: root, M365: registration, Redirect: redirect})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(Settings{OIDC: OIDC{On: true, AdminGroup: entraAdmins}}, ""); err != nil {
		t.Fatal(err)
	}
	return provider, idp, registration, s
}

// The tenant's sign-in configuration is fetched when it is first needed and
// then kept. It is one tenant's configuration: once the registration names
// another tenant, it is not used again.
func TestEntraConfigurationIsKeptForOneTenant(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var fetched atomic.Int32
	_, idp, registration, s := tenant(t, func(routes http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
				fetched.Add(1)
			}
			routes.ServeHTTP(w, r)
		})
	}, func() string { return callback })

	login := NewLogin()
	for range 2 {
		to, err := s.AuthCodeURL(ctx, login)
		if err != nil || !strings.HasPrefix(to, idp.URL+"/"+entraTenant+"/oauth2/v2.0/authorize?") {
			t.Fatalf("AuthCodeURL: %q, error %v; want a URL at the tenant's authorization endpoint and no error", to, err)
		}
	}
	if err := s.Reach(ctx); err != nil || fetched.Load() != 1 {
		t.Errorf("after two sign-ins were started and Reach was called: error %v, the tenant's configuration was fetched %d times; want no error and 1 fetch", err, fetched.Load())
	}
	// The provider has no other tenant, so a sign-in for another tenant can
	// only fail. A URL would be the first tenant's.
	entered := registration.Settings()
	entered.Tenant = "7e57ab1e-0000-4000-8000-0000000000ff"
	if err := registration.Save(entered); err != nil {
		t.Fatal(err)
	}
	if to, err := s.AuthCodeURL(ctx, login); !errors.Is(err, ErrUnavailable) || to != "" {
		t.Errorf("AuthCodeURL after the registration was moved to a tenant that the provider does not have: %q, error %v; want no URL and ErrUnavailable", to, err)
	}
}

// Requests that need the tenant's configuration at the same moment fetch it
// once between them: the others wait for that fetch and take its result,
// also when it failed. A request that arrives after a failed fetch fetches
// again.
func TestConcurrentSignInsShareOneFetchOfTheConfiguration(t *testing.T) {
	t.Parallel()
	const callers = 16
	for _, answered := range []bool{true, false} {
		var fetched, looked atomic.Int32
		waiting := make(chan struct{})
		_, _, _, s := tenant(t, func(routes http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// The first fetch is answered once every other request
				// waits for it.
				if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") && fetched.Add(1) == 1 {
					select {
					case <-waiting:
					case <-time.After(10 * time.Second):
						t.Error("the other requests did not look for the configuration while the first fetch was under way")
					}
					if !answered {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
				}
				routes.ServeHTTP(w, r)
			})
		}, func() string {
			// A request reads the redirect URI when it looks for the
			// configuration, just before it waits for the fetch that is
			// under way.
			if looked.Add(1) == callers {
				close(waiting)
			}
			return callback
		})
		failed := make([]error, callers)
		var all sync.WaitGroup
		for i := range callers {
			all.Go(func() { _, failed[i] = s.AuthCodeURL(t.Context(), NewLogin()) })
		}
		all.Wait()
		for i, err := range failed {
			if answered != (err == nil) || !answered && !errors.Is(err, ErrUnavailable) {
				t.Errorf("first fetch answered %v, request %d: error %v; want none if it was answered and ErrUnavailable if not", answered, i, err)
			}
		}
		if fetched.Load() != 1 {
			t.Errorf("first fetch answered %v: fetches of the configuration for %d requests at the same moment: %d, want 1", answered, callers, fetched.Load())
		}
		if _, err := s.AuthCodeURL(t.Context(), NewLogin()); err != nil || answered != (fetched.Load() == 1) {
			t.Errorf("first fetch answered %v, a request after the others: error %v, fetches so far %d; want no error, and a second fetch only after a failed one", answered, err, fetched.Load())
		}
	}
}

// The error of a sign-in that failed on Microsoft's answer becomes a log
// line. It holds the status and the error code of a rejected code exchange
// and never the text sent with them, which can quote the request, and of
// any other answer at most the start: an error page has no bound on its
// length.
func TestFailedEntraSignInLeavesOutMicrosoftsText(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	// What a gateway answers with its error page: nothing, every path, or
	// only the path of the tenant's signing keys.
	const (
		nothing int32 = iota
		everything
		keys
	)
	page := "<html>" + strings.Repeat("The gateway timed out. ", 100<<10/23) + "</html>"
	var down atomic.Int32
	provider, idp, _, s := tenant(t, func(routes http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if what := down.Load(); what == nothing || what == keys && !strings.HasSuffix(r.URL.Path, "/keys") {
				routes.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, page)
		})
	}, func() string { return callback })
	// code starts a sign-in and returns its authorization code.
	code := func(login Login) string {
		t.Helper()
		to, err := s.AuthCodeURL(ctx, login)
		if err != nil {
			t.Fatal(err)
		}
		browser := *idp.Client()
		browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		response, err := browser.Get(to)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		back, err := url.Parse(response.Header.Get("Location"))
		if err != nil || back.Query().Get("code") == "" {
			t.Fatalf("the stand-in's answer to %s: Location %q, error %v; want a redirect with a code", to, response.Header.Get("Location"), err)
		}
		return back.Query().Get("code")
	}
	// size is the length of an error's text, for a message that does not
	// print a text of 100 KB.
	size := func(err error) int { return len(fmt.Sprint(err)) }

	down.Store(everything)
	if err := s.Reach(ctx); !errors.Is(err, ErrUnavailable) || size(err) >= 400 || !strings.Contains(err.Error(), "502") {
		t.Errorf("Reach while a gateway answers for Entra ID with a page of %d bytes: an error of %d bytes; want ErrUnavailable in fewer than 400 bytes that name the status 502", len(page), size(err))
	}
	down.Store(nothing)
	login := NewLogin()
	redeemed := code(login)
	down.Store(everything)
	if _, err := s.Redeem(ctx, login, redeemed); !errors.Is(err, ErrUnavailable) || size(err) >= 400 || !strings.Contains(err.Error(), "502") || strings.Contains(err.Error(), "gateway") {
		t.Errorf("Redeem while a gateway answers for the token endpoint with a page of %d bytes: an error of %d bytes; want ErrUnavailable in fewer than 400 bytes that name the status 502 and nothing of the page", len(page), size(err))
	}
	// The stand-in's description of a rejection has a second line, as
	// Microsoft's has.
	down.Store(nothing)
	uploaded := provider.Certificate
	provider.Certificate = nil
	if _, err := s.Redeem(ctx, NewLogin(), "a code"); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "401 invalid_client") || strings.Contains(err.Error(), "AADSTS") || strings.Contains(err.Error(), "Trace ID") {
		t.Errorf("Redeem with a certificate that Entra ID does not know: error %v; want ErrUnavailable with the status 401 and the code invalid_client, and nothing of the description", err)
	}
	// The code is redeemed, and the keys that the ID token is checked with
	// cannot be fetched.
	provider.Certificate = uploaded
	login = NewLogin()
	redeemed = code(login)
	down.Store(keys)
	_, err := s.Redeem(ctx, login, redeemed)
	if refusal, ok := errors.AsType[Refusal](err); !ok || len(refusal) >= 400 || !strings.Contains(string(refusal), "502") {
		t.Errorf("Redeem while a gateway answers for the tenant's keys with a page of %d bytes: an error of %d bytes; want a Refusal in fewer than 400 bytes that names the status 502", len(page), size(err))
	}
}

// The read-only account's password is a single line of at most 1,024
// characters. A rejected password does not replace the stored one.
func TestBindPasswordLimits(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := sourcesIn(t, dir, false)
	longest := strings.Repeat("p", 1024)
	if err := s.Save(Settings{}, longest); err != nil || !s.HasPassword() {
		t.Fatalf("Save with a bind password of 1,024 characters: error %v, HasPassword %v; want no error and a stored password", err, s.HasPassword())
	}
	for name, password := range map[string]string{
		"1,025 characters":    longest + "p",
		"two lines":           "first\nsecond",
		"a control character": "pass\x00word",
		"invalid UTF-8":       "pass\xffword",
	} {
		err := s.Save(Settings{}, password)
		if problem, ok := errors.AsType[Problem](err); !ok || !strings.Contains(string(problem), "Bind password must be a single line of at most 1,024 characters") {
			t.Errorf("Save with a bind password of %s: error %v, want a Problem that contains \"Bind password must be a single line of at most 1,024 characters\"", name, err)
		}
	}
	if stored, err := os.ReadFile(filepath.Join(dir, "auth", "ldap-password")); err != nil || string(stored) != longest {
		t.Errorf("auth/ldap-password after the rejected passwords: %d bytes, error %v; want the accepted password of 1,024 characters", len(stored), err)
	}
}

// A distinguished name is at most 512 characters of valid UTF-8 without
// control characters, and every part of it is an attribute with a value.
func TestDirectorySettingsRequireDistinguishedNames(t *testing.T) {
	t.Parallel()
	s := sourcesIn(t, t.TempDir(), false)
	on := Settings{LDAP: LDAP{On: true, Host: "dc1.example.com", Plain: true, BindDN: dirReader, BaseDN: dirBase, AdminGroup: dirAdmins, HostGroup: dirHosts}}
	if err := s.Save(on, dirSecret); err != nil {
		t.Fatal(err)
	}
	longest := "CN=" + strings.Repeat("h", 512-len("CN=,"+dirBase)) + "," + dirBase
	fits := on
	fits.LDAP.HostGroup = longest
	if err := s.Save(fits, ""); err != nil || s.Settings().LDAP.HostGroup != longest {
		t.Errorf("Save with a Hosts group DN of %d characters: error %v; want no error and the DN stored", len(longest), err)
	}
	for _, wrong := range [][2]string{
		{"513 characters", "CN=h" + longest[len("CN="):]},
		{"invalid UTF-8", "CN=Kiosk \xff Hosts,OU=Groups," + dirBase},
		{"a control character", "CN=Kiosk\tHosts,OU=Groups," + dirBase},
		{"no attribute with a value", "Kiosk Hosts"},
		{"a last part that is no attribute with a value", "CN=Kiosk Hosts,OU=Groups,lab.test"},
	} {
		typed := on
		typed.LDAP.HostGroup = wrong[1]
		err := s.Save(typed, "")
		if problem, ok := errors.AsType[Problem](err); !ok || !strings.Contains(string(problem), "Hosts group DN must be a valid distinguished name") {
			t.Errorf("Save with a Hosts group DN of %s (%q): error %v, want a Problem that contains \"Hosts group DN must be a valid distinguished name\"", wrong[0], wrong[1], err)
		}
	}
	if got := s.Settings().LDAP.HostGroup; got != longest {
		t.Errorf("the Hosts group DN after the rejected saves: %q, want the last one that was accepted", got)
	}
}

// unregistered returns a Microsoft 365 app registration in which nothing
// was entered, in a data directory of its own.
func unregistered(t *testing.T) *m365.Service {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	registration, err := m365.Open(m365.Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	return registration
}

// A stored CA certificate that has expired refuses a save only if LDAPS,
// which reads it, is on. The page posts the certificate with every save, so
// every other setting can still be saved.
func TestExpiredCARefusesOnlyASaveThatUsesIt(t *testing.T) {
	t.Parallel()
	_, authority, err := ldaptest.Authority("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	at := time.Now()
	s, err := New(Options{Root: root, M365: unregistered(t), Now: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	on := Settings{LDAP: LDAP{On: true, Host: "dc1.example.com", CA: authority, BindDN: dirReader, BaseDN: dirBase, AdminGroup: dirAdmins, HostGroup: dirHosts}}
	if err := s.Save(on, dirSecret); err != nil {
		t.Fatal(err)
	}
	stored := s.Settings().LDAP.CA
	// The stand-in's certificate is valid for three days.
	at = at.AddDate(0, 0, 7)
	off, plain := on, on
	off.LDAP.On, off.RequireFactor = false, true
	plain.LDAP.Plain = true
	for name, changed := range map[string]Settings{"Active Directory off": off, "LDAP without TLS": plain} {
		if err := s.Save(changed, ""); err != nil || s.Settings().LDAP.On != changed.LDAP.On || s.Settings().RequireFactor != changed.RequireFactor || s.Settings().LDAP.CA != stored {
			t.Errorf("a save with %s and an expired CA certificate in the form: error %v, stored settings %+v; want no error, the other settings saved and the certificate kept", name, err, s.Settings())
		}
	}
	was := s.Settings()
	err = s.Save(on, "")
	if problem, ok := errors.AsType[Problem](err); !ok || !strings.HasPrefix(string(problem), "Active Directory: Invalid CA certificate. The CA certificate the stand-in directory expired on ") {
		t.Errorf("a save of LDAPS with an expired CA certificate: error %v, want the Problem that names the expired certificate", err)
	}
	if !reflect.DeepEqual(s.Settings(), was) {
		t.Errorf("the rejected save changed the settings to %+v, want %+v", s.Settings(), was)
	}
}

// A stored CA certificate of more than 64 KiB is rejected at startup, also
// while Active Directory is off.
func TestStoredCACertificateSizeLimit(t *testing.T) {
	t.Parallel()
	const most = 64 << 10
	for _, size := range []int{most, most + 1} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "auth"), 0o700); err != nil {
			t.Fatal(err)
		}
		stored := `{"ldap":{"ca":"` + strings.Repeat("A", size) + `"}}`
		if err := os.WriteFile(filepath.Join(dir, "auth", "settings.json"), []byte(stored), 0o600); err != nil {
			t.Fatal(err)
		}
		fault := sourcesIn(t, dir, false).Fault()
		if size <= most && fault != nil || size > most && (fault == nil || !strings.Contains(fault.Error(), "CA certificate is too large")) {
			t.Errorf("startup with a stored CA certificate of %d bytes: fault %v; want none up to %d bytes, and \"CA certificate is too large\" above", size, fault, most)
		}
	}
}
