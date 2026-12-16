package auth

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/oidctest"
)

// A tenant, a registration in it and two of its groups, by their IDs.
const (
	entraTenant = "7e57ab1e-0000-4000-8000-000000000001"
	entraClient = "7e57ab1e-0000-4000-8000-000000000002"
	entraAdmins = "7e57ab1e-0000-4000-8000-00000000000a"
	entraHosts  = "7e57ab1e-0000-4000-8000-00000000000b"
)

// sourcesIn starts the sources of a data directory, with or without a
// registration with Microsoft 365 that has its tenant and its certificate.
func sourcesIn(t *testing.T, dir string, registered bool) *Sources {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	var registration *m365.Service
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

func TestSourcesStartOffAndKeepWhatIsSaved(t *testing.T) {
	dir := t.TempDir()
	s := sourcesIn(t, dir, false)
	if got := s.Settings(); got.OIDC.On || got.LDAP.On || got.RequireFactor || got.LDAP.Port != PortLDAPS || s.Fault() != nil || s.Registered() {
		t.Fatalf("a new installation: %+v, %v", got, s.Fault())
	}
	// Neither source answers anything while it is off.
	if _, err := s.Directory(t.Context(), "ann", "a password", func(string) bool { return true }); !errors.Is(err, ErrOff) {
		t.Errorf("a directory that is off: %v", err)
	}
	if _, err := s.AuthCodeURL(t.Context(), NewLogin()); !errors.Is(err, ErrOff) {
		t.Errorf("Entra ID while it is off: %v", err)
	}
	if _, err := s.EntraMembers(t.Context(), entraAdmins); !errors.Is(err, ErrOff) {
		t.Errorf("a group of Entra ID without a registration: %v", err)
	}

	// A source that is off may be half filled in, and what was typed is
	// tidied: the spaces around it, and an object ID in small letters, as
	// Microsoft answers with it.
	typed := map[string]string{"NYC": " CN=Staff,DC=example,DC=com ", "STL": "  "}
	objects := map[string]string{"NYC": " " + strings.ToUpper(entraHosts) + " ", "STL": ""}
	half := Settings{
		OIDC: OIDC{AdminGroup: " " + strings.ToUpper(entraAdmins) + " ", HostGroup: "the Hosts", Suggest: objects},
		LDAP: LDAP{Host: " dc1.example.com ", Plain: true, Suggest: typed},
	}
	if err := s.Save(half, ""); err != nil {
		t.Fatal(err)
	}
	if got := s.Settings(); got.OIDC.AdminGroup != entraAdmins || got.OIDC.HostGroup != "the hosts" || got.LDAP.Host != "dc1.example.com" || got.LDAP.Port != PortLDAP {
		t.Errorf("the tidied settings: %+v", got)
	}
	// A site without a group is no entry, and the maps that were passed in
	// are the caller's still.
	if got := s.Settings().LDAP.Suggest; len(got) != 1 || got["NYC"] != "CN=Staff,DC=example,DC=com" || len(typed) != 2 {
		t.Errorf("the groups of the sites: %v, and the caller's %v", got, typed)
	}
	if got := s.Settings().OIDC.Suggest; len(got) != 1 || got["NYC"] != entraHosts || len(objects) != 2 {
		t.Errorf("Entra ID's groups of the sites: %v, and the caller's %v", got, objects)
	}

	// Turned on, Entra ID has to be whole: its groups are object IDs, and
	// they are two.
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
			t.Errorf("%q: %v", want, err)
		}
	}
	// And it has to have something to be reached through.
	var problem Problem
	if err := s.Save(on, ""); !errors.As(err, &problem) || !strings.Contains(string(problem), "the Microsoft 365 page") || s.Settings().OIDC.On {
		t.Errorf("Entra ID without a registration: %v", err)
	}
	s = sourcesIn(t, dir, true)
	if err := s.Save(on, ""); err != nil || !s.Registered() {
		t.Fatal(err)
	}
	// The Hosts' group may be left out: then nobody of Entra ID is a Host.
	alone := on
	alone.OIDC.HostGroup = ""
	if err := s.Save(alone, ""); err != nil {
		t.Errorf("Entra ID with the Administrators' group alone: %v", err)
	}
	if err := s.Save(on, ""); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "auth", "settings.json"))
	if err != nil || info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("the settings file: %v, %v", info, err)
	}

	// The next start reads them.
	if again := sourcesIn(t, dir, true); !reflect.DeepEqual(again.Settings(), s.Settings()) || again.Fault() != nil {
		t.Errorf("the settings a start reads: %+v, %v", again.Settings(), again.Fault())
	}
	// A start without the registration keeps what is stored, and Entra ID is
	// off for as long as that lasts.
	without := sourcesIn(t, dir, false)
	if _, err := without.AuthCodeURL(t.Context(), NewLogin()); !without.Settings().OIDC.On || without.Fault() != nil || !errors.Is(err, ErrOff) {
		t.Errorf("a start without the registration: %+v, %v, %v", without.Settings(), without.Fault(), err)
	}
}

func TestStoredSourcesThatAreNotWholeStopNoStart(t *testing.T) {
	for name, damaged := range map[string]string{
		"a file that is no JSON":           "{not json",
		"a group that is no object ID":     `{"oidc":{"on":true,"admin_group":"Kiosk Admins"}}`,
		"a directory without what it asks": `{"oidc":{"on":true,"admin_group":"` + entraAdmins + `"},"ldap":{"on":true,"host":"dc1.example.com"}}`,
	} {
		dir := t.TempDir()
		s := sourcesIn(t, dir, true)
		on := Settings{OIDC: OIDC{On: true, AdminGroup: entraAdmins}}
		if err := s.Save(on, ""); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "auth", "settings.json"), []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		again := sourcesIn(t, dir, true)
		if again.Fault() == nil || again.Settings().OIDC.On || again.Settings().LDAP.On {
			t.Errorf("%s: fault %v, settings %+v", name, again.Fault(), again.Settings())
		}
		// An Administrator saves the page again, and the source is back.
		if err := again.Save(on, ""); err != nil || !again.Settings().OIDC.On {
			t.Errorf("%s: saving again: %v", name, err)
		}
	}
}

// A version before this one knew Entra ID by an issuer, a client secret and
// two app roles. What it stored names no group: Entra ID is off until its
// groups are named, Active Directory goes on as it was, and the secret,
// which nothing uses any more, is removed.
func TestAnEarlierVersionsEntraIDIsOffAndItsSecretIsRemoved(t *testing.T) {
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
			t.Errorf("registered %v: the settings of an earlier version: %+v, %v", registered, got, s.Fault())
		}
		if _, err := os.Stat(filepath.Join(dir, "auth", "oidc-secret")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("registered %v: the client secret is still there: %v", registered, err)
		}
		if _, err := s.AuthCodeURL(t.Context(), NewLogin()); !errors.Is(err, ErrOff) {
			t.Errorf("registered %v: Entra ID after the update: %v", registered, err)
		}
	}
}
