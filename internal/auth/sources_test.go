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

// The IDs of a test tenant, an app registration in it, and two of its
// groups.
const (
	entraTenant = "7e57ab1e-0000-4000-8000-000000000001"
	entraClient = "7e57ab1e-0000-4000-8000-000000000002"
	entraAdmins = "7e57ab1e-0000-4000-8000-00000000000a"
	entraHosts  = "7e57ab1e-0000-4000-8000-00000000000b"
)

// sourcesIn creates the sources for a data directory, with or without a
// Microsoft 365 app registration that has a tenant and a certificate.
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

func TestSourcesStartOffAndPersistSavedSettings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := sourcesIn(t, dir, false)
	if got := s.Settings(); got.OIDC.On || got.LDAP.On || got.RequireFactor || got.LDAP.Port != PortLDAPS || s.Fault() != nil || s.Registered() {
		t.Fatalf("settings of a new installation: %+v, fault %v; want both sources off, no required second factor, the LDAPS port, no fault and no app registration", got, s.Fault())
	}
	// Both sources return ErrOff while they are off.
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
		LDAP: LDAP{Host: " dc1.example.com ", Plain: true, Suggest: typed},
	}
	if err := s.Save(half, ""); err != nil {
		t.Fatal(err)
	}
	if got := s.Settings(); got.OIDC.AdminGroup != entraAdmins || got.OIDC.HostGroup != "the hosts" || got.LDAP.Host != "dc1.example.com" || got.LDAP.Port != PortLDAP {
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

	// The next startup loads the saved settings.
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
	for name, damaged := range map[string]string{
		"file is not JSON":                                 "{not json",
		"group is not an object ID":                        `{"oidc":{"on":true,"admin_group":"Kiosk Admins"}}`,
		"Active Directory on with required fields missing": `{"oidc":{"on":true,"admin_group":"` + entraAdmins + `"},"ldap":{"on":true,"host":"dc1.example.com"}}`,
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
			t.Errorf("%s: fault %v, settings %+v; want a fault and both sources off", name, again.Fault(), again.Settings())
		}
		// Saving the page again turns the source back on.
		if err := again.Save(on, ""); err != nil || !again.Settings().OIDC.On {
			t.Errorf("%s: saving the settings again: error %v, want Entra ID on", name, err)
		}
	}
}

// An earlier version configured Entra ID by an issuer, a client secret and
// two app roles. Its stored settings name no group, so Entra ID stays off
// until its groups are set. Active Directory keeps working as before, and
// the client secret, which is no longer used, is deleted.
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
