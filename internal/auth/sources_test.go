package auth

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func sourcesIn(t *testing.T, dir string) *Sources {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	s, err := New(Options{Root: root, Redirect: func() string { return "https://visitor.example.com/admin/callback" }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSourcesStartOffAndKeepWhatIsSaved(t *testing.T) {
	dir := t.TempDir()
	s := sourcesIn(t, dir)
	if got := s.Settings(); got.OIDC.On || got.LDAP.On || got.RequireFactor || got.LDAP.Port != PortLDAPS || s.Fault() != nil {
		t.Fatalf("a new installation: %+v, %v", got, s.Fault())
	}
	// Neither source answers anything while it is off.
	if _, err := s.Directory(t.Context(), "ann", "a password", func(string) bool { return true }); !errors.Is(err, ErrOff) {
		t.Errorf("a directory that is off: %v", err)
	}
	if _, err := s.AuthCodeURL(t.Context(), NewLogin()); !errors.Is(err, ErrOff) {
		t.Errorf("Entra ID while it is off: %v", err)
	}

	// A source that is off may be half filled in, and what was typed is
	// tidied: the spaces around it, the slash that ends an issuer.
	typed := map[string]string{"NYC": " CN=Staff,DC=example,DC=com ", "STL": "  "}
	half := Settings{OIDC: OIDC{Issuer: " https://login.example.com/tenant/v2.0/ "}, LDAP: LDAP{Host: " dc1.example.com ", Plain: true, Suggest: typed}}
	if err := s.Save(half, "", ""); err != nil {
		t.Fatal(err)
	}
	if got := s.Settings(); got.OIDC.Issuer != "https://login.example.com/tenant/v2.0" || got.LDAP.Host != "dc1.example.com" || got.LDAP.Port != PortLDAP {
		t.Errorf("the tidied settings: %+v", got)
	}
	// A site without a group is no entry, and the map that was passed in is
	// the caller's still.
	if got := s.Settings().LDAP.Suggest; len(got) != 1 || got["NYC"] != "CN=Staff,DC=example,DC=com" || len(typed) != 2 {
		t.Errorf("the groups of the sites: %v, and the caller's %v", got, typed)
	}

	// Turned on, a source has to be whole, and its secret has to exist.
	on := Settings{
		OIDC: OIDC{On: true, Issuer: "https://login.example.com/tenant/v2.0", ClientID: "client", AdminRole: "Kiosk.Admin"},
		LDAP: LDAP{Suggest: map[string]string{"NYC": "CN=Staff,DC=example,DC=com"}},
	}
	var problem Problem
	if err := s.Save(on, "", ""); !errors.As(err, &problem) {
		t.Errorf("Entra ID without a secret: %v", err)
	}
	if err := s.Save(on, "a secret", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(on, "", ""); err != nil || s.secret(secretFile) != "a secret" {
		t.Errorf("a save that brings no secret: %v, %q", err, s.secret(secretFile))
	}
	for _, name := range []string{"settings.json", "oidc-secret"} {
		info, err := os.Stat(filepath.Join(dir, "auth", name))
		if err != nil || info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
			t.Errorf("%s: %v, %v", name, info, err)
		}
	}

	// The next start reads them.
	if again := sourcesIn(t, dir); !reflect.DeepEqual(again.Settings(), s.Settings()) || !again.HasSecret() || again.Fault() != nil {
		t.Errorf("the settings a start reads: %+v, %v", again.Settings(), again.Fault())
	}
}

func TestStoredSourcesThatAreNotWholeStopNoStart(t *testing.T) {
	for name, damage := range map[string]func(dir string) error{
		"a file that is no JSON": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "auth", "settings.json"), []byte("{not json"), 0o600)
		},
		"a secret that is gone": func(dir string) error {
			return os.Remove(filepath.Join(dir, "auth", "oidc-secret"))
		},
	} {
		dir := t.TempDir()
		s := sourcesIn(t, dir)
		on := Settings{OIDC: OIDC{On: true, Issuer: "https://login.example.com/tenant/v2.0", ClientID: "client", AdminRole: "Kiosk.Admin"}}
		if err := s.Save(on, "a secret", ""); err != nil {
			t.Fatal(err)
		}
		if err := damage(dir); err != nil {
			t.Fatal(err)
		}
		again := sourcesIn(t, dir)
		if again.Fault() == nil || again.Settings().OIDC.On || again.Settings().LDAP.On {
			t.Errorf("%s: fault %v, settings %+v", name, again.Fault(), again.Settings())
		}
		// An Administrator saves the page again, and the source is back.
		if err := again.Save(on, "a secret", ""); err != nil || !again.Settings().OIDC.On {
			t.Errorf("%s: saving again: %v", name, err)
		}
	}
}
