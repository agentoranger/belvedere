// Package m365test gives a test a Microsoft 365 tenant, which the stand-in
// of internal/oidctest plays, and this installation's registration in it.
// It is the only package besides internal/m365 that knows where a
// registration keeps its credential.
package m365test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/oidctest"
)

// TenantID is the ID of the stand-in's tenant, and ClientID is the ID of
// the registration in it.
const (
	TenantID = "7e57ab1e-0000-4000-8000-000000000001"
	ClientID = "7e57ab1e-0000-4000-8000-000000000002"
)

// CredentialFile is the file in the data directory in which a registration
// keeps its key and certificate.
const CredentialFile = "m365/credential.pem"

// Tenant starts the stand-in for Microsoft 365, behind wrap if it is not
// nil, and returns it with its server and the registration in the data
// directory dir. If registered, the registration names the stand-in's
// tenant and holds the certificate uploaded to it; otherwise it is empty, as
// on a new installation.
func Tenant(t testing.TB, dir string, wrap func(http.Handler) http.Handler, registered bool) (*oidctest.Provider, *httptest.Server, *m365.Service) {
	t.Helper()
	provider, err := oidctest.New(TenantID, ClientID, "")
	if err != nil {
		t.Fatal(err)
	}
	routes := provider.Handler()
	if wrap != nil {
		routes = wrap(routes)
	}
	server := httptest.NewTLSServer(routes)
	t.Cleanup(server.Close)
	provider.Base = server.URL

	if registered {
		// Written for the registration to read when it opens: generating
		// one takes seconds.
		pair, err := oidctest.Credential()
		if err != nil {
			t.Fatal(err)
		}
		provider.Certificate = func() []byte { return pair }
		file := filepath.Join(dir, CredentialFile)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, pair, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	registration, err := m365.Open(m365.Options{Root: root, Client: server.Client()})
	if err == nil {
		err = registration.Fault()
	}
	if err == nil && registered {
		err = registration.Save(m365.Settings{Cloud: m365.Other, Tenant: TenantID, ClientID: ClientID,
			Login: provider.Login(), Graph: provider.Graph(), Teams: provider.Teams()})
	}
	if err != nil {
		t.Fatal(err)
	}
	return provider, server, registration
}
