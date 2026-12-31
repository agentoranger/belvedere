package m365

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/web"
)

// The IDs of the test tenant, its registration and two of its groups.
const (
	tenant = "11111111-2222-3333-4444-555555555555"
	client = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	admins = "0a0a0a0a-0000-4000-8000-000000000001"
	hosts  = "0a0a0a0a-0000-4000-8000-000000000002"
)

// fixture is a registration in a fake tenant. The provider and the service
// share a clock that the test controls.
type fixture struct {
	t        *testing.T
	dir      string
	now      time.Time
	provider *oidctest.Provider
	idp      *httptest.Server
	service  *Service
}

// setup enters a registration in the fake tenant and, if credential is true,
// writes a pair the tenant already knows: generating a real key takes
// seconds.
func setup(t *testing.T, credential bool) *fixture {
	t.Helper()
	f := &fixture{t: t, dir: t.TempDir(), now: time.Now()}
	var err error
	if f.provider, err = oidctest.New(tenant, client, ""); err != nil {
		t.Fatal(err)
	}
	f.provider.Now = func() time.Time { return f.now }
	f.provider.Permissions = []string{oidctest.UserReadBasicAll, oidctest.GroupMemberReadAll}
	if credential {
		pair, err := oidctest.Credential()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(f.dir, home), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(f.dir, credentialFile), pair, 0o600); err != nil {
			t.Fatal(err)
		}
		f.provider.Certificate = func() []byte { return pair }
	}
	f.serve(f.provider.Handler(), false)
	return f
}

// serve starts the tenant with these routes, over HTTP/2 if second, and
// enters the registration in it.
func (f *fixture) serve(routes http.Handler, second bool) {
	f.t.Helper()
	f.idp = httptest.NewUnstartedServer(routes)
	f.idp.EnableHTTP2 = second
	f.idp.StartTLS()
	f.t.Cleanup(f.idp.Close)
	f.provider.Base = f.idp.URL
	f.service = f.open()
	if err := f.service.Save(Settings{Cloud: Other, Tenant: tenant, ClientID: client, Login: f.provider.Login(), Graph: f.provider.Graph(), Teams: f.provider.Teams()}); err != nil {
		f.t.Fatal(err)
	}
}

// open loads the data directory as the service does at startup.
func (f *fixture) open() *Service {
	f.t.Helper()
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { root.Close() })
	s, err := Open(Options{Root: root, Client: f.idp.Client(), Now: func() time.Time { return f.now }})
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// refused returns Microsoft's error code for a rejected call, or "" if the
// error is not a *Refused.
func refused(err error) string {
	if r, ok := errors.AsType[*Refused](err); ok {
		return r.Code
	}
	return ""
}

func TestRegistrationSettingsAreValidatedAndStored(t *testing.T) {
	t.Parallel()
	f := setup(t, false)
	dir := t.TempDir()
	fresh := (&fixture{t: t, dir: dir, idp: f.idp}).open()
	if got := fresh.Settings(); got != (Settings{Cloud: Commercial}) || fresh.Fault() != nil {
		t.Fatalf("settings of a new installation: %+v, fault %v; want only the Commercial cloud and no fault", got, fresh.Fault())
	}
	if _, _, ok := fresh.Registration(); ok || fresh.Upload() != nil || fresh.Expiring() {
		t.Error("a new installation reports a registration, an upload or an expiring certificate")
	}
	if _, err := fresh.Token(t.Context()); !errors.Is(err, ErrNotSetUp) {
		t.Errorf("Token without a registration: error %v, want ErrNotSetUp", err)
	}
	if _, err := fresh.Assertion("https://login.example.com/token"); !errors.Is(err, ErrNotSetUp) {
		t.Errorf("Assertion without a registration: error %v, want ErrNotSetUp", err)
	}

	// Invalid settings are not stored. An endpoint is at most 255 characters
	// long.
	longest := "https://login.example.com/" + strings.Repeat("a", 255-len("https://login.example.com/"))
	for _, no := range []struct {
		want     string
		settings Settings
	}{
		{"Cloud is required", Settings{Cloud: "moon", Tenant: tenant, ClientID: client}},
		{"Directory (tenant) ID is required", Settings{Cloud: Commercial, Tenant: "example.onmicrosoft.com", ClientID: client}},
		{"Application (client) ID is required", Settings{Cloud: GCCHigh, Tenant: tenant}},
		{"Sign-in endpoint and Microsoft Graph endpoint are required", Settings{Cloud: Other, Tenant: tenant, ClientID: client, Login: "http://login.example.com", Graph: "https://graph.example.com"}},
		{"Sign-in endpoint and Microsoft Graph endpoint are required", Settings{Cloud: Other, Tenant: tenant, ClientID: client, Login: "https://login.example.com", Graph: "https://graph.example.com/?to=elsewhere"}},
		{"Sign-in endpoint and Microsoft Graph endpoint are required", Settings{Cloud: Other, Tenant: tenant, ClientID: client, Login: "https://login.example.com"}},
		{"Sign-in endpoint and Microsoft Graph endpoint are required", Settings{Cloud: Other, Tenant: tenant, ClientID: client, Login: longest + "a", Graph: "https://graph.example.com"}},
	} {
		err := fresh.Save(no.settings)
		if problem, ok := errors.AsType[web.Problem](err); !ok || !strings.Contains(string(problem), no.want) {
			t.Errorf("saving %+v: error %v, want a Problem that contains %q", no.settings, err, no.want)
		}
	}
	if got := fresh.Settings(); got != (Settings{Cloud: Commercial}) {
		t.Errorf("settings after the rejected saves: %+v, want only the Commercial cloud", got)
	}
	if err := fresh.Save(Settings{Cloud: Other, Tenant: tenant, ClientID: client, Login: longest, Graph: "https://graph.example.com"}); err != nil || fresh.Settings().Login != longest {
		t.Errorf("saving a sign-in endpoint of %d characters: error %v, stored endpoint %q; want no error and the endpoint stored", len(longest), err, fresh.Settings().Login)
	}

	// The IDs are stored in lowercase, and a known cloud uses its own
	// endpoints. A cloud with no IDs is valid.
	if err := fresh.Save(Settings{Cloud: GCCHigh}); err != nil {
		t.Fatal(err)
	}
	typed := Settings{Cloud: GCCHigh, Tenant: " " + strings.ToUpper(tenant) + " ", ClientID: client, Login: "https://elsewhere.example.com", Graph: "https://elsewhere.example.com"}
	if err := fresh.Save(typed); err != nil {
		t.Fatal(err)
	}
	want := Settings{Cloud: GCCHigh, Tenant: tenant, ClientID: client}
	if got := fresh.Settings(); got != want {
		t.Errorf("stored settings: %+v, want %+v", got, want)
	}
	if got := want.tokenURL(); got != "https://login.microsoftonline.us/"+tenant+"/oauth2/v2.0/token" {
		t.Errorf("token URL for GCC High: %s, want the tenant's token endpoint at https://login.microsoftonline.us", got)
	}
	if login, graph := (Settings{Cloud: Commercial}).addresses(); login != "https://login.microsoftonline.com" || graph != "https://graph.microsoft.com" {
		t.Errorf("endpoints of the commercial cloud: sign-in %s, Microsoft Graph %s; want https://login.microsoftonline.com and https://graph.microsoft.com", login, graph)
	}
	// The registration is entered but cannot be used: it has no
	// certificate.
	if _, _, ok := fresh.Registration(); ok {
		t.Error("Registration reports a usable registration without a certificate")
	}
	if _, err := fresh.Assertion("https://login.example.com/token"); !errors.Is(err, ErrNotSetUp) {
		t.Errorf("Assertion for a registration without a certificate: error %v, want ErrNotSetUp", err)
	}
	if _, err := fresh.Token(t.Context()); !errors.Is(err, ErrNotSetUp) {
		t.Errorf("Token for a registration without a certificate: error %v, want ErrNotSetUp", err)
	}
	file := filepath.Join(dir, settingsFile)
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the settings file: info %v, error %v; want permissions 0600", info, err)
	}
	again := (&fixture{t: t, dir: dir, idp: f.idp}).open()
	if got := again.Settings(); got != want || again.Fault() != nil {
		t.Errorf("settings after a restart: %+v, fault %v; want the stored settings and no fault", got, again.Fault())
	}

	// An invalid settings file does not prevent startup, and gives no
	// registration.
	for _, text := range []string{"{", `{"cloud":"commercial","tenant":"somewhere"}`} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		broken := (&fixture{t: t, dir: dir, idp: f.idp}).open()
		if got := broken.Settings(); broken.Fault() == nil || got != (Settings{Cloud: Commercial}) {
			t.Errorf("with the settings file content %q: settings %+v, fault %v; want only the Commercial cloud and a fault", text, got, broken.Fault())
		}
	}
}

func TestCertificateCreationAndRenewal(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, false)
	if err := f.service.MakeCertificate(); err != nil {
		t.Fatal(err)
	}
	first, waiting := f.service.Certificates()
	if first == nil || waiting != nil {
		t.Fatalf("after creating the first certificate: current %v, pending %v; want a current certificate and no pending one", first, waiting)
	}
	if key, ok := first.PublicKey.(*rsa.PublicKey); !ok || key.N.BitLen() != 3072 || first.Subject.CommonName != brand.Name ||
		first.NotAfter.Sub(f.now) < 700*24*time.Hour || f.service.Expiring() {
		t.Errorf("the certificate: subject %s, valid until %s; want a 3072-bit RSA key, the product name as common name, at least 700 days of validity, and not expiring", first.Subject, first.NotAfter)
	}
	if info, err := os.Stat(filepath.Join(f.dir, credentialFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the credential file: info %v, error %v; want permissions 0600", info, err)
	}
	// The upload contains the certificate and no key.
	upload := f.service.Upload()
	block, rest := pem.Decode(upload)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 || !slices.Equal(block.Bytes, first.Raw) {
		t.Fatalf("the upload: %s, want one PEM CERTIFICATE block with the current certificate and nothing else", upload)
	}
	if issuer, id, ok := f.service.Registration(); !ok || issuer != f.idp.URL+"/"+tenant+"/v2.0" || id != client {
		t.Errorf("Registration: issuer %s, client ID %s, ok %v; want the tenant's v2.0 issuer, the entered client ID and ok true", issuer, id, ok)
	}

	// Microsoft rejects the token request until the certificate is
	// uploaded to the tenant.
	if _, err := f.service.Token(ctx); refused(err) != "invalid_client" || f.provider.Asked("refused") != 1 {
		t.Fatalf("Token before the certificate was uploaded: error %v, want invalid_client after one rejected request", err)
	}
	uploaded := upload
	f.provider.Certificate = func() []byte { return uploaded }
	if _, err := f.service.Token(ctx); err != nil {
		t.Fatalf("Token after the certificate was uploaded: %v", err)
	}

	// The next certificate is pending: the current one keeps working, and
	// the upload is now the pending one.
	if err := f.service.MakeCertificate(); err != nil {
		t.Fatal(err)
	}
	current, next := f.service.Certificates()
	if !current.Equal(first) || next == nil || next.Equal(first) {
		t.Fatal("after creating a second certificate, the current certificate changed or no new certificate is pending")
	}
	if block, _ := pem.Decode(f.service.Upload()); block == nil || !slices.Equal(block.Bytes, next.Raw) {
		t.Error("the upload is not the pending certificate")
	}
	if err := f.service.Check(ctx); err != nil || f.provider.Asked("refused") != 2 {
		t.Fatalf("Check while the new certificate is pending: error %v, rejected requests %d; want no error and 2", err, f.provider.Asked("refused"))
	}
	if current, _ := f.service.Certificates(); !current.Equal(first) {
		t.Fatal("a pending certificate that Microsoft rejected became the current certificate")
	}
	// Both are loaded after a restart.
	if current, waiting := f.open().Certificates(); current == nil || waiting == nil || !current.Equal(first) || !waiting.Equal(next) {
		t.Fatal("after a restart, the current or the pending certificate is missing or different")
	}

	// Once uploaded, the pending certificate is promoted with the next
	// token, on disk as well.
	both := append(slices.Clone(uploaded), f.service.Upload()...)
	f.provider.Certificate = func() []byte { return both }
	if err := f.service.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if current, waiting := f.service.Certificates(); !current.Equal(next) || waiting != nil {
		t.Fatal("the uploaded pending certificate did not become the current certificate")
	}
	if _, err := os.Stat(filepath.Join(f.dir, nextFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the pending certificate's file after the promotion: stat error %v, want os.ErrNotExist", err)
	}
	// The token that Microsoft issued for the new certificate is kept, so
	// the next call requests no other.
	issued := f.provider.Asked("token")
	if token, err := f.service.Token(ctx); err != nil || token == "" || f.provider.Asked("token") != issued {
		t.Errorf("Token after the promotion: token %q, error %v, new token requests %d; want the token of the promotion, no error and no request", token, err, f.provider.Asked("token")-issued)
	}
	if current, waiting := f.open().Certificates(); !current.Equal(next) || waiting != nil {
		t.Fatal("after a restart, the promoted certificate is not the current one, or a certificate is still pending")
	}
	// The old certificate can now be removed from the registration.
	latest := f.service.Upload()
	f.provider.Certificate = func() []byte { return latest }
	if err := f.service.Check(ctx); err != nil {
		t.Fatalf("Check with only the new certificate in the registration: %v", err)
	}

	// A pending certificate can be discarded.
	if err := f.service.MakeCertificate(); err != nil {
		t.Fatal(err)
	}
	if err := f.service.DropNext(); err != nil {
		t.Fatal(err)
	}
	if current, waiting := f.service.Certificates(); !current.Equal(next) || waiting != nil {
		t.Error("after DropNext, a certificate is still pending or the current certificate changed")
	}
	if _, waiting := f.open().Certificates(); waiting != nil {
		t.Error("the discarded pending certificate is loaded again after a restart")
	}
	// Discarding when no certificate is pending does nothing.
	if err := f.service.DropNext(); err != nil {
		t.Errorf("DropNext without a pending certificate: error %v, want none", err)
	}

	// A month before expiry, the certificate reports as expiring.
	f.now = next.NotAfter.Add(-29 * 24 * time.Hour)
	if !f.service.Expiring() {
		t.Error("Expiring reports false for a certificate with 29 days left")
	}
}

func TestAssertionIsSignedJWTWithRequiredClaims(t *testing.T) {
	t.Parallel()
	f := setup(t, true)
	audience := "https://login.example.com/" + tenant + "/oauth2/v2.0/token"
	proof, err := f.service.Assertion(audience)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("the assertion: %s, want three parts separated by dots", proof)
	}
	var raw [3][]byte
	for i, part := range parts {
		if raw[i], err = base64.RawURLEncoding.DecodeString(part); err != nil {
			t.Fatal(err)
		}
	}
	cert, _ := f.service.Certificates()
	thumbprint := sha256.Sum256(cert.Raw)
	var header map[string]string
	if err := json.Unmarshal(raw[0], &header); err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": base64.RawURLEncoding.EncodeToString(thumbprint[:])}; !reflect.DeepEqual(header, want) {
		t.Errorf("the assertion's header: %v, want %v", header, want)
	}
	var claims struct {
		Audience string `json:"aud"`
		Issuer   string `json:"iss"`
		Subject  string `json:"sub"`
		ID       string `json:"jti"`
		From     int64  `json:"nbf"`
		At       int64  `json:"iat"`
		Until    int64  `json:"exp"`
	}
	if err := json.Unmarshal(raw[1], &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Audience != audience || claims.Issuer != client || claims.Subject != client || claims.ID == "" ||
		claims.At != f.now.Unix() || claims.From > claims.At || claims.Until-claims.At != 300 {
		t.Errorf("the assertion's claims: %+v; want aud the given audience, iss and sub the client ID, a jti, iat the current time, nbf not after iat, and exp 300 seconds after iat", claims)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPSS(cert.PublicKey.(*rsa.PublicKey), crypto.SHA256, digest[:], raw[2], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
		t.Errorf("verifying the assertion's RSA-PSS signature: %v", err)
	}
	// Each assertion is unique, so none can be replayed.
	if again, _ := f.service.Assertion(audience); again == proof {
		t.Error("two assertions for the same audience are identical")
	}
}

func TestTokenIsCachedAndReportsGrantedPermissions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, true)
	if grant := f.service.Grant(); !grant.At.IsZero() || grant.Named {
		t.Errorf("Grant before any token: %+v, want a zero time and Named false", grant)
	}
	token, err := f.service.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := f.service.Token(ctx); err != nil || again != token || f.provider.Asked("token") != 1 {
		t.Errorf("second Token call: error %v, token requests %d; want the cached token and 1 request", err, f.provider.Asked("token"))
	}
	want := Grant{At: f.now, Named: true, Permissions: []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll}}
	if grant := f.service.Grant(); !reflect.DeepEqual(grant, want) {
		t.Errorf("Grant after the first token: %+v, want %+v", grant, want)
	}

	// A token is no longer used five minutes before it expires.
	f.now = f.now.Add(54 * time.Minute)
	if _, err := f.service.Token(ctx); err != nil || f.provider.Asked("token") != 1 {
		t.Errorf("a cached token with six minutes left was not reused: error %v", err)
	}
	f.now = f.now.Add(time.Minute)
	if later, err := f.service.Token(ctx); err != nil || later == token || f.provider.Asked("token") != 2 {
		t.Errorf("a cached token with five minutes left was reused, or the new request failed: error %v", err)
	}

	// Check requests a token regardless of the cached token's age, and
	// shows permissions granted since the last token.
	f.provider.Permissions = append(f.provider.Permissions, "Directory.Read.All")
	if err := f.service.Check(ctx); err != nil || f.provider.Asked("token") != 3 {
		t.Fatalf("Check: error %v, token requests %d; want no error and 3", err, f.provider.Asked("token"))
	}
	if grant := f.service.Grant(); !slices.Equal(grant.Permissions, []string{"Directory.Read.All", oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll}) {
		t.Errorf("granted permissions after Check: %v, want Directory.Read.All added to the first two", grant.Permissions)
	}

	// A changed registration does not reuse the previous token or report
	// its permissions. A tenant unknown to the cloud is rejected.
	settings := f.service.Settings()
	settings.Tenant = "99999999-2222-3333-4444-555555555555"
	if err := f.service.Save(settings); err != nil {
		t.Fatal(err)
	}
	if grant := f.service.Grant(); !grant.At.IsZero() || grant.Permissions != nil {
		t.Errorf("Grant after the registration changed: %+v, want a zero time and no permissions", grant)
	}
	if _, err := f.service.Token(ctx); refused(err) != "invalid_request" || errors.Is(err, ErrUnavailable) {
		t.Errorf("Token for a tenant that does not exist: error %v, want a rejection with invalid_request, not ErrUnavailable", err)
	}

	// A cloud that does not respond is unavailable, not a rejection.
	settings.Tenant = tenant
	if err := f.service.Save(settings); err != nil {
		t.Fatal(err)
	}
	f.idp.Close()
	if _, err := f.service.Token(ctx); !errors.Is(err, ErrUnavailable) || refused(err) != "" {
		t.Errorf("Token while the cloud does not respond: error %v, want ErrUnavailable and not a rejection", err)
	}
}

// What Check reports is what the next call meets. After a check that
// Microsoft refused, a token from before it is not used: the page would show
// a rejected registration while its calls still went through.
func TestRefusedCheckDiscardsTheCachedToken(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, true)
	if _, err := f.service.Token(ctx); err != nil {
		t.Fatal(err)
	}
	// The certificate is removed from the registration in the tenant.
	f.provider.Certificate = nil
	if err := f.service.Check(ctx); refused(err) == "" {
		t.Fatalf("Check after the tenant lost the certificate: error %v, want a rejection", err)
	}
	if token, err := f.service.Token(ctx); refused(err) == "" || token != "" || f.provider.Asked("refused") != 2 {
		t.Errorf("Token after the check that was refused: error %v, a token returned %v, requests refused %d; want a rejection, no token and 2 refused requests", err, token != "", f.provider.Asked("refused"))
	}
}

// A token answer without a token, or with one that lasts no time, is an
// outage of Microsoft's. Sent to Graph, such a token would be refused, and
// the refusal laid to the registration.
func TestTokenAnswerNeedsATokenThatLasts(t *testing.T) {
	t.Parallel()
	f := script(t, func(*http.Request) (int, string) { return http.StatusAccepted, "" })
	for _, tt := range []struct{ name, answer, want string }{
		{"no token", `{"access_token":"","expires_in":3600}`, ""},
		{"a token that lasts 0 seconds", `{"access_token":"a-token","expires_in":0}`, ""},
		{"a token that lasts -1 seconds", `{"access_token":"a-token","expires_in":-1}`, ""},
		{"neither a token nor a lifetime", `{}`, ""},
		{"a token that lasts 1 second", `{"access_token":"a-token","expires_in":1}`, "a-token"},
	} {
		f.token = tt.answer
		token, err := f.service.Token(t.Context())
		switch {
		case tt.want == "" && (token != "" || !errors.Is(err, ErrUnavailable) || refused(err) != ""):
			t.Errorf("a token answer with %s: a token returned %v, error %v; want no token and ErrUnavailable, not a rejection", tt.name, token != "", err)
		case tt.want != "" && (token != tt.want || err != nil):
			t.Errorf("a token answer with %s: a token returned %v, error %v; want its token and no error", tt.name, token != "", err)
		}
	}
}

func TestConcurrentCallersShareOneTokenRequest(t *testing.T) {
	t.Parallel()
	f := setup(t, true)
	const callers = 16
	tokens, failed := make([]string, callers), make([]error, callers)
	begin := make(chan struct{})
	var all sync.WaitGroup
	for i := range callers {
		all.Go(func() {
			<-begin
			tokens[i], failed[i] = f.service.Token(t.Context())
		})
	}
	close(begin)
	all.Wait()
	for i := range callers {
		if failed[i] != nil || tokens[i] == "" || tokens[i] != tokens[0] {
			t.Errorf("caller %d: token %q, error %v; want no error and the token of the first caller, %q", i, tokens[i], failed[i], tokens[0])
		}
	}
	if asked := f.provider.Asked("token"); asked != 1 {
		t.Errorf("token requests for %d callers at the same moment: %d, want 1", callers, asked)
	}
}

// Microsoft is asked once for all waiting callers, not once by each in turn;
// a caller arriving after the failure asks again.
func TestCallersThatWaitedShareOneFailedTokenRequest(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, true)
	const callers = 16
	var (
		down, stalled atomic.Bool
		asked, looked atomic.Int32
	)
	began, waiting := make(chan struct{}), make(chan struct{})
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	s, err := Open(Options{
		Root: root,
		// A caller reads the clock just before it waits for the request
		// under way.
		Now: func() time.Time {
			if stalled.Load() && looked.Add(1) == callers-1 {
				close(waiting)
			}
			return f.now
		},
		// While down, every request gets 503, the first only once all the
		// other callers wait for it.
		Client: &http.Client{Transport: answers(func(r *http.Request) (*http.Response, error) {
			if !down.Load() {
				return f.idp.Client().Transport.RoundTrip(r)
			}
			if asked.Add(1) == 1 {
				stalled.Store(true)
				close(began)
				select {
				case <-waiting:
				case <-time.After(10 * time.Second):
					t.Error("the other callers did not look for a token while the first request was under way")
				}
			}
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}, Body: http.NoBody}, nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Expire the token, so every caller reads the clock.
	if _, err := s.Token(ctx); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Hour)
	down.Store(true)
	failed := make([]error, callers)
	var all sync.WaitGroup
	all.Go(func() { _, failed[0] = s.Token(ctx) })
	<-began
	for i := 1; i < callers; i++ {
		all.Go(func() { _, failed[i] = s.Token(ctx) })
	}
	all.Wait()
	for i, err := range failed {
		if !errors.Is(err, ErrUnavailable) {
			t.Errorf("caller %d: error %v, want ErrUnavailable", i, err)
		}
	}
	if asked.Load() != 1 {
		t.Errorf("token requests for %d callers while Microsoft answers 503: %d, want 1", callers, asked.Load())
	}
	if _, err := s.Token(ctx); !errors.Is(err, ErrUnavailable) || asked.Load() != 2 {
		t.Errorf("a caller after the failed request: error %v, token requests so far %d; want ErrUnavailable from a second request", err, asked.Load())
	}
}

func TestCallerThatGaveUpDoesNotFailTheCallerThatWaited(t *testing.T) {
	t.Parallel()
	f := setup(t, true)
	var (
		slow, stalled atomic.Bool
		asked, looked atomic.Int32
	)
	began, waiting := make(chan struct{}), make(chan struct{})
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	s, err := Open(Options{
		Root: root,
		// The second caller reads the clock just before it waits for the
		// request under way.
		Now: func() time.Time {
			if stalled.Load() && looked.Add(1) == 1 {
				close(waiting)
			}
			return f.now
		},
		// Once slow, the first request lasts until its caller gives up.
		Client: &http.Client{Transport: answers(func(r *http.Request) (*http.Response, error) {
			if slow.Load() && asked.Add(1) == 1 {
				stalled.Store(true)
				close(began)
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			return f.idp.Client().Transport.RoundTrip(r)
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Expire the token, so every caller reads the clock.
	if _, err := s.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Hour)
	slow.Store(true)
	first, give := context.WithCancel(t.Context())
	defer give()
	var (
		gone, failed error
		token        string
		both         sync.WaitGroup
	)
	both.Go(func() { _, gone = s.Token(first) })
	<-began
	both.Go(func() { token, failed = s.Token(t.Context()) })
	select {
	case <-waiting:
	case <-time.After(10 * time.Second):
		t.Fatal("the second caller did not look for a token while the first request was under way")
	}
	give()
	both.Wait()
	if !errors.Is(gone, context.Canceled) {
		t.Errorf("the caller that gave up: error %v, want context.Canceled", gone)
	}
	if failed != nil || token == "" || asked.Load() != 2 {
		t.Errorf("the caller that waited: error %v, a token %v, token requests %d; want no error and a token from a second request", failed, token != "", asked.Load())
	}
}

func TestGraphGroupMembersAndMemberOf(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, true)
	ann := oidctest.Person("ann@example.com", "Ann Admin")
	var people []oidctest.Member
	for _, name := range []string{"Hal", "Hedy", "Holly", "Hugo", "Ann"} {
		people = append(people, oidctest.Person(strings.ToLower(name)+"@example.com", name+" Host"))
	}
	people[4] = ann
	// Not every user has a mailbox. Microsoft Graph then returns null.
	people[1].Mail = ""
	const empty = "0a0a0a0a-0000-4000-8000-000000000003"
	f.provider.Groups = map[string][]oidctest.Member{admins: {ann}, hosts: people, empty: {}}

	// Graph returns the list in pages, and Members joins them.
	f.provider.PageSize = 2
	got, err := f.service.Members(ctx, hosts, 10)
	if err != nil {
		t.Fatal(err)
	}
	var want []Person
	for _, person := range people {
		want = append(want, Person{ID: person.ID, Name: person.Name, UPN: person.UPN, Mail: person.Mail})
	}
	if !reflect.DeepEqual(got, want) || f.provider.Asked("members") != 3 {
		t.Errorf("Members of the Hosts group: %d page requests, members %+v; want 3 requests and all five members", f.provider.Asked("members"), got)
	}
	if got, err := f.service.Members(ctx, empty, 10); err != nil || len(got) != 0 {
		t.Errorf("Members of an empty group: %v, error %v; want none", got, err)
	}
	if _, err := f.service.Members(ctx, hosts, 4); !errors.Is(err, ErrTooMany) {
		t.Errorf("Members of a group of five with a limit of four: error %v, want ErrTooMany", err)
	}
	if got, err := f.service.Members(ctx, hosts, 5); err != nil || len(got) != 5 {
		t.Errorf("Members of a group of five with a limit of five: %d members, error %v; want all five and no error", len(got), err)
	}
	if _, err := f.service.Members(ctx, "0a0a0a0a-0000-4000-8000-00000000000f", 10); refused(err) != "Request_ResourceNotFound" {
		t.Errorf("Members of a group that does not exist in the tenant: error %v, want Request_ResourceNotFound", err)
	}
	asked := f.provider.Asked("members")
	if _, err := f.service.Members(ctx, "CN=Hosts,DC=example,DC=com", 10); refused(err) == "" || f.provider.Asked("members") != asked {
		t.Errorf("Members of a group given by a distinguished name instead of an ID: error %v, want a rejection without a request to Graph", err)
	}

	// The token is sent only to Microsoft Graph, not to wherever a
	// next-page link points, and an endless list is not read forever.
	f.provider.NextLink = "https://graph.example.net/v1.0/groups/" + hosts + "/next"
	if _, err := f.service.Members(ctx, hosts, 10); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Members with a next-page link to another host: error %v, want ErrUnavailable", err)
	}
	f.provider.NextLink = f.provider.Graph() + "/v1.0/groups/" + empty + "/transitiveMembers/microsoft.graph.user?$count=true"
	if _, err := f.service.Members(ctx, empty, 10); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Members with a next-page link that points back to the first page: error %v, want ErrUnavailable", err)
	}
	f.provider.NextLink = ""

	// Membership of each user in the given groups.
	for person, want := range map[string][]string{
		ann.ID:                                 {admins, hosts},
		people[0].ID:                           {hosts},
		oidctest.ObjectID("guest@example.com"): nil,
	} {
		got, err := f.service.MemberOf(ctx, person, admins, hosts)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("MemberOf for the user %s: groups %v, error %v; want %v", person, got, err, want)
		}
	}
	if _, err := f.service.MemberOf(ctx, "ann@example.com/../../groups", admins); refused(err) == "" {
		t.Errorf("MemberOf for a user given by a path instead of an ID: error %v, want a rejection", err)
	}

	// Graph rejects a call that needs a permission the registration was
	// not granted.
	f.provider.Permissions = []string{oidctest.GroupMemberReadAll}
	if err := f.service.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Members(ctx, hosts, 10); refused(err) != "Authorization_RequestDenied" {
		t.Errorf("Members without the required permission: error %v, want Authorization_RequestDenied", err)
	}
	if _, err := f.service.MemberOf(ctx, ann.ID, admins); refused(err) != "Authorization_RequestDenied" {
		t.Errorf("MemberOf without the required permission: error %v, want Authorization_RequestDenied", err)
	}
}

// Exchange Online, not a token permission, decides which mailboxes the
// registration may send as.
func TestSendMailSubmitsMessageAsMailbox(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, true)
	f.provider.Permissions = nil
	f.provider.Mailboxes = map[string]bool{"visitors@example.com": true, "ceo@example.com": false}
	message := []byte("From: <visitors@example.com>\r\nTo: <sam@example.com>\r\nSubject: A test\r\n\r\nNothing more.\r\n")
	if err := f.service.SendMail(ctx, "Visitors@example.com", message); err != nil {
		t.Fatal(err)
	}
	sent := f.provider.Mail()
	if len(sent) != 1 || sent[0].Mailbox != "visitors@example.com" || sent[0].To != "sam@example.com" || string(sent[0].Message) != string(message) {
		t.Fatalf("messages Exchange Online received: %+v, want one, unchanged, from the mailbox visitors@example.com to sam@example.com", sent)
	}
	// A mailbox the registration has no role for, and one that does not
	// exist in the tenant.
	if err := f.service.SendMail(ctx, "ceo@example.com", message); refused(err) != "ErrorAccessDenied" {
		t.Errorf("SendMail as a mailbox the registration has no role for: error %v, want ErrorAccessDenied", err)
	}
	if err := f.service.SendMail(ctx, "nobody@example.com", message); refused(err) != "ErrorInvalidUser" {
		t.Errorf("SendMail as a mailbox that does not exist in the tenant: error %v, want ErrorInvalidUser", err)
	}
	// Invalid MIME content is rejected.
	if err := f.service.SendMail(ctx, "visitors@example.com", []byte("no header, no message")); refused(err) != "ErrorMimeContentInvalid" {
		t.Errorf("SendMail with invalid MIME content: error %v, want ErrorMimeContentInvalid", err)
	}
	// A name that is no address is never put into a URL, and no request is
	// sent.
	asked := f.provider.Asked("mail")
	for _, name := range []string{"", ".", "..", "visitors"} {
		if err := f.service.SendMail(ctx, name, message); refused(err) != "not_a_mailbox" {
			t.Errorf("SendMail as the mailbox name %q, which is no address: error %v, want not_a_mailbox", name, err)
		}
	}
	if f.provider.Asked("mail") != asked || len(f.provider.Mail()) != 1 {
		t.Errorf("the mailbox names that are no addresses sent %d requests to Exchange Online, want 0 and no new message", f.provider.Asked("mail")-asked)
	}
}

// late is a connection whose writes return a moment after the other side has
// what they wrote, as on a busy computer.
type late struct{ net.Conn }

func (l late) Write(data []byte) (int, error) {
	n, err := l.Conn.Write(data)
	time.Sleep(5 * time.Millisecond)
	return n, err
}

// The ends of the addresses to which an email and a Teams notification go.
const (
	emails = "/sendMail"
	teams  = "/sendActivityNotification"
)

// sends returns what sends a message to one of the two addresses, each as
// small as any that the service sends.
func (f *fixture) sends(path string) func(context.Context) error {
	const mailbox = "visitors@example.com"
	ada := oidctest.Person("ada@example.com", "Ada Lovelace")
	f.provider.Mailboxes = map[string]bool{mailbox: true}
	f.provider.Groups = map[string][]oidctest.Member{"0f0f0f0f-0000-4000-8000-000000000001": {ada}}
	f.provider.Installed = map[string]bool{ada.UPN: true}
	if path == emails {
		message := []byte("From: <visitors@example.com>\r\nTo: <sam@example.com>\r\nSubject: A test\r\n\r\n" + strings.Repeat("Nothing more.\r\n", 200))
		return func(ctx context.Context) error { return f.service.SendMail(ctx, mailbox, message) }
	}
	arrived := Activity{Kind: GuestArrived, Values: map[string]string{"guest": "X"}, Topic: "Y", Preview: "Z"}
	return func(ctx context.Context) error { return f.service.Notify(ctx, ada.ID, arrived) }
}

// received returns how many emails and Teams notifications Microsoft has.
func (f *fixture) received() int {
	return len(f.provider.Mail()) + len(f.provider.Activities())
}

// A message that Microsoft took whole may be sent although no answer says so.
// One that it turned away, that never reached it, or that something in between
// answered is not. What is written to a connection kept from an earlier call
// may reach nobody, so no message goes over one, nor over HTTP/2, which
// Microsoft Graph offers: there it can be turned away after it was written.
// The end of a message goes out without a buffer, so its answer can be here
// before its last write returns.
func TestMessageTakenWithoutAnAnswerIsUnconfirmed(t *testing.T) {
	t.Parallel()
	for _, message := range []string{emails, teams} {
		t.Run(message, func(t *testing.T) {
			t.Parallel()
			takenWithoutAnAnswer(t, message)
		})
	}
}

func takenWithoutAnAnswer(t *testing.T, message string) {
	const token = "/token"
	taken := make(chan struct{})
	silent := func(_ http.ResponseWriter, r *http.Request) {
		taken <- struct{}{}
		<-r.Context().Done()
		// Returning would answer 200, which a caller that is just giving up
		// may still take.
		panic(http.ErrAbortHandler)
	}
	brokenOff := func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	// torn breaks off within the body of an answer.
	torn := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(code)
			_ = http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}
	}
	// page answers with a page, as a proxy does that wants a sign-in first. A
	// redirect names no address, since the client of this test would follow it
	// and the service's own does not.
	page := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = io.WriteString(w, "<p>Sign in first.</p>")
		}
	}
	tests := []struct {
		name string
		// path ends the address that answers; the others answer as usual.
		path        string
		reply       http.HandlerFunc
		unconfirmed bool
	}{
		{"is not answered", message, silent, true},
		{"is taken before the connection breaks off", message, brokenOff, true},
		{"is accepted in an answer that breaks off", message, torn(http.StatusAccepted), true},
		{"is accepted in an answer with a page", message, page(http.StatusAccepted), true},
		{"is answered with a page", message, page(http.StatusOK), false},
		{"is answered with a page that forbids it", message, page(http.StatusForbidden), false},
		{"is answered with a redirect and a page", message, page(http.StatusFound), false},
		{"is answered with a choice of addresses and a page", message, page(http.StatusMultipleChoices), false},
		{"is answered with 504", message, status(http.StatusGatewayTimeout), true},
		{"is answered with 500", message, status(http.StatusInternalServerError), false},
		{"is answered with 503", message, status(http.StatusServiceUnavailable), false},
		{"is answered with a 503 that breaks off", message, torn(http.StatusServiceUnavailable), false},
		{"is answered with 429", message, status(http.StatusTooManyRequests), false},
		{"waits for a token that never comes", token, silent, false},
		{"waits for a token that is answered with 504", token, status(http.StatusGatewayTimeout), false},
	}
	f := setup(t, true)
	send := f.sends(message)
	tenant := f.provider.Handler()
	// now is the index of the running test, or -1 while everything answers.
	var now atomic.Int32
	f.serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := now.Load()
		if i < 0 || !strings.HasSuffix(r.URL.Path, tests[i].path) {
			tenant.ServeHTTP(w, r)
			return
		}
		if want := map[string]string{message: "HTTP/1.1", token: "HTTP/2.0"}[tests[i].path]; r.Proto != want {
			t.Errorf("the request to %s came over %s, want %s", tests[i].path, r.Proto, want)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		tests[i].reply(w, r)
	}), true)
	transport := f.idp.Client().Transport.(*http.Transport)
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		return late{conn}, err
	}
	f.service = f.open()
	for i, tt := range tests {
		// A new token, whose request leaves its connection open.
		now.Store(-1)
		if err := f.service.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
		if tt.path == token {
			f.service.forget()
		}
		now.Store(int32(i))
		ctx, giveUp := context.WithCancel(t.Context())
		// The server can have the whole message before the service's own hook,
		// which runs before this one, has noted that it went out. The channel
		// has room for every request of the call, also one that nobody waits
		// for.
		written := make(chan struct{}, 4)
		traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(got httptrace.GotConnInfo) {
				if got.Reused && tt.path == message {
					t.Errorf("a message that %s went over the connection of an earlier call", tt.name)
				}
			},
			WroteRequest: func(httptrace.WroteRequestInfo) { written <- struct{}{} },
		})
		go func() {
			select {
			case <-taken:
				<-written
			case <-ctx.Done():
			}
			giveUp()
		}()
		err := send(traced)
		giveUp()
		if _, unconfirmed := errors.AsType[*Unconfirmed](err); unconfirmed != tt.unconfirmed || !errors.Is(err, ErrUnavailable) {
			t.Errorf("a message that %s: error %v, unconfirmed %v; want ErrUnavailable, unconfirmed %v", tt.name, err, unconfirmed, tt.unconfirmed)
		}
	}
	// With a token at hand, it is the message that nobody takes.
	now.Store(-1)
	if _, err := f.service.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.idp.Close()
	err := send(t.Context())
	if _, unconfirmed := errors.AsType[*Unconfirmed](err); unconfirmed || !errors.Is(err, ErrUnavailable) {
		t.Errorf("a message while nothing answers at Microsoft's address: error %v, unconfirmed %v; want ErrUnavailable, not unconfirmed", err, unconfirmed)
	}
}

// ending is a connection that tells when it is closed.
type ending struct {
	net.Conn
	tell func()
}

func (e *ending) Close() error {
	e.tell()
	return e.Conn.Close()
}

// A dial outlasts the message that gave it up. Its connection does not wait for
// the next message, which would count as taken once it was written, although
// the connection may have broken by then: it is closed.
func TestConnectionTooLateForItsMessageIsClosed(t *testing.T) {
	t.Parallel()
	const mailbox = "visitors@example.com"
	message := []byte("From: <visitors@example.com>\r\nTo: <sam@example.com>\r\nSubject: A test\r\n\r\nNothing more.\r\n")
	f := setup(t, true)
	f.provider.Mailboxes = map[string]bool{mailbox: true}
	f.serve(f.provider.Handler(), true)
	transport := f.idp.Client().Transport.(*http.Transport)
	dial := transport.DialContext
	// The next connection after late is set is not ready before ready is
	// closed.
	var late atomic.Bool
	began, ready, closed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil || !late.CompareAndSwap(true, false) {
			return conn, err
		}
		close(began)
		<-ready
		return &ending{conn, sync.OnceFunc(func() { close(closed) })}, nil
	}
	f.service = f.open()
	if _, err := f.service.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.idp.Client().CloseIdleConnections()
	late.Store(true)
	ctx, giveUp := context.WithCancel(t.Context())
	defer giveUp()
	go func() {
		select {
		case <-began:
			giveUp()
		case <-ctx.Done():
		}
	}()
	err := f.service.SendMail(ctx, mailbox, message)
	if _, unconfirmed := errors.AsType[*Unconfirmed](err); unconfirmed || !errors.Is(err, ErrUnavailable) {
		t.Errorf("a message that gave up before it had a connection: error %v, unconfirmed %v; want ErrUnavailable, not unconfirmed", err, unconfirmed)
	}
	close(ready)
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Error("a connection that was ready only after its message had given up is still open ten seconds later")
	}
	if err := f.service.SendMail(t.Context(), mailbox, message); err != nil || len(f.provider.Mail()) != 1 {
		t.Errorf("the next message: error %v, messages sent %d; want it sent", err, len(f.provider.Mail()))
	}
}

// Microsoft may have delivered the notifications that it took and did not
// confirm. Two in a row tell that it confirms none, as for emails. A user whom
// Teams rejects changes nothing, nor does one that never got to Microsoft.
func TestUnconfirmedTeamsNotificationsInARowAreCounted(t *testing.T) {
	t.Parallel()
	f := setup(t, true)
	ada := f.sends(teams)
	arrived := Activity{Kind: GuestArrived, Values: map[string]string{"guest": "X"}, Topic: "Y", Preview: "Z"}
	nobody := func(ctx context.Context) error { return f.service.Notify(ctx, "nobody@example.com", arrived) }
	gone, leave := context.WithCancel(t.Context())
	leave()
	for i, step := range []struct {
		what  string
		ctx   context.Context
		send  func(context.Context) error
		late  bool
		row   int
		tried bool
	}{
		{"is for a user whom Teams does not know", t.Context(), nobody, false, 0, false},
		{"is given up by its caller", gone, ada, false, 0, false},
		{"is not confirmed", t.Context(), ada, true, 1, true},
		{"is for a user whom Teams does not know", t.Context(), nobody, true, 1, true},
		{"is not confirmed either", t.Context(), ada, true, 2, true},
		{"is confirmed", t.Context(), ada, false, 0, true},
	} {
		f.provider.Late = step.late
		err := step.send(step.ctx)
		if f.service.Row.Unconfirmed() != step.row || f.service.Row.Tried() != step.tried {
			t.Errorf("step %d, a notification that %s: error %v, Unconfirmed %d, Tried %v; want %d and %v", i, step.what, err, f.service.Row.Unconfirmed(), f.service.Row.Tried(), step.row, step.tried)
		}
	}
}

// breaking is a connection that breaks once it has taken left writes.
type breaking struct {
	net.Conn
	left int
}

func (b *breaking) Write(data []byte) (int, error) {
	if b.left--; b.left < 0 {
		return 0, errors.New("the connection broke")
	}
	return b.Conn.Write(data)
}

// A message whose connection breaks while it is written, down to the last
// part, was not taken: no server acts on a part of a request.
func TestMessageCutOffWhileItIsWrittenIsNotUnconfirmed(t *testing.T) {
	t.Parallel()
	for _, message := range []string{emails, teams} {
		t.Run(message, func(t *testing.T) {
			t.Parallel()
			cutOffWhileItIsWritten(t, message)
		})
	}
}

func cutOffWhileItIsWritten(t *testing.T, message string) {
	f := setup(t, true)
	send := f.sends(message)
	f.serve(f.provider.Handler(), true)
	transport := f.idp.Client().Transport.(*http.Transport)
	dial := transport.DialContext
	// left is what the message's connection takes, or -1 for the token's.
	var left atomic.Int32
	left.Store(-1)
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil || left.Load() < 0 {
			return conn, err
		}
		return &breaking{conn, int(left.Load())}, nil
	}
	f.service = f.open()
	if _, err := f.service.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	for writes := range 50 {
		left.Store(int32(writes))
		err := send(t.Context())
		sent := f.received()
		// Two writes are the TLS handshake, and the message takes several.
		if err == nil && sent == 1 && writes > 3 {
			return
		}
		// The transport names the break by the write that failed, or by the
		// read on the connection it then closed, whichever it hears of first.
		broke := err != nil && (strings.HasSuffix(err.Error(), "the connection broke") || strings.HasSuffix(err.Error(), "use of closed network connection"))
		if _, unconfirmed := errors.AsType[*Unconfirmed](err); unconfirmed || sent != 0 || !errors.Is(err, ErrUnavailable) || !broke {
			t.Fatalf("a message whose connection breaks after %d writes: error %v, unconfirmed %v, messages sent %d; want ErrUnavailable for that reason, not unconfirmed, and none sent", writes, err, unconfirmed, sent)
		}
	}
	t.Error("no message was sent over a connection that takes 49 writes")
}

// An address may hold characters that end a path or start a query; it
// still reaches Exchange Online as one name.
func TestSendMailEscapesMailboxInPath(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, true)
	f.provider.Permissions = nil
	const odd = "front/desk?a=1#b%2f c\\d@example.com"
	f.provider.Mailboxes = map[string]bool{"visitors@example.com": true, odd: true}
	message := []byte("From: <visitors@example.com>\r\nTo: <sam@example.com>\r\nSubject: A test\r\n\r\nNothing more.\r\n")
	if err := f.service.SendMail(ctx, odd, message); err != nil {
		t.Fatalf("SendMail as the mailbox %q: %v", odd, err)
	}
	if sent := f.provider.Mail(); len(sent) != 1 || sent[0].Mailbox != odd {
		t.Errorf("messages Exchange Online received: %+v, want one, from the mailbox %q", sent, odd)
	}
	// A name that continues the path is an unknown mailbox, never another
	// call as the mailbox before the slash.
	for _, name := range []string{"visitors@example.com/messages", "visitors@example.com/../ceo@example.com", "visitors@example.com?x=", "visitors@example.com#"} {
		if err := f.service.SendMail(ctx, name, message); refused(err) != "ErrorInvalidUser" {
			t.Errorf("SendMail as the mailbox name %q: error %v, want ErrorInvalidUser, as for a mailbox that is not in the tenant", name, err)
		}
	}
	if got := len(f.provider.Mail()); got != 1 {
		t.Errorf("Exchange Online received %d messages, want 1: none for the names that continue the path", got)
	}
}

// Entra ID accepts no other credential.
func TestStoredCredentialMustBeRSAKeyWithItsCertificate(t *testing.T) {
	t.Parallel()
	pair, err := oidctest.Credential()
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, rsaCert := pem.Decode(pair)
	if rsaKey == nil {
		t.Fatal("the stand-in's credential does not start with a key")
	}
	other, err := certs.SelfSigned([]string{"visitor.example.com"}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	otherCert, otherKey, err := other.PEM()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		stored []byte
	}{
		{"an RSA key with another key's certificate", append(pem.EncodeToMemory(rsaKey), otherCert...)},
		{"an elliptic-curve key with an RSA certificate", append(slices.Clone(otherKey), rsaCert...)},
		{"an elliptic-curve key with its own certificate", append(slices.Clone(otherKey), otherCert...)},
	} {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, home), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, credentialFile), test.stored, 0o600); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { root.Close() })
		s, err := Open(Options{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		if current, _ := s.Certificates(); s.Fault() == nil || current != nil || s.Upload() != nil {
			t.Errorf("startup with %s as the stored credential: fault %v, a certificate in use %v; want a fault and no certificate", test.name, s.Fault(), current != nil)
		}
	}
}

// answers adapts a function to http.RoundTripper.
type answers func(*http.Request) (*http.Response, error)

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) { return a(r) }

// scripted is a commercial-cloud registration whose requests never leave the
// test, for answers the stand-in tenant does not give.
type scripted struct {
	service *Service
	// tokens counts token requests, answered token-1, token-2 and so on.
	tokens int
	// asked, if set, runs while a token request waits for its answer.
	asked func()
	// calls holds the Graph calls, in order.
	calls []*http.Request
	// retry, if set, is the Retry-After header of every Graph answer.
	retry string
	// token, if set, is the body of every answer to a token request.
	token string
}

// script returns a registration with a certificate whose Graph calls graph
// answers.
func script(t *testing.T, graph func(*http.Request) (int, string)) *scripted {
	t.Helper()
	dir := t.TempDir()
	pair, err := oidctest.Credential()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, home), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, credentialFile), pair, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	f := &scripted{}
	reply := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	caller := &http.Client{Transport: answers(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "login.microsoftonline.com" {
			f.tokens++
			if f.asked != nil {
				f.asked()
			}
			if f.token != "" {
				return reply(http.StatusOK, f.token)
			}
			return reply(http.StatusOK, fmt.Sprintf(`{"access_token":"token-%d","expires_in":3600}`, f.tokens))
		}
		f.calls = append(f.calls, r)
		answer, err := reply(graph(r))
		if f.retry != "" {
			answer.Header.Set("Retry-After", f.retry)
		}
		return answer, err
	})}
	if f.service, err = Open(Options{Root: root, Client: caller}); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Save(Settings{Cloud: Commercial, Tenant: tenant, ClientID: client}); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestGraphCallCarriesTokenAndAsksForJSON(t *testing.T) {
	t.Parallel()
	person := oidctest.ObjectID("ann@example.com")
	f := script(t, func(*http.Request) (int, string) {
		return http.StatusOK, `{"value":["` + strings.ToUpper(admins) + `"]}`
	})
	in, err := f.service.MemberOf(t.Context(), person, admins, hosts)
	if err != nil || !slices.Equal(in, []string{admins}) || len(f.calls) != 1 {
		t.Fatalf("MemberOf: groups %v, error %v, calls to Microsoft Graph %d; want the Administrators group in lower case, no error and 1 call", in, err, len(f.calls))
	}
	call := f.calls[0]
	if call.Method != http.MethodPost || call.URL.String() != "https://graph.microsoft.com/v1.0/users/"+person+"/checkMemberGroups" {
		t.Errorf("the call: %s %s; want POST to the person's checkMemberGroups under https://graph.microsoft.com/v1.0", call.Method, call.URL)
	}
	for _, header := range [][2]string{{"Authorization", "Bearer token-1"}, {"Accept", "application/json"}, {"Content-Type", "application/json"}} {
		if got := call.Header.Get(header[0]); got != header[1] {
			t.Errorf("the call's %s header: %q, want %q", header[0], got, header[1])
		}
	}
}

// 2xx is success, 4xx other than 429 with Microsoft's error code a rejection,
// and any other response an outage: without the code it is not Microsoft's word
// on this one message, and taken for it, each message in turn would be lost.
func TestGraphStatusDecidesSuccessRejectionOrOutage(t *testing.T) {
	t.Parallel()
	const success, rejection, outage, coded = "success", "a rejection", "an outage", `{"error":{"code":"Some_Code","message":"Some words."}}`
	status, body := http.StatusOK, ""
	f := script(t, func(*http.Request) (int, string) { return status, body })
	for _, test := range []struct {
		status int
		body   string
		want   string
	}{
		{200, coded, success},
		{204, coded, success},
		{299, coded, success},
		{300, coded, outage},
		{399, coded, outage},
		{400, coded, rejection},
		{404, coded, rejection},
		{429, coded, outage},
		{499, coded, rejection},
		{500, coded, outage},
		{503, coded, outage},
		{400, "", outage},
		{403, "<p>Blocked.</p>", outage},
		{404, `{"message":"No such page."}`, outage},
		{499, "", outage},
	} {
		status, body = test.status, test.body
		err := f.service.SendMail(t.Context(), "visitors@example.com", []byte("Subject: A test\r\n\r\n"))
		r, rejected := errors.AsType[*Refused](err)
		got := "neither"
		switch {
		case err == nil:
			got = success
		case rejected && r.Status == test.status && r.Code == "Some_Code" && !errors.Is(err, ErrUnavailable):
			got = rejection
		case !rejected && errors.Is(err, ErrUnavailable):
			got = outage
		}
		if got != test.want {
			t.Errorf("a call that is answered with the status %d and the body %q: error %v, which is %s; want %s", test.status, test.body, err, got, test.want)
		}
	}
}

// An outage with Retry-After asks for that wait, a 429 without it for the
// usual wait; a rejection, or a 5xx without the header, for none.
func TestGraphRetryAfterAsksToWait(t *testing.T) {
	t.Parallel()
	status := http.StatusOK
	f := script(t, func(*http.Request) (int, string) {
		return status, `{"error":{"code":"Some_Code","message":"Some words."}}`
	})
	for _, tt := range []struct {
		status int
		retry  string
		wait   time.Duration
		waits  bool
	}{
		{http.StatusTooManyRequests, "120", 2 * time.Minute, true},
		{http.StatusTooManyRequests, "", pace.Unstated, true},
		{http.StatusTooManyRequests, "whenever", pace.Unstated, true},
		{http.StatusServiceUnavailable, "30", 30 * time.Second, true},
		{http.StatusInternalServerError, "0", 0, true},
		{http.StatusServiceUnavailable, "", 0, false},
		{http.StatusBadRequest, "60", 0, false},
		{http.StatusForbidden, "", 0, false},
	} {
		status, f.retry = tt.status, tt.retry
		err := f.service.SendMail(t.Context(), "visitors@example.com", []byte("Subject: A test\r\n\r\n"))
		wait, waits := errors.AsType[*pace.Wait](err)
		_, rejected := errors.AsType[*Refused](err)
		if waits != tt.waits || waits && (wait.For != tt.wait || !errors.Is(err, ErrUnavailable) || rejected) {
			t.Errorf("status %d with Retry-After %q: error %v, a request to wait %v (%+v); want one for %v: %v, as an outage", tt.status, tt.retry, err, waits, wait, tt.wait, tt.waits)
		}
	}
}

// stalled is a registration whose requests are never answered until the
// caller gives up. It runs in the test's bubble, so its waits take no time.
func stalled(t *testing.T, pair []byte) *Service {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, home), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, credentialFile), pair, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	silent := &http.Client{Transport: answers(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	s, err := Open(Options{Root: root, Client: silent})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(Settings{Cloud: Commercial, Tenant: tenant, ClientID: client}); err != nil {
		t.Fatal(err)
	}
	return s
}

// An unanswered token request ends after its own 15 seconds, though its
// caller would wait longer. A caller waiting for it gives up at its own
// deadline and does not take that request's error.
func TestTokenRequestEndsAtItsDeadline(t *testing.T) {
	t.Parallel()
	pair, err := oidctest.Credential()
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		s := stalled(t, pair)
		var first error
		var took time.Duration
		var asking sync.WaitGroup
		begun := time.Now()
		asking.Go(func() {
			_, first = s.Token(t.Context())
			took = time.Since(begun)
		})
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		_, second := s.Token(ctx)
		if waited := time.Since(begun); !errors.Is(second, context.DeadlineExceeded) || !errors.Is(second, ErrUnavailable) || waited != 2*time.Second {
			t.Errorf("a caller with two seconds that waited for another's token request: error %v after %v; want ErrUnavailable for its own deadline after two seconds", second, waited)
		}
		asking.Wait()
		if !errors.Is(first, ErrUnavailable) || took != tokenPatience {
			t.Errorf("a token request that Microsoft never answers: error %v after %v; want ErrUnavailable after %v", first, took, tokenPatience)
		}
	})
}

// Any rejection other than of the token keeps the token.
// A token goes only to the Graph endpoint it was requested for.
func TestTokenIsNotSentToAnEndpointSavedMeanwhile(t *testing.T) {
	t.Parallel()
	f := script(t, func(*http.Request) (int, string) { return http.StatusAccepted, "" })
	send := func() error {
		return f.service.SendMail(t.Context(), "visitors@example.com", []byte("Subject: A test\r\n\r\n"))
	}
	moved := Settings{Cloud: Other, Tenant: tenant, ClientID: client, Login: "https://login.microsoftonline.com", Graph: "https://graph.example.com"}
	f.asked = func() {
		if err := f.service.Save(moved); err != nil {
			t.Error(err)
		}
	}
	if err := send(); !errors.Is(err, ErrUnavailable) || len(f.calls) != 0 {
		t.Errorf("a call while another Graph endpoint is saved: error %v, %d calls; want ErrUnavailable and no call", err, len(f.calls))
	}
	f.asked = nil
	if err := send(); err != nil || len(f.calls) != 1 || f.calls[0].URL.Host != "graph.example.com" || f.calls[0].Header.Get("Authorization") != "Bearer token-2" {
		t.Errorf("the next call: error %v, %d calls; want one call to the new endpoint with a token of its own", err, len(f.calls))
	}
}

func TestGraphRejectedTokenIsDiscarded(t *testing.T) {
	t.Parallel()
	status := http.StatusForbidden
	f := script(t, func(*http.Request) (int, string) {
		return status, `{"error":{"code":"Some_Code","message":"Some words."}}`
	})
	send := func() error {
		return f.service.SendMail(t.Context(), "visitors@example.com", []byte("Subject: A test\r\n\r\n"))
	}
	if err := send(); refused(err) != "Some_Code" {
		t.Fatalf("a call that Microsoft Graph answers with 403: error %v, want the rejection Some_Code", err)
	}
	status = http.StatusAccepted
	if err := send(); err != nil || f.tokens != 1 {
		t.Errorf("the call after Microsoft Graph answered 403: error %v, token requests so far %d; want no error and still 1 request", err, f.tokens)
	}
	status = http.StatusUnauthorized
	if err := send(); refused(err) != "Some_Code" {
		t.Fatalf("a call that Microsoft Graph answers with 401: error %v, want the rejection Some_Code", err)
	}
	status = http.StatusAccepted
	if err := send(); err != nil || f.tokens != 2 || f.calls[len(f.calls)-1].Header.Get("Authorization") != "Bearer token-2" {
		t.Errorf("the call after Microsoft Graph answered 401: error %v, token requests so far %d; want no error and a second token, sent with the call", err, f.tokens)
	}
}

// The error text, which is logged, leaves the description out.
func TestRefusalDetailIsFirstLineOfAtMost300Characters(t *testing.T) {
	t.Parallel()
	var message string
	f := script(t, func(*http.Request) (int, string) {
		body, _ := json.Marshal(map[string]any{"error": map[string]string{"code": "Some_Code", "message": message}})
		return http.StatusBadRequest, string(body)
	})
	longest := strings.Repeat("d", 300)
	for _, test := range []struct {
		name, message, want string
	}{
		{"two lines", "  The first line. \r\nTrace ID: 1234", "The first line."},
		{"300 characters", longest, longest},
		{"301 characters", longest + "e", longest},
		// The 300th byte is the first half of a character of two bytes.
		{"a cut inside a character", "a" + strings.Repeat("\u00e9", 200), "a" + strings.Repeat("\u00e9", 149)},
	} {
		message = test.message
		err := f.service.SendMail(t.Context(), "visitors@example.com", []byte("Subject: A test\r\n\r\n"))
		r, ok := errors.AsType[*Refused](err)
		if !ok {
			t.Errorf("a call that Microsoft Graph answers with 400 and a description of %s: error %v, want a rejection", test.name, err)
			continue
		}
		if r.Detail != test.want || err.Error() != "Microsoft returned 400 Some_Code" {
			t.Errorf("a rejection with a description of %s: error %v with the detail %q; want \"Microsoft returned 400 Some_Code\" with the detail %q", test.name, err, r.Detail, test.want)
		}
	}
}

func TestAnswerOfAtMost4MiBIsRead(t *testing.T) {
	t.Parallel()
	size := maxAnswer
	f := script(t, func(*http.Request) (int, string) {
		start := `{"value":["` + admins + `"],"padding":"`
		return http.StatusOK, start + strings.Repeat("a", size-len(start)-2) + `"}`
	})
	person := oidctest.ObjectID("ann@example.com")
	if in, err := f.service.MemberOf(t.Context(), person, admins); err != nil || !slices.Equal(in, []string{admins}) {
		t.Errorf("MemberOf with an answer of %d bytes: groups %v, error %v; want the Administrators group and no error", size, in, err)
	}
	size++
	if in, err := f.service.MemberOf(t.Context(), person, admins); !errors.Is(err, ErrUnavailable) || in != nil {
		t.Errorf("MemberOf with an answer of %d bytes: groups %v, error %v; want none and ErrUnavailable", size, in, err)
	}
}

// The client for emails keeps the limits of the one for every other call: its
// time limit and proxy, a certificate that the system trusts, no redirect,
// which would take the email and the token to another host, and an answer cut
// one byte after 4 MiB. It speaks HTTP/1.1 to a server that offers HTTP/2.
func TestClientForEmailsKeepsTheLimits(t *testing.T) {
	t.Parallel()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		_, _ = w.Write(make([]byte, maxAnswer+2))
	}))
	server.EnableHTTP2 = true
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	every := newClient()
	client := unshared(every)
	transport := client.Transport.(capped).RoundTripper.(*http.Transport)
	if client.Timeout != every.Timeout || every.Timeout == 0 || transport.Proxy == nil {
		t.Errorf("the client for emails has a time limit of %v and a proxy setting %v, want %v and one", client.Timeout, transport.Proxy != nil, every.Timeout)
	}
	if _, err := client.Get(server.URL); !certs.Untrusted(err) {
		t.Errorf("a server whose certificate no trusted CA issued, through the client for emails: error %v, want the certificate rejected", err)
	}
	transport.TLSClientConfig.RootCAs = server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	for path, want := range map[string]int{"/moved": http.StatusFound, "/": http.StatusOK} {
		answer, err := client.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(answer.Body)
		answer.Body.Close()
		if err != nil || answer.StatusCode != want || answer.Proto != "HTTP/1.1" || want == http.StatusOK && len(body) != maxAnswer+1 {
			t.Errorf("%s through the client for emails: status %d over %s, %d bytes, error %v; want %d over HTTP/1.1, and of more than 4 MiB one byte beyond them", path, answer.StatusCode, answer.Proto, len(body), err, want)
		}
	}
}

// Throttling and an outage of Microsoft's own are named, not taken for a
// silence; a rejection of the request is never one of them.
func TestUnansweredNamesWhatMicrosoftSaid(t *testing.T) {
	t.Parallel()
	s := &Service{now: time.Now}
	for want, err := range map[string]error{
		"Microsoft did not respond, or returned an unexpected response.": unavailable(errors.New("dial tcp: i/o timeout")),
		"Microsoft is limiting requests. Try again in a few minutes.":    s.refusal(http.StatusTooManyRequests, http.Header{}, "TooManyRequests", ""),
		"Microsoft returned an error (503). Try again later.":            s.refusal(http.StatusServiceUnavailable, http.Header{}, "serviceNotAvailable", ""),
	} {
		if got := Unanswered(err); got != want || !errors.Is(err, ErrUnavailable) {
			t.Errorf("Unanswered(%v) = %q, unavailable %v; want %q and unavailable", err, got, errors.Is(err, ErrUnavailable), want)
		}
		if _, refused := errors.AsType[*Refused](err); refused {
			t.Errorf("%v is a *Refused, want an outage only", err)
		}
	}
}
