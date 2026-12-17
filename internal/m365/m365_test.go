package m365

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/oidctest"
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

// setup enters a registration in the fake tenant. If credential is true,
// it also writes a key and a certificate already known to the tenant. The
// pair is written rather than generated, because generating a key of the
// size a registration uses takes seconds.
func setup(t *testing.T, credential bool) *fixture {
	t.Helper()
	f := &fixture{t: t, dir: t.TempDir(), now: time.Now()}
	var err error
	if f.provider, err = oidctest.New(tenant, client, ""); err != nil {
		t.Fatal(err)
	}
	f.provider.Now = func() time.Time { return f.now }
	f.provider.Permissions = []string{oidctest.UserReadBasicAll, oidctest.GroupMemberReadAll}
	f.idp = httptest.NewTLSServer(f.provider.Handler())
	t.Cleanup(f.idp.Close)
	f.provider.Base = f.idp.URL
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
	f.service = f.open()
	if err := f.service.Save(Settings{Cloud: Other, Tenant: tenant, ClientID: client, Login: f.provider.Login(), Graph: f.provider.Graph(), Teams: f.provider.Teams()}); err != nil {
		t.Fatal(err)
	}
	return f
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

	// Invalid settings are not stored.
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
	} {
		err := fresh.Save(no.settings)
		if problem, ok := errors.AsType[Problem](err); !ok || !strings.Contains(string(problem), no.want) {
			t.Errorf("saving %+v: error %v, want a Problem that contains %q", no.settings, err, no.want)
		}
	}
	if got := fresh.Settings(); got != (Settings{Cloud: Commercial}) {
		t.Errorf("settings after the rejected saves: %+v, want only the Commercial cloud", got)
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

// A complete message is submitted to Exchange Online, to be sent as a
// mailbox. The token lists no permission for it: Exchange Online decides
// which mailboxes the registration may send as.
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
	// An invalid mailbox name is never put into a URL, and no request is
	// sent.
	asked := f.provider.Asked("mail")
	for _, name := range []string{"", "visitors@example.com/messages", "a b@example.com", "x?y@example.com"} {
		if err := f.service.SendMail(ctx, name, message); refused(err) != "not_a_mailbox" {
			t.Errorf("SendMail as the invalid mailbox name %q: error %v, want not_a_mailbox", name, err)
		}
	}
	if f.provider.Asked("mail") != asked || len(f.provider.Mail()) != 1 {
		t.Errorf("the invalid mailbox names sent %d requests to Exchange Online, want 0 and no new message", f.provider.Asked("mail")-asked)
	}
}
