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

// The IDs of the tests' tenant, its registration and two of its groups.
const (
	tenant = "11111111-2222-3333-4444-555555555555"
	client = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	admins = "0a0a0a0a-0000-4000-8000-000000000001"
	hosts  = "0a0a0a0a-0000-4000-8000-000000000002"
)

// fixture is a registration in a stand-in tenant, each with the clock the
// test moves.
type fixture struct {
	t        *testing.T
	dir      string
	now      time.Time
	provider *oidctest.Provider
	idp      *httptest.Server
	service  *Service
}

// setup enters a registration in the stand-in's tenant. With a credential
// it also has a key and a certificate that the tenant was given, written
// in place of made, since a key of the size a registration makes takes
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

// open reads the data directory as a start of the service does.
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

// refused returns Microsoft's word for why a call was refused, or nothing
// where the error is no refusal.
func refused(err error) string {
	if r, ok := errors.AsType[*Refused](err); ok {
		return r.Code
	}
	return ""
}

func TestTheRegistrationIsEnteredAndKept(t *testing.T) {
	f := setup(t, false)
	dir := t.TempDir()
	fresh := (&fixture{t: t, dir: dir, idp: f.idp}).open()
	if got := fresh.Settings(); got != (Settings{Cloud: Commercial}) || fresh.Fault() != nil {
		t.Fatalf("a new installation: %+v, %v", got, fresh.Fault())
	}
	if _, _, ok := fresh.Registration(); ok || fresh.Upload() != nil || fresh.Expiring() {
		t.Error("a new installation has a registration")
	}
	if _, err := fresh.Token(t.Context()); !errors.Is(err, ErrNotSetUp) {
		t.Errorf("a token without a registration: %v", err)
	}
	if _, err := fresh.Assertion("https://login.example.com/token"); !errors.Is(err, ErrNotSetUp) {
		t.Errorf("a proof without a registration: %v", err)
	}

	// What is not a registration is not stored.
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
			t.Errorf("%+v: %v, want %q", no.settings, err, no.want)
		}
	}
	if got := fresh.Settings(); got != (Settings{Cloud: Commercial}) {
		t.Errorf("a refused save left %+v", got)
	}

	// The IDs are kept in small letters, and a listed cloud has its own
	// addresses. A cloud alone is whole.
	if err := fresh.Save(Settings{Cloud: GCCHigh}); err != nil {
		t.Fatal(err)
	}
	typed := Settings{Cloud: GCCHigh, Tenant: " " + strings.ToUpper(tenant) + " ", ClientID: client, Login: "https://elsewhere.example.com", Graph: "https://elsewhere.example.com"}
	if err := fresh.Save(typed); err != nil {
		t.Fatal(err)
	}
	want := Settings{Cloud: GCCHigh, Tenant: tenant, ClientID: client}
	if got := fresh.Settings(); got != want {
		t.Errorf("stored %+v, want %+v", got, want)
	}
	if got := want.tokenURL(); got != "https://login.microsoftonline.us/"+tenant+"/oauth2/v2.0/token" {
		t.Errorf("GCC High's tokens are asked for at %s", got)
	}
	if login, graph := (Settings{Cloud: Commercial}).addresses(); login != "https://login.microsoftonline.com" || graph != "https://graph.microsoft.com" {
		t.Errorf("the commercial cloud is at %s and %s", login, graph)
	}
	// Entered, and still nothing to act as: there is no certificate.
	if _, _, ok := fresh.Registration(); ok {
		t.Error("a registration without a certificate acts")
	}
	file := filepath.Join(dir, settingsFile)
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the settings file: %v, %v", info, err)
	}
	again := (&fixture{t: t, dir: dir, idp: f.idp}).open()
	if got := again.Settings(); got != want || again.Fault() != nil {
		t.Errorf("read again: %+v, %v", got, again.Fault())
	}

	// A file that is not whole stops no start, and is no registration.
	for _, text := range []string{"{", `{"cloud":"commercial","tenant":"somewhere"}`} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		broken := (&fixture{t: t, dir: dir, idp: f.idp}).open()
		if got := broken.Settings(); broken.Fault() == nil || got != (Settings{Cloud: Commercial}) {
			t.Errorf("after %q: %+v, %v", text, got, broken.Fault())
		}
	}
}

func TestACertificateIsMadeAndRenewed(t *testing.T) {
	ctx := t.Context()
	f := setup(t, false)
	if err := f.service.MakeCertificate(); err != nil {
		t.Fatal(err)
	}
	first, waiting := f.service.Certificates()
	if first == nil || waiting != nil {
		t.Fatalf("after the first certificate: %v, %v", first, waiting)
	}
	if key, ok := first.PublicKey.(*rsa.PublicKey); !ok || key.N.BitLen() != 3072 || first.Subject.CommonName != brand.Name ||
		first.NotAfter.Sub(f.now) < 700*24*time.Hour || f.service.Expiring() {
		t.Errorf("the certificate: %s, until %s", first.Subject, first.NotAfter)
	}
	if info, err := os.Stat(filepath.Join(f.dir, credentialFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the credential's file: %v, %v", info, err)
	}
	// What is handed out is the certificate and no key.
	upload := f.service.Upload()
	block, rest := pem.Decode(upload)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 || !slices.Equal(block.Bytes, first.Raw) {
		t.Fatalf("the upload: %s", upload)
	}
	if issuer, id, ok := f.service.Registration(); !ok || issuer != f.idp.URL+"/"+tenant+"/v2.0" || id != client {
		t.Errorf("the registration: %s, %s, %v", issuer, id, ok)
	}

	// Until the tenant has the certificate, Microsoft refuses.
	if _, err := f.service.Token(ctx); refused(err) != "invalid_client" || f.provider.Asked("refused") != 1 {
		t.Fatalf("a token before the upload: %v", err)
	}
	uploaded := upload
	f.provider.Certificate = func() []byte { return uploaded }
	if _, err := f.service.Token(ctx); err != nil {
		t.Fatalf("a token after the upload: %v", err)
	}

	// The next certificate waits: the one in use goes on answering, and the
	// upload is now the one that waits.
	if err := f.service.MakeCertificate(); err != nil {
		t.Fatal(err)
	}
	current, next := f.service.Certificates()
	if !current.Equal(first) || next == nil || next.Equal(first) {
		t.Fatal("the next certificate took over when it was made")
	}
	if block, _ := pem.Decode(f.service.Upload()); block == nil || !slices.Equal(block.Bytes, next.Raw) {
		t.Error("the upload is not the certificate that waits")
	}
	if err := f.service.Check(ctx); err != nil || f.provider.Asked("refused") != 2 {
		t.Fatalf("a token while the next certificate waits: %v, refused %d times", err, f.provider.Asked("refused"))
	}
	if current, _ := f.service.Certificates(); !current.Equal(first) {
		t.Fatal("a certificate Microsoft refused took over")
	}
	// Both are there after a start.
	if current, waiting := f.open().Certificates(); current == nil || waiting == nil || !current.Equal(first) || !waiting.Equal(next) {
		t.Fatal("a start lost a certificate")
	}

	// Uploaded, it takes over with the next token, in the file as well.
	both := append(slices.Clone(uploaded), f.service.Upload()...)
	f.provider.Certificate = func() []byte { return both }
	if err := f.service.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if current, waiting := f.service.Certificates(); !current.Equal(next) || waiting != nil {
		t.Fatal("the uploaded certificate did not take over")
	}
	if _, err := os.Stat(filepath.Join(f.dir, nextFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file of the certificate that waited: %v", err)
	}
	if current, waiting := f.open().Certificates(); !current.Equal(next) || waiting != nil {
		t.Fatal("a start does not find the certificate that took over")
	}
	// The old one can leave the registration now.
	latest := f.service.Upload()
	f.provider.Certificate = func() []byte { return latest }
	if err := f.service.Check(ctx); err != nil {
		t.Fatalf("with the new certificate alone: %v", err)
	}

	// One that waits can be discarded.
	if err := f.service.MakeCertificate(); err != nil {
		t.Fatal(err)
	}
	if err := f.service.DropNext(); err != nil {
		t.Fatal(err)
	}
	if current, waiting := f.service.Certificates(); !current.Equal(next) || waiting != nil {
		t.Error("the discarded certificate is still there")
	}
	if _, waiting := f.open().Certificates(); waiting != nil {
		t.Error("the discarded certificate is back after a start")
	}

	// A month before its end the pages are told.
	f.now = next.NotAfter.Add(-29 * 24 * time.Hour)
	if !f.service.Expiring() {
		t.Error("a certificate with 29 days left is not expiring")
	}
}

func TestTheProofIsWhatEntraAsksFor(t *testing.T) {
	f := setup(t, true)
	audience := "https://login.example.com/" + tenant + "/oauth2/v2.0/token"
	proof, err := f.service.Assertion(audience)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("the proof: %s", proof)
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
		t.Errorf("the header: %v, want %v", header, want)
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
		t.Errorf("the claims: %+v", claims)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPSS(cert.PublicKey.(*rsa.PublicKey), crypto.SHA256, digest[:], raw[2], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
		t.Errorf("the signature: %v", err)
	}
	// No two proofs are the same, so none can be sent twice.
	if again, _ := f.service.Assertion(audience); again == proof {
		t.Error("two proofs are one")
	}
}

func TestATokenIsAskedForOnceAndSaysWhatWasGranted(t *testing.T) {
	ctx := t.Context()
	f := setup(t, true)
	if grant := f.service.Grant(); !grant.At.IsZero() || grant.Named {
		t.Errorf("a grant before any token: %+v", grant)
	}
	token, err := f.service.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := f.service.Token(ctx); err != nil || again != token || f.provider.Asked("token") != 1 {
		t.Errorf("a second call asked Microsoft again: %v, %d tokens", err, f.provider.Asked("token"))
	}
	want := Grant{At: f.now, Named: true, Permissions: []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll}}
	if grant := f.service.Grant(); !reflect.DeepEqual(grant, want) {
		t.Errorf("the grant: %+v, want %+v", grant, want)
	}

	// Five minutes before its end a token is no longer used.
	f.now = f.now.Add(54 * time.Minute)
	if _, err := f.service.Token(ctx); err != nil || f.provider.Asked("token") != 1 {
		t.Errorf("a token with six minutes left was not used: %v", err)
	}
	f.now = f.now.Add(time.Minute)
	if later, err := f.service.Token(ctx); err != nil || later == token || f.provider.Asked("token") != 2 {
		t.Errorf("a token with five minutes left was used: %v", err)
	}

	// A check asks whatever the token's age, and shows what was granted since.
	f.provider.Permissions = append(f.provider.Permissions, "Directory.Read.All")
	if err := f.service.Check(ctx); err != nil || f.provider.Asked("token") != 3 {
		t.Fatalf("a check: %v, %d tokens", err, f.provider.Asked("token"))
	}
	if grant := f.service.Grant(); !slices.Equal(grant.Permissions, []string{"Directory.Read.All", oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll}) {
		t.Errorf("the grant after the check: %v", grant.Permissions)
	}

	// Another registration is not offered this one's token, nor said to hold
	// its permissions. A tenant the cloud does not know is refused.
	settings := f.service.Settings()
	settings.Tenant = "99999999-2222-3333-4444-555555555555"
	if err := f.service.Save(settings); err != nil {
		t.Fatal(err)
	}
	if grant := f.service.Grant(); !grant.At.IsZero() || grant.Permissions != nil {
		t.Errorf("the grant of the registration before: %+v", grant)
	}
	if _, err := f.service.Token(ctx); refused(err) != "invalid_request" || errors.Is(err, ErrUnavailable) {
		t.Errorf("a token in a tenant that is not there: %v", err)
	}

	// A cloud that does not answer is not a refusal.
	settings.Tenant = tenant
	if err := f.service.Save(settings); err != nil {
		t.Fatal(err)
	}
	f.idp.Close()
	if _, err := f.service.Token(ctx); !errors.Is(err, ErrUnavailable) || refused(err) != "" {
		t.Errorf("a token from a cloud that is down: %v", err)
	}
}

func TestGraphListsAGroupAndAnswersForAPerson(t *testing.T) {
	ctx := t.Context()
	f := setup(t, true)
	ann := oidctest.Person("ann@example.com", "Ann Admin")
	var people []oidctest.Member
	for _, name := range []string{"Hal", "Hedy", "Holly", "Hugo", "Ann"} {
		people = append(people, oidctest.Person(strings.ToLower(name)+"@example.com", name+" Host"))
	}
	people[4] = ann
	// Not everyone has a mailbox, and Microsoft Graph then says null.
	people[1].Mail = ""
	const empty = "0a0a0a0a-0000-4000-8000-000000000003"
	f.provider.Groups = map[string][]oidctest.Member{admins: {ann}, hosts: people, empty: {}}

	// A list comes a page at a time, and is one list here.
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
		t.Errorf("the Hosts' group in %d pages: %+v", f.provider.Asked("members"), got)
	}
	if got, err := f.service.Members(ctx, empty, 10); err != nil || len(got) != 0 {
		t.Errorf("a group without people: %v, %v", got, err)
	}
	if _, err := f.service.Members(ctx, hosts, 4); !errors.Is(err, ErrTooMany) {
		t.Errorf("five people where four are the most: %v", err)
	}
	if _, err := f.service.Members(ctx, "0a0a0a0a-0000-4000-8000-00000000000f", 10); refused(err) != "Request_ResourceNotFound" {
		t.Errorf("a group the tenant does not have: %v", err)
	}
	asked := f.provider.Asked("members")
	if _, err := f.service.Members(ctx, "CN=Hosts,DC=example,DC=com", 10); refused(err) == "" || f.provider.Asked("members") != asked {
		t.Errorf("a group that is named by no ID: %v", err)
	}

	// The token goes to Microsoft Graph and nowhere a list points to, and a
	// list that does not end is not read for ever.
	f.provider.NextLink = "https://graph.example.net/v1.0/groups/" + hosts + "/next"
	if _, err := f.service.Members(ctx, hosts, 10); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a next page somewhere else: %v", err)
	}
	f.provider.NextLink = f.provider.Graph() + "/v1.0/groups/" + empty + "/transitiveMembers/microsoft.graph.user?$count=true"
	if _, err := f.service.Members(ctx, empty, 10); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a list whose next page is its first: %v", err)
	}
	f.provider.NextLink = ""

	// Who is in which of the groups asked about.
	for person, want := range map[string][]string{
		ann.ID:                                 {admins, hosts},
		people[0].ID:                           {hosts},
		oidctest.ObjectID("guest@example.com"): nil,
	} {
		got, err := f.service.MemberOf(ctx, person, admins, hosts)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("the groups of %s: %v, %v, want %v", person, got, err, want)
		}
	}
	if _, err := f.service.MemberOf(ctx, "ann@example.com/../../groups", admins); refused(err) == "" {
		t.Errorf("a person who is named by no ID: %v", err)
	}

	// A registration that was not granted a permission is told so by Graph.
	f.provider.Permissions = []string{oidctest.GroupMemberReadAll}
	if err := f.service.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Members(ctx, hosts, 10); refused(err) != "Authorization_RequestDenied" {
		t.Errorf("a list without the permission: %v", err)
	}
	if _, err := f.service.MemberOf(ctx, ann.ID, admins); refused(err) != "Authorization_RequestDenied" {
		t.Errorf("a membership without the permission: %v", err)
	}
}

// A message is handed to Exchange Online whole, to be sent as a mailbox.
// The token names no permission for it: what the registration may send as
// is Exchange Online's to say.
func TestGraphTakesAMessageToSendAsAMailbox(t *testing.T) {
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
		t.Fatalf("Exchange Online took %+v", sent)
	}
	// A mailbox the registration was not given, and one the tenant lacks.
	if err := f.service.SendMail(ctx, "ceo@example.com", message); refused(err) != "ErrorAccessDenied" {
		t.Errorf("a mailbox without the role: %v", err)
	}
	if err := f.service.SendMail(ctx, "nobody@example.com", message); refused(err) != "ErrorInvalidUser" {
		t.Errorf("a mailbox the tenant lacks: %v", err)
	}
	// What is no message is refused as one.
	if err := f.service.SendMail(ctx, "visitors@example.com", []byte("no header, no message")); refused(err) != "ErrorMimeContentInvalid" {
		t.Errorf("what is no message: %v", err)
	}
	// What is no mailbox's name is no part of an address, and asks nothing.
	asked := f.provider.Asked("mail")
	for _, name := range []string{"", "visitors@example.com/messages", "a b@example.com", "x?y@example.com"} {
		if err := f.service.SendMail(ctx, name, message); refused(err) != "not_a_mailbox" {
			t.Errorf("a mailbox named %q: %v", name, err)
		}
	}
	if f.provider.Asked("mail") != asked || len(f.provider.Mail()) != 1 {
		t.Errorf("Exchange Online was asked %d times more", f.provider.Asked("mail")-asked)
	}
}
