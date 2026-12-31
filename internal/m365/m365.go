// Package m365 manages the installation's single Microsoft 365 app
// registration: its cloud and tenant, its key and certificate, its access
// token and the Microsoft Graph calls that token permits. All traffic to
// Microsoft 365 goes through here, so there is one least-privilege credential.
// The key is generated here and never leaves the data directory.
package m365

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agentoranger/belvedere/internal/atomicfile"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/web"
)

// The registration's files in the data directory. Database snapshots do not
// include them, and a restore or a reset does not change them.
const (
	home         = "m365"
	settingsFile = home + "/settings.json"
	// A credential is a single file holding the key followed by its
	// certificate, so the key and certificate on disk always match.
	credentialFile = home + "/credential.pem"
	nextFile       = home + "/next.pem"
)

// The clouds a registration can be in.
const (
	// Commercial is the worldwide cloud. GCC tenants are also in it.
	Commercial = "commercial"
	GCCHigh    = "gcchigh"
	// Other is a cloud whose endpoints an Administrator enters.
	Other = "other"
)

// clouds maps each known cloud to its sign-in endpoint, its Microsoft Graph
// endpoint and its Teams endpoint (the prefix of a link into Teams).
var clouds = map[string][3]string{
	Commercial: {"https://login.microsoftonline.com", "https://graph.microsoft.com", "https://teams.microsoft.com"},
	GCCHigh:    {"https://login.microsoftonline.us", "https://graph.microsoft.us", "https://gov.teams.microsoft.us"},
}

// Settings is the registration as an Administrator enters it.
type Settings struct {
	Cloud string `json:"cloud"`
	// Tenant is the directory (tenant) ID and ClientID is the registration's
	// application ID. While both are empty there is no registration.
	Tenant   string `json:"tenant"`
	ClientID string `json:"client_id"`
	// Login and Graph are the sign-in endpoint and the Microsoft Graph
	// endpoint of a cloud that is not in the known list.
	Login string `json:"login,omitempty"`
	Graph string `json:"graph,omitempty"`
	// Teams is the Teams endpoint of such a cloud. Without it, nobody in
	// that cloud is notified in Teams.
	Teams string `json:"teams,omitempty"`
}

// teams returns the cloud's Teams endpoint, or "" if none was entered.
func (s Settings) teams() string {
	if known, ok := clouds[s.Cloud]; ok {
		return known[2]
	}
	return s.Teams
}

// addresses returns the cloud's sign-in endpoint and Graph endpoint.
func (s Settings) addresses() (login, graph string) {
	if known, ok := clouds[s.Cloud]; ok {
		return known[0], known[1]
	}
	return s.Login, s.Graph
}

// entered reports whether the settings name a registration.
func (s Settings) entered() bool {
	return s.Tenant != ""
}

// tokenURL returns the tenant's token endpoint in the cloud.
func (s Settings) tokenURL() string {
	login, _ := s.addresses()
	return login + "/" + s.Tenant + "/oauth2/v2.0/token"
}

var identifier = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// Identifier reports whether text is a lowercase GUID, the form of the IDs
// Microsoft 365 assigns to tenants, registrations, groups and users.
func Identifier(text string) bool {
	return identifier.MatchString(text)
}

// tidy trims the input, lowercases the IDs (Microsoft returns them in
// lowercase), and clears the endpoints unless the cloud is Other.
func (s Settings) tidy() Settings {
	s.Tenant, s.ClientID = strings.ToLower(strings.TrimSpace(s.Tenant)), strings.ToLower(strings.TrimSpace(s.ClientID))
	s.Login, s.Graph = strings.TrimSuffix(strings.TrimSpace(s.Login), "/"), strings.TrimSuffix(strings.TrimSpace(s.Graph), "/")
	s.Teams = strings.TrimSuffix(strings.TrimSpace(s.Teams), "/")
	if s.Cloud != Other {
		s.Login, s.Graph, s.Teams = "", "", ""
	}
	return s
}

// address reports whether text is an https URL with no user info, query or
// fragment.
func address(text string) bool {
	u, err := url.Parse(text)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && len(text) <= 255
}

// check validates the settings. A cloud with no IDs is valid: it means no
// registration has been entered.
func (s Settings) check() error {
	if _, listed := clouds[s.Cloud]; !listed && s.Cloud != Other {
		return web.Problem("Cloud is required.")
	}
	if s.Tenant == "" && s.ClientID == "" && s.Login == "" && s.Graph == "" && s.Teams == "" {
		return nil
	}
	switch {
	case !Identifier(s.Tenant):
		return web.Problem("Directory (tenant) ID is required. Enter the GUID displayed on the app registration's Overview page.")
	case !Identifier(s.ClientID):
		return web.Problem("Application (client) ID is required. Enter the GUID displayed on the app registration's Overview page.")
	case s.Cloud == Other && (!address(s.Login) || !address(s.Graph)):
		return web.Problem("Sign-in endpoint and Microsoft Graph endpoint are required for the Other cloud. Each must be an https:// URL.")
	case s.Teams != "" && !address(s.Teams):
		return web.Problem("Teams endpoint must be an https:// URL.")
	}
	return nil
}

// Unregistered is what every page says where a setting needs the
// registration and there is none. It follows "The" where it starts a
// sentence and "the" where it is the reason in a notice.
const Unregistered = "Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page."

// Rejected is what every page says where Microsoft refuses the registration
// itself (Refused.Registration), which concerns every call and not the one
// that was made. It is a sentence, or the reason in a notice.
const Rejected = "Microsoft rejected the app registration. See the Microsoft 365 page."

// Errors returned when a call does not get a usable response.
var (
	// ErrNotSetUp: the registration is not entered, or has no certificate.
	// For a Teams notification it is also the answer when the cloud's Teams
	// endpoint is not known.
	ErrNotSetUp = errors.New("the Microsoft 365 registration is not set up")
	// ErrUnavailable: Microsoft 365 did not respond, or returned an
	// unexpected response.
	ErrUnavailable = errors.New("no usable answer from Microsoft 365")
	// ErrTooMany: a group has more members than the caller's limit.
	ErrTooMany = errors.New("the group has too many members")
)

func unavailable(err error) error {
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// Refused is an error response from Microsoft that rejects the request.
type Refused struct {
	Status int
	// Code is Microsoft's error code and Detail is the first line of its
	// error description. The detail may quote the request, including a
	// person's name or email address, so Error leaves it out: a caller that
	// needs it reads the field directly.
	Code, Detail string
	// Registration is true if the sign-in endpoint rejected the registration
	// itself, so that no call can succeed, whatever its status.
	Registration bool
}

func (r *Refused) Error() string {
	return fmt.Sprintf("Microsoft returned %d %s", r.Status, r.Code)
}

// Busy is an answer that Microsoft cannot take the request now: a 429 that
// throttles, or a 5xx of an outage of its own. It is wrapped in
// ErrUnavailable and is never a *Refused, which rejects the request itself.
type Busy struct {
	Status int
	Code   string
}

func (b *Busy) Error() string {
	return fmt.Sprintf("Microsoft returned %d %s", b.Status, b.Code)
}

// Unconfirmed is the error of a request that Microsoft 365 took whole and did
// not say what became of, so it may have been carried out. It wraps
// ErrUnavailable and has the text of the failure alone.
type Unconfirmed struct{ error }

func (u *Unconfirmed) Unwrap() error { return u.error }

// Unanswered words an ErrUnavailable for a page. A throttle or an outage of
// Microsoft's own is an answer, and saying none would send an Administrator
// to look for a network fault. Of any other answer, such as the page of a
// proxy, only the log says what it was.
func Unanswered(err error) string {
	busy, is := errors.AsType[*Busy](err)
	switch {
	case !is:
		return "Microsoft did not respond, or returned an unexpected response."
	case busy.Status == http.StatusTooManyRequests:
		return "Microsoft is limiting requests. Try again in a few minutes."
	}
	return fmt.Sprintf("Microsoft returned an error (%d). Try again later.", busy.Status)
}

type credential struct {
	key  crypto.Signer
	cert *x509.Certificate
}

// Options configures a Service.
type Options struct {
	// Root is the data directory.
	Root *os.Root
	// Client makes the requests to Microsoft 365, those that carry a message
	// through a copy of it. If nil, the service makes its own.
	Client *http.Client
	// Now is the clock. If nil, time.Now is used.
	Now func() time.Time
}

// Service is the registration.
type Service struct {
	root   *os.Root
	client *http.Client
	// messenger sends the emails and the Teams notifications, each over a
	// connection of its own.
	messenger *http.Client
	now       func() time.Time

	// Row counts the Teams notifications that Microsoft took and did not
	// confirm.
	Row pace.Row

	// saving is held while a registration file is written. asking is full
	// while a token is requested: a channel, not a mutex, so a caller waits
	// for another's request no longer than its own context allows.
	saving sync.Mutex
	asking chan struct{}
	// failed counts the token requests that failed, and failure is the
	// error of the last one. asking guards failure.
	failed  atomic.Uint32
	failure error

	mu       sync.Mutex
	settings Settings
	// fault is what Fault returns. A save clears it.
	fault error
	// current is the credential the registration authenticates with. next
	// replaces it once Microsoft accepts next.
	current, next *credential
	// token is the last access token from Microsoft, valid until until.
	token string
	until time.Time
	grant Grant
}

// newClient returns the HTTP client for all calls to Microsoft: a 15-second
// timeout, bodies capped at 4 MiB, and no redirects, so a token is never sent
// on to another host.
func newClient() *http.Client {
	return &http.Client{
		Timeout:       15 * time.Second,
		Transport:     capped{http.DefaultTransport},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// capped truncates every response body at maxAnswer+1 bytes. The extra byte
// lets a reader detect a response that was too long.
type capped struct{ http.RoundTripper }

func (c capped) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := c.RoundTripper.RoundTrip(request)
	if err == nil {
		response.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(response.Body, maxAnswer+1), response.Body}
	}
	return response, err
}

// unshared returns a client with the limits of the one given, but which makes
// a connection for each request and closes it after the answer: no message is
// written to one that broke unnoticed (see graph). It speaks HTTP/1.1. Over
// HTTP/2 a server can turn a request away after it was written, and Go then
// makes it again by itself or fails as if the server had taken it.
func unshared(client *http.Client) *http.Client {
	kept := client.Transport
	if limited, is := kept.(capped); is {
		kept = limited.RoundTripper
	}
	shared, is := kept.(*http.Transport)
	if !is {
		// A test that answers without a connection.
		return client
	}
	own := shared.Clone()
	own.DisableKeepAlives = true
	own.WriteBufferSize = leastMessage
	own.Protocols = new(http.Protocols)
	own.Protocols.SetHTTP1(true)
	if own.TLSClientConfig != nil {
		// The copy still offers HTTP/2 to the server.
		own.TLSClientConfig.NextProtos = nil
	}
	messenger := *client
	messenger.Transport = capped{own}
	return &messenger
}

// Open loads the stored registration, or starts with none.
func Open(o Options) (*Service, error) {
	s := &Service{root: o.Root, client: o.Client, now: o.Now, asking: make(chan struct{}, 1)}
	if s.client == nil {
		s.client = newClient()
	}
	s.messenger = unshared(s.client)
	if s.now == nil {
		s.now = time.Now
	}
	s.settings.Cloud = Commercial
	if err := s.root.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("microsoft 365: %w", err)
	}
	var stored Settings
	found, err := atomicfile.ReadJSON(s.root, settingsFile, &stored)
	if err == nil && found {
		err = stored.check()
	}
	switch {
	case err != nil:
		// An unreadable file does not prevent startup: there is no
		// registration until an Administrator saves the page again.
		s.fault = fmt.Errorf("microsoft 365: %s: %w", settingsFile, err)
	case found:
		s.settings = stored
	}
	for file, into := range map[string]**credential{credentialFile: &s.current, nextFile: &s.next} {
		found, err := s.read(file)
		if err != nil {
			s.fault = errors.Join(s.fault, fmt.Errorf("microsoft 365: %s: %w", file, err))
		}
		*into = found
	}
	return s, nil
}

// Fault returns the error that prevented loading the stored files at
// startup, or nil. A successful save clears it: the registration is then
// what its page shows, with or without a certificate.
func (s *Service) Fault() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fault
}

// read loads a credential file. A missing file means no credential.
func (s *Service) read(file string) (*credential, error) {
	body, err := s.root.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	key, err := certs.ReadKey(body)
	if err != nil {
		return nil, err
	}
	chain, err := certs.ReadChain(body)
	if err != nil {
		return nil, err
	}
	// Entra ID accepts only client assertions signed with an RSA key.
	public, ok := key.Public().(*rsa.PublicKey)
	if !ok || !public.Equal(chain[0].PublicKey) {
		return nil, errors.New("the key and the certificate are not an RSA pair")
	}
	return &credential{key: key, cert: chain[0]}, nil
}

// Settings returns the stored registration.
func (s *Service) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// Save validates and stores the registration. If the settings changed, the
// cached token is discarded.
func (s *Service) Save(settings Settings) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	settings = settings.tidy()
	if err := settings.check(); err != nil {
		return err
	}
	if err := atomicfile.WriteJSON(s.root, settingsFile, settings); err != nil {
		return fmt.Errorf("microsoft 365: store the settings: %w", err)
	}
	s.mu.Lock()
	if s.settings != settings {
		s.token, s.grant = "", Grant{}
	}
	s.settings, s.fault = settings, nil
	s.mu.Unlock()
	return nil
}

// Client returns the HTTP client that makes every call to Microsoft except
// those that carry a message, so that a sign-in through Entra ID uses it too.
func (s *Service) Client() *http.Client {
	return s.client
}

// Registration returns what a sign-in through the tenant needs: the issuer
// of the tenant's tokens and the application ID. ok is false while the
// registration is not entered or has no certificate, and so cannot be used.
func (s *Service) Registration() (issuer, client string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.settings.entered() || s.current == nil {
		return "", "", false
	}
	login, _ := s.settings.addresses()
	return login + "/" + s.settings.Tenant + "/v2.0", s.settings.ClientID, true
}

// HasTeams reports whether people can be notified in Teams: the
// registration is entered, has a certificate, and its cloud's Teams endpoint
// is known.
func (s *Service) HasTeams() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings.entered() && s.current != nil && s.settings.teams() != ""
}

// Certificates returns the certificate in use and the pending certificate
// that will replace it. Either is nil if it does not exist.
func (s *Service) Certificates() (current, next *x509.Certificate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current != nil {
		current = s.current.cert
	}
	if s.next != nil {
		next = s.next.cert
	}
	return current, next
}

// Upload returns, as PEM, the certificate to upload to the registration: the
// pending one if there is one, otherwise the one in use, otherwise nil. A
// certificate is public. No function of this package returns its key.
func (s *Service) Upload() []byte {
	current, next := s.Certificates()
	if next != nil {
		current = next
	}
	if current == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: current.Raw})
}

// Expiring reports whether the registration is entered and its certificate
// expires within the warning period (certs.Expiring).
func (s *Service) Expiring() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings.entered() && s.current != nil && s.now().Add(certs.Expiring).After(s.current.cert.NotAfter)
}

// MakeCertificate generates a key and certificate. The first becomes the
// credential at once; a later one replaces any pending one and waits until
// Microsoft issues a token for it, so the current one keeps working while an
// Administrator uploads it.
func (s *Service) MakeCertificate() error {
	s.saving.Lock()
	defer s.saving.Unlock()
	bundle, err := certs.Credential(s.now())
	if err != nil {
		return err
	}
	cert, key, err := bundle.PEM()
	if err != nil {
		return err
	}
	s.mu.Lock()
	first := s.current == nil
	s.mu.Unlock()
	file := nextFile
	if first {
		file = credentialFile
	}
	if err := atomicfile.Write(s.root, file, append(key, cert...)); err != nil {
		return fmt.Errorf("microsoft 365: store the certificate: %w", err)
	}
	made := &credential{key: bundle.Key, cert: bundle.Leaf}
	s.mu.Lock()
	if first {
		s.current = made
	} else {
		s.next = made
	}
	s.mu.Unlock()
	return nil
}

// DropNext discards the pending certificate and its key.
func (s *Service) DropNext() error {
	s.saving.Lock()
	defer s.saving.Unlock()
	if err := s.root.Remove(nextFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("microsoft 365: discard the certificate: %w", err)
	}
	s.mu.Lock()
	s.next = nil
	s.mu.Unlock()
	return nil
}

// promote makes the pending credential current once Microsoft accepts it.
// One atomic rename, so a startup finds either the old pair or the new one.
func (s *Service) promote(next *credential) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	s.mu.Lock()
	waiting := s.next == next
	s.mu.Unlock()
	// Another request promoted it first, or the pending one was replaced.
	if !waiting {
		return nil
	}
	if err := s.root.Rename(nextFile, credentialFile); err != nil {
		return fmt.Errorf("microsoft 365: take the new certificate: %w", err)
	}
	s.mu.Lock()
	s.current, s.next = next, nil
	s.mu.Unlock()
	return nil
}
