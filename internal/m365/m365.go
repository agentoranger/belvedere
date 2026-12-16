// Package m365 is this installation's one registration with Microsoft 365:
// the cloud and the tenant it is in, the key and the certificate it proves
// itself with, the token that proof is traded for, and the calls to
// Microsoft Graph the token allows. Whatever talks to Microsoft 365 goes
// through it, so that there is one credential, in one place, holding the
// least it needs. No secret is typed into it: the key is made here and
// never leaves the data directory.
package m365

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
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
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
)

// The files of the registration, in the data directory. No snapshot of the
// database carries them, and a restore or a reset leaves them as they are.
const (
	home         = "m365"
	settingsFile = home + "/settings.json"
	// A credential is one file, the key and then its certificate, so that the
	// two on the disk are never of different pairs.
	credentialFile = home + "/credential.pem"
	nextFile       = home + "/next.pem"
)

// The clouds a registration can be in.
const (
	// Commercial is the worldwide cloud, which the tenants of GCC are in too.
	Commercial = "commercial"
	GCCHigh    = "gcchigh"
	// Other is a cloud whose addresses an Administrator enters.
	Other = "other"
)

// Where each cloud signs in, where its Microsoft Graph is, and where its
// Teams is, which a link into Teams starts with.
var clouds = map[string][3]string{
	Commercial: {"https://login.microsoftonline.com", "https://graph.microsoft.com", "https://teams.microsoft.com"},
	GCCHigh:    {"https://login.microsoftonline.us", "https://graph.microsoft.us", "https://gov.teams.microsoft.us"},
}

// Settings is the registration as an Administrator enters it.
type Settings struct {
	Cloud string `json:"cloud"`
	// Tenant is the directory's ID and ClientID the registration's
	// application ID. While both are empty there is no registration.
	Tenant   string `json:"tenant"`
	ClientID string `json:"client_id"`
	// Login and Graph are the two addresses of a cloud that is not in the
	// list: where it signs in, and where its Microsoft Graph is.
	Login string `json:"login,omitempty"`
	Graph string `json:"graph,omitempty"`
	// Teams is where the Teams of such a cloud is. Without it nobody of
	// that cloud is told in Teams.
	Teams string `json:"teams,omitempty"`
}

// teams returns where the cloud's Teams is, or nothing where that was not
// entered.
func (s Settings) teams() string {
	if known, ok := clouds[s.Cloud]; ok {
		return known[2]
	}
	return s.Teams
}

// addresses returns where the cloud signs in and where its Graph is.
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

// tokenURL is where the cloud gives the tenant's tokens.
func (s Settings) tokenURL() string {
	login, _ := s.addresses()
	return login + "/" + s.Tenant + "/oauth2/v2.0/token"
}

// Problem is why a setting an Administrator entered is not stored, in words
// for the page.
type Problem string

func (p Problem) Error() string { return string(p) }

var identifier = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// Identifier reports whether a text is an ID as Microsoft 365 gives one to a
// tenant, a registration, a group or a person, in small letters.
func Identifier(text string) bool {
	return identifier.MatchString(text)
}

// tidy trims what was typed, writes the IDs in small letters, as Microsoft
// answers with them, and drops the addresses of a cloud that has its own.
func (s Settings) tidy() Settings {
	s.Tenant, s.ClientID = strings.ToLower(strings.TrimSpace(s.Tenant)), strings.ToLower(strings.TrimSpace(s.ClientID))
	s.Login, s.Graph = strings.TrimSuffix(strings.TrimSpace(s.Login), "/"), strings.TrimSuffix(strings.TrimSpace(s.Graph), "/")
	s.Teams = strings.TrimSuffix(strings.TrimSpace(s.Teams), "/")
	if s.Cloud != Other {
		s.Login, s.Graph, s.Teams = "", "", ""
	}
	return s
}

// address reports whether a text is an https address with nothing after
// its path.
func address(text string) bool {
	u, err := url.Parse(text)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && len(text) <= 255
}

// check says what is wrong with the settings. A cloud alone, with no IDs
// yet, is whole: it is a registration that is not entered.
func (s Settings) check() error {
	if _, listed := clouds[s.Cloud]; !listed && s.Cloud != Other {
		return Problem("Cloud is required.")
	}
	if s.Tenant == "" && s.ClientID == "" && s.Login == "" && s.Graph == "" && s.Teams == "" {
		return nil
	}
	switch {
	case !Identifier(s.Tenant):
		return Problem("Directory (tenant) ID is required. Enter the GUID shown on the app registration's Overview page.")
	case !Identifier(s.ClientID):
		return Problem("Application (client) ID is required. Enter the GUID shown on the app registration's Overview page.")
	case s.Cloud == Other && (!address(s.Login) || !address(s.Graph)):
		return Problem("Sign-in endpoint and Microsoft Graph endpoint are required for the Other cloud. Each must be an https:// URL.")
	case s.Teams != "" && !address(s.Teams):
		return Problem("Teams endpoint must be an https:// URL.")
	}
	return nil
}

// What a call ends with when it does not end with an answer.
var (
	// ErrNotSetUp: the registration is not entered, or has no certificate.
	ErrNotSetUp = errors.New("the Microsoft 365 registration is not set up")
	// ErrUnavailable: Microsoft 365 did not answer, or not as it should.
	ErrUnavailable = errors.New("no answer from Microsoft 365")
	// ErrTooMany: a group has more members than were asked for.
	ErrTooMany = errors.New("the group has too many members")
)

func unavailable(err error) error {
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// Refused is Microsoft's own answer that it does not do what was asked.
type Refused struct {
	Status int
	// Code is Microsoft's word for why, and Detail the first line of what it
	// wrote beside it. The detail may quote what was sent, a person's name
	// or address among it, so the error leaves it out: whoever wants it
	// reads it by name.
	Code, Detail string
}

func (r *Refused) Error() string {
	return fmt.Sprintf("Microsoft returned %d %s", r.Status, r.Code)
}

// credential is a key and the certificate that names it.
type credential struct {
	key  crypto.Signer
	cert *x509.Certificate
}

// Options is what the registration is made of.
type Options struct {
	// Root is the data directory.
	Root *os.Root
	// Client makes the requests to Microsoft 365; NewClient's when nil.
	Client *http.Client
	// Now is the clock; the computer's when nil.
	Now func() time.Time
}

// Service is the registration.
type Service struct {
	root   *os.Root
	client *http.Client
	now    func() time.Time

	// fault is why what is stored was not taken at startup, if it was not.
	fault error

	// saving is held by whoever writes a file of the registration.
	saving sync.Mutex

	mu       sync.Mutex
	settings Settings
	// current is the credential the registration proves itself with, and
	// next the one that takes its place once Microsoft accepts it.
	current, next *credential
	// token is Microsoft's last, good until the moment beside it.
	token string
	until time.Time
	grant Grant
}

// NewClient returns the client every call to Microsoft is made with. It waits
// 15 seconds. It follows no redirect: Microsoft's answers are answers, and one
// that sends a token elsewhere is not followed. And it hands over 4 MiB of
// an answer and no more.
func NewClient() *http.Client {
	return &http.Client{
		Timeout:       15 * time.Second,
		Transport:     capped{http.DefaultTransport},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// capped ends every answer after maxAnswer and one byte more, by which
// whoever counts can tell an answer that was too long.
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

// Open reads the stored registration, or starts with none.
func Open(o Options) (*Service, error) {
	s := &Service{root: o.Root, client: o.Client, now: o.Now}
	if s.client == nil {
		s.client = NewClient()
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.settings.Cloud = Commercial
	if err := s.root.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("microsoft 365: %w", err)
	}
	body, err := s.root.ReadFile(settingsFile)
	if err == nil {
		var stored Settings
		if err = json.Unmarshal(body, &stored); err == nil {
			err = stored.check()
		}
		if err == nil {
			s.settings = stored
		}
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// A file that cannot be read stops no start: there is no registration
		// until an Administrator saves the page again.
		s.fault = fmt.Errorf("microsoft 365: %s: %w", settingsFile, err)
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

// Fault is why what is stored was not taken at startup, or nil.
func (s *Service) Fault() error {
	return s.fault
}

// read reads a credential's file. No file is no credential.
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
	// Entra ID takes a proof signed with an RSA key and no other.
	public, ok := key.Public().(*rsa.PublicKey)
	if !ok || !public.Equal(chain[0].PublicKey) {
		return nil, errors.New("the key and the certificate are not an RSA pair")
	}
	return &credential{key: key, cert: chain[0]}, nil
}

// write replaces a file in one step, readable by the service alone.
func (s *Service) write(name string, body []byte) error {
	fresh := name + ".new"
	// On the disk before it has its name: a file a power cut left short
	// would be read at the next start.
	file, err := s.root.OpenFile(fresh, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(body)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	return s.root.Rename(fresh, name)
}

// Settings returns the stored registration.
func (s *Service) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// Save checks and stores the registration. The token of the registration
// it replaces is dropped.
func (s *Service) Save(settings Settings) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	settings = settings.tidy()
	if err := settings.check(); err != nil {
		return err
	}
	body, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if err := s.write(settingsFile, body); err != nil {
		return fmt.Errorf("microsoft 365: store the settings: %w", err)
	}
	s.mu.Lock()
	if s.settings != settings {
		s.token, s.grant = "", Grant{}
	}
	s.settings = settings
	s.mu.Unlock()
	return nil
}

// Registration returns what a sign-in through the tenant needs to know of
// the registration: the issuer of the tenant's tokens and the application's
// ID. Its last answer is false while the registration is not entered or has
// no certificate, and so cannot act.
func (s *Service) Registration() (issuer, client string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.settings.entered() || s.current == nil {
		return "", "", false
	}
	login, _ := s.settings.addresses()
	return login + "/" + s.settings.Tenant + "/v2.0", s.settings.ClientID, true
}

// HasTeams reports whether a person can be told in Teams: the registration
// is entered, has its certificate, and its cloud's Teams is known.
func (s *Service) HasTeams() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings.entered() && s.current != nil && s.settings.teams() != ""
}

// Certificates returns the certificate the registration proves itself with
// and the one that waits to take its place, each nil where there is none.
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

// Upload returns, as PEM, the certificate to give the registration: the one
// that waits to take over, else the one in use, else nothing. A certificate
// is public; the key beside it is in no answer of this package.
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

// Expiring reports whether the certificate of a registration that is
// entered ends within the time the pages warn of.
func (s *Service) Expiring() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings.entered() && s.current != nil && s.now().Add(certs.Expiring).After(s.current.cert.NotAfter)
}

// MakeCertificate makes a key and its certificate. The first is the
// registration's credential at once. A later one waits beside the one in
// use, which goes on working, until Microsoft gives a token for it: an
// Administrator uploads it in between, and no sign-in fails meanwhile. One
// that already waited is replaced.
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
	if err := s.write(file, append(key, cert...)); err != nil {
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

// DropNext discards the certificate that waits to take over, and its key.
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

// promote makes the credential that waited the registration's own, now
// that Microsoft took it. The file changes its name in one step, so a
// start finds one pair or the other.
func (s *Service) promote(next *credential) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	s.mu.Lock()
	waiting := s.next == next
	s.mu.Unlock()
	// Another request was first, or the one that waited was replaced.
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
