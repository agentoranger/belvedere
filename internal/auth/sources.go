package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-ldap/ldap/v3"

	"github.com/agentoranger/belvedere/internal/certs"
)

// The files of the sources, in the data directory. No snapshot of the
// database carries them, and a restore or a reset leaves them as they are.
const (
	home         = "auth"
	settingsFile = home + "/settings.json"
	secretFile   = home + "/oidc-secret"
	passwordFile = home + "/ldap-password"
)

// The ports of a directory: LDAPS, which is the default, and plain LDAP.
const (
	PortLDAPS = 636
	PortLDAP  = 389
)

// OIDC is Entra ID and this service's registration with it, but for the
// client secret.
type OIDC struct {
	On       bool   `json:"on"`
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	// AdminRole and HostRole are the values of the registration's two app
	// roles. An ID token carries the ones its user holds in its roles claim.
	AdminRole string `json:"admin_role"`
	HostRole  string `json:"host_role"`
}

// LDAP is Active Directory and the account this service reads it with, but
// for that account's password.
type LDAP struct {
	On   bool   `json:"on"`
	Host string `json:"host"`
	// Secondary is another server of the same directory, or empty. Either
	// answers a sign-in and a read; the port, the connection and the
	// authority are the same for both.
	Secondary string `json:"secondary,omitempty"`
	Port      int    `json:"port"`
	// Plain is LDAP without TLS. The default is LDAPS.
	Plain bool `json:"plain"`
	// CA is the authority that signed the directory's certificate, as PEM.
	CA     string `json:"ca"`
	BindDN string `json:"bind_dn"`
	// BaseDN is where the people are looked for.
	BaseDN string `json:"base_dn"`
	// AdminGroup and HostGroup are the two groups whose members, nested
	// ones included, may sign in, each as that role.
	AdminGroup string `json:"admin_group"`
	HostGroup  string `json:"host_group"`
	// Suggest names, for a site's code, the group whose people that site's
	// tablet suggests for who a guest is visiting. Being in it lets nobody
	// sign in.
	Suggest map[string]string `json:"suggest,omitempty"`
}

// Settings is what the sources page stores.
type Settings struct {
	OIDC OIDC `json:"oidc"`
	LDAP LDAP `json:"ldap"`
	// RequireFactor holds every account whose password is checked here or in
	// the directory to its account page until it has a second factor.
	RequireFactor bool `json:"require_factor"`
}

// Problem is why a setting an Administrator entered is not stored, in words
// for the page.
type Problem string

func (p Problem) Error() string { return string(p) }

// What a sign-in through a source ends with when it does not end with an
// identity.
var (
	// ErrOff: the source is turned off.
	ErrOff = errors.New("the sign-in source is off")
	// ErrRefused: the name or the password is not right.
	ErrRefused = errors.New("the name or the password is not right")
	// ErrNoRole: the source knows the person, who holds neither role.
	ErrNoRole = errors.New("the account holds neither role")
	// ErrUnavailable: the source did not answer, or not as it should.
	ErrUnavailable = errors.New("the sign-in source is not available")
	// ErrLimited: whoever asked allows the person no further try for now.
	ErrLimited = errors.New("the person has no try left")
	// ErrTooMany: a group has more members than are read.
	ErrTooMany = errors.New("the group has too many members")
	// ErrReader and ErrCertificate say which way the directory was
	// unavailable, where that is known: it refused the reading account, or
	// its certificate is not the pasted authority's or not for its name.
	ErrReader      = errors.New("the directory refused the reading account")
	ErrCertificate = errors.New("the directory's certificate was not accepted")
)

func unavailable(err error) error {
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// Refusal is a sign-in that the provider's own answers did not carry
// through. Its text is for the log.
type Refusal string

func (r Refusal) Error() string { return string(r) }

// Identity is who a source says signed in.
type Identity struct {
	// Subject is the source's own lasting name for the person, which a
	// change of their name or address does not change.
	Subject string
	// Name is what the pages and the log call them.
	Name string
	// SignIn is the name they sign in with at the source, where it says one.
	SignIn string
	// Administrator is the role: true for an Administrator, false for a Host.
	Administrator bool
}

// Options is what the sources are made of.
type Options struct {
	// Root is the data directory.
	Root *os.Root
	// Redirect returns this service's /admin/callback, as registered. It is
	// asked at every use, so it follows the public address; nil is none.
	Redirect func() string
	// Client makes the requests to Entra ID; one with a timeout when nil.
	Client *http.Client
}

// Sources is the sign-in sources an Administrator sets up: Entra ID and
// Active Directory. The local accounts need no setting up and are not here.
type Sources struct {
	root     *os.Root
	redirect func() string
	client   *http.Client

	// fault is why the stored settings were not taken at startup, if they
	// were not.
	fault error

	// saving is held by the one Save that writes. Two at one moment would
	// write the same new file, and what is held here could end as one's
	// while the file is the other's.
	saving sync.Mutex

	// second is true while the directory's secondary server is the one that
	// answered last, and so the one asked first.
	second atomic.Bool

	mu       sync.Mutex
	settings Settings
	// provider is Entra ID's configuration, read when the first user signs
	// in through it and forgotten when the settings change.
	provider *oidc.Provider
}

// New reads the stored settings, or starts with both sources off.
func New(o Options) (*Sources, error) {
	s := &Sources{root: o.Root, redirect: o.Redirect, client: o.Client}
	if s.redirect == nil {
		s.redirect = func() string { return "" }
	}
	if s.client == nil {
		s.client = &http.Client{Timeout: 15 * time.Second}
	}
	s.settings.LDAP.Port = PortLDAPS
	if err := s.root.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("sign-in sources: %w", err)
	}
	body, err := s.root.ReadFile(settingsFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return s, nil
	case err == nil:
		err = json.Unmarshal(body, &s.settings)
	}
	if err == nil {
		err = s.settings.check(s.HasSecret(), s.HasPassword())
	}
	if err != nil {
		// Settings that cannot be read or are not whole stop no start: the
		// lobby works without them, and the local accounts sign in. Both
		// sources are off until an Administrator saves the page again.
		s.fault = fmt.Errorf("sign-in sources: %s: %w", settingsFile, err)
		s.settings.OIDC.On, s.settings.LDAP.On = false, false
	}
	return s, nil
}

// Fault is why the stored settings were not taken at startup, or nil.
func (s *Sources) Fault() error {
	return s.fault
}

// Settings returns the stored settings.
func (s *Sources) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// RedirectURL is the address to register with Entra ID: this service's
// /admin/callback at its public address, and empty while that is not set.
func (s *Sources) RedirectURL() string {
	return s.redirect()
}

// secret reads one of the two secrets. Nothing outside this package gets it.
func (s *Sources) secret(name string) string {
	body, err := s.root.ReadFile(name)
	if err != nil {
		return ""
	}
	return string(body)
}

// HasSecret reports whether Entra ID's client secret is stored.
func (s *Sources) HasSecret() bool {
	return s.secret(secretFile) != ""
}

// HasPassword reports whether the directory account's password is stored.
func (s *Sources) HasPassword() bool {
	return s.secret(passwordFile) != ""
}

// write replaces a file in one step, readable by the service alone.
func (s *Sources) write(name string, body []byte) error {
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

// Save checks and stores the settings. A secret is stored when one is
// given, and the stored one stays when none is.
func (s *Sources) Save(settings Settings, secret, password string) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	settings = settings.tidy()
	for _, given := range []string{secret, password} {
		if len(given) > 1024 || !utf8.ValidString(given) || strings.ContainsFunc(given, unicode.IsControl) {
			return Problem("A secret must be one line of at most 1,024 characters.")
		}
	}
	// The authority's certificate is taken as it comes out of any tool, with
	// its line endings and its bag attributes, and stored as plain PEM.
	if settings.LDAP.CA != "" {
		clean, _, err := certs.Authorities([]byte(settings.LDAP.CA), time.Now())
		if err != nil {
			return Problem("Active Directory: LDAPS requires the certificate of the authority that signed the server's. " + err.Error())
		}
		settings.LDAP.CA = strings.TrimSpace(clean)
	}
	if err := settings.check(secret != "" || s.HasSecret(), password != "" || s.HasPassword()); err != nil {
		return err
	}
	for name, given := range map[string]string{secretFile: secret, passwordFile: password} {
		if given != "" {
			if err := s.write(name, []byte(given)); err != nil {
				return fmt.Errorf("sign-in sources: store a secret: %w", err)
			}
		}
	}
	body, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if err := s.write(settingsFile, body); err != nil {
		return fmt.Errorf("sign-in sources: store the settings: %w", err)
	}
	s.mu.Lock()
	s.settings, s.provider = settings, nil
	s.mu.Unlock()
	return nil
}

// tidy trims what was typed and fills in the port a directory has by
// default: 636, or 389 for the plain LDAP that was asked for.
func (s Settings) tidy() Settings {
	for _, field := range []*string{
		&s.OIDC.Issuer, &s.OIDC.ClientID, &s.OIDC.AdminRole, &s.OIDC.HostRole,
		&s.LDAP.Host, &s.LDAP.CA, &s.LDAP.BindDN, &s.LDAP.BaseDN, &s.LDAP.AdminGroup, &s.LDAP.HostGroup,
	} {
		*field = strings.TrimSpace(*field)
	}
	s.OIDC.Issuer = strings.TrimSuffix(s.OIDC.Issuer, "/")
	// The map is the caller's: the settings get one of their own, without
	// the sites that have no group.
	groups := map[string]string{}
	for site, group := range s.LDAP.Suggest {
		if group = strings.TrimSpace(group); group != "" {
			groups[site] = group
		}
	}
	if s.LDAP.Suggest = groups; len(groups) == 0 {
		s.LDAP.Suggest = nil
	}
	if s.LDAP.Port == 0 {
		s.LDAP.Port = PortLDAPS
		if s.LDAP.Plain {
			s.LDAP.Port = PortLDAP
		}
	}
	return s
}

var (
	hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	roleName = regexp.MustCompile(`^[!-~]{1,120}$`)
)

// check says what is wrong with the settings. A source that is off may be
// half filled in: only what is on has to be whole.
func (s Settings) check(hasSecret, hasPassword bool) error {
	if o := s.OIDC; o.On {
		u, err := url.Parse(o.Issuer)
		switch {
		case err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || len(o.Issuer) > 512:
			return Problem("Entra ID: the issuer must be an https address, such as https://login.microsoftonline.com/TENANT-ID/v2.0.")
		case o.ClientID == "" || len(o.ClientID) > 255 || strings.ContainsFunc(o.ClientID, unicode.IsSpace):
			return Problem("Entra ID: the client ID is required.")
		case !hasSecret:
			return Problem("Entra ID: the client secret is required.")
		case !roleName.MatchString(o.AdminRole):
			return Problem("Entra ID: the Administrators' app role value is required, without spaces.")
		case o.HostRole != "" && !roleName.MatchString(o.HostRole):
			return Problem("Entra ID: the Hosts' app role value must not contain spaces.")
		case o.HostRole == o.AdminRole:
			return Problem("Entra ID: the two app role values must differ.")
		}
	}
	if l := s.LDAP; l.On {
		switch {
		case !hostName.MatchString(l.Host):
			return Problem("Active Directory: the server name is required, as on its certificate.")
		case l.Secondary != "" && !hostName.MatchString(l.Secondary):
			return Problem("Active Directory: the secondary server must be a server name, as on its certificate.")
		case strings.EqualFold(l.Secondary, l.Host):
			return Problem("Active Directory: the secondary server must differ from the first.")
		case l.Port < 1 || l.Port > 65535:
			return Problem("Active Directory: the port must be between 1 and 65535.")
		case !l.Plain && !certificates(l.CA):
			return Problem("Active Directory: LDAPS requires the certificate of the authority that signed the server's, as PEM.")
		case !distinguished(l.BindDN):
			return Problem("Active Directory: the reading account's distinguished name is required, such as CN=svc-visitor,OU=Service,DC=example,DC=com.")
		case !hasPassword:
			return Problem("Active Directory: the reading account's password is required.")
		case !distinguished(l.BaseDN):
			return Problem("Active Directory: the search base's distinguished name is required, such as DC=example,DC=com.")
		case !distinguished(l.AdminGroup):
			return Problem("Active Directory: the Administrators' group must be a distinguished name.")
		case l.HostGroup != "" && !distinguished(l.HostGroup):
			return Problem("Active Directory: the Hosts' group must be a distinguished name.")
		case strings.EqualFold(l.HostGroup, l.AdminGroup):
			return Problem("Active Directory: the two groups must differ.")
		}
		for site, group := range l.Suggest {
			if !distinguished(group) {
				return Problem("Active Directory: the group suggested at " + site + " must be a distinguished name.")
			}
		}
	}
	if len(s.LDAP.CA) > 64<<10 {
		return Problem("Active Directory: the authority certificate is too large.")
	}
	return nil
}

// certificates reports whether a text holds a certificate that can be read.
// What is saved here is what certs made of a paste, so this guards a
// settings file that was edited by hand.
func certificates(text string) bool {
	_, err := certs.ReadChain([]byte(text))
	return err == nil
}

// distinguished reports whether a text is a distinguished name.
func distinguished(text string) bool {
	if text == "" || len(text) > 512 || !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) {
		return false
	}
	dn, err := ldap.ParseDN(text)
	return err == nil && len(dn.RDNs) > 0
}
