package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-ldap/ldap/v3"

	"github.com/agentoranger/belvedere/internal/atomicfile"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/m365"
)

// The files of the sign-in sources, in the data directory. Database
// snapshots do not include them, and a restore or a reset leaves them
// unchanged.
const (
	home         = "auth"
	settingsFile = home + "/settings.json"
	passwordFile = home + "/ldap-password"
	// oldSecretFile is the Entra ID client secret of earlier versions. The
	// service deletes it at startup.
	oldSecretFile = home + "/oidc-secret"
)

// PortLDAPS and PortLDAP are the standard directory ports. LDAPS is the
// default.
const (
	PortLDAPS = 636
	PortLDAP  = 389
)

// OIDC configures Entra ID as a sign-in source. The tenant and the app
// registration come from the installation's single Microsoft 365
// registration, which is configured elsewhere.
type OIDC struct {
	On bool `json:"on"`
	// AdminGroup and HostGroup are the object IDs of the two groups whose
	// members, including members of nested groups, may sign in with that
	// role.
	AdminGroup string `json:"admin_group"`
	HostGroup  string `json:"host_group"`
	// Suggest maps a site code to the group whose members that site's tablet
	// suggests when a guest enters whom they are visiting. Membership in this
	// group does not allow anyone to sign in.
	Suggest map[string]string `json:"suggest,omitempty"`
}

// LDAP configures Active Directory as a sign-in source, and the service
// account used to read it. The service account's password is stored
// separately.
type LDAP struct {
	On   bool   `json:"on"`
	Host string `json:"host"`
	// Secondary is a second server of the same directory, or empty. Either
	// server can handle a sign-in or a read; both use the same port,
	// connection type and certificate authority.
	Secondary string `json:"secondary,omitempty"`
	Port      int    `json:"port"`
	// Plain selects LDAP without TLS. The default is LDAPS.
	Plain bool `json:"plain"`
	// CA is the certificate authority that signed the directory's
	// certificate, in PEM form.
	CA     string `json:"ca"`
	BindDN string `json:"bind_dn"`
	// BaseDN is the search base for people.
	BaseDN string `json:"base_dn"`
	// AdminGroup and HostGroup are the distinguished names of the two groups
	// whose members, including members of nested groups, may sign in with
	// that role.
	AdminGroup string `json:"admin_group"`
	HostGroup  string `json:"host_group"`
	// Suggest is as in OIDC, with a group's distinguished name per site.
	Suggest map[string]string `json:"suggest,omitempty"`
}

// Settings is the data that the sign-in sources page stores.
type Settings struct {
	OIDC OIDC `json:"oidc"`
	LDAP LDAP `json:"ldap"`
	// RequireFactor restricts every account whose password is checked
	// locally or by the directory to its account page until the account has
	// a second factor.
	RequireFactor bool `json:"require_factor"`
}

// Problem is a validation error for settings entered by an Administrator,
// worded for display on the page.
type Problem string

func (p Problem) Error() string { return string(p) }

// The errors a sign-in through a source returns when it does not return an
// identity.
var (
	// ErrOff: the source is turned off.
	ErrOff = errors.New("the sign-in source is off")
	// ErrRefused: the name or the password is wrong.
	ErrRefused = errors.New("the name or the password is incorrect")
	// ErrNoRole: the source knows the person, but the person has neither
	// role.
	ErrNoRole = errors.New("the account has neither role")
	// ErrUnavailable: the source did not respond, or responded incorrectly.
	ErrUnavailable = errors.New("the sign-in source is not available")
	// ErrLimited: the caller's rate limit allows the person no further
	// attempt for now.
	ErrLimited = errors.New("the person has no attempts left")
	// ErrTooMany: a group has more members than the read limit.
	ErrTooMany = errors.New("the group has too many members")
	// ErrNoGroup: the directory answered that it has no such group. A group
	// that was deleted is one, and so is an Active Directory group that was
	// renamed or moved, because its distinguished name then names nothing.
	ErrNoGroup = errors.New("the group does not exist")
	// ErrSearch: the directory accepted the connection and the service
	// account, and then did not complete a search. It comes with
	// ErrUnavailable.
	ErrSearch = errors.New("the directory did not complete the search")
	// ErrReader and ErrCertificate give the reason the directory was
	// unavailable, where it is known: the directory rejected the service
	// account, or its certificate was not issued by the pasted authority or
	// does not match its host name. A pasted authority that can no longer
	// be used, as when it has expired, is ErrCertificate too, with a
	// certs.Problem that names it.
	ErrReader      = errors.New("the directory rejected the read-only account")
	ErrCertificate = errors.New("the directory's certificate was not accepted")
)

func unavailable(err error) error {
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// Refusal is a sign-in that failed on the provider's own responses. Its
// text is for the log.
type Refusal string

func (r Refusal) Error() string { return string(r) }

// Identity is the signed-in person as reported by a source.
type Identity struct {
	Person
	// Administrator is the role: true for an Administrator, false for a Host.
	Administrator bool
}

// Options configures New.
type Options struct {
	// Root is the data directory.
	Root *os.Root
	// M365 is the app registration used to reach Entra ID. While nothing
	// is entered in it, Entra ID is off regardless of the settings.
	M365 *m365.Service
	// Redirect returns this service's registered /admin/callback URL. It is
	// called on every use, so it follows changes to the public address. Nil
	// means no URL.
	Redirect func() string
	// Client sends the requests to Entra ID. When nil, the service uses the
	// same client as for every other call to Microsoft.
	Client *http.Client
	// Now is the clock. If nil, time.Now is used.
	Now func() time.Time
}

// Sources holds the sign-in sources that an Administrator configures: Entra
// ID and Active Directory. Local accounts need no configuration and are not
// handled here.
type Sources struct {
	root     *os.Root
	m365     *m365.Service
	redirect func() string
	client   *http.Client
	now      func() time.Time

	// saving serializes Save. Two concurrent saves would write the same
	// temporary file, and the settings in memory could end up from one save
	// while the file on disk is from the other.
	saving sync.Mutex

	// second is true while the directory's secondary server is the one that
	// responded last, and is therefore tried first.
	second atomic.Bool

	// finding is held while the tenant's configuration is fetched. missed
	// counts the fetches that failed, and miss is the error of the last one.
	// finding guards miss.
	finding sync.Mutex
	missed  atomic.Uint32
	miss    error

	mu       sync.Mutex
	settings Settings
	// fault is the error that Fault returns. A save clears it.
	fault error
	// provider is the OIDC discovery configuration of the tenant that issuer
	// names. It is fetched when the first user signs in through Entra ID and
	// cleared when the settings change.
	provider *oidc.Provider
	issuer   string
}

// New loads the stored settings. Without stored settings, both sources start
// turned off.
func New(o Options) (*Sources, error) {
	if o.Root == nil || o.M365 == nil {
		return nil, errors.New("sign-in sources: an option is missing")
	}
	s := &Sources{root: o.Root, m365: o.M365, redirect: o.Redirect, client: o.Client, now: o.Now}
	if s.redirect == nil {
		s.redirect = func() string { return "" }
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.client == nil {
		s.client = m365.NewClient()
	}
	s.settings.LDAP.Port = PortLDAPS
	if err := s.root.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("sign-in sources: %w", err)
	}
	if err := s.root.Remove(oldSecretFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("sign-in sources: %w", err)
	}
	body, err := s.root.ReadFile(settingsFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return s, nil
	case err == nil:
		err = json.Unmarshal(body, &s.settings)
	}
	// A file from an earlier version names no group for Entra ID. Entra ID
	// then stays off until its groups are set, and the file's Active
	// Directory settings still apply.
	if s.settings.OIDC.AdminGroup == "" {
		s.settings.OIDC.On = false
	}
	if err == nil {
		err = s.settings.check(s.HasPassword())
	}
	if err != nil {
		// Settings that cannot be read or are incomplete do not prevent
		// startup: the lobby works without them, and local accounts can
		// still sign in. Both sources stay off until an Administrator saves
		// the page again.
		s.fault = fmt.Errorf("sign-in sources: %s: %w", settingsFile, err)
		s.settings.OIDC.On, s.settings.LDAP.On = false, false
	}
	return s, nil
}

// Fault returns the reason the stored settings were rejected at startup,
// which left both sources off, or nil. A successful save clears it, because
// the settings in use are then the saved ones.
func (s *Sources) Fault() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fault
}

// Settings returns the stored settings.
func (s *Sources) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// RedirectURL returns the URL to register with Entra ID: this service's
// /admin/callback at its public address, or "" while no public address is
// set.
func (s *Sources) RedirectURL() string {
	return s.redirect()
}

// secret reads a stored secret. No code outside this package can read it.
func (s *Sources) secret(name string) string {
	body, err := s.root.ReadFile(name)
	if err != nil {
		return ""
	}
	return string(body)
}

// HasPassword reports whether the directory service account's password is
// stored.
func (s *Sources) HasPassword() bool {
	return s.secret(passwordFile) != ""
}

// Save validates and stores the settings. If password is not empty, it
// replaces the stored directory service account password; otherwise the
// stored password is kept.
func (s *Sources) Save(settings Settings, password string) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	settings = settings.tidy()
	if len(password) > 1024 || !utf8.ValidString(password) || strings.ContainsFunc(password, unicode.IsControl) {
		return Problem("Active Directory: Bind password must be a single line of at most 1,024 characters.")
	}
	// The CA certificate is accepted as any tool exports it, with its line
	// endings and bag attributes, and is stored as plain PEM. Only LDAPS
	// reads it.
	clean, err := certs.CleanCA(settings.LDAP.CA, settings.LDAP.On && !settings.LDAP.Plain, s.now())
	if err != nil {
		return Problem("Active Directory: Invalid CA certificate. " + err.Error())
	}
	settings.LDAP.CA = clean
	if err := settings.check(password != "" || s.HasPassword()); err != nil {
		return err
	}
	if settings.OIDC.On && !s.Registered() {
		return Problem("Entra ID: The Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page.")
	}
	if password != "" {
		if err := atomicfile.Write(s.root, passwordFile, []byte(password)); err != nil {
			return fmt.Errorf("sign-in sources: store the password: %w", err)
		}
	}
	body, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicfile.Write(s.root, settingsFile, body); err != nil {
		return fmt.Errorf("sign-in sources: store the settings: %w", err)
	}
	s.mu.Lock()
	s.settings, s.provider, s.fault = settings, nil, nil
	s.mu.Unlock()
	return nil
}

// suggested returns the per-site suggestion groups in stored form: trimmed,
// without sites that have no group, and in a new map, because the map passed
// in belongs to the caller.
func suggested(typed map[string]string, tidy func(string) string) map[string]string {
	groups := map[string]string{}
	for site, group := range typed {
		if group = tidy(group); group != "" {
			groups[site] = group
		}
	}
	if len(groups) == 0 {
		return nil
	}
	return groups
}

// tidy trims the entered values, lowercases Entra ID object IDs (Microsoft
// returns them in lower case), and fills in the default directory port: 636,
// or 389 when plain LDAP is selected.
func (s Settings) tidy() Settings {
	for _, field := range []*string{
		&s.LDAP.Host, &s.LDAP.Secondary, &s.LDAP.CA, &s.LDAP.BindDN, &s.LDAP.BaseDN, &s.LDAP.AdminGroup, &s.LDAP.HostGroup,
	} {
		*field = strings.TrimSpace(*field)
	}
	object := func(typed string) string { return strings.ToLower(strings.TrimSpace(typed)) }
	s.OIDC.AdminGroup, s.OIDC.HostGroup = object(s.OIDC.AdminGroup), object(s.OIDC.HostGroup)
	s.OIDC.Suggest = suggested(s.OIDC.Suggest, object)
	s.LDAP.Suggest = suggested(s.LDAP.Suggest, strings.TrimSpace)
	if s.LDAP.Port == 0 {
		s.LDAP.Port = PortLDAPS
		if s.LDAP.Plain {
			s.LDAP.Port = PortLDAP
		}
	}
	return s
}

// check returns the first problem with the settings, or nil. A source that
// is off may be partly filled in; only a source that is on must be complete.
func (s Settings) check(hasPassword bool) error {
	if o := s.OIDC; o.On {
		switch {
		case !m365.Identifier(o.AdminGroup):
			return Problem("Entra ID: Administrators group object ID is required, in the form 00000000-0000-0000-0000-000000000000.")
		case o.HostGroup != "" && !m365.Identifier(o.HostGroup):
			return Problem("Entra ID: Hosts group object ID must be a valid object ID.")
		case o.HostGroup == o.AdminGroup:
			return Problem("Entra ID: Administrators group and Hosts group must be different groups.")
		}
		for site, group := range o.Suggest {
			if !m365.Identifier(group) {
				return Problem("Entra ID: Suggestion group object ID for " + site + " must be a valid object ID.")
			}
		}
	}
	if l := s.LDAP; l.On {
		switch {
		case !certs.HostName(l.Host):
			return Problem("Active Directory: A valid hostname is required.")
		case l.Secondary != "" && !certs.HostName(l.Secondary):
			return Problem("Active Directory: Secondary hostname must be a valid hostname.")
		case strings.EqualFold(l.Secondary, l.Host):
			return Problem("Active Directory: Secondary hostname must differ from the hostname.")
		case l.Port < 1 || l.Port > 65535:
			return Problem("Active Directory: Port must be between 1 and 65535.")
		case !l.Plain && !certs.Readable(l.CA):
			return Problem("Active Directory: CA certificate (PEM) is required for LDAPS.")
		case !distinguished(l.BindDN):
			return Problem("Active Directory: Bind DN is required, for example CN=svc-visitor,OU=Service,DC=example,DC=com.")
		case !hasPassword:
			return Problem("Active Directory: Bind password is required.")
		case !distinguished(l.BaseDN):
			return Problem("Active Directory: Base DN is required, for example DC=example,DC=com.")
		case !distinguished(l.AdminGroup):
			return Problem("Active Directory: Administrators group DN must be a valid distinguished name.")
		case l.HostGroup != "" && !distinguished(l.HostGroup):
			return Problem("Active Directory: Hosts group DN must be a valid distinguished name.")
		case strings.EqualFold(l.HostGroup, l.AdminGroup):
			return Problem("Active Directory: Administrators group and Hosts group must be different groups.")
		}
		for site, group := range l.Suggest {
			if !distinguished(group) {
				return Problem("Active Directory: Suggestion group DN for " + site + " must be a valid distinguished name.")
			}
		}
	}
	if len(s.LDAP.CA) > 64<<10 {
		return Problem("Active Directory: CA certificate is too large.")
	}
	return nil
}

// distinguished reports whether text is a valid distinguished name.
func distinguished(text string) bool {
	if text == "" || len(text) > 512 || !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) {
		return false
	}
	dn, err := ldap.ParseDN(text)
	return err == nil && len(dn.RDNs) > 0
}
