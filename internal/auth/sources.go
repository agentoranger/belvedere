package auth

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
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
	"github.com/agentoranger/belvedere/internal/web"
)

// The sign-in sources' files in the data directory. Database snapshots omit
// them, and a restore or reset leaves them unchanged.
const (
	home         = "auth"
	settingsFile = home + "/settings.json"
	passwordFile = home + "/ldap-password"
	// oldSecretFile is an earlier version's Entra ID client secret, deleted
	// at startup.
	oldSecretFile = home + "/oidc-secret"
)

// PortLDAPS and PortLDAP are the standard directory ports. LDAPS is the
// default.
const (
	PortLDAPS = 636
	PortLDAP  = 389
)

// OIDC configures Entra ID as a sign-in source. The tenant and app come from
// the installation's single Microsoft 365 registration.
type OIDC struct {
	On bool `json:"on"`
	// AdminGroup and HostGroup are the object IDs of the groups whose
	// members, nested included, may sign in with that role.
	AdminGroup string `json:"admin_group"`
	HostGroup  string `json:"host_group"`
	// Suggest maps a site code to the group whose members that site's
	// tablet suggests as Hosts. It grants no sign-in.
	Suggest map[string]string `json:"suggest,omitempty"`
}

// LDAP configures Active Directory as a sign-in source and the service
// account that reads it; that account's password is stored separately.
type LDAP struct {
	On   bool   `json:"on"`
	Host string `json:"host"`
	// Secondary is an optional second server of the same directory, with
	// the same port, connection type and CA.
	Secondary string `json:"secondary,omitempty"`
	Port      int    `json:"port"`
	// Plain selects LDAP without TLS. The default is LDAPS.
	Plain bool `json:"plain"`
	// CA is the PEM certificate authority of the directory's certificate.
	CA     string `json:"ca"`
	BindDN string `json:"bind_dn"`
	// BaseDN is the search base for people.
	BaseDN string `json:"base_dn"`
	// AdminGroup and HostGroup are the DNs of the groups whose members,
	// nested included, may sign in with that role.
	AdminGroup string `json:"admin_group"`
	HostGroup  string `json:"host_group"`
	// Suggest is as in OIDC, with a group's distinguished name per site.
	Suggest map[string]string `json:"suggest,omitempty"`
}

// Settings is the data that the sign-in sources page stores.
type Settings struct {
	OIDC OIDC `json:"oidc"`
	LDAP LDAP `json:"ldap"`
	// RequireFactor confines every account whose password is checked here
	// or by the directory to its account page until it has a second factor.
	RequireFactor bool `json:"require_factor"`
}

// The errors of a sign-in or read through a source.
var (
	// ErrOff: the source is turned off.
	ErrOff = errors.New("the sign-in source is off")
	// ErrRefused: the name or the password is wrong.
	ErrRefused = errors.New("the name or the password is incorrect")
	// ErrNoRole: the source knows the person, who has neither role.
	ErrNoRole = errors.New("the account has neither role")
	// ErrUnavailable: the source did not respond, or responded incorrectly.
	ErrUnavailable = errors.New("the sign-in source is not available")
	// ErrLimited: the caller's rate limit allows the person no attempt now.
	ErrLimited = errors.New("the person has no attempts left")
	// ErrTooMany: a group has more members than the read limit.
	ErrTooMany = errors.New("the group has too many members")
	// ErrNoGroup: the directory has no such group, as after an Active
	// Directory group is deleted, renamed or moved.
	ErrNoGroup = errors.New("the group does not exist")
	// ErrSearch: the directory bound the service account, then did not
	// complete a search. It comes with ErrUnavailable.
	ErrSearch = errors.New("the directory did not complete the search")
	// ErrReader and ErrCertificate say why the directory was unavailable:
	// it rejected the service account, or its certificate is not from the
	// pasted CA or not for its host. An unusable pasted CA (expired) is
	// ErrCertificate too, with a web.Problem naming it.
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
	// M365 is the app registration; while it is empty, Entra ID is off.
	M365 *m365.Service
	// Redirect returns the /admin/callback URL, called on every use so it
	// follows the public address. Nil means no URL.
	Redirect func() string
	// Now is the clock. If nil, time.Now is used.
	Now func() time.Time
}

// Sources holds the sign-in sources an Administrator configures: Entra ID and
// Active Directory. Local accounts are not handled here.
type Sources struct {
	root     *os.Root
	m365     *m365.Service
	redirect func() string
	now      func() time.Time

	// saving serializes the saves: concurrent ones would share a temporary
	// file and could leave memory and disk from different saves.
	saving sync.Mutex

	// second is true while the secondary server responded last.
	second atomic.Bool

	// finding is held during a fetch of the tenant's configuration and
	// guards miss, the last failed fetch's error; missed counts failures.
	finding sync.Mutex
	missed  atomic.Uint32
	miss    error

	mu       sync.Mutex
	settings Settings
	// fault is the error that Fault returns. A save clears it.
	fault error
	// provider is the OIDC configuration of issuer's tenant, fetched at the
	// first Entra ID sign-in and cleared when the settings change.
	provider *oidc.Provider
	issuer   string
}

// New loads the stored settings. Without stored settings, both sources start
// turned off.
func New(o Options) (*Sources, error) {
	if o.Root == nil || o.M365 == nil {
		return nil, errors.New("sign-in sources: an option is missing")
	}
	s := &Sources{root: o.Root, m365: o.M365, redirect: o.Redirect, now: o.Now}
	if s.redirect == nil {
		s.redirect = func() string { return "" }
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.settings.LDAP.Port = PortLDAPS
	if err := s.root.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("sign-in sources: %w", err)
	}
	if err := s.root.Remove(oldSecretFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("sign-in sources: %w", err)
	}
	// The file is read over the defaults and used only if read whole.
	stored := s.settings
	found, err := atomicfile.ReadJSON(s.root, settingsFile, &stored)
	if err == nil && found {
		// An earlier version's file names no Entra ID group: Entra ID stays
		// off until one is set, and the Active Directory settings apply.
		if stored.OIDC.AdminGroup == "" {
			stored.OIDC.On = false
		}
		s.settings, err = stored, stored.check(s.HasPassword())
	}
	if err != nil {
		// Bad settings do not stop startup: the lobby and local accounts
		// work, and both sources stay off until an Administrator saves.
		s.fault = fmt.Errorf("sign-in sources: %s: %w", settingsFile, err)
		s.settings.OIDC.On, s.settings.LDAP.On = false, false
	}
	return s, nil
}

// Fault returns why the stored settings were rejected at startup, leaving
// both sources off, or nil. A successful save clears it.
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

// RedirectURL returns the URL to register with Entra ID, /admin/callback at
// the public address, or "" while none is set.
func (s *Sources) RedirectURL() string {
	return s.redirect()
}

// secret reads the directory service account's password, the only secret.
// No function outside this package returns it.
func (s *Sources) secret() string {
	return atomicfile.ReadText(s.root, passwordFile)
}

// HasPassword reports whether the service account's password is stored.
func (s *Sources) HasPassword() bool {
	return s.secret() != ""
}

// Save validates and stores the settings. A non-empty password replaces the
// stored service account password, which is kept only for the servers it was
// entered for: otherwise anyone at an open session could have it sent to a
// server of their own.
func (s *Sources) Save(settings Settings, password string) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	settings = settings.tidy()
	if !atomicfile.Secret(password) {
		return web.Problem("Active Directory: Bind password must be a single line of at most 1,024 characters.")
	}
	// The CA is accepted as any tool exports it (line endings, bag
	// attributes) and stored as plain PEM. Only LDAPS reads it.
	clean, err := certs.CleanCA(settings.LDAP.CA, settings.LDAP.On && !settings.LDAP.Plain, s.now())
	if err != nil {
		return web.Problem("Active Directory: Invalid CA certificate. " + err.Error())
	}
	settings.LDAP.CA = clean
	known := password != "" || s.HasPassword() && settings.LDAP.within(s.Settings().LDAP)
	if err := settings.check(known); err != nil {
		return err
	}
	if settings.OIDC.On && !s.Registered() {
		return web.Problem("Entra ID: The " + m365.Unregistered)
	}
	switch {
	case password != "":
		if err := atomicfile.Write(s.root, passwordFile, []byte(password)); err != nil {
			return fmt.Errorf("sign-in sources: store the password: %w", err)
		}
	case !known:
		// Kept while Active Directory is off, it would be sent to the new
		// server once the source is turned on.
		if err := s.root.Remove(passwordFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("sign-in sources: remove the password: %w", err)
		}
	}
	return s.store(settings)
}

// ForgetSite deletes the suggestion groups stored for a site's code, when the
// site is removed and before one is added. Settings rejected at startup stay
// in their file, unchanged, until an Administrator saves them.
func (s *Sources) ForgetSite(code string) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	settings := s.Settings()
	if s.Fault() != nil || settings.OIDC.Suggest[code]+settings.LDAP.Suggest[code] == "" {
		return nil
	}
	settings.OIDC.Suggest, settings.LDAP.Suggest = without(settings.OIDC.Suggest, code), without(settings.LDAP.Suggest, code)
	return s.store(settings)
}

// without returns a copy of the groups without a site's. The maps in force are
// read without a lock, so they never change.
func without(groups map[string]string, code string) map[string]string {
	groups = maps.Clone(groups)
	delete(groups, code)
	return groups
}

// store writes the settings and puts them in force. The caller holds saving.
func (s *Sources) store(settings Settings) error {
	if err := atomicfile.WriteJSON(s.root, settingsFile, settings); err != nil {
		return fmt.Errorf("sign-in sources: store the settings: %w", err)
	}
	s.mu.Lock()
	s.settings, s.provider, s.fault = settings, nil, nil
	s.mu.Unlock()
	return nil
}

// within reports whether every server in l is also one of stored's.
func (l LDAP) within(stored LDAP) bool {
	for _, host := range []string{l.Host, l.Secondary} {
		if host != "" && !strings.EqualFold(host, stored.Host) && !strings.EqualFold(host, stored.Secondary) {
			return false
		}
	}
	return true
}

// suggested returns the per-site groups trimmed, without empty ones, in a new
// map (the caller owns typed).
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

// tidy trims the values, lowercases object IDs (as Microsoft returns them),
// and defaults the port to 636, or 389 for plain LDAP.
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

// check returns the first problem with the settings, or nil. Only a source
// that is on must be complete.
func (s Settings) check(hasPassword bool) error {
	if o := s.OIDC; o.On {
		switch {
		case !m365.Identifier(o.AdminGroup):
			return web.Problem("Entra ID: Administrators group object ID is required, in the form 00000000-0000-0000-0000-000000000000.")
		case o.HostGroup != "" && !m365.Identifier(o.HostGroup):
			return web.Problem("Entra ID: Hosts group object ID must be a valid object ID.")
		case o.HostGroup == o.AdminGroup:
			return web.Problem("Entra ID: Administrators group and Hosts group must be different groups.")
		}
		for site, group := range o.Suggest {
			if !m365.Identifier(group) {
				return web.Problem("Entra ID: Suggestion group object ID for " + site + " must be a valid object ID.")
			}
		}
	}
	if l := s.LDAP; l.On {
		switch {
		case !certs.HostName(l.Host):
			return web.Problem("Active Directory: A valid hostname is required.")
		case l.Secondary != "" && !certs.HostName(l.Secondary):
			return web.Problem("Active Directory: Secondary hostname must be a valid hostname.")
		case strings.EqualFold(l.Secondary, l.Host):
			return web.Problem("Active Directory: Secondary hostname must differ from the hostname.")
		case l.Port < 1 || l.Port > 65535:
			return web.Problem("Active Directory: Port must be between 1 and 65535.")
		case !l.Plain && !certs.Readable(l.CA):
			return web.Problem("Active Directory: CA certificate (PEM) is required for LDAPS.")
		case !distinguished(l.BindDN):
			return web.Problem("Active Directory: Bind DN is required, for example CN=svc-visitor,OU=Service,DC=example,DC=com.")
		case !hasPassword:
			return web.Problem("Active Directory: Bind password is required.")
		case !distinguished(l.BaseDN):
			return web.Problem("Active Directory: Base DN is required, for example DC=example,DC=com.")
		case !distinguished(l.AdminGroup):
			return web.Problem("Active Directory: Administrators group DN must be a valid distinguished name.")
		case l.HostGroup != "" && !distinguished(l.HostGroup):
			return web.Problem("Active Directory: Hosts group DN must be a valid distinguished name.")
		case strings.EqualFold(l.HostGroup, l.AdminGroup):
			return web.Problem("Active Directory: Administrators group and Hosts group must be different groups.")
		}
		for site, group := range l.Suggest {
			if !distinguished(group) {
				return web.Problem("Active Directory: Suggestion group DN for " + site + " must be a valid distinguished name.")
			}
		}
	}
	if len(s.LDAP.CA) > certs.MaxCA {
		return web.Problem("Active Directory: CA certificate is too large.")
	}
	return nil
}

func distinguished(text string) bool {
	if text == "" || len(text) > 512 || !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) {
		return false
	}
	dn, err := ldap.ParseDN(text)
	return err == nil && len(dn.RDNs) > 0
}
