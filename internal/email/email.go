// Package email sends this installation's messages. A message is written
// once, as MIME with a plain part and an HTML part, and leaves one of two
// ways: handed to Exchange Online through the registration with Microsoft
// 365, or to an SMTP server. Which way, and from which address, is what an
// Administrator sets on one page. Nothing here decides who is told what:
// whoever has something to say hands over a letter and an address.
package email

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"sync"
	texttemplate "text/template"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/visit"
)

// The files of the settings, in the data directory. No snapshot of the
// database carries them, and a restore or a reset leaves them as they are.
const (
	home         = "mail"
	settingsFile = home + "/settings.json"
	passwordFile = home + "/smtp-password"
)

// The ways a message leaves.
const (
	// Off sends nothing.
	Off = ""
	// Graph hands the message to Exchange Online, through the registration
	// with Microsoft 365, to be sent as the mailbox the From address names.
	Graph = "graph"
	// SMTP hands it to a mail server.
	SMTP = "smtp"
)

// What keeps the connection to an SMTP server from being read.
const (
	// StartTLS begins in the clear and turns to TLS before anything is said,
	// or sends nothing.
	StartTLS = "starttls"
	// TLS is TLS from the first byte.
	TLS = "tls"
	// Plain is no encryption, for a relay that offers none.
	Plain = "plain"
)

// The port each kind of connection has where none is entered.
var usual = map[string]int{StartTLS: 587, TLS: 465, Plain: 25}

// Usual returns the port a kind of connection has by default.
func Usual(security string) int {
	return usual[security]
}

// Settings is what the Notifications page stores of email, but for the
// SMTP account's password.
type Settings struct {
	Way string `json:"way"`
	// From is the address every message is sent from. Through Microsoft 365
	// it is the mailbox the registration may send as.
	From string `json:"from"`
	// Host is the SMTP server, by the name its certificate carries.
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"`
	// CA is the authority that signed the server's certificate, as PEM,
	// where it is none the system trusts.
	CA string `json:"ca"`
	// User is the account the server asks for, or empty for a relay that
	// knows this installation by its address.
	User string `json:"user"`
	// Alerts is the address that is told when the installation's alerts
	// change, or empty where nobody is.
	Alerts string `json:"alerts"`
	// Teams is true where people are told in Teams as well, through the
	// registration with Microsoft 365. It is kept here, with everything else
	// of who is told how, and no message of this package depends on it.
	Teams bool `json:"teams,omitempty"`
}

// Problem is why a setting an Administrator entered is not stored, in words
// for the page.
type Problem string

func (p Problem) Error() string { return string(p) }

// ErrOff is the answer to a message while email is off.
var ErrOff = errors.New("email is off")

// Failure is a message that was not sent.
type Failure struct {
	// Recipient is true where the server refused this one message, or the
	// address it is for, and takes the next: nothing is wrong with the way
	// out. Where it is false, no message leaves until something is put right.
	Recipient bool
	// Words say what happened, for an Administrator. They may hold what the
	// server said, which may name the address, and are for a page alone.
	Words string
	// code is the server's number for its refusal, where it gave one.
	code  int
	cause error
}

// Error is the failure for the log. Of a refusal of one message it holds
// the server's number and never its words, which may name whom the message
// was for.
func (f *Failure) Error() string {
	if f.Recipient {
		return fmt.Sprintf("the message was refused (%d)", f.code)
	}
	if f.cause == nil {
		return f.Words
	}
	return f.Words + " " + f.cause.Error()
}

func (f *Failure) Unwrap() error { return f.cause }

// Options is what the service is made of.
type Options struct {
	// Root is the data directory.
	Root *os.Root
	// M365 is the registration a message is handed to Exchange Online through.
	M365 *m365.Service
	// Templates holds mail.html and mail.txt, the one layout of every message.
	Templates fs.FS
	// Look returns whose message it is and how it is dressed, asked at every
	// message so that it follows the Appearance page.
	Look func() Look
	// Now is the clock; the computer's when nil.
	Now func() time.Time
}

// Service is email as it is set up.
type Service struct {
	root *os.Root
	m365 *m365.Service
	look func() Look
	now  func() time.Time

	html *htmltemplate.Template
	text *texttemplate.Template

	// fault is why the stored settings were not taken at startup, if they
	// were not.
	fault error

	// saving is held by the one Save that writes.
	saving sync.Mutex

	mu       sync.Mutex
	settings Settings
}

// Open reads the stored settings, or starts with email off.
func Open(o Options) (*Service, error) {
	s := &Service{root: o.Root, m365: o.M365, look: o.Look, now: o.Now}
	if s.look == nil {
		s.look = func() Look { return Look{} }
	}
	if s.now == nil {
		s.now = time.Now
	}
	var err error
	if s.html, err = htmltemplate.ParseFS(o.Templates, "mail.html"); err != nil {
		return nil, fmt.Errorf("email: %w", err)
	}
	if s.text, err = texttemplate.ParseFS(o.Templates, "mail.txt"); err != nil {
		return nil, fmt.Errorf("email: %w", err)
	}
	s.settings.Security = StartTLS
	if err := s.root.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("email: %w", err)
	}
	body, err := s.root.ReadFile(settingsFile)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	var stored Settings
	if err == nil {
		err = json.Unmarshal(body, &stored)
	}
	if err == nil {
		err = stored.check(s.HasPassword())
	}
	if err != nil {
		// Settings that cannot be read or are not whole stop no start: email
		// is off until an Administrator saves the page again.
		s.fault = fmt.Errorf("email: %s: %w", settingsFile, err)
		return s, nil
	}
	s.settings = stored
	return s, nil
}

// Fault is why the stored settings were not taken at startup, or nil.
func (s *Service) Fault() error {
	return s.fault
}

// Settings returns the stored settings.
func (s *Service) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// On reports whether a message would be sent.
func (s *Service) On() bool {
	return s.Settings().Way != Off
}

// secret reads the one secret. Nothing outside this package gets it.
func (s *Service) secret() string {
	body, err := s.root.ReadFile(passwordFile)
	if err != nil {
		return ""
	}
	return string(body)
}

// HasPassword reports whether the SMTP account's password is stored.
func (s *Service) HasPassword() bool {
	return s.secret() != ""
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

// Save checks and stores the settings. The SMTP account's password is
// stored when one is given, and the stored one stays when none is. Without
// an account there is no password: one that was stored is removed.
func (s *Service) Save(settings Settings, password string) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	settings = settings.tidy()
	if len(password) > 1024 || !utf8.ValidString(password) || strings.ContainsFunc(password, unicode.IsControl) {
		return Problem("A password must be one line of at most 1,024 characters.")
	}
	// The authority's certificate is taken as it comes out of any tool, and
	// stored as plain PEM.
	if settings.CA != "" {
		clean, _, err := certs.Authorities([]byte(settings.CA), s.now())
		if err != nil {
			return Problem("SMTP: the authority's certificate was not taken. " + err.Error())
		}
		settings.CA = strings.TrimSpace(clean)
	}
	if err := settings.check(password != "" || s.HasPassword()); err != nil {
		return err
	}
	// Through Microsoft 365, there has to be something to go through.
	if settings.Way == Graph {
		if _, _, ready := s.m365.Registration(); !ready {
			return Problem("Email through Microsoft 365: set up the registration on the Microsoft 365 page first.")
		}
	}
	switch {
	case settings.User == "":
		if err := s.root.Remove(passwordFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("email: remove the password: %w", err)
		}
	case password != "":
		if err := s.write(passwordFile, []byte(password)); err != nil {
			return fmt.Errorf("email: store the password: %w", err)
		}
	}
	body, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if err := s.write(settingsFile, body); err != nil {
		return fmt.Errorf("email: store the settings: %w", err)
	}
	s.mu.Lock()
	s.settings = settings
	s.mu.Unlock()
	return nil
}

// tidy trims what was typed and fills in the connection and the port an
// SMTP server has by default.
func (s Settings) tidy() Settings {
	for _, field := range []*string{&s.Way, &s.From, &s.Host, &s.Security, &s.CA, &s.User, &s.Alerts} {
		*field = strings.TrimSpace(*field)
	}
	if s.Security == "" {
		s.Security = StartTLS
	}
	if s.Port == 0 {
		s.Port = usual[s.Security]
	}
	return s
}

var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// check says what is wrong with the settings. While email is off they may
// be half filled in: only the way that is chosen has to be whole.
func (s Settings) check(hasPassword bool) error {
	switch {
	case len(s.From) > visit.MaxEmail || len(s.Host) > 253 || len(s.User) > 255:
		return Problem("An address, a server name or an account is too long.")
	case len(s.CA) > 64<<10:
		return Problem("SMTP: the authority certificate is too large.")
	}
	if alerts, ok := visit.Email(s.Alerts); s.Alerts != "" && (!ok || alerts != s.Alerts) {
		return Problem("The alerts address must be one email address, such as it@example.com.")
	}
	switch {
	case s.Way == Off:
		return nil
	case s.Way != Graph && s.Way != SMTP:
		return Problem("Choose how email is sent.")
	}
	if from, ok := visit.Email(s.From); !ok || from != s.From {
		return Problem("The address messages are sent from is required, such as visitors@example.com.")
	}
	if s.Way == Graph {
		return nil
	}
	_, known := usual[s.Security]
	switch {
	case !hostName.MatchString(s.Host):
		return Problem("SMTP: the server name is required, as on its certificate.")
	case !known:
		return Problem("SMTP: choose STARTTLS, TLS or no encryption.")
	case s.Port < 1 || s.Port > 65535:
		return Problem("SMTP: the port must be between 1 and 65535.")
	case s.CA != "" && !certificates(s.CA):
		return Problem("SMTP: the authority's certificate must be PEM.")
	case !utf8.ValidString(s.User) || strings.ContainsFunc(s.User, unicode.IsControl):
		return Problem("SMTP: the account must be one line.")
	case s.User != "" && s.Security == Plain:
		return Problem("SMTP: an account's password is not sent without encryption. Choose STARTTLS or TLS, or leave the account empty.")
	case s.User != "" && !hasPassword:
		return Problem("SMTP: the account's password is required.")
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

// Send writes a letter to one address and sends it the way that is set.
// It answers nil for a message the server took, ErrOff while email is off,
// and otherwise a Failure, which says whether the next message is worth
// trying.
func (s *Service) Send(ctx context.Context, to string, letter Letter) error {
	settings := s.Settings()
	if settings.Way == Off {
		return ErrOff
	}
	address, ok := visit.Email(to)
	if !ok {
		return &Failure{Recipient: true, Words: "That is not an email address."}
	}
	message, err := s.compose(settings.From, address, letter)
	if err != nil {
		return fmt.Errorf("email: write the message: %w", err)
	}
	if settings.Way == Graph {
		return s.viaGraph(ctx, settings, message)
	}
	return s.viaSMTP(ctx, settings, address, message)
}
