// Package email sends this installation's email. A message is built once,
// as MIME with a plain-text part and an HTML part, and is delivered in one
// of two ways: submitted to Exchange Online through the Microsoft 365
// registration, or to an SMTP server. An Administrator chooses the
// delivery method and the From address on one page. This package does not
// decide who is notified of what: the caller supplies a letter and an
// address.
package email

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io/fs"
	"os"
	"strings"
	"sync"
	texttemplate "text/template"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/atomicfile"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/visit"
)

// The settings files in the data directory. Database snapshots do not
// include them, and a restore or a reset does not change them.
const (
	home         = "mail"
	settingsFile = home + "/settings.json"
	passwordFile = home + "/smtp-password"
)

// The delivery methods.
const (
	// Off sends nothing.
	Off = ""
	// Graph submits the message to Exchange Online through the Microsoft
	// 365 registration, to be sent as the mailbox in the From address.
	Graph = "graph"
	// SMTP submits the message to a mail server.
	SMTP = "smtp"
)

// The encryption options for the SMTP connection.
const (
	// StartTLS starts unencrypted and upgrades to TLS before any message
	// data is sent. If the upgrade is not possible, nothing is sent.
	StartTLS = "starttls"
	// TLS is implicit TLS from the first byte.
	TLS = "tls"
	// Plain is no encryption, for a relay that supports none.
	Plain = "plain"
)

// usual is the default port of each encryption option, used when none is
// entered.
var usual = map[string]int{StartTLS: 587, TLS: 465, Plain: 25}

// Usual returns the default port of an encryption option.
func Usual(security string) int {
	return usual[security]
}

// Settings is the email configuration stored by the Notifications page,
// except the SMTP password.
type Settings struct {
	Way string `json:"way"`
	// From is the sender address of every message. With Microsoft 365
	// delivery it is the mailbox the registration may send as.
	From string `json:"from"`
	// Host is the SMTP server's host name, as it appears in its certificate.
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"`
	// CA is the PEM certificate of the authority that signed the server's
	// certificate, if the system does not trust that authority.
	CA string `json:"ca"`
	// User is the SMTP username, or empty for a relay that authorizes this
	// installation by its IP address.
	User string `json:"user"`
	// Alerts is the address notified when the installation's alerts
	// change, or empty if nobody is notified.
	Alerts string `json:"alerts"`
	// Teams is true if people are also notified in Teams, through the
	// Microsoft 365 registration. It is stored here with the other
	// notification settings. No message of this package depends on it.
	Teams bool `json:"teams,omitempty"`
}

// Problem is a validation error for settings entered by an Administrator,
// worded for display on the page.
type Problem = certs.Problem

// ErrOff is returned for a message sent while email is off.
var ErrOff = errors.New("email is off")

// Failure describes a message that was not sent.
type Failure struct {
	// Recipient is true if the server rejected only this message or its
	// recipient and will accept the next one: the delivery path works. If
	// false, no message can be sent until the problem is fixed.
	Recipient bool
	// Words describes the failure for an Administrator. It may include the
	// server's response, which may contain the recipient address, so it is
	// shown only on a page.
	Words string
	// code is the server's reply code, if it gave one, and plain is Words
	// without the server's response text.
	code  int
	plain string
	cause error
}

// Error returns the failure for the log. For a server response it includes
// the reply code and never the text, which may contain the recipient.
func (f *Failure) Error() string {
	switch {
	case f.Recipient && f.code == 0:
		// No server was asked: the address itself cannot be mailed.
		return "the recipient address cannot be mailed"
	case f.Recipient:
		return fmt.Sprintf("the message was refused (%d)", f.code)
	case f.plain != "":
		return fmt.Sprintf("%s (%d)", strings.TrimSuffix(f.plain, "."), f.code)
	case f.cause == nil:
		return f.Words
	}
	return f.Words + " " + f.cause.Error()
}

func (f *Failure) Unwrap() error { return f.cause }

// Options configures a Service.
type Options struct {
	// Root is the data directory.
	Root *os.Root
	// M365 is the registration used to submit messages to Exchange Online.
	M365 *m365.Service
	// Templates holds mail.html and mail.txt, the single layout of every
	// message.
	Templates fs.FS
	// Look returns the sender's name and the message styling. It is called
	// for every message, so that messages follow the Appearance page.
	Look func() Look
	// Now is the clock. If nil, time.Now is used.
	Now func() time.Time
}

// Service holds the email configuration and sends messages.
type Service struct {
	root *os.Root
	m365 *m365.Service
	look func() Look
	now  func() time.Time

	html *htmltemplate.Template
	text *texttemplate.Template

	// saving serializes calls to Save.
	saving sync.Mutex

	mu       sync.Mutex
	settings Settings
	// fault is the error that Fault returns. A save clears it.
	fault error
}

// Open loads the stored settings, or starts with email off.
func Open(o Options) (*Service, error) {
	if o.Root == nil || o.M365 == nil || o.Templates == nil {
		return nil, errors.New("email: an option is missing")
	}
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
		// Unreadable or invalid settings do not prevent startup: email is
		// off until an Administrator saves the page again.
		s.fault = fmt.Errorf("email: %s: %w", settingsFile, err)
		return s, nil
	}
	s.settings = stored
	return s, nil
}

// Fault returns the error that prevented loading the stored settings at
// startup, which left email off, or nil. A successful save clears it,
// because the settings in use are then the saved ones.
func (s *Service) Fault() error {
	s.mu.Lock()
	defer s.mu.Unlock()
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

// secret reads the SMTP password, the only secret. No function outside
// this package returns it.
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

// Save validates and stores the settings. A non-empty password replaces
// the stored one, and an empty password keeps it. Without a username there
// is no password, and a stored one is removed.
func (s *Service) Save(settings Settings, password string) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	settings = settings.tidy()
	if len(password) > 1024 || !utf8.ValidString(password) || strings.ContainsFunc(password, unicode.IsControl) {
		return Problem("SMTP: Password must be a single line of at most 1,024 characters.")
	}
	var err error
	// Only an encrypted SMTP session reads the CA certificate.
	used := settings.Way == SMTP && settings.Security != Plain
	if settings.CA, err = certs.CleanCA(settings.CA, used, s.now()); err != nil {
		return Problem("SMTP: Invalid CA certificate. " + err.Error())
	}
	if err := settings.check(password != "" || s.HasPassword()); err != nil {
		return err
	}
	if settings.Way == Graph {
		if _, _, ready := s.m365.Registration(); !ready {
			return Problem("The Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page.")
		}
	}
	switch {
	case settings.User == "":
		if err := s.root.Remove(passwordFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("email: remove the password: %w", err)
		}
	case password != "":
		if err := atomicfile.Write(s.root, passwordFile, []byte(password)); err != nil {
			return fmt.Errorf("email: store the password: %w", err)
		}
	}
	body, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicfile.Write(s.root, settingsFile, body); err != nil {
		return fmt.Errorf("email: store the settings: %w", err)
	}
	s.mu.Lock()
	s.settings, s.fault = settings, nil
	s.mu.Unlock()
	return nil
}

// tidy trims the input and fills in the default encryption and port.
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

// ascii reports whether an address has only ASCII characters. An address
// goes into the headers of a message and the commands of an SMTP session
// as it is, and a server accepts other characters there only with an
// extension that it need not support.
func ascii(address string) bool {
	return !strings.ContainsFunc(address, func(r rune) bool { return r > unicode.MaxASCII })
}

// international ends the message for an address that is not ASCII. Only
// the domain of such an address has an ASCII form.
const international = " must be ASCII. Enter an internationalized domain in its xn-- form."

// check validates the settings. While email is off, the fields may be
// incomplete: only the selected delivery method must be complete.
func (s Settings) check(hasPassword bool) error {
	switch {
	case len(s.From) > visit.MaxEmail || len(s.Host) > 253 || len(s.User) > 255:
		return Problem("From address, SMTP hostname, or SMTP username is too long.")
	case len(s.CA) > 64<<10:
		return Problem("SMTP: CA certificate is too large.")
	}
	if alerts, ok := visit.Email(s.Alerts); s.Alerts != "" && (!ok || alerts != s.Alerts) {
		return Problem("Alert email address must be a single email address, for example it@example.com.")
	}
	if !ascii(s.Alerts) {
		return Problem("Alert email address" + international)
	}
	switch {
	case s.Way == Off:
		return nil
	case s.Way != Graph && s.Way != SMTP:
		return Problem("Delivery method is required.")
	}
	if from, ok := visit.Email(s.From); !ok || from != s.From {
		return Problem("From address is required, for example visitors@example.com.")
	}
	if !ascii(s.From) {
		return Problem("From address" + international)
	}
	if s.Way == Graph {
		return nil
	}
	_, known := usual[s.Security]
	switch {
	case !certs.HostName(s.Host):
		return Problem("SMTP: A valid hostname is required.")
	case !known:
		return Problem("SMTP: Encryption is required. Select STARTTLS, implicit TLS, or None.")
	case s.Port < 1 || s.Port > 65535:
		return Problem("SMTP: Port must be between 1 and 65535.")
	case s.CA != "" && !certs.Readable(s.CA):
		return Problem("SMTP: CA certificate must be in PEM format.")
	case !utf8.ValidString(s.User) || strings.ContainsFunc(s.User, unicode.IsControl):
		return Problem("SMTP: Username must be a single line.")
	case s.User != "" && s.Security == Plain:
		return Problem("SMTP: Authentication requires encryption. Select STARTTLS or implicit TLS, or leave the username blank.")
	case s.User != "" && !hasPassword:
		return Problem("SMTP: Password is required when a username is entered.")
	}
	return nil
}

// Send builds a message from a letter for one address and sends it with
// the configured delivery method. It returns nil if the server accepted the
// message, ErrOff while email is off, and otherwise a Failure, which tells
// whether the next message is worth trying.
func (s *Service) Send(ctx context.Context, to string, letter Letter) error {
	settings := s.Settings()
	if settings.Way == Off {
		return ErrOff
	}
	address, ok := visit.Email(to)
	if !ok {
		return &Failure{Recipient: true, Words: "the email address is invalid."}
	}
	if !ascii(address) {
		// This fails only this message, like an address that a server
		// rejects. No server is asked.
		return &Failure{Recipient: true, Words: "the recipient address" + international}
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
