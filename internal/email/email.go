// Package email sends the installation's email: one MIME message with a
// plain-text and an HTML part, submitted to Exchange Online through the
// Microsoft 365 registration or to an SMTP server. The caller decides who is
// told what, and supplies a letter and an address.
package email

import (
	"context"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io/fs"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	texttemplate "text/template"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/atomicfile"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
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
	// Graph submits the message to Exchange Online, sent as the From
	// mailbox.
	Graph = "graph"
	// SMTP submits the message to a mail server.
	SMTP = "smtp"
)

// The encryption options for the SMTP connection.
const (
	// StartTLS upgrades to TLS before any message data, or sends nothing.
	StartTLS = "starttls"
	// TLS is implicit TLS from the first byte.
	TLS = "tls"
	// Plain is no encryption, for a relay that supports none.
	Plain = "plain"
)

// usual is the default port of each encryption option.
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
	// Teams is true if people are also notified in Teams. It is stored here
	// with the other notification settings; this package does not use it.
	Teams bool `json:"teams,omitempty"`
}

// ErrOff is returned for a message sent while email is off.
var ErrOff = errors.New("email is off")

// Failure describes a message that was not sent.
type Failure struct {
	// Recipient is true if only this message or its recipient was refused
	// and the delivery path works; if false, nothing can be sent until fixed.
	// Unconfirmed is true if the server took the whole message and did not
	// confirm it: it may have delivered it, so sending it again may deliver a
	// copy.
	Recipient   bool
	Unconfirmed bool
	// Words describes the failure for an Administrator. It may quote the
	// server, and so the recipient, so it is shown only on a page.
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
	// Templates holds mail.html and mail.txt, the layout of every message.
	Templates fs.FS
	// Look returns the sender's name and styling, called per message so
	// messages follow the Appearance page.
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

	// unconfirmed is the count that Unconfirmed returns, and tried is what
	// Tried returns.
	unconfirmed atomic.Int32
	tried       atomic.Bool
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
	var stored Settings
	found, err := atomicfile.ReadJSON(s.root, settingsFile, &stored)
	if err == nil && found {
		err = stored.check(s.HasPassword())
	}
	switch {
	case err != nil:
		// Unreadable or invalid settings do not prevent startup: email is
		// off until an Administrator saves the page again.
		s.fault = fmt.Errorf("email: %s: %w", settingsFile, err)
	case found:
		s.settings = stored
	}
	return s, nil
}

// Fault returns the error that left email off at startup, or nil. A
// successful save clears it.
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
	return atomicfile.ReadText(s.root, passwordFile)
}

// HasPassword reports whether the SMTP account's password is stored.
func (s *Service) HasPassword() bool {
	return s.secret() != ""
}

// Save validates and stores the settings. A non-empty password replaces the
// stored one, an empty one keeps it for the same server, and no username
// removes it.
func (s *Service) Save(settings Settings, password string) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	settings = settings.tidy()
	if !atomicfile.Secret(password) {
		return web.Problem("SMTP: Password must be a single line of at most 1,024 characters.")
	}
	var err error
	// Only an encrypted SMTP session reads the CA certificate.
	used := settings.Way == SMTP && settings.Security != Plain
	if settings.CA, err = certs.CleanCA(settings.CA, used, s.now()); err != nil {
		return web.Problem("SMTP: Invalid CA certificate. " + err.Error())
	}
	// A stored password is kept only for the server it was entered for:
	// otherwise anyone at an open session could have it sent to their own.
	known := password != "" || s.HasPassword() && strings.EqualFold(settings.Host, s.Settings().Host)
	if err := settings.check(known); err != nil {
		return err
	}
	if settings.Way == Graph {
		if _, _, ready := s.m365.Registration(); !ready {
			return web.Problem("The " + m365.Unregistered)
		}
	}
	switch {
	case settings.User == "" || !known:
		if err := s.root.Remove(passwordFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("email: remove the password: %w", err)
		}
	case password != "":
		if err := atomicfile.Write(s.root, passwordFile, []byte(password)); err != nil {
			return fmt.Errorf("email: store the password: %w", err)
		}
	}
	if err := atomicfile.WriteJSON(s.root, settingsFile, settings); err != nil {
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

// ascii reports whether an address is ASCII. Addresses go into headers and
// SMTP commands as they are, and a server accepts other characters only with
// an extension (SMTPUTF8) it need not support.
func ascii(address string) bool {
	return !strings.ContainsFunc(address, func(r rune) bool { return r > unicode.MaxASCII })
}

// international ends the message for a non-ASCII address; only its domain
// has an ASCII form.
const international = " must be ASCII. Enter an internationalized domain in its xn-- form."

// check validates the settings. Only the selected delivery method must be
// complete.
func (s Settings) check(hasPassword bool) error {
	switch {
	case len(s.From) > visit.MaxEmail || len(s.Host) > 253 || len(s.User) > 255:
		return web.Problem("From address, SMTP hostname, or SMTP username is too long.")
	case len(s.CA) > certs.MaxCA:
		return web.Problem("SMTP: CA certificate is too large.")
	}
	if alerts, ok := visit.Email(s.Alerts); s.Alerts != "" && (!ok || alerts != s.Alerts) {
		return web.Problem("Alert email address must be a single email address, for example it@example.com.")
	}
	if !ascii(s.Alerts) {
		return web.Problem("Alert email address" + international)
	}
	switch {
	case s.Way == Off:
		return nil
	case s.Way != Graph && s.Way != SMTP:
		return web.Problem("Delivery method is required.")
	}
	if from, ok := visit.Email(s.From); !ok || from != s.From {
		return web.Problem("From address is required, for example visitors@example.com.")
	}
	if !ascii(s.From) {
		return web.Problem("From address" + international)
	}
	if s.Way == Graph {
		return nil
	}
	_, known := usual[s.Security]
	switch {
	case !certs.HostName(s.Host):
		return web.Problem("SMTP: A valid hostname is required.")
	case !known:
		return web.Problem("SMTP: Encryption is required. Select STARTTLS, implicit TLS, or None.")
	case s.Port < 1 || s.Port > 65535:
		return web.Problem("SMTP: Port must be between 1 and 65535.")
	case s.CA != "" && !certs.Readable(s.CA):
		return web.Problem("SMTP: CA certificate must be in PEM format.")
	case !utf8.ValidString(s.User) || strings.ContainsFunc(s.User, unicode.IsControl):
		return web.Problem("SMTP: Username must be a single line.")
	case s.User != "" && s.Security == Plain:
		return web.Problem("SMTP: Authentication requires encryption. Select STARTTLS or implicit TLS, or leave the username blank.")
	case s.User != "" && !hasPassword:
		return web.Problem("SMTP: Password is required when a username is entered.")
	}
	return nil
}

// Send builds and sends a letter to one address. It returns nil once the
// server accepts it, ErrOff while email is off, and otherwise a Failure,
// which tells whether the next message is worth trying.
func (s *Service) Send(ctx context.Context, to string, letter Letter) error {
	err := s.send(ctx, to, letter)
	failed, _ := errors.AsType[*Failure](err)
	switch {
	case failed != nil && failed.Recipient, err != nil && errors.Is(ctx.Err(), context.Canceled):
		// This says nothing about the server: the address alone was rejected,
		// or the caller left, as a browser that closes the page of the test
		// message, and the server had no time to answer.
		return err
	case failed != nil && failed.Unconfirmed:
		s.unconfirmed.Add(1)
	default:
		s.unconfirmed.Store(0)
	}
	s.tried.Store(true)
	return err
}

// Unconfirmed returns how many messages in a row, up to the last one, a server
// took whole and did not confirm. One that was rejected alone, or whose caller
// left before the answer, neither counts nor ends the row.
func (s *Service) Unconfirmed() int {
	return int(s.unconfirmed.Load())
}

// Tried reports whether, since the service started, a message has counted in
// the row or ended it. Until one has, nothing is known of the server.
func (s *Service) Tried() bool {
	return s.tried.Load()
}

func (s *Service) send(ctx context.Context, to string, letter Letter) error {
	settings := s.Settings()
	if settings.Way == Off {
		return ErrOff
	}
	address, ok := visit.Email(to)
	if !ok {
		return &Failure{Recipient: true, Words: "the email address is invalid."}
	}
	if !ascii(address) {
		// Fails only this message, like a rejected address.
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
