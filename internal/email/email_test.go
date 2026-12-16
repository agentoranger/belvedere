package email

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"errors"
	"image"
	"image/png"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/smtptest"
	frontend "github.com/agentoranger/belvedere/web"
)

// The IDs of the tests' tenant and its registration, and the mailbox the
// registration may send as.
const (
	tenant  = "11111111-2222-3333-4444-555555555555"
	client  = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	mailbox = "visitors@example.com"
)

// noon in New York on the test's day.
var noon = time.Date(2026, 12, 10, 12, 0, 0, 0, time.FixedZone("EST", -5*60*60))

// fixture is email in a data directory of its own, beside a registration in
// a stand-in tenant whose Exchange Online takes messages.
type fixture struct {
	t        *testing.T
	dir      string
	look     Look
	provider *oidctest.Provider
	idp      *httptest.Server
	m365     *m365.Service
	mail     *Service
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, dir: t.TempDir(), look: Look{Organization: "Acme Works", Accent: "#cc480f"}}
	var err error
	if f.provider, err = oidctest.New(tenant, client, ""); err != nil {
		t.Fatal(err)
	}
	pair, err := oidctest.Credential()
	if err != nil {
		t.Fatal(err)
	}
	f.provider.Certificate = func() []byte { return pair }
	f.provider.Mailboxes = map[string]bool{mailbox: true, "ceo@example.com": false}
	f.idp = httptest.NewTLSServer(f.provider.Handler())
	t.Cleanup(f.idp.Close)
	f.provider.Base = f.idp.URL
	if err := os.MkdirAll(filepath.Join(f.dir, "m365"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "m365", "credential.pem"), pair, 0o600); err != nil {
		t.Fatal(err)
	}
	f.mail = f.open()
	if err := f.m365.Save(m365.Settings{Cloud: m365.Other, Tenant: tenant, ClientID: client, Login: f.provider.Login(), Graph: f.provider.Graph()}); err != nil {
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
	if f.m365, err = m365.Open(m365.Options{Root: root, Client: f.idp.Client()}); err != nil {
		f.t.Fatal(err)
	}
	templates, err := fs.Sub(frontend.Files, "templates")
	if err != nil {
		f.t.Fatal(err)
	}
	s, err := Open(Options{Root: root, M365: f.m365, Templates: templates, Look: func() Look { return f.look }, Now: func() time.Time { return noon }})
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// server starts a mail server of one kind and returns the settings that
// reach it.
func (f *fixture) server(security string) (*smtptest.Server, Settings) {
	f.t.Helper()
	server, err := smtptest.Start("127.0.0.1:0", security)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { server.Close() })
	return server, Settings{Way: SMTP, From: mailbox, Host: server.Host(), Port: server.Port(), Security: security, CA: string(server.CA())}
}

// failure returns what a send ended with, as the failure it has to be.
func failure(t *testing.T, err error) *Failure {
	t.Helper()
	failed, ok := errors.AsType[*Failure](err)
	if !ok {
		t.Fatalf("no failure: %v", err)
	}
	return failed
}

// arrived is a letter as one of the installation's reads.
var arrived = Letter{
	Subject: "Your guest has arrived", Preview: "Jane Doe is in the lobby.", Heading: "Jane Doe has arrived",
	Lines: []string{"Your guest checked in at the front desk."},
	Facts: []Fact{{"Guest", "Jane Doe"}, {"Company", "Acme & Sons <Ltd>"}},
	Note:  "Nothing needs to be done.",
}

// parts reads a message as a mail reader does: its headers, its plain text,
// its HTML and, where it carries one, its picture with the ID it goes by.
type parts struct {
	header        mail.Header
	plain, rich   string
	picture       []byte
	pictureKind   string
	pictureID     string
	wrappedInside string
}

func read(t *testing.T, message []byte) parts {
	t.Helper()
	m, err := mail.ReadMessage(bytes.NewReader(message))
	if err != nil {
		t.Fatal(err)
	}
	p := parts{header: m.Header}
	kind, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/alternative" {
		t.Fatalf("the message is %q: %v", kind, err)
	}
	// A part of text, as it reads once its encoding is undone.
	decoded := func(part *multipart.Part) string {
		t.Helper()
		if part.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
			t.Fatalf("a text part is %q", part.Header.Get("Content-Transfer-Encoding"))
		}
		body, err := io.ReadAll(quotedprintable.NewReader(part))
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	var kinds []string
	for reader := multipart.NewReader(m.Body, params["boundary"]); ; {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		kind, params, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		kinds = append(kinds, kind)
		switch kind {
		case "text/plain":
			p.plain = decoded(part)
		case "text/html":
			p.rich = decoded(part)
		case "multipart/related":
			p.wrappedInside = params["type"]
			for inner := multipart.NewReader(part, params["boundary"]); ; {
				piece, err := inner.NextRawPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				kind, _, _ := mime.ParseMediaType(piece.Header.Get("Content-Type"))
				if kind == "text/html" {
					p.rich = decoded(piece)
					continue
				}
				p.pictureKind, p.pictureID = kind, strings.Trim(piece.Header.Get("Content-ID"), "<>")
				if piece.Header.Get("Content-Transfer-Encoding") != "base64" || !strings.HasPrefix(piece.Header.Get("Content-Disposition"), "inline") {
					t.Errorf("the picture's headers: %v", piece.Header)
				}
				body, err := io.ReadAll(piece)
				if err != nil {
					t.Fatal(err)
				}
				if p.picture, err = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), "")); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	// The plain text first: a reader shows the last part it can.
	if len(kinds) != 2 || kinds[0] != "text/plain" {
		t.Errorf("the parts are %v", kinds)
	}
	return p
}

// A message without a logo, to the byte: its headers, the plain text, and
// the lines between the parts.
func TestTheMessageToTheByte(t *testing.T) {
	f := setup(t)
	message, err := f.mail.message(mailbox, "sam@example.com", arrived, f.look, noon, "abc123")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.ReplaceAll(`From: "Acme Works" <visitors@example.com>
To: <sam@example.com>
Subject: Your guest has arrived
Date: Thu, 10 Dec 2026 12:00:00 -0500
Message-ID: <abc123@example.com>
MIME-Version: 1.0
Auto-Submitted: auto-generated
X-Auto-Response-Suppress: All
Content-Type: multipart/alternative; boundary="=_a_abc123"

--=_a_abc123
Content-Transfer-Encoding: quoted-printable
Content-Type: text/plain; charset=utf-8

Acme Works

Jane Doe has arrived

Your guest checked in at the front desk.

Guest: Jane Doe
Company: Acme & Sons <Ltd>

Nothing needs to be done.

Sent automatically by Belvedere for Acme Works.

--=_a_abc123
Content-Transfer-Encoding: quoted-printable
Content-Type: text/html; charset=utf-8

<!DOCTYPE html>
`, "\n", "\r\n")
	if !bytes.HasPrefix(message, []byte(want)) {
		t.Errorf("the message begins:\n%s", message[:min(len(message), len(want)+200)])
	}
	if !bytes.HasSuffix(message, []byte("</html>\r\n\r\n--=_a_abc123--\r\n")) {
		t.Errorf("the message ends: %q", message[max(len(message)-80, 0):])
	}
	// Every line ends as a message's lines do, and none is longer than a
	// mail server has to take.
	for _, line := range strings.SplitAfter(string(message), "\n") {
		if line != "" && (!strings.HasSuffix(line, "\r\n") || strings.Contains(strings.TrimSuffix(line, "\r\n"), "\r") || len(line) > 78) {
			t.Fatalf("a line of the message: %q", line)
		}
	}
	for _, b := range message {
		if b > 126 {
			t.Fatalf("the message holds a byte that is not ASCII: %d", b)
		}
	}
}

// The HTML holds to what every mail reader draws: one table layout, every
// style on its own element, and nothing that is fetched, run or followed.
func TestEveryMessageKeepsToTheRules(t *testing.T) {
	f := setup(t)
	logo := drawing(t, 480, 96)
	odd := Letter{
		Subject: "\u00dcn\u00efcode & <b>angles</b>", Preview: "A \"preview\" line", Heading: "<script>alert(1)</script>",
		Lines: []string{strings.Repeat("A long line of words. ", 60), "Zo\u00eb's guest \u00b7 12:00"}, Facts: []Fact{{"<i>Label</i>", "a@b.example"}},
	}
	for name, letter := range map[string]Letter{"the test letter": Test(), "an arrival": arrived, "odd words": odd, "nothing but a heading": {Subject: "S", Heading: "H"}} {
		for _, look := range []Look{f.look, {Organization: "Acme Works", Accent: "#CC480F", Logo: logo}, {}} {
			message, err := f.mail.message(mailbox, "sam@example.com", letter, look, noon, "abc123")
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			p := read(t, message)
			html := p.rich
			for _, banned := range []string{"<style", "<script", "<link", "<svg", "<a ", "href=", "data:", "http://", "url(", "@import", "@font-face", "javascript:", "position:", "float:", "<form", "<iframe", "ZgotmplZ"} {
				if strings.Contains(html, banned) && !(banned == "http://" && strings.Count(html, "http://") == strings.Count(html, `xmlns="http://www.w3.org/1999/xhtml"`)) {
					t.Errorf("%s: the HTML holds %q", name, banned)
				}
			}
			for _, needed := range []string{`<html lang="en"`, "<title>", `<meta charset="utf-8">`, `name="viewport"`, "max-width:600px", "<!--[if mso]>", `width="600"`, "mso-hide:all"} {
				if !strings.Contains(html, needed) {
					t.Errorf("%s: the HTML lacks %q", name, needed)
				}
			}
			// Every table is layout and says so, and whatever has a ground
			// has it as an attribute too, for the readers that drop styles.
			for _, table := range regexp.MustCompile(`<table[^>]*>`).FindAllString(html, -1) {
				if !strings.Contains(table, `role="presentation"`) || !strings.Contains(table, `cellpadding="0"`) {
					t.Errorf("%s: a table that is not layout: %s", name, table)
				}
			}
			for _, tag := range regexp.MustCompile(`<[a-z0-9]+ [^>]*background-color:[^>]*>`).FindAllString(html, -1) {
				if !strings.Contains(tag, "bgcolor=") {
					t.Errorf("%s: a ground without bgcolor: %s", name, tag)
				}
			}
			for _, tag := range regexp.MustCompile(`<(p|h1|td) [^>]*>`).FindAllString(html, -1) {
				if strings.HasPrefix(tag, "<td") && !strings.Contains(tag, "font-family") && !strings.Contains(tag, "font-size:0") && !strings.Contains(tag, `align="center"`) {
					t.Errorf("%s: a cell without its own type: %s", name, tag)
				}
				if !strings.HasPrefix(tag, "<td") && !strings.Contains(tag, "font-family:'Segoe UI',-apple-system,") {
					t.Errorf("%s: words without their own type: %s", name, tag)
				}
			}
			// No color is pure: a reader that turns colors around for the
			// dark leaves such a message readable.
			for _, pure := range []string{"#FFFFFF", "#000000", "#ffffff", "#000;", "#fff;", "white", "black"} {
				if strings.Contains(html, pure) {
					t.Errorf("%s: the HTML holds the pure color %s", name, pure)
				}
			}
			if len(html) > 80<<10 {
				t.Errorf("%s: the HTML is %d bytes", name, len(html))
			}
			// The words are the letter's, written as text and never as markup.
			if strings.Contains(html, "<script>alert") || strings.Contains(html, "<b>angles") || strings.Contains(html, "<i>Label") {
				t.Errorf("%s: a letter's words are markup in the HTML", name)
			}
			if letter.Heading != "" && !strings.Contains(p.plain, letter.Heading) {
				t.Errorf("%s: the plain text lacks the heading: %q", name, p.plain)
			}
			// With a logo the HTML shows it, by the ID of the part beside it,
			// at a size that is said. Without one the name stands in type.
			img := regexp.MustCompile(`<img [^>]*>`).FindAllString(html, -1)
			if look.Logo == nil {
				if len(img) != 0 || p.picture != nil || !strings.Contains(html, `;">`+cmp.Or(look.Organization, "Belvedere")+"</p>") {
					t.Errorf("%s: a picture without a logo, or no name in its place: %v", name, img)
				}
				continue
			}
			if len(img) != 1 || !strings.Contains(img[0], `src="cid:`+p.pictureID+`"`) || !strings.Contains(img[0], `alt="Acme Works"`) ||
				!strings.Contains(img[0], `width="240" height="48"`) || !strings.Contains(img[0], "width:240px;height:48px") {
				t.Errorf("%s: the logo in the HTML: %v", name, img)
			}
			if p.pictureKind != "image/png" || !bytes.Equal(p.picture, logo) || p.pictureID != "logo.abc123@example.com" || p.wrappedInside != "text/html" {
				t.Errorf("%s: the logo's part: %s %s inside %s, %d bytes", name, p.pictureKind, p.pictureID, p.wrappedInside, len(p.picture))
			}
		}
	}
}

// drawing is a PNG of a size.
func drawing(t *testing.T, width, height int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewNRGBA(image.Rect(0, 0, width, height))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// A logo rides inside a message only as a picture every reader draws, and
// one small enough to be mail.
func TestWhichLogoAMessageCarries(t *testing.T) {
	for name, tt := range map[string]struct {
		logo          []byte
		width, height int
	}{
		"wide":           {drawing(t, 1000, 100), 240, 24},
		"tall":           {drawing(t, 100, 400), 12, 48},
		"small":          {drawing(t, 90, 30), 90, 30},
		"a drawing":      {[]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>`), 0, 0},
		"not a picture":  {[]byte("PNG, it says"), 0, 0},
		"too much to be": {append(drawing(t, 10, 10), make([]byte, MaxLogo)...), 0, 0},
		"none":           {nil, 0, 0},
	} {
		shown := drawn(tt.logo, "id")
		switch {
		case tt.width == 0 && shown != nil:
			t.Errorf("%s: carried", name)
		case tt.width != 0 && (shown == nil || shown.Width != tt.width || shown.Height != tt.height || shown.kind != "png"):
			t.Errorf("%s: %+v", name, shown)
		}
	}
}

// A header is one line whatever a letter's words hold, says what is not
// ASCII in the way a header can, and breaks where it is long.
func TestTheHeadersOfAMessage(t *testing.T) {
	f := setup(t)
	letter := Letter{Subject: "Zo\u00eb M\u00fcller from \u00c7a\u011flar & S\u00f8n has arrived\r\nBcc: mallory@example.com\r\n\r\n" + strings.Repeat("and more ", 20), Heading: "H"}
	look := Look{Organization: "S\u00f8ren & Co, \"The\" Works\r\nX-Injected: yes"}
	message, err := f.mail.message(mailbox, "sam@example.com", letter, look, noon, "abc123")
	if err != nil {
		t.Fatal(err)
	}
	p := read(t, message)
	if p.header.Get("Bcc") != "" || p.header.Get("X-Injected") != "" || len(p.header) != 9 {
		t.Errorf("a letter's words made a header: %v", p.header)
	}
	decode := new(mime.WordDecoder)
	subject, err := decode.DecodeHeader(p.header.Get("Subject"))
	if err != nil || !strings.HasPrefix(subject, "Zo\u00eb M\u00fcller from \u00c7a\u011flar & S\u00f8n has arrived Bcc: mallory@example.com and more and more") {
		t.Errorf("the subject: %q, %v", subject, err)
	}
	from, err := mail.ParseAddress(p.header.Get("From"))
	if err != nil || from.Address != mailbox || from.Name != "S\u00f8ren & Co, \"The\" Works X-Injected: yes" {
		t.Errorf("the sender: %+v, %v", from, err)
	}
	if to, err := mail.ParseAddress(p.header.Get("To")); err != nil || to.Address != "sam@example.com" {
		t.Errorf("the recipient: %+v, %v", to, err)
	}
	if when, err := p.header.Date(); err != nil || !when.Equal(noon) {
		t.Errorf("the date: %v, %v", when, err)
	}
	if p.header.Get("Auto-Submitted") != "auto-generated" || p.header.Get("X-Auto-Response-Suppress") != "All" || p.header.Get("Mime-Version") != "1.0" {
		t.Errorf("the headers of a machine's message: %v", p.header)
	}
	// Two messages are two: each has an ID of its own.
	one, _ := f.mail.compose(mailbox, "sam@example.com", arrived)
	two, _ := f.mail.compose(mailbox, "sam@example.com", arrived)
	if a, b := read(t, one).header.Get("Message-ID"), read(t, two).header.Get("Message-ID"); a == b || !strings.HasSuffix(a, "@example.com>") {
		t.Errorf("the IDs of two messages: %s, %s", a, b)
	}
}

// What an Administrator enters has to be whole for the way that is chosen,
// and a refusal stores nothing.
func TestTheSettingsAreChecked(t *testing.T) {
	f := setup(t)
	server, good := f.server(StartTLS)
	good.User = "relay"
	for want, edit := range map[string]func(*Settings){
		"Delivery method is required.":                                          func(s *Settings) { s.Way = "pigeon" },
		"From address is required":                                              func(s *Settings) { s.From = "" },
		"From address is required,":                                             func(s *Settings) { s.From = "Visitors <visitors@example.com>" },
		"SMTP: A valid hostname is required":                                    func(s *Settings) { s.Host = "" },
		"SMTP: A valid hostname is required.":                                   func(s *Settings) { s.Host = "mail server" },
		"SMTP: Encryption is required. Select STARTTLS, implicit TLS, or None.": func(s *Settings) { s.Security = "ssl" },
		"SMTP: Port must be between 1 and 65535.":                               func(s *Settings) { s.Port = 70000 },
		"SMTP: Invalid CA certificate.":                                         func(s *Settings) { s.CA = "not a certificate" },
		"SMTP: Username must be a single line.":                                 func(s *Settings) { s.User = "re\x00lay" },
		"SMTP: Authentication requires encryption.":                             func(s *Settings) { s.Security = Plain },
		"From address, SMTP hostname, or SMTP username is too long":             func(s *Settings) { s.User = strings.Repeat("u", 300) },
	} {
		settings := good
		edit(&settings)
		err := f.mail.Save(settings, "a password")
		if problem, ok := errors.AsType[Problem](err); !ok || !strings.HasPrefix(string(problem), strings.TrimSuffix(want, ",")) {
			t.Errorf("%q: %v", want, err)
		}
	}
	if err := f.mail.Save(good, ""); !strings.Contains(errorText(err), "SMTP: Password is required when a username is entered.") {
		t.Errorf("an account without a password: %v", err)
	}
	if err := f.mail.Save(good, "two\nlines"); !strings.Contains(errorText(err), "SMTP: Password must be a single line") {
		t.Errorf("a password of two lines: %v", err)
	}
	if f.mail.On() || f.mail.HasPassword() {
		t.Fatalf("a refusal stored something: %+v", f.mail.Settings())
	}
	if _, err := os.Stat(filepath.Join(f.dir, settingsFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a refusal wrote the settings: %v", err)
	}

	// What is typed is trimmed, the port a connection has by default is
	// filled in, and the two files are the service's alone.
	typed := good
	typed.From, typed.Host, typed.Port, typed.Security = "  "+mailbox+" ", " "+server.Host()+" ", 0, ""
	if err := f.mail.Save(typed, "a password"); err != nil {
		t.Fatal(err)
	}
	stored := f.mail.Settings()
	if stored.From != mailbox || stored.Host != server.Host() || stored.Port != 587 || stored.Security != StartTLS || !strings.HasPrefix(stored.CA, "-----BEGIN CERTIFICATE-----") {
		t.Errorf("the stored settings: %+v", stored)
	}
	for _, file := range []string{settingsFile, passwordFile} {
		if info, err := os.Stat(filepath.Join(f.dir, file)); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", file, info, err)
		}
	}
	if body, _ := os.ReadFile(filepath.Join(f.dir, settingsFile)); strings.Contains(string(body), "a password") {
		t.Errorf("the settings hold the password: %s", body)
	}
	// A start reads them back. The password stays when none is given, and
	// goes with the account.
	if again := f.open(); again.Settings() != stored || !again.HasPassword() || again.Fault() != nil {
		t.Errorf("after a start: %+v, %v", again.Settings(), again.Fault())
	}
	if err := f.mail.Save(stored, ""); err != nil || !f.mail.HasPassword() {
		t.Errorf("a save without a password: %v", err)
	}
	stored.User = ""
	if err := f.mail.Save(stored, "another"); err != nil || f.mail.HasPassword() {
		t.Errorf("a save without an account: %v, password %v", err, f.mail.HasPassword())
	}

	// While email is off the rest may be half filled in.
	if err := f.mail.Save(Settings{Host: "half a name", From: "nobody"}, ""); err != nil || f.mail.On() {
		t.Errorf("email off, half filled in: %v", err)
	}
	// Through Microsoft 365 needs the registration, and nothing of SMTP.
	if err := f.mail.Save(Settings{Way: Graph, From: mailbox}, ""); err != nil {
		t.Errorf("through Microsoft 365: %v", err)
	}
	bare := &fixture{t: t, dir: t.TempDir(), idp: f.idp}
	if err := bare.open().Save(Settings{Way: Graph, From: mailbox}, ""); !strings.Contains(errorText(err), "The Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page before selecting Microsoft 365 delivery.") {
		t.Errorf("through a registration that is not set up: %v", err)
	}

	// Settings that cannot be read stop no start: email is off, and why is
	// kept for the log.
	if err := os.WriteFile(filepath.Join(f.dir, settingsFile), []byte(`{"way":"smtp","from":"nobody"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if broken := f.open(); broken.On() || broken.Fault() == nil || !strings.Contains(broken.Fault().Error(), "mail/settings.json") {
		t.Errorf("settings that are not whole: %+v, %v", broken.Settings(), broken.Fault())
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// A message leaves through an SMTP server over each kind of connection,
// with an account where the server asks for one.
func TestAMessageLeavesBySMTP(t *testing.T) {
	f := setup(t)
	if err := f.mail.Send(t.Context(), "sam@example.com", arrived); !errors.Is(err, ErrOff) {
		t.Fatalf("a message while email is off: %v", err)
	}
	for _, security := range []string{StartTLS, TLS, Plain} {
		server, settings := f.server(security)
		password := ""
		if security != Plain {
			server.Account("relay", "the relay's password")
			settings.User, password = "relay", "the relay's password"
		}
		if err := f.mail.Save(settings, password); err != nil {
			t.Fatalf("%s: %v", security, err)
		}
		if err := f.mail.Send(t.Context(), " Sam@Example.com ", arrived); err != nil {
			t.Fatalf("%s: %v", security, err)
		}
		took := server.Messages()
		if len(took) != 1 || took[0].From != mailbox || len(took[0].To) != 1 || took[0].To[0] != "Sam@Example.com" ||
			took[0].Secure != (security != Plain) || took[0].Account != settings.User {
			t.Fatalf("%s: the server took %+v", security, took)
		}
		p := read(t, took[0].Data)
		if p.header.Get("Subject") != arrived.Subject || !strings.Contains(p.plain, "Guest: Jane Doe") || !strings.Contains(p.rich, "Acme &amp; Sons &lt;Ltd&gt;") ||
			!strings.Contains(p.rich, `bgcolor="#CC480F"`) || !strings.Contains(p.rich, "background-color:#CC480F;") {
			t.Errorf("%s: the message: %v\n%s", security, p.header, p.rich)
		}
	}
	// What is no address is this message's failure, and asks no server.
	if failed := failure(t, f.mail.Send(t.Context(), "sam at example", arrived)); !failed.Recipient {
		t.Errorf("what is no address: %+v", failed)
	}
}

// What a server refuses is told apart: this one message, which is passed
// over, or every message, until something is put right.
func TestWhatAnSMTPServerRefuses(t *testing.T) {
	f := setup(t)
	server, settings := f.server(StartTLS)
	server.Account("relay", "the relay's password")
	settings.User = "relay"
	save := func(s Settings, password string) {
		t.Helper()
		if err := f.mail.Save(s, password); err != nil {
			t.Fatal(err)
		}
	}
	send := func() *Failure {
		t.Helper()
		return failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived))
	}
	save(settings, "the relay's password")

	// The recipient: passed over, and the log gets the number alone.
	server.Refuse("sam@example.com", "550 5.1.1 <sam@example.com>: Recipient address rejected: User unknown")
	failed := send()
	if !failed.Recipient || failed.Words != "The SMTP server rejected the recipient. Server response: 550 5.1.1 <sam@example.com>: Recipient address rejected: User unknown" ||
		failed.Error() != "the message was refused (550)" {
		t.Errorf("a recipient the server does not know: %+v, %v", failed, failed)
	}
	// A server that does not relay for us takes nothing, and one that puts a
	// message off is asked again.
	for _, line := range []string{"554 5.7.1 <sam@example.com>: Relay access denied", "451 4.3.0 Try again later"} {
		server.Refuse("sam@example.com", line)
		if failed := send(); failed.Recipient || !strings.HasPrefix(failed.Words, "The SMTP server did not accept the recipient. Server response: "+line[:3]) {
			t.Errorf("%s: %+v", line, failed)
		}
	}
	server.Refuse("sam@example.com", "")
	// The message itself.
	server.RefuseAll("552 5.3.4 Message size exceeds fixed limit")
	if failed := send(); !failed.Recipient || !strings.HasPrefix(failed.Words, "The SMTP server rejected the message. Server response: 552") {
		t.Errorf("a message the server refuses: %+v", failed)
	}
	server.RefuseAll("")
	if len(server.Messages()) != 0 {
		t.Errorf("the server took %d messages", len(server.Messages()))
	}

	// The account.
	save(settings, "another password")
	if failed := send(); failed.Recipient || !strings.HasPrefix(failed.Words, "The SMTP server rejected the credentials. Server response: 535") {
		t.Errorf("a wrong password: %+v", failed)
	}
	// No account where the server asks for one: it does not take the sender.
	open := settings
	open.User = ""
	save(open, "")
	if failed := send(); failed.Recipient || !strings.HasPrefix(failed.Words, "The SMTP server rejected the sender. Server response: 530") {
		t.Errorf("no account: %+v", failed)
	}
	// A certificate of another authority, and one for another name.
	other, _ := f.server(TLS)
	wrong := settings
	wrong.CA = string(other.CA())
	save(wrong, "the relay's password")
	if failed := send(); failed.Recipient || !strings.HasPrefix(failed.Words, "The SMTP server's certificate was rejected.") {
		t.Errorf("another authority's certificate: %+v", failed)
	}
	// A server that offers no STARTTLS is told nothing, the account least.
	bare, plain := f.server(Plain)
	plain.Security = StartTLS
	save(plain, "")
	if failed := send(); failed.Recipient || failed.Words != "The SMTP server does not support STARTTLS." || len(bare.Messages()) != 0 {
		t.Errorf("a server without STARTTLS: %+v", failed)
	}
	// TLS from the first byte to a server that begins in the clear.
	plain.Security = TLS
	save(plain, "")
	if failed := send(); failed.Recipient || failed.Words != "The SMTP server returned an unexpected response for this encryption setting." {
		t.Errorf("TLS to a server that speaks in the clear: %+v", failed)
	}
	// Nobody there.
	server.Close()
	save(settings, "the relay's password")
	if failed := send(); failed.Recipient || failed.Words != "The SMTP server did not respond." {
		t.Errorf("a server that is not there: %+v", failed)
	}
}

// A message leaves through Microsoft 365 as the one mailbox the
// registration was given, and what Microsoft refuses is told apart.
func TestAMessageLeavesThroughMicrosoft365(t *testing.T) {
	f := setup(t)
	save := func(from string) {
		t.Helper()
		if err := f.mail.Save(Settings{Way: Graph, From: from}, ""); err != nil {
			t.Fatal(err)
		}
	}
	save(mailbox)
	if err := f.mail.Send(t.Context(), "sam@example.com", arrived); err != nil {
		t.Fatal(err)
	}
	sent := f.provider.Mail()
	if len(sent) != 1 || sent[0].Mailbox != mailbox || sent[0].To != "sam@example.com" {
		t.Fatalf("Exchange Online took %+v", sent)
	}
	// The same message as an SMTP server is handed: its lines end as mail's.
	if p := read(t, sent[0].Message); p.header.Get("Subject") != arrived.Subject || !strings.Contains(p.plain, "Guest: Jane Doe") || !bytes.Contains(sent[0].Message, []byte("\r\n\r\n--=_a_")) {
		t.Errorf("the message: %s", sent[0].Message)
	}
	// The token names no permission to send: the mailbox's role is Exchange
	// Online's, and the registration holds nothing of Graph for it.
	if grant := f.m365.Grant(); len(grant.Permissions) != 0 {
		t.Errorf("the registration's permissions: %v", grant.Permissions)
	}

	// An address Exchange Online takes nothing for is that message's alone.
	f.provider.Undeliverable = "sam@example.com"
	if failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived)); !failed.Recipient || failed.Words != "Microsoft Graph rejected the message (ErrorInvalidRecipients)." ||
		failed.Error() != "the message was refused (400)" {
		t.Errorf("a recipient Microsoft refuses: %+v, %v", failed, failed)
	}
	f.provider.Undeliverable = ""
	// A mailbox the registration was not given, and one the tenant lacks.
	save("ceo@example.com")
	if failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived)); failed.Recipient || !strings.HasPrefix(failed.Words, "Microsoft Graph denied sending as ceo@example.com. The app registration requires the Exchange Online application role Application Mail.Send") {
		t.Errorf("a mailbox without the role: %+v", failed)
	}
	save("nobody@example.com")
	if failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived)); failed.Recipient || failed.Words != "Mailbox nobody@example.com was not found in the tenant." {
		t.Errorf("a mailbox the tenant lacks: %+v", failed)
	}
	// Microsoft away.
	save(mailbox)
	f.idp.Close()
	if failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived)); failed.Recipient || failed.Words != "Microsoft did not respond." {
		t.Errorf("Microsoft away: %+v", failed)
	}
	if len(f.provider.Mail()) != 1 {
		t.Errorf("Exchange Online took %d messages", len(f.provider.Mail()))
	}
}
