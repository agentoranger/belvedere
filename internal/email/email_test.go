package email

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/m365test"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/smtptest"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
	frontend "github.com/agentoranger/belvedere/web"
)

// The mailboxes the registration may send as; oddbox holds characters that
// end a URL path or start a query.
const (
	mailbox = "visitors@example.com"
	oddbox  = "front/desk?a=1#b%2fc@example.com"
)

// noon is noon in New York on the test date.
var noon = time.Date(2026, 12, 10, 12, 0, 0, 0, time.FixedZone("EST", -5*60*60))

// fixture is email in its own data directory, registered in a fake tenant
// whose Exchange Online accepts messages.
type fixture struct {
	t        *testing.T
	dir      string
	look     Look
	provider *oidctest.Provider
	idp      *httptest.Server
	m365     *m365.Service
	mail     *Service
	// at is the time on the service's clock, or zero for noon.
	at time.Time
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, dir: t.TempDir(), look: Look{Organization: "Acme Works", Accent: "#cc480f"}}
	f.provider, f.idp, _ = m365test.Tenant(t, f.dir, nil, true)
	f.provider.Mailboxes = map[string]bool{mailbox: true, oddbox: true, "ceo@example.com": false}
	f.mail = f.open()
	return f
}

// open loads the data directory as the service does at startup.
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
	s, err := Open(Options{Root: root, M365: f.m365, Templates: frontend.Templates, Look: func() Look { return f.look }, Now: func() time.Time { return cmp.Or(f.at, noon) }})
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// server starts a test mail server and returns the settings for it.
func (f *fixture) server(security string) (*smtptest.Server, Settings) {
	f.t.Helper()
	server, err := smtptest.Start("127.0.0.1:0", security)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { server.Close() })
	return server, Settings{Way: SMTP, From: mailbox, Host: server.Host(), Port: server.Port(), Security: security, CA: string(server.CA())}
}

func failure(t *testing.T, err error) *Failure {
	t.Helper()
	failed, ok := errors.AsType[*Failure](err)
	if !ok {
		t.Fatalf("the send returned %v, want a *Failure", err)
	}
	return failed
}

// arrived is a typical letter from the installation.
var arrived = Letter{
	Subject: "Your guest has arrived", Preview: "Jane Doe is in the lobby.", Heading: "Jane Doe has arrived",
	Lines: []string{"Your guest checked in at the front desk."},
	Facts: []Fact{{"Guest", "Jane Doe"}, {"Company", "Acme & Sons <Ltd>"}},
	Note:  "Nothing needs to be done.",
}

// parts is a message parsed as a mail client parses it.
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
		t.Fatalf("the message has Content-Type %q, want multipart/alternative (parse error: %v)", kind, err)
	}
	// decoded returns a text part with its transfer encoding decoded.
	decoded := func(part *multipart.Part) string {
		t.Helper()
		if part.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
			t.Fatalf("a text part has Content-Transfer-Encoding %q, want quoted-printable", part.Header.Get("Content-Transfer-Encoding"))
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
					t.Errorf("headers of the embedded image: %v, want base64 encoding and an inline disposition", piece.Header)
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
	// Plain text first: a client shows the last part it supports.
	if len(kinds) != 2 || kinds[0] != "text/plain" {
		t.Errorf("the message parts are %v, want two parts with text/plain first", kinds)
	}
	return p
}

// A message without a logo: headers, plain text and MIME boundaries.
func TestMessageExactBytes(t *testing.T) {
	t.Parallel()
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
		t.Errorf("the message does not start with the expected headers and plain text part; it starts:\n%s", message[:min(len(message), len(want)+200)])
	}
	if !bytes.HasSuffix(message, []byte("</html>\r\n\r\n--=_a_abc123--\r\n")) {
		t.Errorf("the message does not end with </html> and the closing boundary; it ends: %q", message[max(len(message)-80, 0):])
	}
	// Every line ends in CRLF and is within the length a server must accept.
	for _, line := range strings.SplitAfter(string(message), "\n") {
		if line != "" && (!strings.HasSuffix(line, "\r\n") || strings.Contains(strings.TrimSuffix(line, "\r\n"), "\r") || len(line) > 78) {
			t.Fatalf("a line of the message does not end in CRLF, contains a bare CR or is longer than 78 bytes: %q", line)
		}
	}
	for _, b := range message {
		if b > 126 {
			t.Fatalf("the message contains a byte above 126: %d", b)
		}
	}
}

// The HTML uses a table layout and inline styles, with nothing fetched,
// executed or linked.
func TestMessageHTMLFollowsEmailClientRules(t *testing.T) {
	t.Parallel()
	f := setup(t)
	logo := drawing(t, 480, 96)
	odd := Letter{
		Subject: "\u00dcn\u00efcode & <b>angles</b>", Preview: "A \"preview\" line", Heading: "<script>alert(1)</script>",
		Lines: []string{strings.Repeat("A long line of words. ", 60), "Zo\u00eb's guest \u00b7 12:00"}, Facts: []Fact{{"<i>Label</i>", "a@b.example"}},
	}
	for name, letter := range map[string]Letter{"test letter": Test(), "arrival letter": arrived, "letter with markup and non-ASCII text": odd, "letter with only a heading": {Subject: "S", Heading: "H"}} {
		for _, look := range []Look{f.look, {Organization: "Acme Works", Accent: "#CC480F", Logo: logo}, {}} {
			message, err := f.mail.message(mailbox, "sam@example.com", letter, look, noon, "abc123")
			if err != nil {
				t.Fatalf("%s: building the message: %v", name, err)
			}
			p := read(t, message)
			html := p.rich
			for _, banned := range []string{"<style", "<script", "<link", "<svg", "<a ", "href=", "data:", "http://", "url(", "@import", "@font-face", "javascript:", "position:", "float:", "<form", "<iframe", "ZgotmplZ"} {
				if strings.Contains(html, banned) && !(banned == "http://" && strings.Count(html, "http://") == strings.Count(html, `xmlns="http://www.w3.org/1999/xhtml"`)) {
					t.Errorf("%s: the HTML contains the banned text %q", name, banned)
				}
			}
			for _, needed := range []string{`<html lang="en"`, "<title>", `<meta charset="utf-8">`, `name="viewport"`, "max-width:600px", "<!--[if mso]>", `width="600"`, "mso-hide:all"} {
				if !strings.Contains(html, needed) {
					t.Errorf("%s: the HTML does not contain the required text %q", name, needed)
				}
			}
			// Tables are layout tables, and background colors are also
			// bgcolor attributes, for clients that drop styles.
			for _, table := range regexp.MustCompile(`<table[^>]*>`).FindAllString(html, -1) {
				if !strings.Contains(table, `role="presentation"`) || !strings.Contains(table, `cellpadding="0"`) {
					t.Errorf("%s: a table without role=\"presentation\" or cellpadding=\"0\": %s", name, table)
				}
			}
			for _, tag := range regexp.MustCompile(`<[a-z0-9]+ [^>]*background-color:[^>]*>`).FindAllString(html, -1) {
				if !strings.Contains(tag, "bgcolor=") {
					t.Errorf("%s: an element with a background-color style and no bgcolor attribute: %s", name, tag)
				}
			}
			for _, tag := range regexp.MustCompile(`<(p|h1|td) [^>]*>`).FindAllString(html, -1) {
				if strings.HasPrefix(tag, "<td") && !strings.Contains(tag, "font-family") && !strings.Contains(tag, "font-size:0") && !strings.Contains(tag, `align="center"`) {
					t.Errorf("%s: a table cell without a font-family style of its own: %s", name, tag)
				}
				if !strings.HasPrefix(tag, "<td") && !strings.Contains(tag, "font-family:'Segoe UI',-apple-system,") {
					t.Errorf("%s: a paragraph or heading without the expected font-family style: %s", name, tag)
				}
			}
			// No color is pure white or pure black, so the message stays
			// readable in a client that inverts colors for dark mode.
			for _, pure := range []string{"#FFFFFF", "#000000", "#ffffff", "#000;", "#fff;", "white", "black"} {
				if strings.Contains(html, pure) {
					t.Errorf("%s: the HTML contains the pure white or black color %s", name, pure)
				}
			}
			if len(html) > 80<<10 {
				t.Errorf("%s: the HTML is %d bytes, want at most 81920", name, len(html))
			}
			// The letter's text is escaped, never rendered as markup.
			if strings.Contains(html, "<script>alert") || strings.Contains(html, "<b>angles") || strings.Contains(html, "<i>Label") {
				t.Errorf("%s: the HTML contains text of the letter as markup, not escaped", name)
			}
			if letter.Heading != "" && !strings.Contains(p.plain, letter.Heading) {
				t.Errorf("%s: the plain text does not contain the heading: %q", name, p.plain)
			}
			// A logo is shown by Content-ID with an explicit size; without
			// one, the organization name is shown as text.
			img := regexp.MustCompile(`<img [^>]*>`).FindAllString(html, -1)
			if look.Logo == nil {
				if len(img) != 0 || p.picture != nil || !strings.Contains(html, `;">`+cmp.Or(look.Organization, "Belvedere")+"</p>") {
					t.Errorf("%s: without a logo, the message has an image or lacks the organization name as text; img tags: %v", name, img)
				}
				continue
			}
			if len(img) != 1 || !strings.Contains(img[0], `src="cid:`+p.pictureID+`"`) || !strings.Contains(img[0], `alt="Acme Works"`) ||
				!strings.Contains(img[0], `width="240" height="48"`) || !strings.Contains(img[0], "width:240px;height:48px") {
				t.Errorf("%s: img tags in the HTML: %v, want one with the Content-ID of the logo, the alt text Acme Works and a size of 240 by 48", name, img)
			}
			if p.pictureKind != "image/png" || !bytes.Equal(p.picture, logo) || p.pictureID != "logo.abc123@example.com" || p.wrappedInside != "text/html" {
				t.Errorf("%s: logo part: type %s, Content-ID %s, in a multipart/related of type %s, %d bytes; want image/png, logo.abc123@example.com, text/html and the bytes of the logo", name, p.pictureKind, p.pictureID, p.wrappedInside, len(p.picture))
			}
		}
	}
}

// drawing returns a PNG of the given size.
func drawing(t *testing.T, width, height int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewNRGBA(image.Rect(0, 0, width, height))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestLogoEmbeddingByFormatAndSize(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		logo          []byte
		width, height int
	}{
		"wide PNG":                {drawing(t, 1000, 100), 240, 24},
		"tall PNG":                {drawing(t, 100, 400), 12, 48},
		"small PNG":               {drawing(t, 90, 30), 90, 30},
		"SVG":                     {[]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>`), 0, 0},
		"plain text":              {[]byte("PNG, it says"), 0, 0},
		"PNG larger than MaxLogo": {append(drawing(t, 10, 10), make([]byte, MaxLogo)...), 0, 0},
		"no logo":                 {nil, 0, 0},
	} {
		shown := drawn(tt.logo, "id")
		switch {
		case tt.width == 0 && shown != nil:
			t.Errorf("%s: an image was embedded, want none", name)
		case tt.width != 0 && (shown == nil || shown.Width != tt.width || shown.Height != tt.height || shown.kind != "png"):
			t.Errorf("%s: embedded as %+v, want a PNG at the expected display size", name, shown)
		}
	}
}

// screen returns a GIF header with its size: all DecodeConfig reads.
func screen(width, height int) []byte {
	return []byte{'G', 'I', 'F', '8', '9', 'a', byte(width), byte(width >> 8), byte(height), byte(height >> 8), 0, 0, 0}
}

// At most MaxLogo bytes, of a format that every mail client shows, at least
// one pixel each way.
func TestLogoEmbeddingLimits(t *testing.T) {
	t.Parallel()
	// padded returns a PNG of size bytes; decoders ignore the padding.
	padded := func(size int) []byte {
		small := drawing(t, 10, 10)
		return append(small, make([]byte, size-len(small))...)
	}
	var photo bytes.Buffer
	if err := jpeg.Encode(&photo, image.NewNRGBA(image.Rect(0, 0, 10, 10)), nil); err != nil {
		t.Fatal(err)
	}
	// Any package of the binary can register a format for the standard
	// library to read, which is no reason to send it.
	image.RegisterFormat("sample", "SAMPLE", nil, func(io.Reader) (image.Config, error) { return image.Config{Width: 10, Height: 10}, nil })
	for name, tt := range map[string]struct {
		logo          []byte
		kind          string
		width, height int
	}{
		"PNG of exactly MaxLogo bytes": {padded(MaxLogo), "png", 10, 10},
		"PNG one byte over MaxLogo":    {padded(MaxLogo + 1), "", 0, 0},
		"PNG one pixel wide":           {drawing(t, 1, 30), "png", 1, 30},
		"PNG one pixel high":           {drawing(t, 30, 1), "png", 30, 1},
		"GIF":                          {screen(60, 20), "gif", 60, 20},
		"GIF without a width":          {screen(0, 20), "", 0, 0},
		"GIF without a height":         {screen(60, 0), "", 0, 0},
		"JPEG":                         {photo.Bytes(), "jpeg", 10, 10},
		"a format that the binary reads and mail clients may not": {[]byte("SAMPLE"), "", 0, 0},
		"WebP": {[]byte("RIFF\x16\x00\x00\x00WEBPVP8L\x0A\x00\x00\x00\x2F\x09\x40\x02\x00\x00\x00\x00\x00\x00"), "", 0, 0},
	} {
		shown := drawn(tt.logo, "id")
		switch {
		case tt.kind == "" && shown != nil:
			t.Errorf("%s: embedded as a %s of %d by %d, want no image", name, shown.kind, shown.Width, shown.Height)
		case tt.kind != "" && shown == nil:
			t.Errorf("%s: not embedded, want a %s of %d by %d", name, tt.kind, tt.width, tt.height)
		case tt.kind != "" && (shown.kind != tt.kind || shown.Width != tt.width || shown.Height != tt.height):
			t.Errorf("%s: embedded as a %s of %d by %d, want a %s of %d by %d", name, shown.kind, shown.Width, shown.Height, tt.kind, tt.width, tt.height)
		}
	}
}

// The closing boundary follows the last base64 line alone, also where the
// logo fills that line exactly.
func TestLogoIsWrappedAtLineLength(t *testing.T) {
	t.Parallel()
	f := setup(t)
	small := drawing(t, 10, 10)
	// 57 bytes fill a line: these end one byte short, exactly, and one over.
	full := (len(small)/57 + 1) * 57
	for _, size := range []int{full - 1, full, full + 1} {
		logo := append(bytes.Clone(small), make([]byte, size-len(small))...)
		message, err := f.mail.message(mailbox, "sam@example.com", arrived, Look{Logo: logo}, noon, "abc123")
		if err != nil {
			t.Fatal(err)
		}
		var want strings.Builder
		want.WriteString("\r\n\r\n")
		encoded := base64.StdEncoding.EncodeToString(logo)
		for ; len(encoded) > 76; encoded = encoded[76:] {
			want.WriteString(encoded[:76] + "\r\n")
		}
		want.WriteString(encoded + "\r\n\r\n--=_r_abc123--\r\n")
		if !bytes.Contains(message, []byte(want.String())) {
			_, part, _ := bytes.Cut(message, []byte("Content-Type: image/png"))
			t.Errorf("a logo of %d bytes: the message does not contain its base64 text in lines of 76 characters, followed by the closing boundary; the logo part is:\n%s", size, part)
		}
	}
}

// A text part holds all of its text, also a last line that no line break
// ends: a layout that ends that way must not lose the line.
func TestTextPartKeepsALastLineWithoutALineBreak(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"that ends in a line break":      "Jane Doe has arrived.\nNothing needs to be done.\n",
		"that ends without a line break": "Jane Doe has arrived.\nNothing needs to be done.",
	} {
		var b bytes.Buffer
		whole := multipart.NewWriter(&b)
		if err := printed(whole, "text/plain", []byte(text)); err != nil {
			t.Fatal(err)
		}
		if err := whole.Close(); err != nil {
			t.Fatal(err)
		}
		// The reader decodes quoted-printable by itself.
		part, err := multipart.NewReader(&b, whole.Boundary()).NextPart()
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(part)
		if want := strings.ReplaceAll(text, "\n", "\r\n"); err != nil || string(got) != want {
			t.Errorf("a part of a text %s: read back %q, error %v; want the whole text with CRLF line endings, %q", name, got, err, want)
		}
	}
}

func TestMessageHeadersAreEncodedAndInjectionSafe(t *testing.T) {
	t.Parallel()
	f := setup(t)
	letter := Letter{Subject: "Zo\u00eb M\u00fcller from \u00c7a\u011flar & S\u00f8n has arrived\r\nBcc: mallory@example.com\r\n\r\n" + strings.Repeat("and more ", 20), Heading: "H"}
	look := Look{Organization: "S\u00f8ren & Co, \"The\" Works\r\nX-Injected: yes"}
	message, err := f.mail.message(mailbox, "sam@example.com", letter, look, noon, "abc123")
	if err != nil {
		t.Fatal(err)
	}
	p := read(t, message)
	if p.header.Get("Bcc") != "" || p.header.Get("X-Injected") != "" || len(p.header) != 9 {
		t.Errorf("text of the letter or the organization name added a header: %v, want 9 headers and no Bcc or X-Injected", p.header)
	}
	decode := new(mime.WordDecoder)
	subject, err := decode.DecodeHeader(p.header.Get("Subject"))
	if err != nil || !strings.HasPrefix(subject, "Zo\u00eb M\u00fcller from \u00c7a\u011flar & S\u00f8n has arrived Bcc: mallory@example.com and more and more") {
		t.Errorf("decoded Subject header: %q, error %v; want the subject of the letter on one line", subject, err)
	}
	from, err := mail.ParseAddress(p.header.Get("From"))
	if err != nil || from.Address != mailbox || from.Name != "S\u00f8ren & Co, \"The\" Works X-Injected: yes" {
		t.Errorf("From header: %+v, error %v; want the mailbox with the organization name on one line", from, err)
	}
	if to, err := mail.ParseAddress(p.header.Get("To")); err != nil || to.Address != "sam@example.com" {
		t.Errorf("To header: %+v, error %v; want sam@example.com", to, err)
	}
	if when, err := p.header.Date(); err != nil || !when.Equal(noon) {
		t.Errorf("Date header: %v, error %v; want the time the message was built with", when, err)
	}
	if p.header.Get("Auto-Submitted") != "auto-generated" || p.header.Get("X-Auto-Response-Suppress") != "All" || p.header.Get("Mime-Version") != "1.0" {
		t.Errorf("headers: %v, want Auto-Submitted: auto-generated, X-Auto-Response-Suppress: All and MIME-Version: 1.0", p.header)
	}
	// Each message has its own Message-ID.
	one, _ := f.mail.compose(mailbox, "sam@example.com", arrived)
	two, _ := f.mail.compose(mailbox, "sam@example.com", arrived)
	if a, b := read(t, one).header.Get("Message-ID"), read(t, two).header.Get("Message-ID"); a == b || !strings.HasSuffix(a, "@example.com>") {
		t.Errorf("Message-ID headers of two messages: %s, %s; want two different IDs that end in @example.com>", a, b)
	}
	// Its date is the time of the service's clock.
	if when, err := read(t, one).header.Date(); err != nil || !when.Equal(noon) {
		t.Errorf("Date header of a message the service composed: %v, error %v; want the time of the service's clock, %v", when, err, noon)
	}
	// The long Subject and From are folded to 76 characters a line.
	for _, line := range strings.SplitAfter(string(message), "\n") {
		if len(line) > 78 {
			t.Errorf("a line of the message with long headers is %d bytes long, want at most 78: %q", len(line), line)
		}
	}
	// Any control character, DEL included, becomes a space; existing
	// spaces stay.
	bell, err := f.mail.message(mailbox, "sam@example.com", Letter{Subject: "Fire\adrill\x7fat  noon", Heading: "H"}, f.look, noon, "abc123")
	if err != nil {
		t.Fatal(err)
	}
	if subject := read(t, bell).header.Get("Subject"); subject != "Fire drill at  noon" {
		t.Errorf("Subject header for the subject \"Fire\\adrill\\x7fat  noon\": %q, want \"Fire drill at  noon\"", subject)
	}
}

// A header is folded at the last space within 76 characters.
func TestLongHeadersAreFolded(t *testing.T) {
	t.Parallel()
	x := func(n int) string { return strings.Repeat("x", n) }
	for name, tt := range map[string]struct{ header, want string }{
		"76 characters":                    {"Subject: " + x(62) + " tail", "Subject: " + x(62) + " tail"},
		"77 characters":                    {"Subject: " + x(63) + " tail", "Subject: " + x(63) + "\r\n tail"},
		"a space as the 77th character":    {"Subject: " + x(67) + " tail", "Subject: " + x(67) + "\r\n tail"},
		"three lines":                      {"Subject: " + x(60) + " " + x(70) + " " + x(70), "Subject: " + x(60) + "\r\n " + x(70) + "\r\n " + x(70)},
		"a first word longer than a line":  {x(80) + " tail", x(80) + "\r\n tail"},
		"no space to break at":             {x(100), x(100)},
		"a short header":                   {"To: <sam@example.com>", "To: <sam@example.com>"},
		"76 characters without any spaces": {x(76), x(76)},
	} {
		if got := fold(tt.header); got != tt.want {
			t.Errorf("folding a header of %s:\n got %q\nwant %q", name, got, tt.want)
		}
	}
}

// A rejected save stores nothing.
func TestSaveValidatesSettings(t *testing.T) {
	t.Parallel()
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
		"Alert email address must be a single email address":                    func(s *Settings) { s.Alerts = "it@example.com, ops@example.com" },
	} {
		settings := good
		edit(&settings)
		err := f.mail.Save(settings, "a password")
		if problem, ok := errors.AsType[web.Problem](err); !ok || !strings.HasPrefix(string(problem), strings.TrimSuffix(want, ",")) {
			t.Errorf("saving invalid settings: want a Problem that starts with %q, got %v", want, err)
		}
	}
	if err := f.mail.Save(good, ""); !strings.Contains(errorText(err), "SMTP: Password is required when a username is entered.") {
		t.Errorf("saving a username without a password: error %v, want the \"SMTP: Password is required\" problem", err)
	}
	if err := f.mail.Save(good, "two\nlines"); !strings.Contains(errorText(err), "SMTP: Password must be a single line") {
		t.Errorf("saving a password with a line break: error %v, want the \"SMTP: Password must be a single line\" problem", err)
	}
	// The password's limit is 1,024 bytes, and it must be valid UTF-8.
	for what, password := range map[string]string{"of 1,025 characters": strings.Repeat("p", 1025), "that is not valid UTF-8": "pass\xffword"} {
		if err := f.mail.Save(good, password); !strings.Contains(errorText(err), "SMTP: Password must be a single line of at most 1,024 characters.") {
			t.Errorf("saving a password %s: error %v, want the \"SMTP: Password must be a single line of at most 1,024 characters.\" problem", what, err)
		}
	}
	if f.mail.On() || f.mail.HasPassword() {
		t.Fatalf("a rejected save turned email on or stored a password: %+v", f.mail.Settings())
	}
	if _, err := os.Stat(filepath.Join(f.dir, settingsFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a rejected save wrote the settings file: Stat returned %v, want a not-exist error", err)
	}

	// Input is trimmed, the default port filled in, and both files private.
	typed := good
	typed.From, typed.Host, typed.Port, typed.Security = "  "+mailbox+" ", " "+server.Host()+" ", 0, ""
	typed.Alerts = " it@example.com "
	if err := f.mail.Save(typed, "a password"); err != nil {
		t.Fatal(err)
	}
	stored := f.mail.Settings()
	if stored.From != mailbox || stored.Host != server.Host() || stored.Port != 587 || stored.Security != StartTLS || !strings.HasPrefix(stored.CA, "-----BEGIN CERTIFICATE-----") {
		t.Errorf("stored settings: %+v, want trimmed values, port 587, STARTTLS and the CA certificate", stored)
	}
	if stored.Alerts != "it@example.com" {
		t.Errorf("stored alert address: %q, want it@example.com", stored.Alerts)
	}
	for _, file := range []string{settingsFile, passwordFile} {
		if info, err := os.Stat(filepath.Join(f.dir, file)); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: file info %v, error %v; want mode 0600", file, info, err)
		}
	}
	if body, _ := os.ReadFile(filepath.Join(f.dir, settingsFile)); strings.Contains(string(body), "a password") {
		t.Errorf("the settings file contains the password: %s", body)
	}
	// A save without a password keeps the stored one; no username removes
	// it.
	if again := f.open(); again.Settings() != stored || !again.HasPassword() || again.Fault() != nil {
		t.Errorf("after a restart: settings %+v, fault %v; want the stored settings, the password and no fault", again.Settings(), again.Fault())
	}
	if err := f.mail.Save(stored, ""); err != nil || !f.mail.HasPassword() {
		t.Errorf("a save without a password: error %v; want no error and the stored password kept", err)
	}
	// Another server requires it again, also when that server is saved while
	// messages go through Microsoft 365.
	moved := stored
	moved.Host = "other.example.com"
	if err := f.mail.Save(moved, ""); !strings.Contains(errorText(err), "SMTP: Password is required") || f.mail.Settings() != stored || !f.mail.HasPassword() {
		t.Errorf("a save of another server without a password: error %v, settings %+v; want the \"Password is required\" problem and nothing changed", err, f.mail.Settings())
	}
	aside := moved
	aside.Way = Graph
	if err := f.mail.Save(aside, ""); err != nil || f.mail.HasPassword() {
		t.Errorf("a save of another server with Microsoft 365 delivery: error %v, password stored %v; want no error and no password", err, f.mail.HasPassword())
	}
	if err := f.mail.Save(moved, ""); !strings.Contains(errorText(err), "SMTP: Password is required") {
		t.Errorf("a return to SMTP on the other server without a password: error %v, want the \"Password is required\" problem", err)
	}
	// The longest password that is accepted.
	longest := strings.Repeat("p", 1024)
	if err := f.mail.Save(stored, longest); err != nil || f.mail.secret() != longest {
		t.Errorf("saving a password of 1,024 characters: error %v; want no error and that password stored", err)
	}
	stored.User = ""
	if err := f.mail.Save(stored, "another"); err != nil || f.mail.HasPassword() {
		t.Errorf("a save without a username: error %v, password stored %v; want no error and no password", err, f.mail.HasPassword())
	}

	// While email is off, the other fields may be incomplete.
	if err := f.mail.Save(Settings{Host: "half a name", From: "nobody"}, ""); err != nil || f.mail.On() {
		t.Errorf("saving incomplete settings with no delivery method: error %v; want no error and email off", err)
	}
	// Microsoft 365 delivery needs the registration, not SMTP settings.
	if err := f.mail.Save(Settings{Way: Graph, From: mailbox}, ""); err != nil {
		t.Errorf("saving Microsoft 365 delivery: %v", err)
	}
	bare := &fixture{t: t, dir: t.TempDir(), idp: f.idp}
	if err := bare.open().Save(Settings{Way: Graph, From: mailbox}, ""); !strings.Contains(errorText(err), "The Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page.") {
		t.Errorf("saving Microsoft 365 delivery without an app registration: error %v, want the \"app registration is not configured\" problem", err)
	}

	// Invalid stored settings leave email off and keep the reason.
	if err := os.WriteFile(filepath.Join(f.dir, settingsFile), []byte(`{"way":"smtp","from":"nobody"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := f.open()
	if broken.On() || broken.Fault() == nil || !strings.Contains(broken.Fault().Error(), "mail/settings.json") {
		t.Errorf("startup with invalid stored settings: settings %+v, fault %v; want email off and a fault that names mail/settings.json", broken.Settings(), broken.Fault())
	}
	// A rejected save leaves the fault; a stored save clears it.
	if err := broken.Save(Settings{Way: "pigeon"}, ""); err == nil || broken.Fault() == nil {
		t.Errorf("a rejected save after that startup: error %v, fault %v; want an error and the fault still reported", err, broken.Fault())
	}
	if err := broken.Save(Settings{}, ""); err != nil || broken.Fault() != nil {
		t.Errorf("a save with email off after that startup: error %v, fault %v; want no error and no fault", err, broken.Fault())
	}
	// A stored alert address must be exactly as a save stores it: here a
	// space precedes it.
	if err := os.WriteFile(filepath.Join(f.dir, settingsFile), []byte(`{"alerts":" it@example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if untidy := f.open(); untidy.Fault() == nil || untidy.Settings().Alerts != "" {
		t.Errorf("startup with the stored alert address \" it@example.com\": settings %+v, fault %v; want a fault and no alert address", untidy.Settings(), untidy.Fault())
	}
}

// A value exactly at a limit is valid and is stored. The first one beyond it
// is refused with the message for that limit, not as a malformed value.
func TestSaveAcceptsSettingsUpToTheirLimits(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, good := f.server(StartTLS)
	good.CA, good.User = strings.TrimSpace(string(server.CA())), "relay"
	const long, port = "From address, SMTP hostname, or SMTP username is too long.", "SMTP: Port must be between 1 and 65535."
	// A hostname in labels of 63 characters, and an address at example.com.
	host := func(n int) string {
		return strings.Repeat(strings.Repeat("a", 63)+".", n/64) + strings.Repeat("a", n%64)
	}
	address := func(n int) string { return strings.Repeat("a", n-len("@example.com")) + "@example.com" }
	for _, tt := range []struct {
		what, want string
		edit       func(*Settings)
	}{
		{"a From address of 254 characters", "", func(s *Settings) { s.From = address(visit.MaxEmail) }},
		{"a From address of 255 characters", long, func(s *Settings) { s.From = address(visit.MaxEmail + 1) }},
		{"a hostname of 253 characters", "", func(s *Settings) { s.Host = host(253) }},
		{"a hostname of 254 characters", long, func(s *Settings) { s.Host = host(254) }},
		{"a username of 255 characters", "", func(s *Settings) { s.User = strings.Repeat("u", 255) }},
		{"a username of 256 characters", long, func(s *Settings) { s.User = strings.Repeat("u", 256) }},
		{"CA text of exactly the largest size, while email is off", "", func(s *Settings) { s.Way, s.CA = Off, strings.Repeat("x", certs.MaxCA) }},
		{"CA text one character over the largest size, while email is off", "SMTP: CA certificate is too large.", func(s *Settings) { s.Way, s.CA = Off, strings.Repeat("x", certs.MaxCA+1) }},
		{"port 1", "", func(s *Settings) { s.Port = 1 }},
		{"port 65535", "", func(s *Settings) { s.Port = 65535 }},
		{"port 65536", port, func(s *Settings) { s.Port = 65536 }},
		{"a port below 1", port, func(s *Settings) { s.Port = -1 }},
	} {
		settings, was := good, f.mail.Settings()
		tt.edit(&settings)
		err := f.mail.Save(settings, "a password")
		switch {
		case tt.want == "" && (err != nil || f.mail.Settings() != settings):
			t.Errorf("saving %s: error %v, stored as entered %v; want no error and the settings stored", tt.what, err, f.mail.Settings() == settings)
		case tt.want != "" && (errorText(err) != tt.want || f.mail.Settings() != was):
			t.Errorf("saving %s: error %v, stored settings unchanged %v; want the Problem %q and nothing stored", tt.what, err, f.mail.Settings() == was, tt.want)
		}
	}
}

// Open fails at once rather than at the first use of a missing option.
func TestOpenRejectsMissingOption(t *testing.T) {
	t.Parallel()
	f := setup(t)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	complete := Options{Root: root, M365: f.m365, Templates: frontend.Templates}
	if _, err := Open(complete); err != nil {
		t.Fatalf("Open with the data directory, the registration and the templates: error %v, want none", err)
	}
	for name, drop := range map[string]func(*Options){
		"Root":      func(o *Options) { o.Root = nil },
		"M365":      func(o *Options) { o.M365 = nil },
		"Templates": func(o *Options) { o.Templates = nil },
	} {
		o := complete
		drop(&o)
		if s, err := Open(o); err == nil || s != nil {
			t.Errorf("Open without the option %s: error nil, want an error and no service", name)
		}
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Each encryption option, authenticating where the server requires it.
func TestSendOverSMTP(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if err := f.mail.Send(t.Context(), "sam@example.com", arrived); !errors.Is(err, ErrOff) {
		t.Fatalf("sending while email is off: error %v, want ErrOff", err)
	}
	for _, security := range []string{StartTLS, TLS, Plain} {
		server, settings := f.server(security)
		password := ""
		if security != Plain {
			server.Account("relay", "the relay's password")
			settings.User, password = "relay", "the relay's password"
		}
		if err := f.mail.Save(settings, password); err != nil {
			t.Fatalf("%s: saving the settings: %v", security, err)
		}
		if err := f.mail.Send(t.Context(), " Sam@Example.com ", arrived); err != nil {
			t.Fatalf("%s: sending the message: %v", security, err)
		}
		took := server.Messages()
		if len(took) != 1 || took[0].From != mailbox || len(took[0].To) != 1 || took[0].To[0] != "Sam@Example.com" ||
			took[0].Secure != (security != Plain) || took[0].Account != settings.User {
			t.Fatalf("%s: the server received %+v, want one message from the mailbox to Sam@Example.com with the expected encryption and account", security, took)
		}
		p := read(t, took[0].Data)
		if p.header.Get("Subject") != arrived.Subject || !strings.Contains(p.plain, "Guest: Jane Doe") || !strings.Contains(p.rich, "Acme &amp; Sons &lt;Ltd&gt;") ||
			!strings.Contains(p.rich, `bgcolor="#CC480F"`) || !strings.Contains(p.rich, "background-color:#CC480F;") {
			t.Errorf("%s: the received message lacks the subject, the facts or the accent color: headers %v\n%s", security, p.header, p.rich)
		}
	}
	// An invalid address fails only this message, contacting no server.
	if failed := failure(t, f.mail.Send(t.Context(), "sam at example", arrived)); !failed.Recipient {
		t.Errorf("sending to an invalid address: failure %+v, want Recipient true", failed)
	}
}

// The send fails before contacting the server; a session without encryption
// does not read the CA certificate.
func TestSendReportsSavedCAThatHasExpired(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, settings := f.server(TLS)
	bare, plain := f.server(Plain)
	plain.CA = settings.CA
	if err := f.mail.Save(settings, ""); err != nil {
		t.Fatal(err)
	}
	// The test server's certificate is valid for one year.
	f.at = time.Now().AddDate(2, 0, 0)
	failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived))
	if failed.Recipient || !strings.HasPrefix(failed.Words, "the stored CA certificate is invalid. The CA certificate a mail server expired on ") || failed.Error() != failed.Words {
		t.Errorf("a send with a saved CA certificate that has expired: failure %+v, error %v; want Recipient false and the expiry as the reason, on the page and in the log", failed, failed)
	}
	if got := len(server.Messages()); got != 0 {
		t.Errorf("the server received %d messages over a connection that trusts an expired CA certificate, want 0", got)
	}
	f.at = noon
	if err := f.mail.Save(plain, ""); err != nil {
		t.Fatal(err)
	}
	f.at = time.Now().AddDate(2, 0, 0)
	if err := f.mail.Send(t.Context(), "sam@example.com", arrived); err != nil || len(bare.Messages()) != 1 {
		t.Errorf("a send without encryption, with an expired CA certificate saved: error %v, %d messages received; want no error and 1 message", err, len(bare.Messages()))
	}
}

// The page posts the certificate with every save, so other settings must
// still save.
func TestExpiredCARefusesOnlyASaveThatUsesIt(t *testing.T) {
	t.Parallel()
	f := setup(t)
	_, settings := f.server(TLS)
	if err := f.mail.Save(settings, ""); err != nil {
		t.Fatal(err)
	}
	stored := f.mail.Settings().CA
	// The test server's certificate is valid for one year.
	f.at = time.Now().AddDate(2, 0, 0)
	for name, edit := range map[string]func(*Settings){
		"email off":               func(s *Settings) { s.Way, s.Alerts = Off, "it@example.com" },
		"Microsoft 365 delivery":  func(s *Settings) { s.Way = Graph },
		"SMTP without encryption": func(s *Settings) { s.Security = Plain },
	} {
		changed := settings
		edit(&changed)
		if err := f.mail.Save(changed, ""); err != nil || f.mail.Settings().Way != changed.Way || f.mail.Settings().CA != stored {
			t.Errorf("a save with %s and an expired CA certificate in the form: error %v, stored settings %+v; want no error, the delivery method saved and the certificate kept", name, err, f.mail.Settings())
		}
	}
	was := f.mail.Settings()
	for _, security := range []string{StartTLS, TLS} {
		secure := settings
		secure.Security = security
		err := f.mail.Save(secure, "")
		if problem, ok := errors.AsType[web.Problem](err); !ok || !strings.HasPrefix(string(problem), "SMTP: Invalid CA certificate. The CA certificate ") || !strings.Contains(string(problem), " expired on ") {
			t.Errorf("a save of SMTP with %s and an expired CA certificate: error %v, want the Problem that names the expired certificate", security, err)
		}
	}
	if f.mail.Settings() != was {
		t.Errorf("the rejected saves changed the settings to %+v, want %+v", f.mail.Settings(), was)
	}
}

// A rejection is either of this message only, which is skipped, or of every
// message until fixed.
func TestSMTPRejectionsAreClassified(t *testing.T) {
	t.Parallel()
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

	// A rejected recipient skips the message; the log gets only the code.
	server.Refuse("sam@example.com", "550 5.1.1 <sam@example.com>: Recipient address rejected: User unknown")
	failed := send()
	if !failed.Recipient || failed.Words != "the SMTP server rejected the recipient. Server response: 550 5.1.1 <sam@example.com>: Recipient address rejected: User unknown" ||
		failed.Error() != "the message was refused (550)" {
		t.Errorf("a rejected recipient: failure %+v, error %v; want Recipient true, the server response in Words and only the reply code in the error", failed, failed)
	}
	// A relay that refuses this installation (5.7.x) accepts no message,
	// and a temporary rejection is retried.
	for _, line := range []string{"554 5.7.1 <sam@example.com>: Relay access denied", "451 4.3.0 Try again later"} {
		server.Refuse("sam@example.com", line)
		if failed := send(); failed.Recipient || !strings.HasPrefix(failed.Words, "the SMTP server did not accept the recipient. Server response: "+line[:3]) {
			t.Errorf("server response %s: failure %+v, want Recipient false and the reply code in Words", line, failed)
		}
	}
	// The permanent rejections start at reply code 500.
	server.Refuse("sam@example.com", "500 5.5.2 Syntax error")
	if failed := send(); !failed.Recipient || failed.Words != "the SMTP server rejected the recipient. Server response: 500 5.5.2 Syntax error" {
		t.Errorf("server response 500 5.5.2 Syntax error: failure %+v, want Recipient true and the server response in Words", failed)
	}
	server.Refuse("sam@example.com", "")
	// A rejected message.
	server.RefuseAll("552 5.3.4 Message size exceeds fixed limit")
	if failed := send(); !failed.Recipient || !strings.HasPrefix(failed.Words, "the SMTP server rejected the message. Server response: 552") {
		t.Errorf("a rejected message: failure %+v, want Recipient true and reply code 552 in Words", failed)
	}
	server.RefuseAll("")
	if len(server.Messages()) != 0 {
		t.Errorf("the server accepted %d messages, want 0", len(server.Messages()))
	}

	// Rejected credentials.
	save(settings, "another password")
	if failed := send(); failed.Recipient || !strings.HasPrefix(failed.Words, "the SMTP server rejected the credentials. Server response: 535") {
		t.Errorf("a wrong password: failure %+v, want Recipient false and reply code 535 in Words", failed)
	}
	// No credentials where the server requires them: it rejects the sender.
	open := settings
	open.User = ""
	save(open, "")
	if failed := send(); failed.Recipient || !strings.HasPrefix(failed.Words, "the SMTP server rejected the sender. Server response: 530") {
		t.Errorf("no credentials for a server that requires them: failure %+v, want Recipient false and reply code 530 in Words", failed)
	}
	// A certificate signed by a different CA.
	other, _ := f.server(TLS)
	wrong := settings
	wrong.CA = string(other.CA())
	save(wrong, "the relay's password")
	if failed := send(); failed.Recipient || !strings.HasPrefix(failed.Words, "the certificate of the SMTP server was rejected.") {
		t.Errorf("a server certificate signed by a different CA: failure %+v, want Recipient false and the rejected certificate in Words", failed)
	}
	// Nothing, least of all credentials, goes to a server without STARTTLS.
	bare, plain := f.server(Plain)
	plain.Security = StartTLS
	save(plain, "")
	if failed := send(); failed.Recipient || failed.Words != "the SMTP server does not support STARTTLS." || len(bare.Messages()) != 0 {
		t.Errorf("a server without STARTTLS: failure %+v; want Recipient false, the missing STARTTLS support in Words and no message sent", failed)
	}
	// Implicit TLS to a server that starts unencrypted.
	plain.Security = TLS
	save(plain, "")
	if failed := send(); failed.Recipient || failed.Words != "the SMTP server returned an unexpected response for this encryption setting." {
		t.Errorf("implicit TLS to a server that starts unencrypted: failure %+v, want Recipient false and the unexpected response in Words", failed)
	}
	// No server listening.
	server.Close()
	save(settings, "the relay's password")
	if failed := send(); failed.Recipient || failed.Words != "the SMTP server did not respond." {
		t.Errorf("no server listening: failure %+v, want Recipient false and \"the SMTP server did not respond.\" in Words", failed)
	}
}

// flooding starts an unencrypted mail server that sends the opening, waits
// for one client line if the opening is a complete greeting, then sends 1 MB
// of filler, sixteen times what a session reads.
func (f *fixture) flooding(opening, filler string) Settings {
	f.t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(time.Minute))
				if _, err := io.WriteString(conn, opening); err != nil {
					return
				}
				if strings.HasSuffix(opening, "\n") {
					if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
						return
					}
				}
				if _, err := io.WriteString(conn, strings.Repeat(filler, (1<<20)/len(filler))); err != nil {
					return
				}
				// Stay open, as if more were coming, until the client closes.
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	address := listener.Addr().(*net.TCPAddr)
	return Settings{Way: SMTP, From: mailbox, Host: address.IP.String(), Port: address.Port, Security: Plain}
}

// An endless reply line, or endless reply lines, end the session at the
// limit, not at the session's deadline.
func TestSMTPSessionReadsAtMostItsLimit(t *testing.T) {
	t.Parallel()
	f := setup(t)
	for _, tt := range []struct{ what, opening, filler string }{
		{"a greeting line that never ends", "220 ", "x"},
		{"a reply to EHLO of lines without end", "220 mail.example.test ESMTP\r\n", "250-PADDING\r\n"},
	} {
		if err := f.mail.Save(f.flooding(tt.opening, tt.filler), ""); err != nil {
			t.Fatal(err)
		}
		begun := time.Now()
		failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived))
		if failed.Recipient || failed.Words != "the SMTP server sent more than 64 KB in one session." || failed.Error() != failed.Words {
			t.Errorf("%s: failure %+v, error %v; want Recipient false and the session's limit as the reason, on the page and in the log", tt.what, failed, failed)
		}
		if took := time.Since(begun); took > pace.Deadline/2 {
			t.Errorf("%s: the send took %v, want it to end when the limit is reached, long before the session's %v are up", tt.what, took, pace.Deadline)
		}
	}
}

// mute starts a mail server that greets with the first reply, answers each
// client line with the next, then reads on without answering. With no
// replies it never answers at all.
func (f *fixture) mute(security string, replies ...string) Settings {
	f.t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(time.Minute))
				lines := bufio.NewReader(conn)
				for i, reply := range replies {
					if i > 0 {
						if _, err := lines.ReadString('\n'); err != nil {
							return
						}
					}
					if _, err := io.WriteString(conn, reply+"\r\n"); err != nil {
						return
					}
				}
				// The client's giving up closes the connection and ends
				// the read.
				_, _ = io.Copy(io.Discard, lines)
			}()
		}
	}()
	address := listener.Addr().(*net.TCPAddr)
	return Settings{Way: SMTP, From: mailbox, Host: address.IP.String(), Port: address.Port, Security: security}
}

// Wherever the server stops answering: before the greeting, in the TLS
// handshake, or at a command.
func TestSMTPSessionEndsAtTheCallersDeadline(t *testing.T) {
	t.Parallel()
	f := setup(t)
	for _, tt := range []struct {
		what     string
		settings Settings
	}{
		{"a server that accepts and never answers", f.mute(Plain)},
		{"a server that never completes the TLS handshake", f.mute(TLS)},
		{"a server that never answers MAIL FROM", f.mute(Plain, "220 mail.example.test ESMTP", "250 mail.example.test")},
	} {
		if err := f.mail.Save(tt.settings, ""); err != nil {
			t.Fatal(err)
		}
		// Long enough for a busy computer to connect: a connection that is
		// not there in time is another failure.
		const deadline = time.Second
		ctx, cancel := context.WithTimeout(t.Context(), deadline)
		begun := time.Now()
		failed := failure(t, f.mail.Send(ctx, "sam@example.com", arrived))
		took := time.Since(begun)
		cancel()
		if _, asked := errors.AsType[*pace.Wait](failed); failed.Recipient || failed.Words != "the SMTP server did not answer in time." || asked {
			t.Errorf("%s: failure %+v; want Recipient false, \"the SMTP server did not answer in time.\" and no request to wait", tt.what, failed)
		}
		if took > 5*time.Second {
			t.Errorf("%s: the send took %v, want it to end at the caller's deadline of %v", tt.what, took, deadline)
		}
	}
}

// A server that took the whole message and then gave no answer before the
// deadline may have delivered it: the deadline is not the failure, or the
// message would be sent again.
func TestSMTPMessageUnansweredAtTheDeadlineIsUnconfirmed(t *testing.T) {
	t.Parallel()
	f := setup(t)
	settings := f.mute(Plain, "220 mail.example.test ESMTP", "250 mail.example.test", "250 OK", "250 OK", "354 Go ahead")
	if err := f.mail.Save(settings, ""); err != nil {
		t.Fatal(err)
	}
	// Long enough for a busy computer to hand the whole message over.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	failed := failure(t, f.mail.Send(ctx, "sam@example.com", arrived))
	if !failed.Unconfirmed || failed.Recipient || failed.Words != "the SMTP server did not confirm the message. It may have been delivered." {
		t.Errorf("failure %+v; want Unconfirmed, Recipient false and the words that it may have been delivered", failed)
	}
}

// breaking is a connection that breaks once it has taken left writes.
type breaking struct {
	net.Conn
	left int
}

func (b *breaking) Write(data []byte) (int, error) {
	if b.left--; b.left < 0 {
		b.Conn.Close()
		return 0, errors.New("the connection broke")
	}
	return b.Conn.Write(data)
}

// A message whose connection breaks while it is sent, down to the line that
// ends it, was not taken: the server has no message before that line.
func TestSMTPMessageCutOffWhileItIsSentIsNotUnconfirmed(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, settings := f.server(Plain)
	message, err := f.mail.compose(mailbox, "sam@example.com", arrived)
	if err != nil {
		t.Fatal(err)
	}
	for writes := range 50 {
		conn, err := net.Dial("tcp", net.JoinHostPort(settings.Host, strconv.Itoa(settings.Port)))
		if err != nil {
			t.Fatal(err)
		}
		err = f.mail.session(t.Context(), &breaking{conn, writes}, nil, settings, "sam@example.com", message)
		conn.Close()
		sent := len(server.Messages())
		// Four writes are commands, and the message takes several.
		if err == nil && sent == 1 && writes > 5 {
			return
		}
		if failed := failure(t, err); failed.Unconfirmed || failed.Recipient || sent != 0 {
			t.Fatalf("a message whose connection breaks after %d writes: failure %+v, messages taken %d; want Unconfirmed and Recipient false and none taken", writes, failed, sent)
		}
	}
	t.Error("no message was sent over a connection that takes 49 writes")
}

// One message that is not confirmed may arrive all the same, and a row of them
// shows a server that confirms none. An address rejected alone says nothing
// about the server's other answers; any other result ends the row.
func TestUnconfirmedMessagesInARowAreCounted(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, settings := f.server(smtptest.StartTLS)
	server.Refuse("gone@example.com", "550 5.1.1 No such user")
	save := func(settings Settings) {
		t.Helper()
		if err := f.mail.Save(settings, ""); err != nil {
			t.Fatal(err)
		}
	}
	save(settings)
	for i, step := range []struct {
		what    string
		to      string
		mute    bool
		refusal string
		want    int
	}{
		{"is confirmed", "sam@example.com", false, "", 0},
		{"is not confirmed", "sam@example.com", true, "", 1},
		{"is not confirmed", "sam@example.com", true, "", 2},
		{"has an address that the server rejects", "gone@example.com", true, "", 2},
		{"has an address that no server is asked about", "sam at example", true, "", 2},
		{"is not confirmed", "sam@example.com", true, "", 3},
		{"is confirmed", "sam@example.com", false, "", 0},
		{"is not confirmed", "sam@example.com", true, "", 1},
		{"fails as every message does", "sam@example.com", false, "554 5.7.1 Relaying denied", 0},
	} {
		server.Mute(step.mute)
		server.RefuseAll(step.refusal)
		err := f.mail.Send(t.Context(), step.to, arrived)
		if got := f.mail.Row.Unconfirmed(); got != step.want {
			t.Errorf("step %d, a message that %s: error %v, Unconfirmed %d, want %d", i, step.what, err, got, step.want)
		}
	}
	// It counts whatever took the message, and an attempt while email is off
	// is none.
	f.provider.Late = true
	save(Settings{Way: Graph, From: mailbox})
	if err := f.mail.Send(t.Context(), "sam@example.com", arrived); f.mail.Row.Unconfirmed() != 1 {
		t.Errorf("a message that Microsoft answers with 504: error %v, Unconfirmed %d, want 1", err, f.mail.Row.Unconfirmed())
	}
	save(Settings{})
	if err := f.mail.Send(t.Context(), "sam@example.com", arrived); !errors.Is(err, ErrOff) || f.mail.Row.Unconfirmed() != 0 {
		t.Errorf("a message while email is off: error %v, Unconfirmed %d, want ErrOff and 0", err, f.mail.Row.Unconfirmed())
	}
}

// After a start nothing is known of the server until a message is confirmed, is
// not confirmed, or fails as every message does. An address rejected alone and
// a caller that leaves say nothing about it.
func TestServerIsUnknownUntilAMessageHasAResult(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, settings := f.server(smtptest.StartTLS)
	server.Refuse("gone@example.com", "550 5.1.1 No such user")
	if err := f.mail.Save(settings, ""); err != nil {
		t.Fatal(err)
	}
	left, leave := context.WithCancel(t.Context())
	leave()
	for _, tt := range []struct {
		what, refusal string
		mute          bool
	}{
		{"is confirmed", "", false},
		{"is not confirmed", "", true},
		{"fails as every message does", "554 5.7.1 Relaying denied", false},
	} {
		f.mail = f.open()
		server.Mute(tt.mute)
		server.RefuseAll(tt.refusal)
		rejected, abandoned := f.mail.Send(t.Context(), "gone@example.com", arrived), f.mail.Send(left, "sam@example.com", arrived)
		if rejected == nil || abandoned == nil || f.mail.Row.Tried() {
			t.Errorf("after a start, a message whose address is rejected and one whose caller has left: errors %v and %v, Tried %v; want both errors and false", rejected, abandoned, f.mail.Row.Tried())
		}
		if err := f.mail.Send(t.Context(), "sam@example.com", arrived); !f.mail.Row.Tried() {
			t.Errorf("after a message that %s: error %v, Tried false, want true", tt.what, err)
		}
	}
}

// over is a context that ends, for the reason err, as its message has a result.
type over struct {
	context.Context
	err error
}

func (o over) Err() error { return o.err }

// A caller that leaves, as a browser that closes the page of the test message,
// gives the server no time to answer. The message then neither counts in the row
// nor ends it, whether or not the server has it. One that had all its time
// counts, and so does an answer that came as the caller left.
func TestMessageWhoseCallerLeavesChangesNoRow(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if err := f.mail.Save(Settings{Way: Graph, From: mailbox}, ""); err != nil {
		t.Fatal(err)
	}
	f.provider.Late = true
	if err := f.mail.Send(over{t.Context(), context.DeadlineExceeded}, "sam@example.com", arrived); f.mail.Row.Unconfirmed() != 1 {
		t.Fatalf("a message that is not confirmed by its deadline: error %v, Unconfirmed %d, want 1", err, f.mail.Row.Unconfirmed())
	}
	f.provider.Late = false
	f.provider.Stalled.Store(true)
	gone, leave := context.WithCancel(t.Context())
	defer leave()
	for _, tt := range []struct {
		what        string
		ctx         context.Context
		unconfirmed bool
	}{
		{"once the server has it", httptrace.WithClientTrace(gone, &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { leave() }}), true},
		{"before it is sent", gone, false},
	} {
		if failed := failure(t, f.mail.Send(tt.ctx, "sam@example.com", arrived)); failed.Unconfirmed != tt.unconfirmed || f.mail.Row.Unconfirmed() != 1 {
			t.Errorf("a message whose caller leaves %s, after one that was not confirmed: failure %+v, Unconfirmed %d; want Unconfirmed %v, and still 1", tt.what, failed, f.mail.Row.Unconfirmed(), tt.unconfirmed)
		}
	}
	f.provider.Stalled.Store(false)
	if err := f.mail.Send(over{t.Context(), context.Canceled}, "sam@example.com", arrived); err != nil || f.mail.Row.Unconfirmed() != 0 {
		t.Errorf("a message that is confirmed as its caller leaves: error %v, Unconfirmed %d, want none and 0", err, f.mail.Row.Unconfirmed())
	}
}

// A 4xx reply asks for an unstated wait and a 5xx does not. A greeting other
// than 220 counts like any other reply.
func TestSMTPTemporaryReplyAsksToWait(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, settings := f.server(Plain)
	asked := func(what string, failed *Failure, want bool) {
		t.Helper()
		wait, waits := errors.AsType[*pace.Wait](failed)
		if waits != want || waits && wait.For != pace.Unstated {
			t.Errorf("%s: failure %+v, a request to wait %v (%+v); want one for %v: %v", what, failed, waits, wait, pace.Unstated, want)
		}
	}
	if err := f.mail.Save(settings, ""); err != nil {
		t.Fatal(err)
	}
	// alone is a refusal of this recipient, and later one that may pass. Only
	// the two statuses that speak of a mailbox are both: a mailbox that is
	// full or disabled holds back nobody else's email.
	const everyone, alone, later = 0, 1, 2
	for _, tt := range []struct {
		line    string
		wait    bool
		refused int
	}{
		{"451 4.3.0 Try again later", true, everyone},
		{"450 4.2.0 Greylisted", true, everyone},
		{"400 4.0.0 Not now", true, everyone},
		{"450 4.2.1 Mailbox disabled", false, later},
		{"452 4.2.2 Mailbox full", false, later},
		{"452-4.2.2 The mailbox is full.\r\n452 4.2.2 Ask its owner to delete something.", false, later},
		{"452 4.3.1 The disk of the server is full", true, everyone},
		{"452 Mailbox full", true, everyone},
		{"450 4.2.10 A status of the future", true, everyone},
		{"421 4.2.1 Closing the connection", true, everyone},
		{"500 5.5.1 Unrecognized command", false, alone},
		{"550 5.1.1 User unknown", false, alone},
		{"552 5.2.2 Mailbox full", false, alone},
		{"554 5.7.1 Relay access denied", false, everyone},
	} {
		// As the answer to the address, and to the message.
		for what, refuse := range map[string]func(line string){
			"to the recipient": func(line string) { server.Refuse("sam@example.com", line) },
			"to the message":   server.RefuseAll,
		} {
			refuse(tt.line)
			failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived))
			asked("server response "+what+" "+tt.line, failed, tt.wait)
			if failed.Recipient != (tt.refused != everyone) || failed.Later != (tt.refused == later) || !strings.Contains(failed.Words, "Server response: "+tt.line[:3]+" ") {
				t.Errorf("server response %s %s: failure %+v; want Recipient %v, Later %v and the reply code in Words", what, tt.line, failed, tt.refused != everyone, tt.refused == later)
			}
			if text := "the recipient's mailbox takes no message for now (" + tt.line[:3] + ")"; tt.refused == later && failed.Error() != text {
				t.Errorf("server response %s %s: error %q, want %q", what, tt.line, failed.Error(), text)
			}
			refuse("")
		}
	}

	for _, tt := range []struct {
		greeting string
		wait     bool
	}{
		{"421 4.7.0 Too many connections", true},
		{"554 5.7.1 No service for you", false},
	} {
		if err := f.mail.Save(f.mute(Plain, tt.greeting), ""); err != nil {
			t.Fatal(err)
		}
		failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived))
		if words := "the SMTP server refused the connection. Server response: " + tt.greeting; failed.Recipient || failed.Words != words || failed.Error() != "the SMTP server refused the connection ("+tt.greeting[:3]+")" {
			t.Errorf("greeting %s: failure %+v, error %v; want Recipient false, %q in Words and only the reply code in the error", tt.greeting, failed, failed, words)
		}
		asked("greeting "+tt.greeting, failed, tt.wait)
	}

	// A server that offers STARTTLS and then refuses it is quoted the same
	// way, and its 4xx asks to wait.
	if err := f.mail.Save(f.mute(StartTLS, "220 mail.example.test ESMTP", "250-mail.example.test\r\n250 STARTTLS", "454 4.7.0 TLS not available"), ""); err != nil {
		t.Fatal(err)
	}
	failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived))
	if words := "the SMTP server refused STARTTLS. Server response: 454 4.7.0 TLS not available"; failed.Recipient || failed.Words != words {
		t.Errorf("STARTTLS refused with 454: failure %+v; want Recipient false and %q in Words", failed, words)
	}
	asked("STARTTLS refused with 454", failed, true)
}

// The cut falls between two characters.
func TestLongSMTPReplyIsCutOnThePage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, settings := f.server(Plain)
	if err := f.mail.Save(settings, ""); err != nil {
		t.Fatal(err)
	}
	const start = "the SMTP server rejected the recipient. Server response: 550 "
	for _, tt := range []struct{ what, reply, shown string }{
		{"a reply of 300 bytes", "5.1.1 " + strings.Repeat("x", 294), "5.1.1 " + strings.Repeat("x", 294)},
		{"a reply of 301 bytes", "5.1.1 " + strings.Repeat("x", 295), "5.1.1 " + strings.Repeat("x", 294)},
		{"a reply of 5,000 bytes", "5.1.1 " + strings.Repeat("x", 4994), "5.1.1 " + strings.Repeat("x", 294)},
		// The 300th byte is the first half of a character of two bytes.
		{"a reply cut inside a character", "5.1.1 a" + strings.Repeat("\u00e9", 400), "5.1.1 a" + strings.Repeat("\u00e9", 146)},
	} {
		server.Refuse("sam@example.com", "550 "+tt.reply)
		failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived))
		if !failed.Recipient || failed.Words != start+tt.shown || failed.Error() != "the message was refused (550)" {
			t.Errorf("%s: failure with %d bytes of the reply in Words, error %v; want Recipient true, the first %d bytes of the reply and only the reply code in the error. Words: %q",
				tt.what, len(failed.Words)-len(start), failed, len(tt.shown), failed.Words)
		}
	}
}

// A rejection of the registration itself has the status of a rejected
// recipient. Taken for one, every message would be skipped and lost.
func TestRejectedRegistrationIsNoRejectedRecipient(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if err := f.mail.Save(Settings{Way: Graph, From: mailbox}, ""); err != nil {
		t.Fatal(err)
	}
	f.provider.Tenant = "another tenant"
	if failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived)); failed.Recipient ||
		failed.Words != "Microsoft rejected the app registration. See the Microsoft 365 page." || !strings.HasSuffix(failed.Error(), "Microsoft returned 400 invalid_request") {
		t.Errorf("a tenant that rejects the registration: failure %+v, error %v; want Recipient false, the registration in Words and Microsoft's code in the error", failed, failed)
	}
}

// The message is sent as the mailbox the registration has a role for, and
// Microsoft's rejections are classified.
func TestSendThroughMicrosoft365(t *testing.T) {
	t.Parallel()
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
		t.Fatalf("Exchange Online received %+v, want one message from the mailbox to sam@example.com", sent)
	}
	// The same message an SMTP server receives, with CRLF line endings.
	if p := read(t, sent[0].Message); p.header.Get("Subject") != arrived.Subject || !strings.Contains(p.plain, "Guest: Jane Doe") || !bytes.Contains(sent[0].Message, []byte("\r\n\r\n--=_a_")) {
		t.Errorf("the message sent through Microsoft 365 lacks the subject, the facts or CRLF line endings: %s", sent[0].Message)
	}
	// The token lists no send permission: Exchange Online's mailbox role
	// grants it.
	if grant := f.m365.Grant(); len(grant.Permissions) != 0 {
		t.Errorf("permissions in the token of the registration: %v, want none", grant.Permissions)
	}

	// An undeliverable address fails only that message.
	f.provider.Undeliverable = "sam@example.com"
	if failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived)); !failed.Recipient || failed.Words != "Microsoft Graph rejected the message (ErrorInvalidRecipients)." ||
		failed.Error() != "the message was refused (400)" {
		t.Errorf("an undeliverable recipient: failure %+v, error %v; want Recipient true, ErrorInvalidRecipients in Words and status 400 in the error", failed, failed)
	}
	f.provider.Undeliverable = ""
	// A mailbox the registration has no role for, and one that does not
	// exist in the tenant.
	save("ceo@example.com")
	if failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived)); failed.Recipient || !strings.HasPrefix(failed.Words, "Microsoft Graph denied sending as ceo@example.com. The app registration requires the Exchange Online application role Application Mail.Send") {
		t.Errorf("sending as a mailbox without the role: failure %+v, want Recipient false and the required role in Words", failed)
	}
	save("nobody@example.com")
	if failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived)); failed.Recipient || failed.Words != "mailbox nobody@example.com was not found in the tenant." {
		t.Errorf("sending as a mailbox that is not in the tenant: failure %+v, want Recipient false and \"mailbox nobody@example.com was not found in the tenant.\" in Words", failed)
	}
	// Microsoft unavailable.
	save(mailbox)
	f.idp.Close()
	if failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived)); failed.Recipient || failed.Words != "Microsoft did not respond, or returned an unexpected response." {
		t.Errorf("Microsoft unreachable: failure %+v, want Recipient false and \"Microsoft did not respond, or returned an unexpected response.\" in Words", failed)
	}
	if len(f.provider.Mail()) != 1 {
		t.Errorf("Exchange Online received %d messages, want 1", len(f.provider.Mail()))
	}
}

// Microsoft Graph refuses one message or its recipient with 400, 413 or 422,
// and the next message may still go, as after a 504, with which a message may
// have been sent. Anything else concerns them all: taken for one message's,
// it would skip and lose each message in turn.
func TestGraphRefusalOfOneMessageDoesNotBlockTheNext(t *testing.T) {
	t.Parallel()
	// The tenant's Exchange Online refuses every message with this status.
	var status atomic.Int32
	f := &fixture{t: t, dir: t.TempDir()}
	f.provider, f.idp, _ = m365test.Tenant(t, f.dir, func(tenant http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/sendMail") {
				tenant.ServeHTTP(w, r)
				return
			}
			// Read first, as in the stand-in's sendMail.
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(int(status.Load()))
			_, _ = io.WriteString(w, `{"error":{"code":"Some_Code","message":"Some words."}}`)
		})
	}, true)
	f.mail = f.open()
	if err := f.mail.Save(Settings{Way: Graph, From: mailbox}, ""); err != nil {
		t.Fatal(err)
	}
	const rejected, returned = "Microsoft Graph rejected the message (Some_Code).", "Microsoft Graph returned Some_Code."
	for _, tt := range []struct {
		status             int
		alone, unconfirmed bool
		words              string
	}{
		{http.StatusBadRequest, true, false, rejected},
		{http.StatusRequestEntityTooLarge, true, false, rejected},
		{http.StatusUnprocessableEntity, true, false, rejected},
		{http.StatusConflict, false, false, returned},
		{http.StatusGone, false, false, returned},
		{http.StatusServiceUnavailable, false, false, "Microsoft returned an error (503). Try again later."},
		{http.StatusGatewayTimeout, false, true, "Microsoft did not confirm the message. It may have been delivered."},
	} {
		status.Store(int32(tt.status))
		failed := failure(t, f.mail.Send(t.Context(), "sam@example.com", arrived))
		if failed.Recipient != tt.alone || failed.Unconfirmed != tt.unconfirmed || failed.Words != tt.words {
			t.Errorf("a message that Microsoft Graph answers with the status %d: failure %+v; want Recipient %v, Unconfirmed %v and the Words %q", tt.status, failed, tt.alone, tt.unconfirmed, tt.words)
		}
	}
}

// From and alerts are checked on save and on load. A non-ASCII recipient
// fails only its message, contacting no server.
func TestAddressesAreASCIIOnly(t *testing.T) {
	t.Parallel()
	f := setup(t)
	server, good := f.server(Plain)
	const hint = " must be ASCII. Enter an internationalized domain in its xn-- form."
	for _, tt := range []struct {
		what, want string
		edit       func(*Settings)
	}{
		{"a From address with a non-ASCII name", "From address" + hint, func(s *Settings) { s.From = "b\u00fcro@example.com" }},
		{"a From address with a non-ASCII domain", "From address" + hint, func(s *Settings) { s.From = "visitors@b\u00fccher.example" }},
		{"an alerts address with a non-ASCII domain", "Alert email address" + hint, func(s *Settings) { s.Alerts = "it@b\u00fccher.example" }},
		{"an alerts address with a non-ASCII name, while email is off", "Alert email address" + hint, func(s *Settings) { s.Way, s.Alerts = Off, "zo\u00eb@example.com" }},
	} {
		settings := good
		tt.edit(&settings)
		if err := f.mail.Save(settings, ""); errorText(err) != tt.want {
			t.Errorf("saving %s: error %v, want the Problem %q", tt.what, err, tt.want)
		}
	}
	if _, err := os.Stat(filepath.Join(f.dir, settingsFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a rejected save wrote the settings file: Stat returned %v, want a not-exist error", err)
	}

	// The same domain in its ASCII form is accepted.
	named := good
	named.From, named.Alerts = "visitors@xn--bcher-kva.example", "it@xn--bcher-kva.example"
	if err := f.mail.Save(named, ""); err != nil {
		t.Fatalf("saving a From address and an alerts address with a domain in its xn-- form: %v", err)
	}
	failed := failure(t, f.mail.Send(t.Context(), "zo\u00eb@example.com", arrived))
	if !failed.Recipient || failed.Words != "the recipient address"+hint || failed.Error() != "the recipient address cannot be mailed" {
		t.Errorf("sending to an address that is not ASCII: failure %+v, error %v; want Recipient true, the reason in Words and no address in the error", failed, failed)
	}
	if got := len(server.Messages()); got != 0 {
		t.Errorf("the server received %d messages for a recipient whose address is not ASCII, want 0", got)
	}
	if err := f.mail.Send(t.Context(), "zoe@example.com", arrived); err != nil || len(server.Messages()) != 1 {
		t.Errorf("sending to an ASCII address afterwards: error %v, %d messages received; want no error and 1 message", err, len(server.Messages()))
	}

	// The same rule at startup. In JSON, \u00fc is the letter itself.
	for what, stored := range map[string]string{
		"From address":   `{"way":"graph","from":"b\u00fcro@example.com"}`,
		"alerts address": `{"alerts":"it@b\u00fccher.example"}`,
	} {
		if err := os.WriteFile(filepath.Join(f.dir, settingsFile), []byte(stored), 0o600); err != nil {
			t.Fatal(err)
		}
		if loaded := f.open(); loaded.On() || loaded.Fault() == nil || !strings.Contains(loaded.Fault().Error(), hint) {
			t.Errorf("startup with a stored %s that is not ASCII: settings %+v, fault %v; want email off and a fault that says the address must be ASCII", what, loaded.Settings(), loaded.Fault())
		}
	}
}

// The Notifications page accepts a From address with / ? # or %.
func TestSendThroughMicrosoft365AsMailboxWithPathCharacters(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if err := f.mail.Save(Settings{Way: Graph, From: oddbox}, ""); err != nil {
		t.Fatalf("saving the From address %s: %v", oddbox, err)
	}
	if err := f.mail.Send(t.Context(), "sam@example.com", arrived); err != nil {
		t.Fatalf("sending as the mailbox %s: %v, want the message accepted", oddbox, err)
	}
	sent := f.provider.Mail()
	if len(sent) != 1 || sent[0].Mailbox != oddbox || sent[0].To != "sam@example.com" {
		t.Fatalf("Exchange Online received %+v, want one message from the mailbox %s to sam@example.com", sent, oddbox)
	}
	if from, err := mail.ParseAddress(read(t, sent[0].Message).header.Get("From")); err != nil || from.Address != oddbox {
		t.Errorf("From header of the message: %+v, error %v; want the address %s", from, err, oddbox)
	}
}

func TestHeaderLineIsValidUTF8(t *testing.T) {
	t.Parallel()
	got := line("Jane\xff Doe\x01 of Example")
	control := func(r rune) bool { return r < ' ' || r == 0x7F }
	if strings.ToValidUTF8(got, "") != got || strings.ContainsFunc(got, control) {
		t.Errorf("line returned %q, want valid UTF-8 without control characters", got)
	}
}
