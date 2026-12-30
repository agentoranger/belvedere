package email

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	htmltemplate "html/template"
	"image"
	// A logo is decoded only for its format and dimensions, never rendered.
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// Look is the sender's branding for a message.
type Look struct {
	// Organization is the sender name; empty means the application name.
	Organization string
	// Accent is the #RRGGBB color of the band atop a message; empty means
	// the application's color.
	Accent string
	// Logo is the logo file. A PNG, JPEG or GIF of at most MaxLogo bytes
	// is embedded; otherwise the organization name is shown as text.
	Logo []byte
}

// MaxLogo is the maximum size in bytes of a logo embedded in a message.
const MaxLogo = 200 << 10

// The maximum display size of a logo, in pixels.
const logoWidth, logoHeight = 240, 48

// Fact is one labeled value in a letter.
type Fact struct {
	Label, Value string
}

// Letter is the text of one message; every letter shares one layout.
type Letter struct {
	// Preview is what a message list shows next to Subject.
	Subject string
	Preview string
	// Heading is the one-line summary, Lines the paragraphs below it, Facts
	// the details, and Note a final, less prominent line.
	Heading string
	Lines   []string
	Facts   []Fact
	Note    string
}

// Test returns the letter an Administrator sends to check delivery and how a
// message looks.
func Test() Letter {
	return Letter{
		Subject: "Test email from " + brand.Name,
		Preview: "Email delivery is configured and working.",
		Heading: "Email delivery is working",
		Lines: []string{
			"This is a test email. An Administrator sent it from the Notifications page to verify email delivery and formatting.",
		},
		Facts: []Fact{{"Sent by", brand.Name}, {"Reason", "Test from the Notifications page"}},
		Note:  "No action is required.",
	}
}

// defaultAccent replaces an accent that is not a six-digit color. Like every
// message color it is neither pure white nor pure black, so the message stays
// readable in a client that inverts colors for dark mode.
const defaultAccent = "#15364F"

// Conditional comments for classic Outlook (Word's engine), the only client
// that reads them: they set the pixel density and a fixed-width table, as
// Outlook ignores the layout's width. html/template drops comments, so these
// are passed as data.
const (
	outlookHead  = `<!--[if mso]><xml><o:OfficeDocumentSettings><o:PixelsPerInch>96</o:PixelsPerInch></o:OfficeDocumentSettings></xml><![endif]-->`
	outlookOpen  = `<!--[if mso]><table role="presentation" width="600" align="center" cellpadding="0" cellspacing="0" border="0"><tr><td><![endif]-->`
	outlookClose = `<!--[if mso]></td></tr></table><![endif]-->`
)

// picture is the logo embedded in a message.
type picture struct {
	// Source is the cid: URL of the MIME part that holds the logo.
	Source        htmltemplate.URL
	Width, Height int

	id, kind string
	body     []byte
}

// page is the data for the two templates.
type page struct {
	Letter
	Organization string
	// Sender is the sender name shown in the last line.
	Sender string
	Accent string
	Logo   *picture
	// Head, Open and Close are the Outlook conditional comments.
	Head, Open, Close htmltemplate.HTML
}

// drawn returns the logo to embed, at its display size, or nil if it is not
// a small enough PNG, JPEG or GIF: the formats that every mail client shows.
func drawn(logo []byte, id string) *picture {
	if len(logo) == 0 || len(logo) > MaxLogo {
		return nil
	}
	facts, kind, err := image.DecodeConfig(bytes.NewReader(logo))
	if err != nil || kind != "png" && kind != "jpeg" && kind != "gif" || facts.Width < 1 || facts.Height < 1 {
		return nil
	}
	width, height := facts.Width, facts.Height
	if height > logoHeight {
		width, height = max(width*logoHeight/height, 1), logoHeight
	}
	if width > logoWidth {
		width, height = logoWidth, max(height*logoWidth/width, 1)
	}
	return &picture{Source: htmltemplate.URL("cid:" + id), Width: width, Height: height, id: id, kind: kind, body: logo}
}

// line makes text a single header line: invalid UTF-8 and control
// characters become spaces.
func line(text string) string {
	valid := strings.ToValidUTF8(text, " ")
	clean, ok := visit.Line(valid)
	if !ok {
		clean = strings.Join(strings.FieldsFunc(valid, func(r rune) bool { return r < ' ' || r == 0x7F }), " ")
	}
	return clean
}

// fold folds a header into lines of at most 76 characters where it has a
// space to break at; each continuation line starts with that space.
func fold(header string) string {
	var b strings.Builder
	for len(header) > 76 {
		at := strings.LastIndexByte(header[:77], ' ')
		if at <= 0 {
			if at = strings.IndexByte(header[76:], ' '); at < 0 {
				break
			}
			at += 76
		}
		b.WriteString(header[:at])
		b.WriteString("\r\n")
		header = header[at:]
	}
	b.WriteString(header)
	return b.String()
}

func (s *Service) compose(from, to string, letter Letter) ([]byte, error) {
	return s.message(from, to, letter, s.look(), s.now(), strings.ToLower(rand.Text()))
}

// message builds the complete message: headers, plain text, HTML and any
// logo. id makes the Message-ID, the logo's Content-ID and the boundaries.
func (s *Service) message(from, to string, letter Letter, look Look, now time.Time, id string) ([]byte, error) {
	if look.Organization = line(look.Organization); look.Organization == "" {
		look.Organization = brand.Name
	}
	if !web.ValidColor(look.Accent) {
		look.Accent = defaultAccent
	}
	letter.Subject = line(letter.Subject)
	domain := from[strings.LastIndexByte(from, '@')+1:]
	data := page{
		Letter: letter, Organization: look.Organization, Sender: brand.Name, Accent: strings.ToUpper(look.Accent),
		Logo: drawn(look.Logo, "logo."+id+"@"+domain),
		Head: outlookHead, Open: outlookOpen, Close: outlookClose,
	}
	if look.Organization != brand.Name {
		data.Sender = brand.Name + " for " + look.Organization
	}
	var plain, rich bytes.Buffer
	if err := s.text.ExecuteTemplate(&plain, "mail.txt", data); err != nil {
		return nil, err
	}
	if err := s.html.ExecuteTemplate(&rich, "mail.html", data); err != nil {
		return nil, err
	}

	var b bytes.Buffer
	header := func(name, value string) {
		b.WriteString(fold(name + ": " + value))
		b.WriteString("\r\n")
	}
	header("From", (&mail.Address{Name: look.Organization, Address: from}).String())
	header("To", "<"+to+">")
	header("Subject", mime.QEncoding.Encode("utf-8", letter.Subject))
	header("Date", now.Format(time.RFC1123Z))
	header("Message-ID", "<"+id+"@"+domain+">")
	header("MIME-Version", "1.0")
	// An automated message: no out-of-office reply should answer it.
	header("Auto-Submitted", "auto-generated")
	header("X-Auto-Response-Suppress", "All")

	// Plain text first and HTML last: a client shows the last part it
	// supports. The logo belongs to the HTML and is wrapped with it.
	whole := multipart.NewWriter(&b)
	if err := whole.SetBoundary("=_a_" + id); err != nil {
		return nil, err
	}
	header("Content-Type", `multipart/alternative; boundary="`+whole.Boundary()+`"`)
	b.WriteString("\r\n")
	if err := printed(whole, "text/plain", plain.Bytes()); err != nil {
		return nil, err
	}
	if data.Logo == nil {
		if err := printed(whole, "text/html", rich.Bytes()); err != nil {
			return nil, err
		}
		if err := whole.Close(); err != nil {
			return nil, err
		}
		return b.Bytes(), nil
	}
	var related bytes.Buffer
	with := multipart.NewWriter(&related)
	if err := with.SetBoundary("=_r_" + id); err != nil {
		return nil, err
	}
	if err := printed(with, "text/html", rich.Bytes()); err != nil {
		return nil, err
	}
	part, err := with.CreatePart(textproto.MIMEHeader{
		"Content-Type": {"image/" + data.Logo.kind}, "Content-Transfer-Encoding": {"base64"},
		"Content-ID": {"<" + data.Logo.id + ">"}, "Content-Disposition": {`inline; filename="logo.` + data.Logo.kind + `"`},
	})
	if err != nil {
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(data.Logo.body)
	for len(encoded) > 76 {
		fmt.Fprintf(part, "%s\r\n", encoded[:76])
		encoded = encoded[76:]
	}
	fmt.Fprintf(part, "%s\r\n", encoded)
	if err := with.Close(); err != nil {
		return nil, err
	}
	// Folded by hand: nothing else folds this long header.
	part, err = whole.CreatePart(textproto.MIMEHeader{"Content-Type": {`multipart/related; type="text/html";` + "\r\n" + ` boundary="` + with.Boundary() + `"`}})
	if err != nil {
		return nil, err
	}
	if _, err := part.Write(related.Bytes()); err != nil {
		return nil, err
	}
	if err := whole.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// printed adds a UTF-8 quoted-printable text part: lines of at most 76
// characters ending in CRLF, whatever the text's own line endings.
func printed(to *multipart.Writer, kind string, text []byte) error {
	part, err := to.CreatePart(textproto.MIMEHeader{"Content-Type": {kind + "; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
	if err != nil {
		return err
	}
	encoder := quotedprintable.NewWriter(part)
	if _, err := encoder.Write(text); err != nil {
		return err
	}
	return encoder.Close()
}
