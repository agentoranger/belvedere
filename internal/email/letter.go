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
	_ "image/png"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"regexp"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/visit"
)

// Look is the sender's branding for a message.
type Look struct {
	// Organization is the sender name. If empty, the application name is
	// used.
	Organization string
	// Accent is the organization's accent color, as #RRGGBB, used for the
	// band at the top of a message. If empty, the application's color is
	// used.
	Accent string
	// Logo is the organization's logo file content, or nil. A PNG or GIF of
	// at most MaxLogo bytes is embedded in the message. Otherwise the
	// organization name is shown as text instead.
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

// Letter is the content of one message. Every letter uses the same layout:
// only this text changes.
type Letter struct {
	// Subject is the subject line, and Preview the preview text that a
	// message list shows next to it.
	Subject string
	Preview string
	// Heading is the one-line summary, Lines the paragraphs below it, Facts
	// the details, and Note a final, less prominent line.
	Heading string
	Lines   []string
	Facts   []Fact
	Note    string
}

// Test returns the letter an Administrator sends to verify that email
// delivery works and to see how a message looks in the recipient's client.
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

// defaultAccent is the accent color of a message where the organization's
// own is not a six-digit color. Like the other colors of a message, it is
// neither pure white nor pure black, so that the message stays readable in
// a client that inverts colors for dark mode.
const defaultAccent = "#15364F"

var color = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)

// Conditional comments for classic Outlook, which renders with Word's
// engine and is the only client that reads them. They set the pixel
// density and wrap the layout in a fixed-width table, because Outlook
// ignores the layout's own width. html/template drops comments, so these
// are passed to the template as data.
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

// drawn returns the logo in a form a message can embed, or nil if it is
// not a small enough PNG or GIF. The size is the display size.
func drawn(logo []byte, id string) *picture {
	if len(logo) == 0 || len(logo) > MaxLogo {
		return nil
	}
	facts, kind, err := image.DecodeConfig(bytes.NewReader(logo))
	if err != nil || kind != "png" && kind != "gif" || facts.Width < 1 || facts.Height < 1 {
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

// fold folds a header into lines of at most 76 characters where it has
// spaces to break at. Each continuation line starts with the space where
// the header was broken.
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

// compose builds one message from one address to another.
func (s *Service) compose(from, to string, letter Letter) ([]byte, error) {
	return s.message(from, to, letter, s.look(), s.now(), strings.ToLower(rand.Text()))
}

// message builds the complete message: its headers, the letter as plain
// text, the letter as HTML and, if there is a suitable one, the logo the
// HTML shows. id is used for the Message-ID, the logo's Content-ID and the
// MIME boundaries.
func (s *Service) message(from, to string, letter Letter, look Look, now time.Time, id string) ([]byte, error) {
	if look.Organization = line(look.Organization); look.Organization == "" {
		look.Organization = brand.Name
	}
	if !color.MatchString(look.Accent) {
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
		// Close writes the closing boundary, so call it before returning
		// the buffer.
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
	// This header is long and is folded by hand, because nothing else
	// folds it.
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

// printed adds a text part in UTF-8 with quoted-printable encoding: lines
// of at most 76 characters that end in CRLF, whatever the text's own line
// endings were.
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
