package email

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	htmltemplate "html/template"
	"image"
	// A logo is read for its kind and its size, and never drawn.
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

// Look is whose message it is and how it is dressed.
type Look struct {
	// Organization is the name a message is from; the application's where
	// none is set.
	Organization string
	// Accent is the organization's accent color, as #RRGGBB: the band a
	// message opens with. The application's own where it is none.
	Accent string
	// Logo is the organization's logo as its file holds it, or nothing. A
	// PNG or a GIF of at most MaxLogo bytes rides inside the message; with
	// anything else the name stands in type.
	Logo []byte
}

// MaxLogo is the most bytes a logo may have to ride inside a message.
const MaxLogo = 200 << 10

// The box a logo is shown in, in pixels.
const logoWidth, logoHeight = 240, 48

// Fact is one line of what a letter states: what it is, and what it is.
type Fact struct {
	Label, Value string
}

// Letter is what one message says. The layout is the same for every
// letter: only these words change.
type Letter struct {
	// Subject is the subject line, and Preview the line a list of messages
	// shows beside it.
	Subject string
	Preview string
	// Heading is the one line that says it, Lines the paragraphs under it,
	// Facts the particulars, and Note a last, quieter line.
	Heading string
	Lines   []string
	Facts   []Fact
	Note    string
}

// Test is the letter an Administrator sends to see that email works, and
// how a message looks where it is read.
func Test() Letter {
	return Letter{
		Subject: "A test message from " + brand.Name,
		Preview: "Email is set up and working.",
		Heading: "Email is working",
		Lines: []string{
			"This is a test message. An Administrator sent it from the Notifications page to see that messages leave, and how they look where they are read.",
		},
		Facts: []Fact{{"Sent by", brand.Name}, {"Asked for", "A test from the Notifications page"}},
		Note:  "Nothing needs to be done.",
	}
}

// The colors of a message that are not the organization's. None is pure
// white or pure black, which a reader that turns colors around for the dark
// leaves readable.
const defaultAccent = "#15364F"

var color = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)

// What classic Outlook, which draws with Word's engine, is told in comments
// only it reads: the scale of a pixel, and a table of a fixed width around
// a layout whose own width it does not keep to. A template cannot hold
// them, since a comment in one is dropped, so they are handed to it.
const (
	outlookHead  = `<!--[if mso]><xml><o:OfficeDocumentSettings><o:PixelsPerInch>96</o:PixelsPerInch></o:OfficeDocumentSettings></xml><![endif]-->`
	outlookOpen  = `<!--[if mso]><table role="presentation" width="600" align="center" cellpadding="0" cellspacing="0" border="0"><tr><td><![endif]-->`
	outlookClose = `<!--[if mso]></td></tr></table><![endif]-->`
)

// picture is the logo inside a message.
type picture struct {
	// Source names the part of the message that holds it.
	Source        htmltemplate.URL
	Width, Height int

	id, kind string
	body     []byte
}

// page is what the two templates are filled with.
type page struct {
	Letter
	Organization string
	// Sender is who the last line says the message is from.
	Sender string
	Accent string
	Logo   *picture
	// Head, Open and Close are Outlook's comments.
	Head, Open, Close htmltemplate.HTML
}

// drawn returns a logo as a message can carry it, or nil: a PNG or a GIF
// that is small enough, with the size it is shown at.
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

// line makes a text one line of a header: whatever cannot be seen is a
// space.
func line(text string) string {
	clean, ok := visit.Line(strings.ToValidUTF8(text, " "))
	if !ok {
		clean = strings.Join(strings.FieldsFunc(text, func(r rune) bool { return r < ' ' || r == 0x7F }), " ")
	}
	return clean
}

// fold writes a header as lines of at most 76 characters where it has the
// spaces for it. What follows a break begins with the space it broke at.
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

// compose writes one message from an address to an address.
func (s *Service) compose(from, to string, letter Letter) ([]byte, error) {
	return s.message(from, to, letter, s.look(), s.now(), strings.ToLower(rand.Text()))
}

// message is the message itself: its headers, the letter as plain text, the
// letter as HTML and, where there is one that fits, the logo the HTML
// shows. The id makes the message's own ID and the lines between its parts.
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
	// A machine's message: nobody's absence answers it.
	header("Auto-Submitted", "auto-generated")
	header("X-Auto-Response-Suppress", "All")

	// The plain text first and the HTML last: a reader shows the last part
	// it can. The logo belongs to the HTML and is wrapped with it.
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
		// The last line is written by the close, so that comes first.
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
	// The header is long, and broken here, since nothing else folds it.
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

// printed adds a part of text, in UTF-8 and quoted-printable: lines of at
// most 76 characters that end as a message's lines do, whatever the text's
// own were.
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
