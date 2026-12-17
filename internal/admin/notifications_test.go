package admin

import (
	"bytes"
	"image"
	"image/png"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/smtptest"
	"github.com/agentoranger/belvedere/internal/store"
)

// An Administrator configures email delivery and sends a test email to
// verify it, through an SMTP server and through Microsoft 365.
func TestMessagesLeaveAsTheNotificationsPageSays(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	session := f.signIn()
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", path, session, form)
		return w.Code, w.Body.String()
	}

	// Email is off until it is configured: the page offers the two delivery
	// methods, and no test email.
	page := f.request("GET", "/admin/notifications", session, nil).Body.String()
	for _, want := range []string{"<h1>Notifications</h1>", `href="/admin/notifications"`, `<option value="">Disabled</option>`, `<option value="graph">Microsoft 365 (Microsoft Graph)</option>`,
		`name="smtp_port" value=""`, "Email is disabled. Select a delivery method and save to send a test email.", "Exchange Online role <code>Application Mail.Send</code>, this mailbox only."} {
		if !strings.Contains(page, want) {
			t.Errorf("the page of a new installation lacks %q", want)
		}
	}
	if strings.Contains(page, "/admin/notifications/test") || strings.Contains(page, "A password is saved") {
		t.Errorf("the page of a new installation offers a test: %s", page)
	}
	if code, body := post("/admin/notifications/test", url.Values{"to": {"sam@example.com"}}); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Email is disabled. Select a delivery method and save.`) {
		t.Errorf("a test while email is off: %d", code)
	}

	// Every field must be complete and valid, and a rejected form is
	// returned as it was sent.
	code, body := post("/admin/notifications", url.Values{"way": {"smtp"}, "from": {"nobody"}, "smtp_host": {"mail.example.com"}, "smtp_port": {"twenty-five"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert">From address is required`) || !strings.Contains(body, `name="from" value="nobody"`) ||
		!strings.Contains(body, `<option value="smtp" selected>`) || f.mail.On() {
		t.Errorf("an address that is none: %d %s", code, body)
	}
	if code, body := post("/admin/notifications", url.Values{"way": {"smtp"}, "from": {"visitors@example.com"}, "smtp_host": {"mail.example.com"}, "smtp_port": {"twenty-five"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "SMTP: Port must be between 1 and 65535.") {
		t.Errorf("a port that is no number: %d", code)
	}

	// Messages use the organization's name, accent color and logo.
	if err := f.settings.SaveGeneral(ctx, "Acme Works", origin, "365"); err != nil {
		t.Fatal(err)
	}
	var logo bytes.Buffer
	if err := png.Encode(&logo, image.NewNRGBA(image.Rect(0, 0, 120, 40))); err != nil {
		t.Fatal(err)
	}
	if err := f.settings.PutMedia(ctx, media.Logo, bytes.NewReader(logo.Bytes())); err != nil {
		t.Fatal(err)
	}

	// An SMTP server that requires authentication, over STARTTLS, with a
	// certificate issued by its own private CA.
	server, err := smtptest.Start("127.0.0.1:0", smtptest.StartTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	server.Account("relay", "the relay's password")
	smtp := url.Values{"way": {"smtp"}, "from": {" visitors@example.com "}, "smtp_host": {server.Host()}, "smtp_port": {strconv.Itoa(server.Port())},
		"smtp_security": {"starttls"}, "smtp_ca": {string(server.CA())}, "smtp_user": {"relay"}, "smtp_password": {"the relay's password"}}
	code, body = post("/admin/notifications", smtp)
	for _, want := range []string{`role="status">Settings saved. Send a test email to verify delivery.`, `name="from" value="visitors@example.com"`, `name="smtp_port" value="` + strconv.Itoa(server.Port()) + `"`,
		"A password is saved. Leave blank to keep it.", "Trusted CA certificates: a mail server (expires", `action="/admin/notifications/test"`, `name="smtp_user" value="relay"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the saved page lacks %q", want)
		}
	}
	if code != http.StatusOK || strings.Contains(body, "the relay's password") || strings.Contains(body, "the relay&#39;s password") {
		t.Fatalf("the save: %d %s", code, body)
	}
	code, body = post("/admin/notifications/test", url.Values{"to": {"sam@example.com"}})
	if code != http.StatusOK || !strings.Contains(body, `role="status">Test email sent to sam@example.com.`) || !strings.Contains(body, `name="to" value="sam@example.com"`) {
		t.Fatalf("the test message: %d %s", code, body)
	}
	took := server.Messages()
	if len(took) != 1 || took[0].From != "visitors@example.com" || took[0].To[0] != "sam@example.com" || !took[0].Secure || took[0].Account != "relay" {
		t.Fatalf("the server took %+v", took)
	}
	message := string(took[0].Data)
	for _, want := range []string{`From: "Acme Works" <visitors@example.com>`, "Subject: Test email from Belvedere", "Auto-Submitted: auto-generated", "Email delivery is working", "Sent automatically by Belvedere for Acme Works.",
		`bgcolor=3D"#265DFA"`, "Content-Type: image/png", `width=3D"120" height=3D"40"`} {
		if !strings.Contains(message, want) {
			t.Errorf("the message lacks %q", want)
		}
	}

	// A recipient rejected by the server fails only that message, and the
	// log contains no email address.
	server.Refuse("sam@example.com", "550 5.1.1 User unknown")
	code, body = post("/admin/notifications/test", url.Values{"to": {"sam@example.com"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert">The SMTP server rejected the recipient. Server response: 550 5.1.1 User unknown`) {
		t.Errorf("a recipient the server refuses: %d %s", code, body)
	}
	if code, body := post("/admin/notifications/test", url.Values{"to": {"sam at example"}}); code != http.StatusBadRequest || !strings.Contains(body, "Invalid email address.") {
		t.Errorf("what is no address: %d", code)
	}
	if logs := f.logs.String(); strings.Contains(logs, "sam@example.com") || strings.Contains(logs, "the relay's password") || !strings.Contains(logs, "the message was refused (550)") ||
		!strings.Contains(logs, `"notifications":"test message"`) {
		t.Errorf("the log: %s", logs)
	}
	// An unreachable server fails every message.
	server.Close()
	if code, body := post("/admin/notifications/test", url.Values{"to": {"sam@example.com"}}); code != http.StatusBadGateway || !strings.Contains(body, `role="alert">The SMTP server did not respond.`) {
		t.Errorf("a server that is not there: %d", code)
	}

	// Without encryption the page shows a warning for as long as the
	// setting is in effect, and rejects SMTP authentication.
	plain := url.Values{"way": {"smtp"}, "from": {"visitors@example.com"}, "smtp_host": {"mail.example.com"}, "smtp_security": {"plain"}}
	if code, body := post("/admin/notifications", plain); code != http.StatusOK || !strings.Contains(body, `<p class="problem">Not encrypted.`) || !strings.Contains(body, `name="smtp_port" value=""`) ||
		strings.Contains(body, "A password is saved") {
		t.Errorf("SMTP without encryption: %d %s", code, body)
	}
	plain.Set("smtp_user", "relay")
	if code, body := post("/admin/notifications", plain); code != http.StatusBadRequest || !strings.Contains(body, "SMTP: Authentication requires encryption.") {
		t.Errorf("an account without encryption: %d", code)
	}

	// Through Microsoft 365: sent as the one mailbox that the registration
	// has access to.
	f.provider.Mailboxes = map[string]bool{"visitors@example.com": true}
	if code, body := post("/admin/notifications", url.Values{"way": {"graph"}, "from": {"visitors@example.com"}}); code != http.StatusOK || !strings.Contains(body, `<option value="graph" selected>`) {
		t.Fatalf("through Microsoft 365: %d %s", code, body)
	}
	if code, body := post("/admin/notifications/test", url.Values{"to": {"sam@example.com"}}); code != http.StatusOK || !strings.Contains(body, "Test email sent to sam@example.com.") {
		t.Fatalf("the test message through Microsoft 365: %d %s", code, body)
	}
	if sent := f.provider.Mail(); len(sent) != 1 || sent[0].Mailbox != "visitors@example.com" || sent[0].To != "sam@example.com" || !bytes.Contains(sent[0].Message, []byte("Subject: Test email from Belvedere\r\n")) {
		t.Errorf("Exchange Online took %+v", sent)
	}
	f.provider.Mailboxes["visitors@example.com"] = false
	if code, body := post("/admin/notifications/test", url.Values{"to": {"sam@example.com"}}); code != http.StatusBadGateway ||
		!strings.Contains(body, "Microsoft Graph denied sending as visitors@example.com. The app registration requires the Exchange Online application role Application Mail.Send for this mailbox") {
		t.Errorf("a mailbox without the role: %d %s", code, body)
	}
}

// Email through Microsoft 365 requires the app registration.
func TestEmailThroughMicrosoft365NeedsTheRegistration(t *testing.T) {
	t.Parallel()
	f := install(t, false)
	f.local("boss", store.RoleAdministrator)
	w := f.request("POST", "/admin/notifications", f.as("boss"), url.Values{"way": {"graph"}, "from": {"visitors@example.com"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "The Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page before selecting Microsoft 365 delivery.") || f.mail.On() {
		t.Errorf("email through a registration that is not set up: %d %s", w.Code, w.Body)
	}
}

// When a registration holds the Microsoft Graph permission to send as every
// mailbox (Mail.Send), the page shows what that permission covers and marks
// it for removal, because email here uses the Exchange Online role instead.
func TestThePermissionToSendAsEveryoneIsTooMuch(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.provider.Permissions = append(f.provider.Permissions, oidctest.MailSend)
	w := f.request("POST", "/admin/m365/check", session, url.Values{})
	for _, want := range []string{"<td><code>Mail.Send</code></td>", "<td>Not used</td>", "<td>Every mailbox in the tenant</td>",
		`<span class="tag off">Remove</span>`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the page lacks %q: %s", want, w.Body)
		}
	}
}
