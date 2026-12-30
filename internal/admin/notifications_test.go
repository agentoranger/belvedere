package admin

import (
	"bytes"
	"image"
	"image/png"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/smtptest"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// Email delivery is configured and tested through SMTP and Microsoft 365.
func TestNotificationsPageEmailDelivery(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	session := f.signIn()
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", path, session, form)
		return w.Code, w.Body.String()
	}

	const refused = `<p class="notice">Addresses refused in the last seven days: `

	// Off until configured: two methods offered, no test email.
	page := f.request("GET", "/admin/notifications", session, nil).Body.String()
	for _, want := range []string{"<h1>Notifications</h1>", `href="/admin/notifications"`, `<option value="">Disabled</option>`, `<option value="graph">Microsoft 365 (Microsoft Graph)</option>`,
		`name="smtp_port" value=""`, "<p class=\"note\">Email is disabled.</p>\n<p class=\"note\">Select a delivery method and save to send a test email.</p>", "Requires the Exchange Online role <code>Application Mail.Send</code>."} {
		if !strings.Contains(page, want) {
			t.Errorf("the Notifications page of a new installation does not contain %q", want)
		}
	}
	if strings.Contains(page, "/admin/notifications/test") || strings.Contains(page, "A password is saved") || strings.Contains(page, refused) {
		t.Errorf("the Notifications page of a new installation offers a test email, or reports a saved password or refused addresses: %s", page)
	}
	if code, body := post("/admin/notifications/test", url.Values{"to": {"sam@example.com"}}); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Failed to send the test email: email is disabled. Select a delivery method and save.`) {
		t.Errorf("sending a test email while email is disabled: status %d, body %s; want 400 and the alert \"Email is disabled. Select a delivery method and save.\"", code, body)
	}

	// Every field must be valid; a rejected form comes back as sent.
	code, body := post("/admin/notifications", url.Values{"way": {"smtp"}, "from": {"nobody"}, "smtp_host": {"mail.example.com"}, "smtp_port": {"twenty-five"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert">From address is required`) || !strings.Contains(body, `name="from" value="nobody"`) ||
		!strings.Contains(body, `<option value="smtp" selected>`) || f.mail.On() {
		t.Errorf("saving an invalid From address: status %d, body %s; want 400, the alert \"From address is required\", the form as it was sent, and email still off", code, body)
	}
	if code, body := post("/admin/notifications", url.Values{"way": {"smtp"}, "from": {"visitors@example.com"}, "smtp_host": {"mail.example.com"}, "smtp_port": {"twenty-five"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "SMTP: Port must be between 1 and 65535.") {
		t.Errorf("saving an SMTP port that is not a number: status %d, body %s; want 400 and \"SMTP: Port must be between 1 and 65535.\"", code, body)
	}

	// Messages use the organization's name, accent color and logo.
	if err := f.settings.SaveGeneral(ctx, settings.General{Organization: "Acme Works", Address: origin, Retention: "365"}); err != nil {
		t.Fatal(err)
	}
	var logo bytes.Buffer
	if err := png.Encode(&logo, image.NewNRGBA(image.Rect(0, 0, 120, 40))); err != nil {
		t.Fatal(err)
	}
	if err := f.settings.PutMedia(ctx, media.Logo, bytes.NewReader(logo.Bytes())); err != nil {
		t.Fatal(err)
	}

	// SMTP with authentication over STARTTLS, from a private CA.
	server, err := smtptest.Start("127.0.0.1:0", smtptest.StartTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	server.Account("relay", "the relay's password")
	smtp := url.Values{"way": {"smtp"}, "from": {" visitors@example.com "}, "smtp_host": {server.Host()}, "smtp_port": {strconv.Itoa(server.Port())},
		"smtp_security": {"starttls"}, "smtp_ca": {string(server.CA())}, "smtp_user": {"relay"}, "smtp_password": {"the relay's password"}}
	code, body = post("/admin/notifications", smtp)
	for _, want := range []string{`role="status">Successfully saved the settings. Send a test email to verify delivery.`, `name="from" value="visitors@example.com"`, `name="smtp_port" value="` + strconv.Itoa(server.Port()) + `"`,
		"A password is saved. Leave blank to keep it.", "Trusted CA certificates: a mail server (expires", `action="/admin/notifications/test"`, `name="smtp_user" value="relay"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page after the SMTP settings were saved does not contain %q", want)
		}
	}
	if code != http.StatusOK || strings.Contains(body, "the relay's password") || strings.Contains(body, "the relay&#39;s password") {
		t.Fatalf("saving the SMTP settings: status %d, body %s; want 200 and a page that does not contain the SMTP password", code, body)
	}
	if !strings.Contains(f.logs.String(), `"changed":"notifications"`) {
		t.Errorf("the log lacks \"changed\":\"notifications\" after the SMTP settings were saved: %s", f.logs)
	}
	// The refused addresses are on the page, and only there: the banner sends
	// the reader to it. A test email that is delivered clears the alert that
	// delivery failed, and its recipient is no longer among them.
	f.missed[store.ByMail] = []string{"lee@example.com", "sam@example.com"}
	f.alerts.Set(web.MailRefused, true)
	if page := f.request("GET", "/admin/notifications", session, nil).Body.String(); !strings.Contains(page, refused+"lee@example.com, sam@example.com. Correct an address in the directory, or on the <a href=\"/admin/users\">Users</a> page, ") ||
		!strings.Contains(page, "Emails to one or more addresses were refused. See the Notifications page.") {
		t.Errorf("with two refused addresses, the Notifications page lacks them or the banner: %s", page)
	}
	f.alerts.Set(web.MailRefused, false)
	f.alerts.Set(web.MailFailed, true)
	code, body = post("/admin/notifications/test", url.Values{"to": {"sam@example.com"}})
	if !slices.Equal(f.reached, []string{store.ByMail + ": sam@example.com"}) || !strings.Contains(body, refused+"lee@example.com. ") {
		t.Errorf("after a test email to one of them: noted as accepted for %q, page %s; want the page to list the other one", f.reached, body)
	}
	f.missed[store.ByMail] = nil
	if code != http.StatusOK || !strings.Contains(body, `role="status">Successfully sent a test email to sam@example.com.`) || !strings.Contains(body, `name="to" value="sam@example.com"`) {
		t.Fatalf("sending a test email through SMTP: status %d, body %s; want 200, the status \"Successfully sent a test email to sam@example.com.\" and the recipient in the form", code, body)
	}
	if slices.Contains(f.alerts.List(), web.MailFailed) {
		t.Errorf("alerts after a test email was delivered: %v, want web.MailFailed cleared", f.alerts.List())
	}
	took := server.Messages()
	if len(took) != 1 || took[0].From != "visitors@example.com" || took[0].To[0] != "sam@example.com" || !took[0].Secure || took[0].Account != "relay" {
		t.Fatalf("the SMTP server received %+v; want one message from visitors@example.com to sam@example.com, over TLS, authenticated as \"relay\"", took)
	}
	message := string(took[0].Data)
	for _, want := range []string{`From: "Acme Works" <visitors@example.com>`, "Subject: Test email from Belvedere", "Auto-Submitted: auto-generated", "Email delivery is working", "Sent automatically by Belvedere for Acme Works.",
		`bgcolor=3D"#265DFA"`, "Content-Type: image/png", `width=3D"120" height=3D"40"`} {
		if !strings.Contains(message, want) {
			t.Errorf("the test email does not contain %q", want)
		}
	}

	// A rejected recipient fails only that message; no address is logged.
	server.Refuse("sam@example.com", "550 5.1.1 User unknown")
	code, body = post("/admin/notifications/test", url.Values{"to": {"sam@example.com"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Failed to send the test email: the SMTP server rejected the recipient. Server response: 550 5.1.1 User unknown`) {
		t.Errorf("sending a test email to a recipient that the SMTP server rejects: status %d, body %s; want 400 and the alert with the server response", code, body)
	}
	if code, body := post("/admin/notifications/test", url.Values{"to": {"sam at example"}}); code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Failed to send the test email: the email address is invalid.`) {
		t.Errorf("sending a test email to an invalid address: status %d, body %s; want 400 and \"Failed to send the test email: the email address is invalid.\"", code, body)
	}
	if logs := f.logs.String(); strings.Contains(logs, "sam@example.com") || strings.Contains(logs, "the relay's password") || !strings.Contains(logs, "the message was refused (550)") ||
		!strings.Contains(logs, `"notifications":"test message"`) {
		t.Errorf("the log must contain \"the message was refused (550)\" and \"notifications\":\"test message\", and neither the recipient's address nor the SMTP password: %s", logs)
	}
	// The server's response line can name a person, so it is shown but not
	// logged; "refused" holds only the service's own messages.
	if logs := f.logs.String(); strings.Contains(logs, "User unknown") {
		t.Errorf("the log contains the SMTP server's response \"User unknown\", which the page alone shows: %s", logs)
	}
	// A server that takes the message and does not confirm it may have
	// delivered it, so the page does not say the send failed.
	server.Mute(true)
	for range 2 {
		if code, body := post("/admin/notifications/test", url.Values{"to": {"lee@example.com"}}); code != http.StatusGatewayTimeout ||
			!strings.Contains(body, `role="alert">The test email was sent to lee@example.com, but the mail server did not confirm it. Check whether it arrives.`) {
			t.Errorf("sending a test email to an SMTP server that does not confirm it: status %d, body %s; want 504 and the alert that the server did not confirm it", code, body)
		}
	}
	server.Mute(false)
	if len(f.reached) != 1 {
		t.Errorf("test emails noted as accepted: %q, want only the one that the server confirmed", f.reached)
	}
	// An unreachable server fails every message.
	server.Close()
	if code, body := post("/admin/notifications/test", url.Values{"to": {"sam@example.com"}}); code != http.StatusBadGateway || !strings.Contains(body, `role="alert">Failed to send the test email: the SMTP server did not respond.`) {
		t.Errorf("sending a test email to an SMTP server that is down: status %d, body %s; want 502 and the alert \"Failed to send the test email: the SMTP server did not respond.\"", code, body)
	}
	// Whatever became of a test email, it raises nothing for everyone, nor does
	// the second in a row that is not confirmed.
	if slices.Contains(f.alerts.List(), web.MailFailed) {
		t.Errorf("alerts after test emails that were rejected, not confirmed and not sent: %v, want no web.MailFailed", f.alerts.List())
	}

	// Unencrypted SMTP shows a warning while in effect and refuses
	// authentication; each save's log records whether it is unencrypted.
	if logs := f.logs.String(); strings.Contains(logs, `"plain_smtp":true`) || !strings.Contains(logs, `"plain_smtp":false`) {
		t.Errorf("the log of the saves with encryption must contain \"plain_smtp\":false and not \"plain_smtp\":true: %s", logs)
	}
	plain := url.Values{"way": {"smtp"}, "from": {"visitors@example.com"}, "smtp_host": {"mail.example.com"}, "smtp_security": {"plain"}}
	if code, body := post("/admin/notifications", plain); code != http.StatusOK || !strings.Contains(body, `<p class="problem">Not encrypted.`) || !strings.Contains(body, `name="smtp_port" value=""`) ||
		strings.Contains(body, "A password is saved") {
		t.Errorf("saving SMTP without encryption: status %d, body %s; want 200, the warning \"Not encrypted.\", an empty port field and no saved password", code, body)
	}
	if !strings.Contains(f.logs.String(), `"plain_smtp":true`) {
		t.Errorf("the log of the save without encryption lacks \"plain_smtp\":true: %s", f.logs)
	}
	plain.Set("smtp_user", "relay")
	if code, body := post("/admin/notifications", plain); code != http.StatusBadRequest || !strings.Contains(body, "SMTP: Authentication requires encryption.") {
		t.Errorf("saving an SMTP user name without encryption: status %d, body %s; want 400 and \"SMTP: Authentication requires encryption.\"", code, body)
	}

	// Through Microsoft 365, as the one mailbox the registration may use.
	f.provider.Mailboxes = map[string]bool{"visitors@example.com": true}
	if code, body := post("/admin/notifications", url.Values{"way": {"graph"}, "from": {"visitors@example.com"}}); code != http.StatusOK || !strings.Contains(body, `<option value="graph" selected>`) {
		t.Fatalf("selecting Microsoft 365 delivery: status %d, body %s; want 200 and the graph option selected", code, body)
	}
	if code, body := post("/admin/notifications/test", url.Values{"to": {"sam@example.com"}}); code != http.StatusOK || !strings.Contains(body, "Successfully sent a test email to sam@example.com.") {
		t.Fatalf("sending a test email through Microsoft 365: status %d, body %s; want 200 and \"Successfully sent a test email to sam@example.com.\"", code, body)
	}
	if sent := f.provider.Mail(); len(sent) != 1 || sent[0].Mailbox != "visitors@example.com" || sent[0].To != "sam@example.com" || !bytes.Contains(sent[0].Message, []byte("Subject: Test email from Belvedere\r\n")) {
		t.Errorf("Exchange Online received %+v; want one test email from the mailbox visitors@example.com to sam@example.com", sent)
	}
	f.provider.Mailboxes["visitors@example.com"] = false
	if code, body := post("/admin/notifications/test", url.Values{"to": {"sam@example.com"}}); code != http.StatusBadGateway ||
		!strings.Contains(body, "Microsoft Graph denied sending as visitors@example.com. The app registration requires the Exchange Online application role Application Mail.Send for this mailbox") {
		t.Errorf("sending a test email from a mailbox without the Exchange Online role: status %d, body %s; want 502 and the message that Microsoft Graph denied sending as visitors@example.com", code, body)
	}

	// Off again: no delivery method is selected.
	if code, body := post("/admin/notifications", url.Values{}); code != http.StatusOK || f.mail.On() || strings.Contains(body, `value="graph" selected`) || strings.Contains(body, `value="smtp" selected`) {
		t.Errorf("turning email off: status %d, body %s; want 200, email off and no delivery method selected", code, body)
	}
}

// Email through Microsoft 365 requires the app registration.
func TestGraphEmailRequiresAppRegistration(t *testing.T) {
	t.Parallel()
	f := install(t, false)
	f.local("boss", store.RoleAdministrator)
	w := f.request("POST", "/admin/notifications", f.as("boss"), url.Values{"way": {"graph"}, "from": {"visitors@example.com"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "The Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page.") || f.mail.On() {
		t.Errorf("selecting Microsoft 365 delivery without an app registration: status %d, body %s; want 400, the message that the app registration is not configured, and email still off", w.Code, w.Body)
	}
}

// Graph's Mail.Send covers every mailbox, so the page shows that and marks
// it for removal: email here uses the Exchange Online role instead.
func TestMailSendPermissionIsMarkedForRemoval(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.provider.Permissions = append(f.provider.Permissions, oidctest.MailSend)
	w := f.request("POST", "/admin/m365/check", session, url.Values{})
	for _, want := range []string{"<td><code>Mail.Send</code></td>", "<td>Not used</td>", "<td>Every mailbox in the tenant</td>",
		`<span class="tag off">Remove</span>`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the response to POST /admin/m365/check does not contain %q: %s", want, w.Body)
		}
	}
}
