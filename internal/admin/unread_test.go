package admin

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/web"
	frontend "github.com/agentoranger/belvedere/web"
)

// Settings that did not load at startup get one line with the reason on
// their page until it is saved. On Notifications the line lasts while the
// notifier's alert is raised, which the save's wake-up clears. Microsoft 365
// names each registration file that did not load.
func TestPagesShowWhyStoredSettingsDidNotLoad(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	const line = "Failed to load the stored settings"
	pages := []string{"/admin/notifications", "/admin/auditing", "/admin/m365"}
	for _, path := range pages {
		if page := f.request("GET", path, session, nil).Body.String(); strings.Contains(page, line) {
			t.Errorf("%s says that stored settings could not be loaded, and they were: %s", path, page)
		}
	}

	// The next start finds three settings files and the next certificate
	// damaged.
	for _, file := range []string{"mail/settings.json", "audit/settings.json", "m365/settings.json", "m365/next.pem"} {
		if err := os.MkdirAll(filepath.Join(f.dir, filepath.Dir(file)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(f.dir, file), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	if f.m365, err = m365.Open(m365.Options{Root: root}); err != nil || f.m365.Fault() == nil {
		t.Fatalf("opening the registration over a settings file that is not JSON: error %v, fault %v; want no error and a fault", err, f.m365.Fault())
	}
	if f.mail, err = email.Open(email.Options{Root: root, M365: f.m365, Templates: frontend.Templates, Now: func() time.Time { return f.now }}); err != nil || f.mail.Fault() == nil {
		t.Fatalf("opening email over a settings file that is not JSON: error %v, fault %v; want no error and a fault", err, f.mail.Fault())
	}
	f.audit, err = audit.Open(audit.Options{Root: root, Log: f.log, Host: func() string { return "visitor.example.com" }, Store: f.store, M365: f.m365, Logger: slog.New(slog.DiscardHandler),
		Alert: func(failing bool) { f.alerts.Set(web.SharePointFailed, failing) }, Away: func(failing bool) { f.alerts.Set(web.SyslogFailed, failing) }})
	if err != nil || f.audit.Fault() == nil {
		t.Fatalf("opening auditing over a settings file that is not JSON: error %v, fault %v; want no error and a fault", err, f.audit.Fault())
	}
	f.admin.mail, f.admin.audit, f.admin.m365 = f.mail, f.audit, f.m365
	// As wired: the notifier's first delivery raises the alert, and the
	// save's wake-up settles it before the page is shown again.
	f.alerts.Set(web.MailFailed, true)
	f.admin.told = func(context.Context) {
		f.told++
		f.alerts.Set(web.MailFailed, false)
	}

	wants := map[string]string{
		"/admin/notifications": `<p class="problem">Failed to load the stored settings: email: mail/settings.json: unexpected end of JSON input. No notifications are sent until this page is saved.</p>`,
		"/admin/auditing":      `<p class="problem">Failed to load the stored settings: audit: audit/settings.json: unexpected end of JSON input. Nothing is forwarded or written until this page is saved.</p>`,
		"/admin/m365":          `<p class="problem">Failed to load the stored settings: microsoft 365: m365/settings.json: unexpected end of JSON input; microsoft 365: m365/next.pem: no key in the file. Microsoft 365 is not used until this page is saved.</p>`,
	}
	for _, path := range pages {
		if page := f.request("GET", path, session, nil).Body.String(); !strings.Contains(page, wants[path]) {
			t.Errorf("%s after a start that could not load its settings does not contain %q: %s", path, wants[path], page)
		}
	}
	// The settings raised the email alert, so its text names no restart.
	if words := f.admin.AlertSays(web.MailFailed); !strings.HasPrefix(words, "Email delivery failed. No email is sent until delivery succeeds.") {
		t.Errorf("the text of the email delivery alert after a start that could not load the settings: %q, want that no email is sent", words)
	}
	// A rejected save leaves the line and the alert that no log is forwarded;
	// a stored save removes them.
	if w := f.request("POST", "/admin/auditing", session, url.Values{"syslog_way": {"tls"}, "syslog_host": {"logs example"}}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), line) || !f.alerts.Raised(web.SyslogFailed) {
		t.Errorf("a rejected save of the Auditing page: status %d, alerts %v, body %s; want 400, the line about the stored settings and the alert web.SyslogFailed", w.Code, f.alerts.List(), w.Body)
	}
	// Forwarding did not end while its settings could not be read.
	if w := f.request("POST", "/admin/auditing", session, url.Values{"syslog_way": {"tcp"}, "syslog_host": {"logs.example.com"}}); !strings.Contains(w.Body.String(), "Successfully saved the settings. Forwarding continues with the first line not sent yet.") || f.alerts.Raised(web.SyslogFailed) {
		t.Errorf("saving where the log is forwarded after its settings did not load: status %d, alerts %v, body %s; want the notice that forwarding continues with the first line not sent yet, and no alert web.SyslogFailed", w.Code, f.alerts.List(), w.Body)
	}
	for _, path := range pages {
		// The cloud is the one field the Microsoft 365 save needs.
		if w := f.request("POST", path, session, url.Values{"cloud": {m365.Commercial}}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully saved the settings.") || strings.Contains(w.Body.String(), line) {
			t.Errorf("saving %s with nothing turned on or entered: status %d, body %s; want 200, \"Successfully saved the settings.\" and no line about the stored settings", path, w.Code, w.Body)
		}
		if page := f.request("GET", path, session, nil).Body.String(); strings.Contains(page, line) {
			t.Errorf("%s still says that stored settings could not be loaded after it was saved: %s", path, page)
		}
	}
	if f.audit.Fault() != nil || f.m365.Fault() != nil || f.told != 1 {
		t.Errorf("after the three pages were saved: auditing's fault %v, the registration's fault %v, the notifier woken %d times; want no fault and 1", f.audit.Fault(), f.m365.Fault(), f.told)
	}
}
