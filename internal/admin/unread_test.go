package admin

import (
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

// Stored settings that did not load at startup are named on the page that
// holds them, in one line with the reason, until that page is saved. The
// Notifications page shows the line while the notifier has the alert raised
// for it, and the notifier clears the alert when the page's save wakes it.
// The Microsoft 365 page names each file of the registration that did not
// load.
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

	// The next start of the service finds the three settings files damaged,
	// and the registration's next certificate too.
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
	f.audit, err = audit.Open(audit.Options{Root: root, Forward: audit.NewForwarder("belvedere", nil), Store: f.store, M365: f.m365, Logger: slog.New(slog.DiscardHandler),
		Alert: func(failing bool) { f.alerts.Set(web.SharePointFailed, failing) }, Away: func(failing bool) { f.alerts.Set(web.SyslogFailed, failing) }})
	if err != nil || f.audit.Fault() == nil {
		t.Fatalf("opening auditing over a settings file that is not JSON: error %v, fault %v; want no error and a fault", err, f.audit.Fault())
	}
	f.admin.mail, f.admin.audit, f.admin.m365 = f.mail, f.audit, f.m365
	// The notifier's part, as the service wires it: its first delivery
	// raises the alert, and a save of the page wakes it, which settles the
	// alert before the page is shown again.
	f.alerts.Set(web.MailFailed, true)
	f.admin.told = func() {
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
	// A save that is rejected leaves the line, and a save that stores the
	// page removes it from the page it answers with.
	if w := f.request("POST", "/admin/auditing", session, url.Values{"syslog_way": {"tls"}, "syslog_host": {"logs example"}}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), line) {
		t.Errorf("a rejected save of the Auditing page: status %d, body %s; want 400 and the line about the stored settings", w.Code, w.Body)
	}
	for _, path := range pages {
		// The cloud is the one field a save of the Microsoft 365 page needs,
		// and the other two pages have no such field.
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
