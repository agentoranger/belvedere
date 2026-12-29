package admin

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/backup"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

const (
	host    = "visitor.example.com"
	off     = "Scheduled backups are disabled. Visit data is stored only on this server. Configure a schedule on the Backups page."
	noWhere = "Backups are stored only on this server. Configure an SSH or SMB destination on the Backups page."
)

var (
	sshForm = url.Values{
		"schedule": {"daily"}, "time": {"02:30"}, "destination": {"ssh"},
		"ssh_host": {"backup.example.com"}, "ssh_port": {"2222"}, "ssh_user": {"kiosk"}, "ssh_folder": {"backups/visitor"},
	}
	smbForm = url.Values{
		"schedule": {"daily"}, "time": {"02:30"}, "destination": {"smb"},
		"smb_server": {"files.example.com"}, "smb_share": {"Backups"}, "smb_folder": {"kiosk"},
		"smb_user": {"svc_kiosk"}, "smb_domain": {"EXAMPLE"}, "smb_password": {"s3cret-Pa55"},
	}
)

// with returns a copy of a form with some of its fields changed.
func with(form url.Values, changes ...string) url.Values {
	out := url.Values{}
	maps.Copy(out, form)
	for i := 0; i < len(changes); i += 2 {
		out.Set(changes[i], changes[i+1])
	}
	return out
}

func (f *fixture) save(session map[string]string, form url.Values) {
	f.t.Helper()
	if w := f.request("POST", "/admin/backup", session, form); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully saved the settings.`) {
		f.t.Fatalf("saving the backup settings: status %d, want 200 with \"Successfully saved the settings.\"; body %s", w.Code, w.Body)
	}
}

func (f *fixture) backupPage(session map[string]string) string {
	f.t.Helper()
	w := f.request("GET", "/admin/backup", session, nil)
	if w.Code != http.StatusOK {
		f.t.Fatalf("GET /admin/backup: status %d, want 200; body %s", w.Code, w.Body)
	}
	return w.Body.String()
}

// dataFile reads a file of the data directory.
func (f *fixture) dataFile(name string) string {
	f.t.Helper()
	body, err := os.ReadFile(filepath.Join(f.dir, filepath.FromSlash(name)))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(body)
}

// staged lists the files in the data directory that wait for the next start.
func (f *fixture) staged() []string {
	f.t.Helper()
	var names []string
	for _, pattern := range []string{"pending*", "upload*", "before-*"} {
		found, err := filepath.Glob(filepath.Join(f.dir, pattern))
		if err != nil {
			f.t.Fatal(err)
		}
		for _, path := range found {
			names = append(names, filepath.Base(path))
		}
	}
	return names
}

func TestBackupNoticeShownUntilExternalCopyConfigured(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", start)
	pages := []string{"/admin/visits", "/admin/visits/" + storetest.VisitID(1), "/admin/nda", "/admin/kiosks", "/admin/verify", "/admin/backup"}
	shows := func(want string) {
		t.Helper()
		for _, target := range pages {
			page := f.request("GET", target, session, nil).Body.String()
			if got := strings.Count(page, `class="notice"`); (want == "") != (got == 0) || !strings.Contains(page, want) {
				t.Errorf("GET %s: %d notices on the page, want the notice %q (no notice if empty)", target, got, want)
			}
		}
	}
	shows(off)
	if list := f.alerts.List(); len(list) != 0 {
		t.Errorf("alerts while scheduled backups are disabled: %v, want none (the message is a notice, not an alert)", list)
	}
	f.save(session, url.Values{"schedule": {"daily"}, "time": {"02:30"}, "destination": {"local"}})
	shows(noWhere)
	f.save(session, sshForm)
	shows("")
	f.save(session, with(sshForm, "schedule", "off"))
	shows(off)

	// Syslog forwarding counts as an external copy: it removes the notice
	// and completes the checklist step, as a backup destination does.
	step := func() string {
		home := f.request("GET", "/admin/", session, nil).Body.String()
		_, rest, _ := strings.Cut(home, "Configure external backups or auditing")
		line, _, _ := strings.Cut(rest, "</li>")
		return line
	}
	if !strings.Contains(step(), `<a href="/admin/backup">Backups</a>`) {
		t.Error("the setup checklist marks the step \"Configure external backups or auditing\" as done while no external copy is configured")
	}
	if err := f.audit.Save(t.Context(), audit.Settings{Syslog: audit.Syslog{Way: audit.UDP, Host: "127.0.0.1", Port: 514}}); err != nil {
		t.Fatal(err)
	}
	shows("")
	if strings.Contains(step(), "<a ") {
		t.Error("the setup checklist does not mark the step \"Configure external backups or auditing\" as done while the log is forwarded to a syslog collector")
	}
	if err := f.audit.Save(t.Context(), audit.Settings{}); err != nil {
		t.Fatal(err)
	}
	shows(off)

	// Only a signed-in Administrator sees the notice.
	f.request("POST", "/admin/logout", session, url.Values{})
	if out := f.request("GET", "/admin/login", session, nil).Body.String(); !strings.Contains(out, "Sign in") || strings.Contains(out, "Scheduled backups are disabled") {
		t.Error("the sign-in page shows the backup notice, or lacks \"Sign in\"")
	}
}

func TestBackupSettings(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()

	// Fresh install: backups off, no key generated, no program started.
	page := f.backupPage(session)
	for _, want := range []string{
		"No backups yet.", `value="off" checked`, `value="local" checked`, `name="time" required value="01:00"`,
		"Time (America/New_York)", "The public key is displayed here once SSH is saved as the destination",
		`<code>visitor.example.com</code>`, `pattern="visitor\.example\.com"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the Backups page of a fresh install lacks %q", want)
		}
	}
	if len(f.programs) != 0 {
		t.Errorf("a fresh install started programs: %q, want none", f.programs)
	}

	f.save(session, sshForm)
	page = f.backupPage(session)
	for _, want := range []string{
		`value="daily" checked`, `value="ssh" checked`, `name="time" required value="02:30"`,
		`name="ssh_host" maxlength="253" spellcheck="false" autocomplete="off" value="backup.example.com"`, `name="ssh_port" inputmode="numeric" maxlength="5" autocomplete="off" value="2222"`,
		`value="kiosk"`, `value="backups/visitor"`,
		`<code id="key">ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq belvedere</code>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the Backups page after saving the SSH settings lacks %q", want)
		}
	}
	if strings.Contains(page, "the private half") {
		t.Error("the page shows the private key")
	}
	if len(f.programs) != 1 || !strings.HasPrefix(f.programs[0], "/usr/bin/ssh-keygen ") {
		t.Errorf("programs started: %q, want only /usr/bin/ssh-keygen", f.programs)
	}
	if !strings.Contains(f.logs.String(), `"route":"POST /admin/backup","status":200`) ||
		!strings.Contains(f.logs.String(), `"admin":"admin@example.com","user":1,"schedule":"daily","destination":"ssh"`) {
		t.Errorf("the log does not record the save with the Administrator's name, the schedule and the destination: %s", f.logs)
	}
	if !strings.Contains(f.logs.String(), `"changed":"backup settings"`) {
		t.Errorf("the log of the save lacks \"changed\":\"backup settings\": %s", f.logs)
	}

	// A value outside its allow-list: error, value kept, nothing saved.
	saved := f.backups.Settings()
	refusals := map[string]url.Values{
		"SSH hostname may contain only": with(sshForm, "ssh_host", "-oProxyCommand=id"),
		"SSH username may contain only": with(sshForm, "ssh_user", "kiosk;id"),
		"SSH folder may contain only":   with(sshForm, "ssh_folder", "back ups"),
		"SSH port must be":              with(sshForm, "ssh_port", "ssh"),
		"SSH hostname is required":      with(sshForm, "ssh_host", " "),
		"SMB share may contain only":    with(smbForm, "smb_share", "Back$(id)ups"),
		"SMB server may contain only":   with(smbForm, "smb_server", "files.example.com/../x"),
		"SMB password is":               with(smbForm, "smb_password", ""),
		"SMB password must be":          with(smbForm, "smb_password", "two\nlines"),
		"Schedule is required":          with(sshForm, "schedule", "hourly"),
		"Time must be":                  with(sshForm, "time", "noon"),
		"Destination is required":       with(sshForm, "destination", "ftp"),
	}
	for want, form := range refusals {
		w := f.request("POST", "/admin/backup", session, form)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) || !strings.Contains(w.Body.String(), `class="problem"`) {
			t.Errorf("expected the error %q: status %d, want 400; body %s", want, w.Code, w.Body)
		}
	}
	w := f.request("POST", "/admin/backup", session, with(sshForm, "ssh_host", "-oProxyCommand=id"))
	if !strings.Contains(w.Body.String(), `value="-oProxyCommand=id"`) {
		t.Error("the page does not show the rejected value in its field for correction")
	}
	if got := f.backups.Settings(); got != saved {
		t.Errorf("a rejected form changed the settings: %+v", got)
	}
	if len(f.programs) != 1 {
		t.Errorf("a rejected form started a program: %q", f.programs[1:])
	}

	// The recorded host key shows as a fingerprint; forget deletes it.
	hosts := filepath.Join(f.dir, "backup", "known_hosts")
	key := base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), make([]byte, 32)...))
	if err := os.WriteFile(hosts, []byte("[backup.example.com]:2222 ssh-ed25519 "+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	page = f.backupPage(session)
	if !strings.Contains(page, "<code>[backup.example.com]:2222 ssh-ed25519 SHA256:") || !strings.Contains(page, `name="forget"`) {
		t.Errorf("the page does not show the recorded host key's fingerprint or the forget option: %s", page)
	}
	f.save(session, with(sshForm, "forget", "1"))
	if _, err := os.Stat(hosts); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the known_hosts file was not deleted: Stat returned %v, want a not-exist error", err)
	}
	if page = f.backupPage(session); strings.Contains(page, "SHA256:") || strings.Contains(page, `name="forget"`) {
		t.Error("the page still shows a host key's fingerprint or the forget option after the host key was deleted")
	}
}

// No page and no log line contains the SMB password.
func TestSMBPasswordIsStoredAndNeverShown(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	const password = "s3cret-Pa55"
	if page := f.backupPage(session); strings.Contains(page, "A password is saved. Leave blank to keep it.") || strings.Contains(page, `placeholder="***`) {
		t.Error("the page says that a password is saved, in a note or with asterisks in the field, before any was saved")
	}
	f.save(session, smbForm)

	// An empty password keeps the stored one while the share changes.
	f.save(session, with(smbForm, "smb_password", "", "smb_share", "Archive"))
	if got := f.dataFile("backup/smb.credentials"); got != "username = svc_kiosk\npassword = "+password+"\ndomain = EXAMPLE\n" {
		t.Errorf("the credentials file contains %q, want the saved username, password and domain", got)
	}

	// One copy that succeeds and one that fails.
	f.request("POST", "/admin/backup/run", session, url.Values{})
	f.copyFails = errors.New("exit status 1")
	failed := f.request("POST", "/admin/backup/run", session, url.Values{})
	refused := f.request("POST", "/admin/backup", session, with(smbForm, "smb_server", "bad server"))

	page := f.backupPage(session)
	if !strings.Contains(page, "A password is saved. Leave blank to keep it.") || !strings.Contains(page, `maxlength="255" autocomplete="new-password" placeholder="************" aria-describedby="smb_password-hint">`) ||
		!strings.Contains(page, `value="Archive"`) {
		t.Errorf("the page lacks \"A password is saved. Leave blank to keep it.\", the asterisks in the password field or the share Archive: %s", page)
	}
	for what, text := range map[string]string{
		"the Backups page":                      page,
		"the response to a failed backup":       failed.Body.String(),
		"the response to a rejected form":       refused.Body.String(),
		"the log":                               f.logs.String(),
		"the settings file":                     f.dataFile("backup/settings.json"),
		"the file of the last result":           f.dataFile("backup/last.json"),
		"the arguments of the started programs": strings.Join(f.programs, "\n"),
	} {
		if strings.Contains(text, password) || strings.Contains(text, "s3cret") {
			t.Errorf("%s contains the SMB password", what)
		}
	}
	if len(f.programs) != 2 || !strings.Contains(f.programs[1], "/usr/bin/smbclient //files.example.com/Archive ") {
		t.Errorf("programs started: %q, want two, the second /usr/bin/smbclient to //files.example.com/Archive", f.programs)
	}
}

// An Administrator opens another page while a backup is copied. The copy goes
// on: cut off, it would leave a broken file in place of the day's good one at
// the destination, and the page would still name the earlier success.
func TestBackupOutlivesThePageThatStartedIt(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.save(session, sshForm)
	for _, fails := range []error{nil, errors.New("exit status 255")} {
		f.now = f.now.Add(time.Minute)
		ctx, leave := context.WithCancel(t.Context())
		f.copying, f.copyFails = leave, fails
		f.request("POST", "/admin/backup/run", session, url.Values{}, func(r *http.Request) { *r = *r.WithContext(ctx) })
		leave()
		if last := f.backups.Last(); !last.At.Equal(f.now) || last.OK != (fails == nil) || strings.Contains(last.Error, "killed") {
			t.Errorf("the last backup after its page was left during the copy: %+v, want one from that time, successful: %v", last, fails == nil)
		}
		if raised := slices.Contains(f.alerts.List(), web.BackupFailed); raised != (fails != nil) {
			t.Errorf("after the copy ended with the error %v, the alert for a failed backup is raised: %v", fails, raised)
		}
	}
}

// Back up now runs the scheduled job. A failed copy raises the alert; the
// next success clears it.
func TestBackUpNow(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.save(session, sshForm)

	w := f.request("POST", "/admin/backup/run", session, url.Values{})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully completed the backup.`) {
		t.Fatalf("POST /admin/backup/run: status %d, want 200 with \"Successfully completed the backup.\"; body %s", w.Code, w.Body)
	}
	page := f.backupPage(session)
	for _, want := range []string{"<dd>Succeeded</dd>", "<code>kiosk@backup.example.com:backups/visitor/visitor-thursday.db</code>", "<dd>SSH</dd>", "Dec 10, 2026, 12:00:00 PM"} {
		if !strings.Contains(page, want) {
			t.Errorf("the Backups page after a backup lacks %q", want)
		}
	}
	if len(f.programs) != 2 || !strings.HasPrefix(f.programs[1], "/usr/bin/scp ") ||
		!strings.HasSuffix(f.programs[1], " -- ./visitor-thursday.db kiosk@backup.example.com:backups/visitor/visitor-thursday.db") {
		t.Errorf("programs started: %q, want two, the second /usr/bin/scp copying ./visitor-thursday.db to kiosk@backup.example.com:backups/visitor/visitor-thursday.db", f.programs)
	}
	// The snapshot is a complete SQLite database.
	if body := f.dataFile("snapshots/visitor-thursday.db"); !strings.HasPrefix(body, "SQLite format 3\x00") {
		t.Error("the snapshot file does not start with the SQLite file header")
	}
	if list := f.alerts.List(); len(list) != 0 {
		t.Errorf("alerts after a successful backup: %v, want none", list)
	}

	f.copyFails = errors.New("exit status 255")
	w = f.request("POST", "/admin/backup/run", session, url.Values{})
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "Failed to complete the backup.") ||
		!strings.Contains(w.Body.String(), "Failed: scp: exit status 255: Connection refused") {
		t.Errorf("backup with a failing copy: status %d, want 500 with \"Failed to complete the backup.\" and the scp error; body %s", w.Code, w.Body)
	}
	if list := f.alerts.List(); len(list) != 1 || list[0] != web.BackupFailed {
		t.Errorf("alerts after a failed backup: %v, want only web.BackupFailed", list)
	}
	if page := f.request("GET", "/admin/visits", session, nil).Body.String(); !strings.Contains(page, "The last backup failed. See the Backups page.") {
		t.Error("the page lacks the banner \"The last backup failed. See the Backups page.\" after a failed backup")
	}
	if !strings.Contains(f.logs.String(), `"route":"POST /admin/backup/run","status":500`) || !strings.Contains(f.logs.String(), `"error":"scp: exit status 255: Connection refused"`) {
		t.Errorf("the log does not record the failed backup with status 500 and the scp error: %s", f.logs)
	}

	f.copyFails = nil
	if w := f.request("POST", "/admin/backup/run", session, url.Values{}); w.Code != http.StatusOK {
		t.Fatalf("backup after the copy works again: status %d, want 200", w.Code)
	}
	if list := f.alerts.List(); len(list) != 0 {
		t.Errorf("alerts after the next successful backup: %v, want none", list)
	}
}

// query reads one value from a database file.
func query(t *testing.T, path, statement string, into any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(statement).Scan(into); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) download(session map[string]string) []byte {
	f.t.Helper()
	w := f.request("GET", "/admin/backup/download", session, nil)
	if w.Code != http.StatusOK || !bytes.HasPrefix(w.Body.Bytes(), []byte("SQLite format 3\x00")) {
		f.t.Fatalf("GET /admin/backup/download: status %d, want 200 and a body that starts with the SQLite file header", w.Code)
	}
	if got := w.Header().Get("Content-Disposition"); got != `attachment; filename="visitor-2026-12-10-1200.db"` {
		f.t.Errorf("the download's Content-Disposition: %s, want attachment; filename=\"visitor-2026-12-10-1200.db\"", got)
	}
	if got := w.Header().Get("Content-Type"); got != "application/vnd.sqlite3" {
		f.t.Errorf("the download's Content-Type: %s, want application/vnd.sqlite3", got)
	}
	// The length lets the browser show the progress of a large download.
	if got := w.Header().Get("Content-Length"); got != strconv.Itoa(w.Body.Len()) {
		f.t.Errorf("the download's Content-Length: %q, want the size of the file, %d", got, w.Body.Len())
	}
	return w.Body.Bytes()
}

// A browser sends the session cookie on a link from any site, so a
// cross-site download is refused.
func TestDownloadsRejectCrossSiteRequests(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	for _, path := range []string{"/admin/backup/download", "/admin/export.csv"} {
		w := f.request("GET", path, session, nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") })
		if w.Code != http.StatusForbidden || w.Header().Get("Content-Disposition") != "" {
			t.Errorf("GET %s with Sec-Fetch-Site: cross-site: status %d, want 403 and no Content-Disposition", path, w.Code)
		}
		for _, from := range []string{"same-origin", "none", ""} {
			w := f.request("GET", path, session, nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", from) })
			if w.Code != http.StatusOK {
				t.Errorf("GET %s with Sec-Fetch-Site %q: status %d, want 200", path, from, w.Code)
			}
		}
	}
	if !strings.Contains(f.logs.String(), `"refused":"a download requested by another site"`) {
		t.Error("the log does not record the rejected download with the reason \"a download requested by another site\"")
	}
}

func TestDownload(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", start)
	f.checkIn(2, "Raj Patel", "Initech", start)

	body := f.download(session)
	path := filepath.Join(t.TempDir(), "downloaded.db")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	var events int
	if query(t, path, "SELECT COUNT(*) FROM event", &events); events != 3 {
		t.Errorf("the downloaded database contains %d events, want 3", events)
	}
	// A download does not count as a backup and leaves no files behind.
	if !f.backups.Last().At.IsZero() {
		t.Errorf("the download was recorded as a backup: %+v", f.backups.Last())
	}
	if left, _ := os.ReadDir(filepath.Join(f.dir, "snapshots")); len(left) != 0 {
		t.Errorf("the download left files in the snapshots folder: %v", left)
	}
	if !strings.Contains(f.logs.String(), `"route":"GET /admin/backup/download","status":200`) || !strings.Contains(f.logs.String(), `"bytes":`) {
		t.Errorf("the log does not record the download with status 200 and its size in bytes: %s", f.logs)
	}
}

// upload sends the restore form: the confirmation first, then the file.
func (f *fixture) upload(session map[string]string, confirm string, file []byte) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.sendForm(restorePath, session, field("confirm", confirm), fileNamed("visitor.db", file))
}

// backupFiles reads every file the backups keep, for a before and after
// comparison. Saving SSH then SMB leaves both secrets on disk.
func (f *fixture) backupFiles() map[string]string {
	f.t.Helper()
	files := map[string]string{}
	for _, name := range []string{"settings.json", "smb.credentials", "id_ed25519", "id_ed25519.pub", "last.json"} {
		files[name] = f.dataFile("backup/" + name)
	}
	return files
}

func TestRestoreFromFile(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t)
	session := f.signIn()
	f.save(session, sshForm)
	f.save(session, smbForm)
	f.request("POST", "/admin/backup/run", session, url.Values{})
	settings := f.backupFiles()

	f.checkIn(1, "Jane Doe", "Acme", start)
	snapshot := f.download(session)
	f.checkIn(2, "Raj Patel", "Initech", start)
	old, err := f.store.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// A snapshot whose append-only trigger was removed.
	spoiled := filepath.Join(t.TempDir(), "spoiled.db")
	if err := os.WriteFile(spoiled, snapshot, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", spoiled)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("DROP TRIGGER event_no_delete"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	noTrigger, err := os.ReadFile(spoiled)
	if err != nil {
		t.Fatal(err)
	}

	refusals := []struct {
		name    string
		confirm string
		file    []byte
		code    int
		want    string
	}{
		{"an empty confirmation", "", snapshot, 400, "Failed to restore the database: the confirmation does not match. Type visitor.example.com to confirm."},
		{"another host name as the confirmation", "visitor.example.org", snapshot, 400, "Failed to restore the database: the confirmation does not match. Type visitor.example.com to confirm."},
		{"a file that is not a database", host, bytes.Repeat([]byte("no database "), 500), 422, "Failed to restore the database: the file is not an intact SQLite database"},
		{"an empty file", host, nil, 422, "Failed to restore the database: the file is not a Belvedere database"},
		{"a snapshot whose append-only trigger was removed", host, noTrigger, 422, "Failed to restore the database: the schema of the file does not match (the trigger event_no_delete is missing)."},
		{"a file over the size limit", host, make([]byte, 2<<20), 413, "Failed to restore the database: the file exceeds the maximum size of 64 MB."},
	}
	for _, tt := range refusals {
		w := f.upload(session, tt.confirm, tt.file)
		if w.Code != tt.code || !strings.Contains(w.Body.String(), tt.want) {
			t.Errorf("restore with %s: unexpected status %d, or the page lacks the expected error; body %s", tt.name, w.Code, w.Body)
		}
		if left := f.staged(); len(left) != 0 || f.restarts != 0 {
			t.Errorf("restore with %s: staged files %v, %d restarts, want no staged files and 0 restarts", tt.name, left, f.restarts)
		}
	}
	if w := f.request("POST", restorePath, session, url.Values{"confirm": {host}}); w.Code != http.StatusBadRequest || f.restarts != 0 {
		t.Errorf("restore form without a file: status %d, want 400 and no restart", w.Code)
	}
	// A file that ends before the form does is the transfer's fault, not the
	// service's.
	cut := "--x\r\nContent-Disposition: form-data; name=\"confirm\"\r\n\r\n" + host + "\r\n--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"visitor.db\"\r\n\r\nSQLite format 3"
	short := f.request("POST", restorePath, session, nil, func(r *http.Request) {
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(cut)), int64(len(cut))
		r.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	})
	if left := f.staged(); short.Code != http.StatusBadRequest || !strings.Contains(short.Body.String(), "Failed to read the upload: the transfer was incomplete.") || len(left) != 0 || f.restarts != 0 {
		t.Errorf("restore with a file cut short: status %d, staged files %v, %d restarts, body %s; want 400, \"Failed to read the upload: the transfer was incomplete.\", no staged file and no restart", short.Code, left, f.restarts, short.Body)
	}
	if head, _ := f.store.Head(ctx); head != old {
		t.Errorf("a rejected upload changed the database: the chain head is now %+v", head)
	}

	// The host name is no secret, so the confirmation ignores case.
	w := f.upload(session, " Visitor.Example.COM ", snapshot)
	// The next restore's safety copy takes the place of this one's.
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), "Replacing Database") || f.restarts != 1 ||
		!strings.Contains(w.Body.String(), "retained for seven days, or until the next restore.") {
		t.Fatalf("restore of the unmodified snapshot: status %d, %d restarts, want 202 with \"Replacing Database\", how long the previous database is retained, and 1 restart; body %s", w.Code, f.restarts, w.Body)
	}
	if !strings.Contains(f.logs.String(), `"admin":"admin@example.com","user":1,"staged":"restore"`) {
		t.Errorf("the log does not record the staged restore with the Administrator's name: %s", f.logs)
	}
	// Until the restart, another restore or a reset is refused.
	if w := f.upload(session, host, snapshot); w.Code != http.StatusConflict || f.restarts != 1 {
		t.Errorf("second restore before the restart: status %d, %d restarts, want 409 and 1 restart", w.Code, f.restarts)
	}
	if w := f.request("POST", "/admin/backup/reset", session, url.Values{"confirm": {host}, "new": {chosen}, "again": {chosen}}); w.Code != http.StatusConflict || f.restarts != 1 {
		t.Errorf("reset while a restore is pending: status %d, %d restarts, want 409 and 1 restart", w.Code, f.restarts)
	}

	// The restart: the swap happens before the database is opened.
	f.store.Close()
	replaced, err := store.ApplyPending(ctx, f.path, f.now)
	if err != nil || replaced == nil {
		t.Fatalf("applying the pending replacement at the restart: result %+v, error %v, want a result and no error", replaced, err)
	}
	if replaced.Kind != visit.Restore || replaced.By != "admin@example.com" || replaced.Replaced != old {
		t.Errorf("the applied replacement: %+v, want a restore by admin@example.com that replaced the chain head %+v", replaced, old)
	}
	s, err := store.Open(ctx, f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// The chain continues from the snapshot with a restore event recording
	// the old chain head.
	var kind, head string
	query(t, f.path, "SELECT type FROM event ORDER BY seq DESC LIMIT 1", &kind)
	query(t, f.path, "SELECT replaced_head FROM event ORDER BY seq DESC LIMIT 1", &head)
	if kind != "restore" || head != old.Hash {
		t.Errorf("the newest event has type %s and replaced_head %s, want type restore and replaced_head %s", kind, head, old.Hash)
	}
	if report, err := s.Verify(ctx, nil); err != nil || !report.OK() || report.Events != 3 {
		t.Errorf("Verify after the restore: report %+v, error %v, want an OK report with 3 events", report, err)
	}
	if _, err := s.Record(ctx, storetest.VisitID(1)); err != nil {
		t.Errorf("reading the visit that the snapshot contains: %v", err)
	}
	if _, err := s.Record(ctx, storetest.VisitID(2)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("reading the visit made after the snapshot: error %v, want store.ErrNotFound", err)
	}
	// Everyone must sign in again.
	if _, err := s.Session(ctx, session["__Host-admin"], f.now); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("reading the old session after the restore: error %v, want store.ErrNotFound", err)
	}
	// The complete old database is kept in a separate file.
	var events int
	if query(t, filepath.Join(f.dir, "before-restore.db"), "SELECT COUNT(*) FROM event", &events); events != 3 {
		t.Errorf("before-restore.db contains %d events, want 3", events)
	}
	query(t, filepath.Join(f.dir, "before-restore.db"), "SELECT row_hash FROM event ORDER BY seq DESC LIMIT 1", &head)
	if head != old.Hash {
		t.Errorf("before-restore.db ends at the row hash %s, want the old chain head", head)
	}

	// Backup settings live outside the database, so a restore keeps them.
	for name, before := range settings {
		if after := f.dataFile("backup/" + name); after != before {
			t.Errorf("the restore changed the file backup/%s", name)
		}
	}
}

func TestReset(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t)
	session := f.signIn()
	f.save(session, sshForm)
	f.save(session, smbForm)
	f.request("POST", "/admin/backup/run", session, url.Values{})
	settings := f.backupFiles()
	f.checkIn(1, "Jane Doe", "Acme", start)
	old, err := f.store.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}

	for _, confirm := range []string{"", "yes", "visitor.example.org"} {
		w := f.request("POST", "/admin/backup/reset", session, url.Values{"confirm": {confirm}, "new": {chosen}, "again": {chosen}})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Failed to reset the database: the confirmation does not match. Type visitor.example.com to confirm.") {
			t.Errorf("reset confirmed with %q: status %d, want 400 with \"Failed to reset the database: the confirmation does not match. Type visitor.example.com to confirm.\"; body %s", confirm, w.Code, w.Body)
		}
	}
	for problem, form := range map[string]url.Values{
		"The new passwords do not match.":              {"confirm": {host}, "new": {chosen}, "again": {chosen + "!"}},
		"The password must be at least 12 characters.": {"confirm": {host}},
	} {
		if w := f.request("POST", "/admin/backup/reset", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">`+problem) {
			t.Errorf("reset with a password that is refused: status %d, want 400 with %q; body %s", w.Code, problem, w.Body)
		}
	}
	if left := f.staged(); len(left) != 0 || f.restarts != 0 {
		t.Fatalf("after the rejected resets: staged files %v, %d restarts, want no staged files and 0 restarts", left, f.restarts)
	}

	w := f.request("POST", "/admin/backup/reset", session, url.Values{"confirm": {host}, "new": {chosen}, "again": {chosen}})
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), "All accounts were removed. Sign in as admin with the new password.") || f.restarts != 1 ||
		!strings.Contains(w.Body.String(), "retained for seven days, or until the next reset.") || !strings.Contains(w.Body.String(), `<a class="button" href="/admin/login">Sign in</a>`) {
		t.Fatalf("reset: status %d, %d restarts, want 202 with how to sign in again, how long the previous database is retained, and 1 restart; body %s", w.Code, f.restarts, w.Body)
	}
	if !strings.Contains(f.logs.String(), `"admin":"admin@example.com","user":1,"staged":"reset"`) || strings.Contains(f.logs.String(), chosen) {
		t.Errorf("the log must record the staged reset with the Administrator's name, and not the password: %s", f.logs)
	}
	// The record is unchanged until the restart.
	if head, _ := f.store.Head(ctx); head != old {
		t.Errorf("the reset changed the database before the restart: the chain head is now %+v", head)
	}

	f.store.Close()
	replaced, err := store.ApplyPending(ctx, f.path, f.now)
	if err != nil || replaced == nil {
		t.Fatalf("applying the pending replacement at the restart: result %+v, error %v, want a result and no error", replaced, err)
	}
	if replaced.Kind != visit.Reset || replaced.By != "admin@example.com" || replaced.Replaced != old {
		t.Errorf("the applied replacement: %+v, want a reset by admin@example.com that replaced the chain head %+v", replaced, old)
	}
	s, err := store.Open(ctx, f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var kind, head string
	var events int
	query(t, f.path, "SELECT COUNT(*) FROM event", &events)
	query(t, f.path, "SELECT type FROM event", &kind)
	query(t, f.path, "SELECT replaced_head FROM event", &head)
	if events != 1 || kind != "reset" || head != old.Hash {
		t.Errorf("after the reset: %d events, the first with type %s and replaced_head %s, want 1 event with type reset and the old chain head", events, kind, head)
	}
	// One account, with the password from the form, which needs no change.
	if list, err := s.Users(ctx, "", 10); err != nil || len(list) != 1 || list[0].Source != store.SourceLocal || list[0].Subject != auth.DefaultUser || !list[0].Administrator() || list[0].MustChange || !passwords.Check(list[0].Password, chosen) {
		t.Errorf("users after the reset: %+v, error %v, want only the first account, an Administrator with the password chosen", list, err)
	}
	// No visits, no NDA text, no enrolled kiosks.
	if _, err := s.CurrentNDA(ctx); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("reading the current NDA text after the reset: error %v, want store.ErrNotFound", err)
	}
	if list, err := s.Kiosks(ctx); err != nil || len(list) != 0 {
		t.Errorf("kiosks after the reset: %v, error %v, want none", list, err)
	}
	if list, err := s.Visits(ctx, store.Filter{}); err != nil || len(list) != 0 {
		t.Errorf("visits after the reset: %v, error %v, want none", list, err)
	}
	query(t, filepath.Join(f.dir, "before-reset.db"), "SELECT row_hash FROM event ORDER BY seq DESC LIMIT 1", &head)
	if head != old.Hash {
		t.Errorf("before-reset.db ends at the row hash %s, want the old chain head", head)
	}

	for name, before := range settings {
		if after := f.dataFile("backup/" + name); after != before {
			t.Errorf("the reset changed the file backup/%s", name)
		}
	}
	// Backups continue with the saved settings.
	again, err := backup.New(backup.Options{Root: mustRoot(t, f.dir), Snapshot: s.Snapshot, Run: f.program, Zone: f.now.Location})
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Settings(); got != f.backups.Settings() || !again.HasPassword() || again.PublicKey() == "" {
		t.Errorf("the backup settings read after the reset: %+v, want the saved settings, with the SMB password and the SSH public key still present", got)
	}
}

func mustRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

// Every port field shows and reads a port alike: empty is the usual port,
// and anything else that is not a port is refused.
func TestPortFieldsAreShownAndReadTheSameWay(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		port, usual int
		want        string
	}{
		{0, 636, ""}, {636, 636, ""}, {389, 636, "389"}, {389, 389, ""}, {2525, 587, "2525"}, {-1, 6514, "-1"},
	} {
		if got := shownPort(test.port, test.usual); got != test.want {
			t.Errorf("shownPort(%d, %d): %q, want %q", test.port, test.usual, got, test.want)
		}
	}

	f := setup(t)
	session := f.signIn()
	f.save(session, with(sshForm, "ssh_port", " "))
	if got := f.backups.Settings().SSHPort; got != 22 {
		t.Errorf("the SSH port saved from an empty field: %d, want 22", got)
	}
	f.save(session, sshForm)
	for _, typed := range []string{"0", "ssh", "70000", "-5", "22.5"} {
		w := f.request("POST", "/admin/backup", session, with(sshForm, "ssh_port", typed))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "SSH port must be") || f.backups.Settings().SSHPort != 2222 {
			t.Errorf("saving the SSH port %q: status %d, saved port %d, body %s; want 400, \"SSH port must be\" and the saved port 2222 unchanged", typed, w.Code, f.backups.Settings().SSHPort, w.Body)
		}
	}
}
