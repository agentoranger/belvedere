package admin

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/backup"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

const (
	host    = "visitor.example.com"
	off     = "Scheduled backups are disabled. Visit data is stored only on this server."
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
	for key, values := range form {
		out[key] = values
	}
	for i := 0; i < len(changes); i += 2 {
		out.Set(changes[i], changes[i+1])
	}
	return out
}

func (f *fixture) save(session map[string]string, form url.Values) {
	f.t.Helper()
	if w := f.request("POST", "/admin/backup", session, form); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Backup settings saved.`) {
		f.t.Fatalf("saving the backup settings: %d %s", w.Code, w.Body)
	}
}

func (f *fixture) backupPage(session map[string]string) string {
	f.t.Helper()
	w := f.request("GET", "/admin/backup", session, nil)
	if w.Code != http.StatusOK {
		f.t.Fatalf("the backup page: %d %s", w.Code, w.Body)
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

func TestTheBackupNoticeIsOnEveryPageWhileNoBackupLeavesTheContainer(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", start)
	pages := []string{"/admin/visits", "/admin/visits/" + id(1), "/admin/nda", "/admin/kiosks", "/admin/verify", "/admin/backup"}
	shows := func(want string) {
		t.Helper()
		for _, target := range pages {
			page := f.request("GET", target, session, nil).Body.String()
			if got := strings.Count(page, `class="notice"`); (want == "") != (got == 0) || !strings.Contains(page, want) {
				t.Errorf("%s: %d notices, want %q", target, got, want)
			}
		}
	}
	shows(off)
	// The message is a notice, not an alert.
	if list := f.alerts.List(); len(list) != 0 {
		t.Errorf("alerts: %v", list)
	}
	f.save(session, url.Values{"schedule": {"daily"}, "time": {"02:30"}, "destination": {"local"}})
	shows(noWhere)
	f.save(session, sshForm)
	shows("")
	f.save(session, with(sshForm, "schedule", "off"))
	shows(off)

	// Forwarding the log to a syslog collector also counts as an external
	// copy: it removes the notice, as a backup destination does, and
	// completes the checklist step.
	step := func() string {
		home := f.request("GET", "/admin/", session, nil).Body.String()
		_, rest, _ := strings.Cut(home, "Configure external backups or auditing")
		line, _, _ := strings.Cut(rest, "</li>")
		return line
	}
	if !strings.Contains(step(), `<a href="/admin/backup">Backups</a>`) {
		t.Error("the checklist's step is done while nothing is kept elsewhere")
	}
	if err := f.audit.Save(t.Context(), audit.Settings{Syslog: audit.Syslog{Way: audit.UDP, Host: "127.0.0.1", Port: 514}}); err != nil {
		t.Fatal(err)
	}
	shows("")
	if strings.Contains(step(), "<a ") {
		t.Error("the checklist's step is not done while the log is forwarded")
	}
	if err := f.audit.Save(t.Context(), audit.Settings{}); err != nil {
		t.Fatal(err)
	}
	shows(off)

	// Only a signed-in Administrator sees the notice.
	f.request("POST", "/admin/logout", session, url.Values{})
	if out := f.request("GET", "/admin/login", session, nil).Body.String(); !strings.Contains(out, "Sign in") || strings.Contains(out, "Scheduled backups are disabled") {
		t.Error("the sign-in page carries the notice")
	}
}

func TestBackupSettings(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()

	// A fresh install: backups are off, no key is generated and no program
	// is started.
	page := f.backupPage(session)
	for _, want := range []string{
		"No backups yet.", `value="off" checked`, `value="local" checked`, `name="time" required value="01:00"`,
		"Time (America/New_York)", "The public key is displayed here once SSH is saved as the destination",
		`<code>visitor.example.com</code>`, `pattern="visitor\.example\.com"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page of a fresh install lacks %q", want)
		}
	}
	if len(f.programs) != 0 {
		t.Errorf("programs were started: %q", f.programs)
	}

	f.save(session, sshForm)
	page = f.backupPage(session)
	for _, want := range []string{
		`value="daily" checked`, `value="ssh" checked`, `name="time" required value="02:30"`,
		`name="ssh_host" maxlength="255" spellcheck="false" value="backup.example.com"`, `name="ssh_port" inputmode="numeric" size="5" value="2222"`,
		`value="kiosk"`, `value="backups/visitor"`,
		// The public key of the key pair that the service generated.
		`<code id="key">ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq belvedere</code>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page after saving lacks %q", want)
		}
	}
	if strings.Contains(page, "the private half") {
		t.Error("the page shows the private key")
	}
	if len(f.programs) != 1 || !strings.HasPrefix(f.programs[0], "/usr/bin/ssh-keygen ") {
		t.Errorf("programs: %q", f.programs)
	}
	if !strings.Contains(f.logs.String(), `"route":"POST /admin/backup","status":200`) ||
		!strings.Contains(f.logs.String(), `"admin":"admin@example.com","user":1,"schedule":"daily","destination":"ssh"`) {
		t.Errorf("the save is not logged with its admin: %s", f.logs)
	}

	// A field value outside its allow-list: the page shows an error and the
	// submitted value, and nothing is saved.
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
			t.Errorf("%q: %d %s", want, w.Code, w.Body)
		}
	}
	w := f.request("POST", "/admin/backup", session, with(sshForm, "ssh_host", "-oProxyCommand=id"))
	if !strings.Contains(w.Body.String(), `value="-oProxyCommand=id"`) {
		t.Error("the refused value is not shown back for a correction")
	}
	if got := f.backups.Settings(); got != saved {
		t.Errorf("a refused form changed the settings: %+v", got)
	}
	if len(f.programs) != 1 {
		t.Errorf("a refused form started a program: %q", f.programs[1:])
	}

	// The page shows the recorded host key as a fingerprint, and the forget
	// option deletes it.
	hosts := filepath.Join(f.dir, "backup", "known_hosts")
	key := base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), make([]byte, 32)...))
	if err := os.WriteFile(hosts, []byte("[backup.example.com]:2222 ssh-ed25519 "+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	page = f.backupPage(session)
	if !strings.Contains(page, "<code>[backup.example.com]:2222 ssh-ed25519 SHA256:") || !strings.Contains(page, `name="forget"`) {
		t.Errorf("the page does not show the recorded host key: %s", page)
	}
	f.save(session, with(sshForm, "forget", "1"))
	if _, err := os.Stat(hosts); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the host key was not forgotten: %v", err)
	}
	if page = f.backupPage(session); strings.Contains(page, "SHA256:") || strings.Contains(page, `name="forget"`) {
		t.Error("the page still shows a host key")
	}
}

// No page and no log line contains the SMB password.
func TestTheSMBPasswordIsStoredOnceAndNeverShown(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	const password = "s3cret-Pa55"
	if page := f.backupPage(session); strings.Contains(page, "Saved. Leave blank to keep.") {
		t.Error("the page says a password is stored")
	}
	f.save(session, smbForm)

	// A save with an empty password keeps the stored password while the
	// share changes.
	f.save(session, with(smbForm, "smb_password", "", "smb_share", "Archive"))
	if got := f.dataFile("backup/smb.credentials"); got != "username = svc_kiosk\npassword = "+password+"\ndomain = EXAMPLE\n" {
		t.Errorf("the credentials file: %q", got)
	}

	// One copy that succeeds and one that fails.
	f.request("POST", "/admin/backup/run", session, url.Values{})
	f.copyFails = errors.New("exit status 1")
	failed := f.request("POST", "/admin/backup/run", session, url.Values{})
	refused := f.request("POST", "/admin/backup", session, with(smbForm, "smb_server", "bad server"))

	page := f.backupPage(session)
	if !strings.Contains(page, "Saved. Leave blank to keep.") || !strings.Contains(page, `value="Archive"`) {
		t.Errorf("the page: %s", page)
	}
	for what, text := range map[string]string{
		"the page":                page,
		"the page of a failure":   failed.Body.String(),
		"the page of a refusal":   refused.Body.String(),
		"the log":                 f.logs.String(),
		"the settings file":       f.dataFile("backup/settings.json"),
		"the last result's file":  f.dataFile("backup/last.json"),
		"the programs' arguments": strings.Join(f.programs, "\n"),
	} {
		if strings.Contains(text, password) || strings.Contains(text, "s3cret") {
			t.Errorf("%s holds the password", what)
		}
	}
	if len(f.programs) != 2 || !strings.Contains(f.programs[1], "/usr/bin/smbclient //files.example.com/Archive ") {
		t.Errorf("programs: %q", f.programs)
	}
}

// Back up now runs the same job as the schedule. A failed copy raises the
// alert, and the next successful copy clears it.
func TestBackUpNow(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.save(session, sshForm)

	w := f.request("POST", "/admin/backup/run", session, url.Values{})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Backup complete.`) {
		t.Fatalf("back up now: %d %s", w.Code, w.Body)
	}
	page := f.backupPage(session)
	for _, want := range []string{"<dd>Succeeded</dd>", "<code>kiosk@backup.example.com:backups/visitor/visitor-thursday.db</code>", "<dd>SSH</dd>", "Dec 10, 2026, 12:00:00 PM EST"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page after a backup lacks %q", want)
		}
	}
	if len(f.programs) != 2 || !strings.HasPrefix(f.programs[1], "/usr/bin/scp ") ||
		!strings.HasSuffix(f.programs[1], " -- ./visitor-thursday.db kiosk@backup.example.com:backups/visitor/visitor-thursday.db") {
		t.Errorf("programs: %q", f.programs)
	}
	// The snapshot is a complete SQLite database.
	if body := f.dataFile("snapshots/visitor-thursday.db"); !strings.HasPrefix(body, "SQLite format 3\x00") {
		t.Error("the snapshot is no database")
	}
	if list := f.alerts.List(); len(list) != 0 {
		t.Errorf("alerts after a backup that worked: %v", list)
	}

	f.copyFails = errors.New("exit status 255")
	w = f.request("POST", "/admin/backup/run", session, url.Values{})
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "Backup failed.") ||
		!strings.Contains(w.Body.String(), "Failed: scp: exit status 255: Connection refused") {
		t.Errorf("a failed backup: %d %s", w.Code, w.Body)
	}
	if list := f.alerts.List(); len(list) != 1 || list[0] != web.BackupFailed {
		t.Errorf("alerts after a failed backup: %v", list)
	}
	if page := f.request("GET", "/admin/visits", session, nil).Body.String(); !strings.Contains(page, "The last backup failed. See the Backups page.") {
		t.Error("no banner after a failed backup")
	}
	if !strings.Contains(f.logs.String(), `"route":"POST /admin/backup/run","status":500`) || !strings.Contains(f.logs.String(), `"error":"scp: exit status 255: Connection refused"`) {
		t.Errorf("the failure is not in the log: %s", f.logs)
	}

	f.copyFails = nil
	if w := f.request("POST", "/admin/backup/run", session, url.Values{}); w.Code != http.StatusOK {
		t.Fatalf("the next backup: %d", w.Code)
	}
	if list := f.alerts.List(); len(list) != 0 {
		t.Errorf("alerts after the next success: %v", list)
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
		f.t.Fatalf("download: %d", w.Code)
	}
	if got := w.Header().Get("Content-Disposition"); got != `attachment; filename="visitor-2026-12-10-1200.db"` {
		f.t.Errorf("the download's name: %s", got)
	}
	if got := w.Header().Get("Content-Type"); got != "application/vnd.sqlite3" {
		f.t.Errorf("the download's type: %s", got)
	}
	return w.Body.Bytes()
}

// The browser sends the session cookie with a link from any site, so a
// download requested by another site is refused.
func TestADownloadStartsFromThesePages(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	for _, path := range []string{"/admin/backup/download", "/admin/export.csv"} {
		w := f.request("GET", path, session, nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") })
		if w.Code != http.StatusForbidden || w.Header().Get("Content-Disposition") != "" {
			t.Errorf("%s, asked for by another site: %d", path, w.Code)
		}
		for _, from := range []string{"same-origin", "none", ""} {
			w := f.request("GET", path, session, nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", from) })
			if w.Code != http.StatusOK {
				t.Errorf("%s, asked for from %q: %d", path, from, w.Code)
			}
		}
	}
	if !strings.Contains(f.logs.String(), `"refused":"a download requested by another site"`) {
		t.Error("the log does not say what was refused")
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
		t.Errorf("the download holds %d events", events)
	}
	// A download does not count as a backup and leaves no files behind.
	if !f.backups.Last().At.IsZero() {
		t.Errorf("the download counted as a backup: %+v", f.backups.Last())
	}
	if left, _ := os.ReadDir(filepath.Join(f.dir, "snapshots")); len(left) != 0 {
		t.Errorf("the download left %v", left)
	}
	if !strings.Contains(f.logs.String(), `"route":"GET /admin/backup/download","status":200`) || !strings.Contains(f.logs.String(), `"bytes":`) {
		t.Errorf("the download is not logged: %s", f.logs)
	}
}

// upload sends the restore form as a browser does: the confirmation first,
// then the file.
func (f *fixture) upload(session map[string]string, confirm string, file []byte) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.sendForm(RestorePath, session, field("confirm", confirm), fileNamed("visitor.db", file))
}

// backupFiles reads every file the backups keep, so that a test can compare
// them before and after.
func (f *fixture) backupFiles() map[string]string {
	f.t.Helper()
	files := map[string]string{}
	for _, name := range []string{"settings.json", "smb.credentials", "id_ed25519", "id_ed25519.pub", "last.json"} {
		files[name] = f.dataFile("backup/" + name)
	}
	return files
}

func TestRestoreFromAFile(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t)
	session := f.signIn()
	f.save(session, sshForm)
	f.save(session, with(smbForm, "destination", "ssh", "ssh_host", "backup.example.com", "ssh_user", "kiosk"))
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
		{"without the host name", "", snapshot, 400, "Database not restored. Type visitor.example.com to confirm."},
		{"with another name", "visitor.example.org", snapshot, 400, "Database not restored. Type visitor.example.com to confirm."},
		{"a file that is no database", host, bytes.Repeat([]byte("no database "), 500), 422, "Database not restored. The file is not an intact SQLite database"},
		{"an empty file", host, nil, 422, "Database not restored. The file is not a Belvedere database"},
		{"a snapshot without a trigger", host, noTrigger, 422, "Database not restored. The file&#39;s schema does not match: the trigger event_no_delete is missing."},
		{"a file past the limit", host, make([]byte, 2<<20), 413, "Database not restored. The file exceeds the maximum size of 64 MB."},
	}
	for _, tt := range refusals {
		w := f.upload(session, tt.confirm, tt.file)
		if w.Code != tt.code || !strings.Contains(w.Body.String(), tt.want) {
			t.Errorf("%s: %d %s", tt.name, w.Code, w.Body)
		}
		if left := f.staged(); len(left) != 0 || f.restarts != 0 {
			t.Errorf("%s: left %v, %d restarts", tt.name, left, f.restarts)
		}
	}
	// A form without a file upload.
	if w := f.request("POST", RestorePath, session, url.Values{"confirm": {host}}); w.Code != http.StatusBadRequest || f.restarts != 0 {
		t.Errorf("a form without a file: %d", w.Code)
	}
	if head, _ := f.store.Head(ctx); head != old {
		t.Errorf("a refused upload changed the database: %+v", head)
	}

	// The unmodified snapshot is accepted. The host name is not a secret,
	// so the confirmation ignores case.
	w := f.upload(session, " Visitor.Example.COM ", snapshot)
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), "Replacing Database") || f.restarts != 1 {
		t.Fatalf("the restore: %d, %d restarts: %s", w.Code, f.restarts, w.Body)
	}
	if !strings.Contains(f.logs.String(), `"admin":"admin@example.com","user":1,"staged":"restore"`) {
		t.Errorf("the restore is not logged with its admin: %s", f.logs)
	}
	// Until the restart, another restore or a reset is refused.
	if w := f.upload(session, host, snapshot); w.Code != http.StatusConflict || f.restarts != 1 {
		t.Errorf("a second restore: %d, %d restarts", w.Code, f.restarts)
	}
	if w := f.request("POST", "/admin/backup/reset", session, url.Values{"confirm": {host}}); w.Code != http.StatusConflict || f.restarts != 1 {
		t.Errorf("a reset while a restore waits: %d, %d restarts", w.Code, f.restarts)
	}

	// The restart: the swap happens before the database is opened.
	f.store.Close()
	replaced, err := store.ApplyPending(ctx, f.path, f.now)
	if err != nil || replaced == nil {
		t.Fatalf("the restart: %+v, %v", replaced, err)
	}
	if replaced.Kind != visit.Restore || replaced.By != "admin@example.com" || replaced.Replaced != old {
		t.Errorf("the replacement: %+v, want a restore over %+v", replaced, old)
	}
	s, err := store.Open(ctx, f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// The chain continues from the end of the snapshot, with a restore
	// event that records the old chain head.
	var kind, head string
	query(t, f.path, "SELECT type FROM event ORDER BY seq DESC LIMIT 1", &kind)
	query(t, f.path, "SELECT replaced_head FROM event ORDER BY seq DESC LIMIT 1", &head)
	if kind != "restore" || head != old.Hash {
		t.Errorf("the newest event is a %s that names %s, want a restore that names %s", kind, head, old.Hash)
	}
	if report, err := s.Verify(ctx, nil); err != nil || !report.OK() || report.Events != 3 {
		t.Errorf("verify after the restore: %+v, %v", report, err)
	}
	if _, err := s.Record(ctx, id(1)); err != nil {
		t.Errorf("the visit of the snapshot: %v", err)
	}
	if _, err := s.Record(ctx, id(2)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the visit after the snapshot: %v", err)
	}
	// Everyone must sign in again.
	if _, err := s.Session(ctx, session["__Host-admin"], f.now); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the session after the restore: %v", err)
	}
	// The complete old database is kept in a separate file.
	var events int
	if query(t, filepath.Join(f.dir, "before-restore.db"), "SELECT COUNT(*) FROM event", &events); events != 3 {
		t.Errorf("the database kept aside holds %d events", events)
	}
	query(t, filepath.Join(f.dir, "before-restore.db"), "SELECT row_hash FROM event ORDER BY seq DESC LIMIT 1", &head)
	if head != old.Hash {
		t.Errorf("the database kept aside ends at %s", head)
	}

	// The backup settings are not stored in the database, so the restore
	// does not change them.
	for name, before := range settings {
		if after := f.dataFile("backup/" + name); after != before {
			t.Errorf("backup/%s changed with the restore", name)
		}
	}
}

func TestReset(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t)
	session := f.signIn()
	f.save(session, sshForm)
	f.save(session, with(smbForm, "destination", "ssh", "ssh_host", "backup.example.com", "ssh_user", "kiosk"))
	f.request("POST", "/admin/backup/run", session, url.Values{})
	settings := f.backupFiles()
	f.checkIn(1, "Jane Doe", "Acme", start)
	old, err := f.store.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}

	for _, confirm := range []string{"", "yes", "visitor.example.org"} {
		w := f.request("POST", "/admin/backup/reset", session, url.Values{"confirm": {confirm}})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Database not reset. Type visitor.example.com to confirm.") {
			t.Errorf("a reset confirmed with %q: %d %s", confirm, w.Code, w.Body)
		}
	}
	if left := f.staged(); len(left) != 0 || f.restarts != 0 {
		t.Fatalf("a refused reset left %v, %d restarts", left, f.restarts)
	}

	w := f.request("POST", "/admin/backup/reset", session, url.Values{"confirm": {host}})
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), "All accounts were removed") || f.restarts != 1 {
		t.Fatalf("the reset: %d, %d restarts: %s", w.Code, f.restarts, w.Body)
	}
	if !strings.Contains(f.logs.String(), `"admin":"admin@example.com","user":1,"staged":"reset"`) {
		t.Errorf("the reset is not logged with its admin: %s", f.logs)
	}
	// The record is unchanged until the restart.
	if head, _ := f.store.Head(ctx); head != old {
		t.Errorf("the reset changed the database before the restart: %+v", head)
	}

	f.store.Close()
	replaced, err := store.ApplyPending(ctx, f.path, f.now)
	if err != nil || replaced == nil {
		t.Fatalf("the restart: %+v, %v", replaced, err)
	}
	if replaced.Kind != visit.Reset || replaced.By != "admin@example.com" || replaced.Replaced != old {
		t.Errorf("the replacement: %+v, want a reset over %+v", replaced, old)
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
		t.Errorf("%d events, the first a %s that names %s", events, kind, head)
	}
	// No visits, no NDA text, no enrolled kiosks.
	if _, err := s.CurrentNDA(ctx); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an NDA text after the reset: %v", err)
	}
	if list, err := s.Kiosks(ctx); err != nil || len(list) != 0 {
		t.Errorf("kiosks after the reset: %v, %v", list, err)
	}
	if list, err := s.Visits(ctx, store.Filter{}); err != nil || len(list) != 0 {
		t.Errorf("visits after the reset: %v, %v", list, err)
	}
	query(t, filepath.Join(f.dir, "before-reset.db"), "SELECT row_hash FROM event ORDER BY seq DESC LIMIT 1", &head)
	if head != old.Hash {
		t.Errorf("the database kept aside ends at %s", head)
	}

	for name, before := range settings {
		if after := f.dataFile("backup/" + name); after != before {
			t.Errorf("backup/%s changed with the reset", name)
		}
	}
	// Backups continue with the saved settings.
	again, err := backup.New(backup.Options{Root: mustRoot(t, f.dir), Snapshot: s.Snapshot, Run: f.program, Zone: f.now.Location})
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Settings(); got != f.backups.Settings() || !again.HasPassword() || again.PublicKey() == "" {
		t.Errorf("the backups after the reset: %+v", got)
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
