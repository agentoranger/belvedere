package backup

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A Thursday, at noon in New York.
var start = time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

// call is one start of a program, as the stand-in saw it.
type call struct {
	dir     string
	program string
	args    []string
}

// fixture is a backup service in a temporary data directory. A stand-in
// takes the place of every program and of the database.
type fixture struct {
	t    *testing.T
	dir  string
	root *os.Root
	*Service

	mu         sync.Mutex
	calls      []call
	fail       error  // what the next copies answer with
	output     string // and what they write
	snapshots  int
	noSnapshot error // what the next snapshots fail with
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, dir: t.TempDir()}
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	f.root = root
	f.open()
	return f
}

// open starts the service again on the same data directory.
func (f *fixture) open() {
	f.t.Helper()
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		f.t.Fatal(err)
	}
	s, err := New(Options{Root: f.root, Zone: func() *time.Location { return zone }, Snapshot: f.snapshot, Run: f.run})
	if err != nil {
		f.t.Fatal(err)
	}
	f.Service = s
}

// snapshot stands in for the database: each snapshot is a file that says
// which one it is. Like VACUUM INTO, it refuses a file that exists.
func (f *fixture) snapshot(_ context.Context, path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.noSnapshot != nil {
		// Like VACUUM INTO, a snapshot that fails leaves what it wrote.
		if err := os.WriteFile(path, []byte("half a snapshot"), 0o644); err != nil {
			return err
		}
		return f.noSnapshot
	}
	f.snapshots++
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = io.WriteString(file, "snapshot "+string(rune('0'+f.snapshots)))
	return err
}

// run stands in for the programs. ssh-keygen makes its two files; the copies
// do nothing but answer.
func (f *fixture) run(_ context.Context, dir, program string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{dir: dir, program: program, args: args})
	if program == sshKeygen {
		key := args[len(args)-1]
		if err := os.WriteFile(key, []byte("the private half\n"), 0o600); err != nil {
			return nil, err
		}
		return nil, os.WriteFile(key+".pub", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq belvedere\n"), 0o644)
	}
	return []byte(f.output), f.fail
}

func (f *fixture) file(name string) string {
	f.t.Helper()
	body, err := os.ReadFile(filepath.Join(f.dir, filepath.FromSlash(name)))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(body)
}

func (f *fixture) save(s Settings, password string) {
	f.t.Helper()
	if err := f.Save(f.t.Context(), s, password, false); err != nil {
		f.t.Fatal(err)
	}
}

var (
	overSSH = Settings{Schedule: Daily, Time: "02:30", Destination: SSH,
		SSHHost: "backup.example.com", SSHPort: 2222, SSHUser: "kiosk", SSHFolder: "backups/visitor"}
	overSMB = Settings{Schedule: Daily, Time: "02:30", Destination: SMB, SSHPort: 22,
		SMBServer: "files.example.com", SMBShare: "Backups", SMBFolder: "kiosk/visitor", SMBUser: "svc_kiosk", SMBDomain: "EXAMPLE"}
)

func TestEverythingIsOffUntilAnAdminTurnsItOn(t *testing.T) {
	f := setup(t)
	want := Settings{Schedule: Off, Time: "01:00", Destination: Local, SSHPort: 22}
	if got := f.Settings(); got != want {
		t.Errorf("the settings of a new install: %+v", got)
	}
	if f.Due(start) || f.Failed() || !f.Last().At.IsZero() || f.PublicKey() != "" || f.HostKeys() != nil || f.HasPassword() {
		t.Error("a new install is not quiet")
	}
	if got := f.Notice(); got != "Scheduled backups are disabled. Visit data is stored only on this server." {
		t.Errorf("the notice: %q", got)
	}
	f.save(Settings{Schedule: Daily, Time: "02:00", Destination: Local, SSHPort: 22}, "")
	if got := f.Notice(); got != "Backups are stored only on this server. Configure an SSH or SMB destination on the Backups page." {
		t.Errorf("the notice of a schedule without a destination: %q", got)
	}
	f.save(overSSH, "")
	if got := f.Notice(); got != "" {
		t.Errorf("the notice with a destination: %q", got)
	}
	// The settings are there after a restart.
	f.open()
	if got := f.Settings(); got != overSSH {
		t.Errorf("after a restart: %+v", got)
	}
}

// Every field an admin enters is held to the allow-list, so that nothing
// typed on the page can become an option or a command.
func TestSaveRefusesWhatIsOutsideTheAllowList(t *testing.T) {
	hostile := []string{
		"-oProxyCommand=id", "host;id", "host name", "$(id)", "`id`", "a|b", "a&b", "user@host", "host:22",
		"back\\slash", "new\nline", "quo\"te", "quo'te", "héllo", strings.Repeat("a", 256),
	}
	fields := []struct {
		name   string
		base   Settings
		set    func(*Settings, string)
		folder bool
	}{
		{"SSH hostname", overSSH, func(s *Settings, v string) { s.SSHHost = v }, false},
		{"SSH username", overSSH, func(s *Settings, v string) { s.SSHUser = v }, false},
		{"SSH folder", overSSH, func(s *Settings, v string) { s.SSHFolder = v }, true},
		{"SMB server", overSMB, func(s *Settings, v string) { s.SMBServer = v }, false},
		{"SMB share", overSMB, func(s *Settings, v string) { s.SMBShare = v }, false},
		{"SMB folder", overSMB, func(s *Settings, v string) { s.SMBFolder = v }, true},
		{"SMB username", overSMB, func(s *Settings, v string) { s.SMBUser = v }, false},
		{"SMB domain", overSMB, func(s *Settings, v string) { s.SMBDomain = v }, false},
	}
	f := setup(t)
	before := f.Settings()
	refused := func(what string, s Settings, password string) {
		t.Helper()
		var problem Problem
		if err := f.Save(t.Context(), s, password, false); !errors.As(err, &problem) {
			t.Errorf("%s was stored: %v", what, err)
		}
	}
	for _, field := range fields {
		values := hostile
		if !field.folder {
			// A slash belongs in a folder and nowhere else.
			values = append(slices.Clone(hostile), "a/b")
		}
		for _, value := range values {
			s := field.base
			field.set(&s, value)
			refused(field.name+" "+value, s, "secret")
		}
		// The same field takes what the allow-list holds.
		s := field.base
		good := "Name_1.example-2"
		if field.folder {
			good = "/srv/Backups_1/visitor.kiosk-2"
		}
		field.set(&s, good)
		if err := f.Save(t.Context(), s, "secret", false); err != nil {
			t.Errorf("%s %s was refused: %v", field.name, good, err)
		}
		f.save(before, "")
	}

	for what, change := range map[string]func(*Settings){
		"a schedule that is neither":   func(s *Settings) { s.Schedule = "weekly" },
		"a time that is none":          func(s *Settings) { s.Time = "25:00" },
		"a time with seconds":          func(s *Settings) { s.Time = "02:30:00" },
		"a destination that is no one": func(s *Settings) { s.Destination = "ftp" },
		"port zero":                    func(s *Settings) { s.SSHPort = 0 },
		"a port past the last":         func(s *Settings) { s.SSHPort = 65536 },
		"SSH without a host":           func(s *Settings) { s.SSHHost = "" },
		"SSH without a user":           func(s *Settings) { s.SSHUser = "" },
	} {
		s := overSSH
		change(&s)
		refused(what, s, "")
	}
	for what, change := range map[string]func(*Settings){
		"SMB without a server": func(s *Settings) { s.SMBServer = "" },
		"SMB without a share":  func(s *Settings) { s.SMBShare = "" },
		"SMB without a user":   func(s *Settings) { s.SMBUser = "" },
	} {
		s := overSMB
		change(&s)
		refused(what, s, "secret")
	}
	if err := setup(t).Save(t.Context(), overSMB, "", false); err == nil {
		t.Error("SMB without a password was stored")
	}
	for _, password := range []string{"two\nlines", " leading", "trailing ", "tab\tinside", strings.Repeat("p", 256)} {
		refused("the password "+password, overSMB, password)
	}

	// Nothing of all that was stored, and no program was started for it.
	if got := f.Settings(); got != before {
		t.Errorf("the settings changed: %+v", got)
	}
	f.open()
	if got := f.Settings(); got != before {
		t.Errorf("the stored settings changed: %+v", got)
	}
	for _, c := range f.calls {
		if c.program != sshKeygen {
			t.Errorf("a program was started: %+v", c)
		}
	}
}

// The arguments each transport is started with, in full: a fixed path, a
// fixed list, and the snapshot named without a path from inside its folder.
func TestTheArgumentsOfEachTransport(t *testing.T) {
	f := setup(t)
	home := filepath.Join(f.dir, "backup")
	folder := filepath.Join(f.dir, "snapshots")

	f.save(overSSH, "")
	wantKey := call{dir: home, program: "/usr/bin/ssh-keygen", args: []string{
		"-q", "-t", "ed25519", "-N", "", "-C", "belvedere", "-f", filepath.Join(home, "id_ed25519"),
	}}
	if len(f.calls) != 1 || !same(f.calls[0], wantKey) {
		t.Fatalf("the key pair:\n got %+v\nwant %+v", f.calls, wantKey)
	}
	if got := f.PublicKey(); got != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq belvedere" {
		t.Errorf("the public key: %q", got)
	}
	// The pair is made once.
	f.save(overSSH, "")
	if len(f.calls) != 1 {
		t.Errorf("a second key pair: %+v", f.calls[1:])
	}

	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	wantSCP := call{dir: folder, program: "/usr/bin/scp", args: []string{
		"-B", "-F", "none",
		"-P", "2222",
		"-i", filepath.Join(home, "id_ed25519"),
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=" + filepath.Join(home, "known_hosts"),
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=20",
		"--", "./visitor-thursday.db", "kiosk@backup.example.com:backups/visitor/visitor-thursday.db",
	}}
	if len(f.calls) != 2 || !same(f.calls[1], wantSCP) {
		t.Fatalf("scp:\n got %+v\nwant %+v", f.calls[1:], wantSCP)
	}
	if got := f.file("snapshots/visitor-thursday.db"); got != "snapshot 1" {
		t.Errorf("the file scp was to send: %q", got)
	}
	if got := f.Last().File; got != "kiosk@backup.example.com:backups/visitor/visitor-thursday.db" {
		t.Errorf("where the backup lies over SSH: %q", got)
	}

	// Without a folder, the file goes to the account's own.
	noFolder := overSSH
	noFolder.SSHFolder = ""
	f.save(noFolder, "")
	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	if got := f.calls[2].args[len(f.calls[2].args)-1]; got != "kiosk@backup.example.com:visitor-thursday.db" {
		t.Errorf("the target without a folder: %q", got)
	}

	f.save(overSMB, "s3cret Pa55=word")
	if err := f.Run(t.Context(), start.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	wantSMB := call{dir: folder, program: "/usr/bin/smbclient", args: []string{
		"//files.example.com/Backups",
		"--configfile=/dev/null",
		"--authentication-file=" + filepath.Join(home, "smb.credentials"),
		"--option=client min protocol=SMB3",
		"--client-protection=encrypt",
		"--timeout=30",
		"--directory=kiosk/visitor",
		"--command=put visitor-friday.db",
	}}
	if len(f.calls) != 4 || !same(f.calls[3], wantSMB) {
		t.Fatalf("smbclient:\n got %+v\nwant %+v", f.calls[3:], wantSMB)
	}
	if got := f.Last().File; got != `\\files.example.com\Backups\kiosk\visitor\visitor-friday.db` {
		t.Errorf("where the backup lies on the share: %q", got)
	}
	// The password is in the one file smbclient reads, and on no command
	// line.
	if got, want := f.file("backup/smb.credentials"), "username = svc_kiosk\npassword = s3cret Pa55=word\ndomain = EXAMPLE\n"; got != want {
		t.Errorf("the credentials file: %q", got)
	}
	for _, c := range f.calls {
		if strings.Contains(strings.Join(c.args, " "), "s3cret") {
			t.Errorf("the password is an argument: %+v", c)
		}
	}

	// A share's own top folder needs no --directory.
	top := overSMB
	top.SMBFolder = ""
	f.save(top, "")
	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	if args := f.calls[4].args; len(args) != 7 || args[6] != "--command=put visitor-thursday.db" {
		t.Errorf("smbclient without a folder: %q", args)
	}
	if got := f.Last().File; got != `\\files.example.com\Backups\visitor-thursday.db` {
		t.Errorf("where the backup lies in the share's top folder: %q", got)
	}

	// This container only: a snapshot, and no program.
	f.save(Settings{Schedule: Daily, Time: "02:30", Destination: Local, SSHPort: 22}, "")
	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 5 {
		t.Errorf("a program for a local backup: %+v", f.calls[5:])
	}
	if got := f.Last().File; got != filepath.Join(folder, "visitor-thursday.db") {
		t.Errorf("where the backup lies in this container: %q", got)
	}
}

func same(a, b call) bool {
	return a.dir == b.dir && a.program == b.program && slices.Equal(a.args, b.args)
}

// Everything the service keeps is the service user's alone to read.
func TestTheFilesAreTheServicesAlone(t *testing.T) {
	f := setup(t)
	f.save(overSMB, "s3cret")
	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{
		"backup":                        0o700,
		"snapshots":                     0o700,
		"backup/settings.json":          0o600,
		"backup/smb.credentials":        0o600,
		"backup/last.json":              0o600,
		"snapshots/visitor-thursday.db": 0o600,
	} {
		info, err := os.Stat(filepath.Join(f.dir, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s has mode %o, want %o", name, got, want)
		}
	}
}

// The SMB password goes in once and comes out nowhere.
func TestTheSMBPasswordIsNeverReturned(t *testing.T) {
	f := setup(t)
	f.save(overSMB, "s3cret-Pa55")
	if !f.HasPassword() {
		t.Error("no password is stored")
	}
	if strings.Contains(f.file("backup/settings.json"), "s3cret") {
		t.Errorf("the settings file holds the password: %s", f.file("backup/settings.json"))
	}

	// A save without a password keeps the stored one, also around a changed
	// account.
	moved := overSMB
	moved.SMBUser, moved.SMBDomain = "svc_other", ""
	f.save(moved, "")
	if got, want := f.file("backup/smb.credentials"), "username = svc_other\npassword = s3cret-Pa55\ndomain = \n"; got != want {
		t.Errorf("the credentials file: %q", got)
	}
	f.save(moved, "another-0ne")
	if got := f.file("backup/smb.credentials"); !strings.Contains(got, "password = another-0ne\n") || strings.Contains(got, "s3cret") {
		t.Errorf("the credentials file after a new password: %q", got)
	}

	// A failed copy's reason is what the program wrote, not what it read.
	f.fail, f.output = errors.New("exit status 1"), "session setup failed: NT_STATUS_LOGON_FAILURE"
	err := f.Run(t.Context(), start)
	if err == nil || strings.Contains(err.Error(), "another-0ne") || strings.Contains(f.file("backup/last.json"), "another-0ne") {
		t.Errorf("the failure: %v", err)
	}
}

// A failed copy raises the alert, and the next success clears it.
func TestAFailedCopyAndTheNextSuccess(t *testing.T) {
	f := setup(t)
	f.save(overSSH, "")

	f.fail, f.output = errors.New("exit status 255"), "ssh: connect to host backup.example.com port 2222:\n Connection refused\n"
	err := f.Run(t.Context(), start)
	if err == nil || !strings.Contains(err.Error(), "scp: exit status 255: ssh: connect to host backup.example.com port 2222: Connection refused") {
		t.Fatalf("the failure: %v", err)
	}
	last := f.Last()
	if !f.Failed() || last.OK || !last.At.Equal(start) || last.File != "kiosk@backup.example.com:backups/visitor/visitor-thursday.db" || last.Destination != SSH ||
		last.Error != err.Error() || !last.Succeeded.IsZero() {
		t.Errorf("after a failed copy: %+v", last)
	}
	// The snapshot itself was made: the failure is the copy's.
	if got := f.file("snapshots/visitor-thursday.db"); got != "snapshot 1" {
		t.Errorf("the snapshot: %q", got)
	}
	// A restart does not clear the alert.
	f.open()
	if !f.Failed() || f.Last().Error != err.Error() {
		t.Errorf("after a restart: %+v", f.Last())
	}

	f.fail, f.output = nil, ""
	later := start.Add(time.Hour)
	if err := f.Run(t.Context(), later); err != nil {
		t.Fatal(err)
	}
	last = f.Last()
	if f.Failed() || !last.OK || last.Error != "" || !last.At.Equal(later) || !last.Succeeded.Equal(later) {
		t.Errorf("after the next success: %+v", last)
	}
	f.open()
	if f.Failed() {
		t.Error("the alert came back with a restart")
	}

	// A backup that was told to stop is no failed backup: nothing is kept of
	// it, and no alert is raised.
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	f.fail = errors.New("signal: killed")
	if err := f.Run(stopped, later.Add(30*time.Minute)); err == nil || f.Failed() || !f.Last().At.Equal(later) {
		t.Errorf("a backup that was told to stop: %v, %+v", err, f.Last())
	}
	f.fail = nil

	// A snapshot that cannot be made is a failure as well, and starts no
	// program.
	calls := len(f.calls)
	f.noSnapshot = errors.New("disk full")
	err = f.Run(t.Context(), later.Add(time.Hour))
	if err == nil || !f.Failed() || len(f.calls) != calls {
		t.Errorf("a snapshot that could not be made: %v, %+v", err, f.calls[calls:])
	}
	// What it had written is gone, and so is a download's.
	if _, err := f.Download(t.Context()); err == nil {
		t.Error("a download without a snapshot")
	}
	for _, half := range []string{"new-*", "download-*"} {
		if left, _ := filepath.Glob(filepath.Join(f.dir, "snapshots", half)); len(left) != 0 {
			t.Errorf("a snapshot that failed left %v", left)
		}
	}
}

// Seven files are kept, each replacing the one of a week before.
func TestSnapshotsAreNamedForTheWeekday(t *testing.T) {
	f := setup(t)
	for day := range 9 {
		if err := f.Run(t.Context(), start.Add(time.Duration(day)*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(filepath.Join(f.dir, "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	want := []string{"visitor-friday.db", "visitor-monday.db", "visitor-saturday.db", "visitor-sunday.db",
		"visitor-thursday.db", "visitor-tuesday.db", "visitor-wednesday.db"}
	if !slices.Equal(names, want) {
		t.Errorf("the snapshots: %v", names)
	}
	// The eighth day replaced the first, the ninth the second.
	if got := f.file("snapshots/visitor-thursday.db"); got != "snapshot 8" {
		t.Errorf("thursday's snapshot: %q", got)
	}
	if got := f.file("snapshots/visitor-saturday.db"); got != "snapshot 3" {
		t.Errorf("saturday's snapshot: %q", got)
	}

	// The weekday is the site's: late on Thursday evening in New York is
	// already Friday in UTC.
	if got := FileName(time.Date(2026, 12, 11, 3, 0, 0, 0, time.UTC).In(f.zone())); got != "visitor-thursday.db" {
		t.Errorf("the name late in the evening: %s", got)
	}

	// What a run that was cut short left behind is gone after a restart.
	for _, name := range []string{"new-visitor-monday.db", "download-ABC.db"} {
		if err := os.WriteFile(filepath.Join(f.dir, "snapshots", name), []byte("half"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.open()
	entries, err = os.ReadDir(filepath.Join(f.dir, "snapshots"))
	if err != nil || len(entries) != 7 {
		t.Errorf("after a restart: %v, %v", entries, err)
	}
}

func TestDue(t *testing.T) {
	// The schedule is 02:30 in New York, which is 07:30 UTC in December.
	slot := time.Date(2026, 12, 10, 7, 30, 0, 0, time.UTC)
	f := setup(t)
	if f.Due(slot.Add(time.Hour)) {
		t.Error("due while the schedule is off")
	}
	f.save(overSSH, "")

	// A schedule that was just turned on is due at once.
	if !f.Due(start) {
		t.Error("not due after the schedule was turned on")
	}
	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	next := slot.Add(24 * time.Hour)
	for at, want := range map[time.Time]bool{
		start.Add(time.Minute):  false,
		next.Add(-time.Minute):  false,
		next:                    true,
		next.Add(6 * time.Hour): true,
	} {
		if got := f.Due(at); got != want {
			t.Errorf("due at %s: %v, want %v", at, got, want)
		}
	}

	// A failed backup is tried again an hour later, not a minute later.
	f.fail = errors.New("exit status 255")
	if err := f.Run(t.Context(), next); err == nil {
		t.Fatal("the copy did not fail")
	}
	for at, want := range map[time.Time]bool{
		next.Add(time.Minute):      false,
		next.Add(59 * time.Minute): false,
		next.Add(time.Hour):        true,
	} {
		if got := f.Due(at); got != want {
			t.Errorf("due at %s after a failure: %v, want %v", at, got, want)
		}
	}
	f.fail = nil
	if err := f.Run(t.Context(), next.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if f.Due(next.Add(2 * time.Hour)) {
		t.Error("due again on the day it worked")
	}

	// A backup made by hand before the day's time does not stand in for the
	// scheduled one, and does not hold it back either.
	third := next.Add(24 * time.Hour)
	if err := f.Run(t.Context(), third.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !f.Due(third) {
		t.Error("a backup made before the day's time counted for it")
	}
}

// One backup runs at a time.
func TestOneBackupAtATime(t *testing.T) {
	f := setup(t)
	f.save(overSSH, "")
	started, release := make(chan struct{}), make(chan struct{})
	f.Service.run = func(context.Context, string, string, ...string) ([]byte, error) {
		close(started)
		<-release
		return nil, nil
	}
	done := make(chan error)
	go func() { done <- f.Run(context.Background(), start) }()
	<-started
	if err := f.Run(t.Context(), start); !errors.Is(err, ErrRunning) {
		t.Errorf("a second backup: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The one that was refused is not the last backup's result.
	if f.Failed() {
		t.Errorf("the refused run is the result: %+v", f.Last())
	}
}

func TestDownload(t *testing.T) {
	f := setup(t)
	file, err := f.Download(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(file)
	if err != nil || string(body) != "snapshot 1" {
		t.Errorf("the download: %q, %v", body, err)
	}
	// The file has no name, and it is not a backup: it changes neither the
	// seven files nor the last result.
	entries, err := os.ReadDir(filepath.Join(f.dir, "snapshots"))
	if err != nil || len(entries) != 0 {
		t.Errorf("the snapshots folder: %v, %v", entries, err)
	}
	if err := file.Close(); err != nil {
		t.Error(err)
	}
	if !f.Last().At.IsZero() {
		t.Errorf("a download counted as a backup: %+v", f.Last())
	}
}

// The recorded host key is shown as the fingerprint ssh-keygen prints, and
// forgotten on request.
func TestHostKeys(t *testing.T) {
	f := setup(t)
	// The real ssh-keygen makes a key pair and says its fingerprint.
	f.Service.run = Exec
	f.save(overSSH, "")
	public := f.PublicKey()
	fields := strings.Fields(public)
	if len(fields) != 3 || fields[0] != "ssh-ed25519" || fields[2] != "belvedere" {
		t.Fatalf("the public key: %q", public)
	}
	if info, err := os.Stat(filepath.Join(f.dir, "backup", "id_ed25519")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the private key: %v, %v", info, err)
	}
	out, err := Exec(t.Context(), f.dir, sshKeygen, "-l", "-f", filepath.Join(f.dir, "backup", "id_ed25519.pub"))
	if err != nil {
		t.Fatalf("ssh-keygen -l: %v: %s", err, out)
	}
	said := strings.Fields(string(out))
	if len(said) < 2 || !strings.HasPrefix(said[1], "SHA256:") {
		t.Fatalf("ssh-keygen -l wrote %q", out)
	}

	// The same key, as a target's host key in the file ssh records it in.
	hosts := "# a comment\n[backup.example.com]:2222 " + fields[0] + " " + fields[1] + "\nhalf a line\n"
	if err := os.WriteFile(filepath.Join(f.dir, "backup", "known_hosts"), []byte(hosts), 0o600); err != nil {
		t.Fatal(err)
	}
	want := []string{"[backup.example.com]:2222 ssh-ed25519 " + said[1]}
	if got := f.HostKeys(); !slices.Equal(got, want) {
		t.Errorf("the host keys:\n got %q\nwant %q", got, want)
	}

	if err := f.Save(t.Context(), overSSH, "", true); err != nil {
		t.Fatal(err)
	}
	if got := f.HostKeys(); got != nil {
		t.Errorf("after forgetting: %q", got)
	}
	// Forgetting what is not there is no error.
	if err := f.Save(t.Context(), overSSH, "", true); err != nil {
		t.Error(err)
	}
}

// The service's own way of starting a program: exactly the arguments, an
// empty environment, the given folder, no shell, and an end.
func TestExec(t *testing.T) {
	t.Setenv("VISITOR_OIDC_CLIENT_SECRET", "not for a child")
	dir := t.TempDir()

	out, err := Exec(t.Context(), dir, "/usr/bin/env")
	if err != nil || len(out) != 0 {
		t.Errorf("the environment of a program: %q, %v", out, err)
	}
	out, err = Exec(t.Context(), dir, "/bin/pwd")
	if resolved, _ := filepath.EvalSymlinks(dir); err != nil || strings.TrimSpace(string(out)) != resolved {
		t.Errorf("the folder of a program: %q, %v", out, err)
	}
	// What a shell would run is one argument here.
	out, err = Exec(t.Context(), dir, "/bin/echo", "a; id", "$(id)", "`id`", "> file")
	if err != nil || string(out) != "a; id $(id) `id` > file\n" {
		t.Errorf("the arguments of a program: %q, %v", out, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("an argument made a file: %v", entries)
	}
	// A program is named by its path, and never looked for.
	if _, err := Exec(t.Context(), dir, "echo", "found"); err == nil {
		t.Error("a program was found by its name alone")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := Exec(ctx, dir, "/bin/sleep", "30"); err == nil || time.Since(began) > 10*time.Second {
		t.Errorf("a program that hangs: %v after %s", err, time.Since(began))
	}
}
