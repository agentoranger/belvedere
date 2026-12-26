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

	"github.com/agentoranger/belvedere/internal/web"
)

// A Thursday, at noon in New York.
var start = time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

// call records one program invocation, as the fake runner received it.
type call struct {
	dir     string
	program string
	args    []string
}

// fixture is a backup service in a temporary data directory. Fakes replace
// every external program and the database.
type fixture struct {
	t    *testing.T
	dir  string
	root *os.Root
	*Service

	mu         sync.Mutex
	calls      []call
	fail       error  // the error the next copies return
	output     string // the output the next copies return
	snapshots  int
	noSnapshot error // the error the next snapshots fail with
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

// open restarts the service on the same data directory.
func (f *fixture) open() {
	f.t.Helper()
	f.Service = f.restarted()
}

// restarted returns the service as a start on the same data directory at that
// moment finds it.
func (f *fixture) restarted() *Service {
	f.t.Helper()
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		f.t.Fatal(err)
	}
	s, err := New(Options{Root: f.root, Zone: func() *time.Location { return zone }, Snapshot: f.snapshot, Run: f.run})
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// snapshot fakes the database: each snapshot is a file that contains its
// sequence number. Like VACUUM INTO, it refuses to overwrite an existing
// file.
func (f *fixture) snapshot(_ context.Context, path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.noSnapshot != nil {
		// Like VACUUM INTO, a failed snapshot leaves its partial file.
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

// run fakes the programs. The fake ssh-keygen creates its two files and, like
// the real one without a terminal, fails if there is a private key already;
// the fake copies only return the configured output and error.
func (f *fixture) run(_ context.Context, dir, program string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{dir: dir, program: program, args: args})
	if program == sshKeygen {
		key := args[len(args)-1]
		if _, err := os.Stat(key); err == nil {
			return []byte(key + " already exists.\nOverwrite (y/n)? "), errors.New("exit status 1")
		}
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

func TestNewInstallDefaultsAndNotice(t *testing.T) {
	t.Parallel()
	f := setup(t)
	want := Settings{Schedule: Off, Time: "01:00", Destination: Local, SSHPort: 22}
	if got := f.Settings(); got != want {
		t.Errorf("the settings of a new install are not the defaults: %+v", got)
	}
	if f.Due(start) {
		t.Error("a new install has a backup due, want none")
	}
	if f.Failed() {
		t.Error("a new install reports a failed backup, want none")
	}
	if at := f.Last().At; !at.IsZero() {
		t.Errorf("a new install has a last result, of %v; want none", at)
	}
	if key := f.PublicKey(); key != "" {
		t.Errorf("a new install has the public key %q, want none", key)
	}
	if keys := f.HostKeys(); keys != nil {
		t.Errorf("a new install has the host keys %v, want none", keys)
	}
	if f.HasPassword() {
		t.Error("a new install has a stored password, want none")
	}
	if got := f.Notice(); got != "Scheduled backups are disabled. Visit data is stored only on this server. Configure a schedule on the Backups page." {
		t.Errorf("notice of a new install: %q, want the \"Scheduled backups are disabled\" notice", got)
	}
	f.save(Settings{Schedule: Daily, Time: "02:00", Destination: Local, SSHPort: 22}, "")
	if got := f.Notice(); got != "Backups are stored only on this server. Configure an SSH or SMB destination on the Backups page." {
		t.Errorf("notice with a daily schedule and a local destination: %q, want the \"Backups are stored only on this server\" notice", got)
	}
	f.save(overSSH, "")
	if got := f.Notice(); got != "" {
		t.Errorf("notice with an SSH destination: %q, want none", got)
	}
	f.open()
	if got := f.Settings(); got != overSSH {
		t.Errorf("settings after a restart: %+v, want the saved SSH settings", got)
	}
}

// Every field an Administrator enters is checked against the allow-list.
func TestSaveRejectsValuesOutsideAllowList(t *testing.T) {
	t.Parallel()
	hostile := []string{
		"-oProxyCommand=id", "host;id", "host name", "$(id)", "`id`", "a|b", "a&b", "user@host", "host:22",
		"back\\slash", "new\nline", "quo\"te", "quo'te", "h\u00e9llo", strings.Repeat("a", 256),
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
		var problem web.Problem
		if err := f.Save(t.Context(), s, password, false); !errors.As(err, &problem) {
			t.Errorf("%s was not rejected: Save returned %v, want a Problem", what, err)
		}
	}
	for _, field := range fields {
		values := hostile
		if !field.folder {
			// A slash is allowed only in a folder.
			values = append(slices.Clone(hostile), "a/b")
		}
		for _, value := range values {
			s := field.base
			field.set(&s, value)
			refused(field.name+" "+value, s, "secret")
		}
		// The same field accepts a value that the allow-list permits, and
		// the first and the last letter and digit.
		s := field.base
		good := "Name_1.example-2"
		if field.folder {
			good = "/srv/Backups_1/visitor.kiosk-2"
		}
		for _, value := range []string{good, "azAZ09"} {
			field.set(&s, value)
			if err := f.Save(t.Context(), s, "secret", false); err != nil {
				t.Errorf("%s %s was rejected: %v", field.name, value, err)
			}
		}
		// So is the longest value, of 255 characters.
		field.set(&s, strings.Repeat("a", 255))
		if err := f.Save(t.Context(), s, "secret", false); err != nil {
			t.Errorf("%s of 255 characters was rejected: %v", field.name, err)
		}
		f.save(before, "")
	}

	for what, change := range map[string]func(*Settings){
		"an unknown schedule":    func(s *Settings) { s.Schedule = "weekly" },
		"an invalid time":        func(s *Settings) { s.Time = "25:00" },
		"a time with seconds":    func(s *Settings) { s.Time = "02:30:00" },
		"an unknown destination": func(s *Settings) { s.Destination = "ftp" },
		"SSH port 0":             func(s *Settings) { s.SSHPort = 0 },
		"SSH port 65536":         func(s *Settings) { s.SSHPort = 65536 },
		"SSH without a host":     func(s *Settings) { s.SSHHost = "" },
		"SSH without a user":     func(s *Settings) { s.SSHUser = "" },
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
		t.Error("SMB settings without a password were saved; want an error")
	}
	for _, password := range []string{"two\nlines", " leading", "trailing ", "tab\tinside", strings.Repeat("p", 256)} {
		refused("the password "+password, overSMB, password)
	}
	// The ends of the two ranges are accepted: the SSH ports 1 and 65535,
	// and an SMB password of 255 characters.
	for _, port := range []int{1, 65535} {
		s := overSSH
		s.SSHPort = port
		if err := f.Save(t.Context(), s, "", false); err != nil {
			t.Errorf("SSH port %d was rejected: %v", port, err)
		}
	}
	if err := f.Save(t.Context(), overSMB, strings.Repeat("p", 255), false); err != nil {
		t.Errorf("an SMB password of 255 characters was rejected: %v", err)
	}
	f.save(before, "")

	// None of the rejected values was stored, and no copy program was
	// started for them.
	if got := f.Settings(); got != before {
		t.Errorf("the settings changed after the rejected saves: %+v", got)
	}
	f.open()
	if got := f.Settings(); got != before {
		t.Errorf("the settings after a restart differ from those before the rejected saves: %+v", got)
	}
	for _, c := range f.calls {
		if c.program != sshKeygen {
			t.Errorf("a program other than ssh-keygen was started: %+v", c)
		}
	}
}

// An ssh-keygen that was cut off leaves half a key pair, and a power failure
// leaves files without their content. Kept, such a pair would show no public
// key, or one that no private key answers, and every copy would fail.
func TestIncompleteKeyPairIsReplaced(t *testing.T) {
	t.Parallel()
	const private, public = "an older private half\n", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOld belvedere\n"
	for name, left := range map[string]map[string]string{
		"no private key":        {"id_ed25519.pub": public},
		"no public key":         {"id_ed25519": private},
		"an empty public key":   {"id_ed25519": private, "id_ed25519.pub": ""},
		"an empty private key":  {"id_ed25519": "", "id_ed25519.pub": public},
		"nothing in both files": {"id_ed25519": "", "id_ed25519.pub": ""},
	} {
		f := setup(t)
		for file, body := range left {
			if err := os.WriteFile(filepath.Join(f.dir, "backup", file), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		f.save(overSSH, "")
		if len(f.calls) != 1 || f.file("backup/id_ed25519") != "the private half\n" || f.PublicKey() != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq belvedere" {
			t.Errorf("a save after a pair with %s: programs run %+v, private key %q, public key %q; want one new pair", name, f.calls, f.file("backup/id_ed25519"), f.PublicKey())
		}
	}
}

func TestRunCommandArgumentsPerDestination(t *testing.T) {
	t.Parallel()
	f := setup(t)
	home := filepath.Join(f.dir, "backup")
	folder := filepath.Join(f.dir, "snapshots")

	f.save(overSSH, "")
	wantKey := call{dir: home, program: "/usr/bin/ssh-keygen", args: []string{
		"-q", "-t", "ed25519", "-N", "", "-C", "belvedere", "-f", filepath.Join(home, "id_ed25519"),
	}}
	if len(f.calls) != 1 || !same(f.calls[0], wantKey) {
		t.Fatalf("programs run by the first save with an SSH destination:\n got %+v\nwant one call, %+v", f.calls, wantKey)
	}
	if got := f.PublicKey(); got != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq belvedere" {
		t.Errorf("public key: %q, want the line that ssh-keygen wrote, without its line ending", got)
	}
	f.save(overSSH, "")
	if len(f.calls) != 1 {
		t.Errorf("a second save ran a program again, want no second key pair: %+v", f.calls[1:])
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
		t.Fatalf("programs run by the SSH backup:\n got %+v\nwant one call, %+v", f.calls[1:], wantSCP)
	}
	if got := f.file("snapshots/visitor-thursday.db"); got != "snapshot 1" {
		t.Errorf("content of the snapshot file given to scp: %q, want \"snapshot 1\"", got)
	}
	if got := f.Last().File; got != "kiosk@backup.example.com:backups/visitor/visitor-thursday.db" {
		t.Errorf("location of the last backup after an SSH backup: %q, want kiosk@backup.example.com:backups/visitor/visitor-thursday.db", got)
	}

	// Without a folder, the file goes to the account's home folder.
	noFolder := overSSH
	noFolder.SSHFolder = ""
	f.save(noFolder, "")
	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	if got := f.calls[2].args[len(f.calls[2].args)-1]; got != "kiosk@backup.example.com:visitor-thursday.db" {
		t.Errorf("scp target without an SSH folder: %q, want kiosk@backup.example.com:visitor-thursday.db", got)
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
		t.Fatalf("programs run by the SMB backup:\n got %+v\nwant one call, %+v", f.calls[3:], wantSMB)
	}
	if got := f.Last().File; got != `\\files.example.com\Backups\kiosk\visitor\visitor-friday.db` {
		t.Errorf("location of the last backup after an SMB backup: %q, want the UNC path of visitor-friday.db in the share's folder", got)
	}
	// The password is only in the file that smbclient reads, never on a
	// command line.
	if got, want := f.file("backup/smb.credentials"), "username = svc_kiosk\npassword = s3cret Pa55=word\ndomain = EXAMPLE\n"; got != want {
		t.Errorf("content of backup/smb.credentials: %q, want the username, password and domain lines", got)
	}
	for _, c := range f.calls {
		if strings.Contains(strings.Join(c.args, " "), "s3cret") {
			t.Errorf("the SMB password is in the arguments of a program: %+v", c)
		}
	}

	// The share's top-level folder needs no --directory.
	top := overSMB
	top.SMBFolder = ""
	f.save(top, "")
	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	if args := f.calls[4].args; len(args) != 7 || args[6] != "--command=put visitor-thursday.db" {
		t.Errorf("smbclient arguments without an SMB folder: %q, want 7 arguments, the last one --command=put visitor-thursday.db", args)
	}
	if got := f.Last().File; got != `\\files.example.com\Backups\visitor-thursday.db` {
		t.Errorf("location of the last backup in the share's top-level folder: %q, want the UNC path of visitor-thursday.db directly in the share", got)
	}

	// A local backup takes a snapshot and starts no program.
	f.save(Settings{Schedule: Daily, Time: "02:30", Destination: Local, SSHPort: 22}, "")
	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 5 {
		t.Errorf("a local backup started a program: %+v", f.calls[5:])
	}
	if got := f.Last().File; got != filepath.Join(folder, "visitor-thursday.db") {
		t.Errorf("location of the last backup after a local backup: %q, want visitor-thursday.db in the snapshots folder", got)
	}
}

func same(a, b call) bool {
	return a.dir == b.dir && a.program == b.program && slices.Equal(a.args, b.args)
}

// Every file the service stores is readable only by the service user.
func TestStoredFilesAreOwnerOnly(t *testing.T) {
	t.Parallel()
	f := setup(t)
	// Like the real programs under the umask, the fake ssh-keygen writes its
	// public key with mode 0644, and this scp the host key before it fails.
	hosts := filepath.Join(f.dir, "backup", "known_hosts")
	f.Service.run = func(ctx context.Context, dir, program string, args ...string) ([]byte, error) {
		if program == scp {
			if err := os.WriteFile(hosts, []byte("[backup.example.com]:2222 ssh-ed25519 AAAA\n"), 0o644); err != nil {
				return nil, err
			}
		}
		return f.run(ctx, dir, program, args...)
	}
	mode := func(name string) os.FileMode {
		t.Helper()
		info, err := os.Stat(filepath.Join(f.dir, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	f.save(overSSH, "")
	f.fail = errors.New("exit status 1")
	if err := f.Run(t.Context(), start); err == nil {
		t.Fatal("a copy that fails returned no error")
	}
	if got := mode("backup/known_hosts"); got != 0o600 {
		t.Errorf("backup/known_hosts has mode %o after a copy that failed, want 600", got)
	}
	f.fail = nil
	if err := os.Remove(hosts); err != nil {
		t.Fatal(err)
	}
	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	// The key pair stays when SMB becomes the destination.
	f.save(overSMB, "s3cret")
	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	stored := map[string]os.FileMode{
		"backup":                        0o700,
		"snapshots":                     0o700,
		"backup/settings.json":          0o600,
		"backup/smb.credentials":        0o600,
		"backup/id_ed25519":             0o600,
		"backup/id_ed25519.pub":         0o600,
		"backup/known_hosts":            0o600,
		"backup/last.json":              0o600,
		"snapshots/visitor-thursday.db": 0o600,
	}
	for name, want := range stored {
		if got := mode(name); got != want {
			t.Errorf("%s has mode %o, want %o", name, got, want)
		}
	}

	// A start corrects the mode of the two files where ssh set it.
	for _, name := range []string{"backup/id_ed25519.pub", "backup/known_hosts"} {
		if err := os.Chmod(filepath.Join(f.dir, filepath.FromSlash(name)), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	f.open()
	for _, name := range []string{"backup/id_ed25519.pub", "backup/known_hosts"} {
		if got := mode(name); got != 0o600 {
			t.Errorf("%s has mode %o after a start that found it with mode 640, want 600", name, got)
		}
	}
}

// A host key file that cannot be made owner-only fails the backup: passed
// over, the file would stay as ssh left it, readable by other users, with
// nothing to say so.
func TestRunFailsWhenTheHostKeyFileCannotBeMadeOwnerOnly(t *testing.T) {
	t.Parallel()
	f := setup(t)
	// This scp leaves a link out of the data directory where it records the
	// host key, and the service changes no file outside that directory.
	outside := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(outside, []byte("[backup.example.com]:2222 ssh-ed25519 AAAA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hosts := filepath.Join(f.dir, "backup", "known_hosts")
	f.Service.run = func(ctx context.Context, dir, program string, args ...string) ([]byte, error) {
		if program == scp {
			if err := os.Symlink(outside, hosts); err != nil {
				return nil, err
			}
		}
		return f.run(ctx, dir, program, args...)
	}
	f.save(overSSH, "")
	if err := f.Run(t.Context(), start); err == nil || !f.Failed() {
		t.Errorf("a backup whose copy worked and whose host key file cannot be made owner-only: error %v, alert raised %v; want an error and the alert", err, f.Failed())
	}
	if info, err := os.Stat(outside); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("the file outside the data directory after the backup: info %v, error %v; want it kept with mode 644", info, err)
	}
}

// The SMB password can be stored but is never returned.
func TestSMBPasswordIsNeverReturned(t *testing.T) {
	t.Parallel()
	f := setup(t)
	// With a destination other than SMB, neither a typed password nor an SMB
	// username writes credentials.
	local := Settings{Schedule: Daily, Time: "02:30", Destination: Local, SSHPort: 22}
	named := local
	named.SMBUser = "svc_kiosk"
	for what, save := range map[string]func(){
		"a password without an SMB username": func() { f.save(local, "s3cret-Pa55") },
		"an SMB username without a password": func() { f.save(named, "") },
	} {
		save()
		if _, err := os.Stat(filepath.Join(f.dir, "backup", "smb.credentials")); !errors.Is(err, os.ErrNotExist) || f.HasPassword() {
			t.Errorf("after a save of %s: Stat of backup/smb.credentials returned %v, HasPassword %v; want no such file and no password", what, err, f.HasPassword())
		}
	}
	f.save(overSMB, "s3cret-Pa55")
	if !f.HasPassword() {
		t.Error("HasPassword is false after a save with an SMB password")
	}
	if strings.Contains(f.file("backup/settings.json"), "s3cret") {
		t.Errorf("backup/settings.json contains the SMB password: %s", f.file("backup/settings.json"))
	}

	// A save without a password keeps the stored one, even when the account
	// fields change.
	moved := overSMB
	moved.SMBUser, moved.SMBDomain = "svc_other", ""
	f.save(moved, "")
	if got, want := f.file("backup/smb.credentials"), "username = svc_other\npassword = s3cret-Pa55\ndomain = \n"; got != want {
		t.Errorf("content of backup/smb.credentials after a save without a password: %q, want the new username and domain with the stored password", got)
	}
	f.save(moved, "another-0ne")
	if got := f.file("backup/smb.credentials"); !strings.Contains(got, "password = another-0ne\n") || strings.Contains(got, "s3cret") {
		t.Errorf("content of backup/smb.credentials after a save with a new password: %q, want only the new password", got)
	}

	// A failed copy reports the program's output, not the credentials it
	// read.
	f.fail, f.output = errors.New("exit status 1"), "session setup failed: NT_STATUS_LOGON_FAILURE"
	err := f.Run(t.Context(), start)
	if err == nil || strings.Contains(err.Error(), "another-0ne") || strings.Contains(f.file("backup/last.json"), "another-0ne") {
		t.Errorf("a failed copy returned %v; want an error, and the SMB password neither in it nor in backup/last.json", err)
	}
}

// A save with another destination deletes the stored SMB password, and the
// SMB destination then asks for it again.
func TestSMBPasswordIsDeletedWithAnotherDestination(t *testing.T) {
	t.Parallel()
	f := setup(t)
	kept := overSMB
	kept.Destination, kept.SSHHost, kept.SSHUser = SSH, overSSH.SSHHost, overSSH.SSHUser
	cleared := overSMB
	cleared.Destination, cleared.SMBUser = Local, ""
	for what, other := range map[string]Settings{
		"the SSH destination, with every SMB field still filled in": kept,
		"this container only, with the SMB username cleared":        cleared,
	} {
		f.save(overSMB, "s3cret-Pa55")
		if !f.HasPassword() {
			t.Fatalf("before a save of %s: HasPassword is false after a save with an SMB password", what)
		}
		// A password typed for a destination that is not SMB is not stored
		// either.
		f.save(other, "an0ther-Pa55")
		if _, err := os.Stat(filepath.Join(f.dir, "backup", "smb.credentials")); !errors.Is(err, os.ErrNotExist) || f.HasPassword() {
			t.Errorf("after a save of %s: Stat of backup/smb.credentials returned %v, HasPassword %v; want no such file and no password", what, err, f.HasPassword())
		}
		if got := f.Settings(); got != other {
			t.Errorf("after a save of %s: settings %+v, want %+v", what, got, other)
		}
		var problem web.Problem
		if err := f.Save(t.Context(), overSMB, "", false); !errors.As(err, &problem) || problem != "SMB password is required." {
			t.Errorf("a save of the SMB destination without a password, after a save of %s: error %v, want the Problem \"SMB password is required.\"", what, err)
		}
	}
}

// The password is entered again for a server it was not entered for.
func TestSMBPasswordStaysWithItsServer(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.save(overSMB, "s3cret-Pa55")
	same := overSMB
	same.SMBServer, same.SMBShare = strings.ToUpper(same.SMBServer), "Archive"
	f.save(same, "")
	if f.password() != "s3cret-Pa55" {
		t.Error("a save of the same server without the password did not keep the stored one")
	}
	moved := same
	moved.SMBServer = "other.example.com"
	if err := f.Save(t.Context(), moved, "", false); err == nil || err.Error() != "SMB password is required." || f.Settings() != same || f.password() != "s3cret-Pa55" {
		t.Errorf("a save of another server without the password: error %v, settings %+v; want \"SMB password is required.\" and nothing changed", err, f.Settings())
	}
	f.save(moved, "an0ther-Pa55")
	if f.password() != "an0ther-Pa55" {
		t.Error("a save of another server with its password did not store that password")
	}
}

// A failed copy raises the alert, and the next success clears it.
func TestFailedCopyRaisesAlertUntilNextSuccess(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.save(overSSH, "")

	f.fail, f.output = errors.New("exit status 255"), "ssh: connect to host backup.example.com port 2222:\n Connection refused\n"
	err := f.Run(t.Context(), start)
	if err == nil || !strings.Contains(err.Error(), "scp: exit status 255: ssh: connect to host backup.example.com port 2222: Connection refused") {
		t.Fatalf("a failed scp returned %v, want an error with the exit status and the output of scp on one line", err)
	}
	last := f.Last()
	if !f.Failed() || last.OK || !last.At.Equal(start) || last.File != "kiosk@backup.example.com:backups/visitor/visitor-thursday.db" || last.Destination != SSH ||
		last.Error != err.Error() || !last.Succeeded.IsZero() {
		t.Errorf("last result after a failed copy: %+v, want a failed SSH backup at the time of the run, with its error and no earlier success", last)
	}
	// The snapshot itself was taken; only the copy failed.
	if got := f.file("snapshots/visitor-thursday.db"); got != "snapshot 1" {
		t.Errorf("content of the snapshot file after a failed copy: %q, want \"snapshot 1\"", got)
	}
	// A restart does not clear the alert.
	f.open()
	if !f.Failed() || f.Last().Error != err.Error() {
		t.Errorf("last result after a restart: %+v, want the same failed backup", f.Last())
	}

	f.fail, f.output = nil, ""
	later := start.Add(time.Hour)
	if err := f.Run(t.Context(), later); err != nil {
		t.Fatal(err)
	}
	last = f.Last()
	if f.Failed() || !last.OK || last.Error != "" || !last.At.Equal(later) || !last.Succeeded.Equal(later) {
		t.Errorf("last result after the next successful backup: %+v, want a success at the later time with no error", last)
	}
	f.open()
	if f.Failed() {
		t.Error("the failed-backup alert is raised again after a restart")
	}

	// A canceled backup is not a failed backup: no result is saved, and no
	// alert is raised.
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	f.fail = errors.New("signal: killed")
	if err := f.Run(stopped, later.Add(30*time.Minute)); err == nil || f.Failed() || !f.Last().At.Equal(later) {
		t.Errorf("a canceled backup: error %v, last result %+v; want an error, no alert and the result of the earlier backup", err, f.Last())
	}
	f.fail = nil

	// A snapshot that cannot be taken is also a failure, and no program is
	// started.
	calls := len(f.calls)
	f.noSnapshot = errors.New("disk full")
	err = f.Run(t.Context(), later.Add(time.Hour))
	if err == nil || !f.Failed() || len(f.calls) != calls {
		t.Errorf("a backup whose snapshot failed: error %v, programs started %+v; want an error, the alert and no program", err, f.calls[calls:])
	}
	// Its partial file is deleted, and so is that of a failed download.
	if _, err := f.Download(t.Context()); err == nil {
		t.Error("Download returned no error although the snapshot failed")
	}
	for _, half := range []string{"new-*", "download-*"} {
		if left, _ := filepath.Glob(filepath.Join(f.dir, "snapshots", half)); len(left) != 0 {
			t.Errorf("a failed snapshot left partial files: %v", left)
		}
	}
}

// The container stops or loses power in the middle of a copy, which leaves a
// broken file in place of the day's good one. A scheduled backup is still due
// at the next start. A manual one is not: it counts as failed there, and is
// due again an hour after it began.
func TestNextStartKnowsOfABackupThatWasCutOff(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.save(overSSH, "")
	var next *Service
	f.Service.run = func(context.Context, string, string, ...string) ([]byte, error) {
		next = f.restarted()
		return nil, nil
	}
	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	if next.Failed() || !next.Due(start) {
		t.Errorf("after a scheduled backup was cut off: alert %v, due %v; want no alert and a backup due", next.Failed(), next.Due(start))
	}

	manual := start.Add(2 * time.Hour)
	if err := f.Run(t.Context(), manual); err != nil {
		t.Fatal(err)
	}
	const file, reason = "kiosk@backup.example.com:backups/visitor/visitor-thursday.db", "The service stopped before the backup was finished."
	if last := next.Last(); !next.Failed() || !last.At.Equal(manual) || last.File != file || last.Destination != SSH || last.Error != reason {
		t.Errorf("the last result after a manual backup was cut off: %+v, want a failed SSH backup of %s at %s, with the reason %q", last, file, manual, reason)
	}
	if next.Due(manual.Add(59*time.Minute)) || !next.Due(manual.Add(time.Hour)) {
		t.Errorf("due 59 minutes and an hour after a manual backup that was cut off: %v and %v, want false and true", next.Due(manual.Add(59*time.Minute)), next.Due(manual.Add(time.Hour)))
	}
	// One that ends is what it was, for the running service and the next.
	for name, s := range map[string]*Service{"in memory": f.Service, "after a restart": f.restarted()} {
		if last := s.Last(); s.Failed() || !last.At.Equal(manual) || !last.Succeeded.Equal(manual) || last.Error != "" {
			t.Errorf("the last result of a manual backup that succeeded, %s: %+v, want a success at %s", name, last, manual)
		}
	}
}

// Seven files are kept, and each replaces the one from a week before.
func TestSnapshotsAreNamedByWeekday(t *testing.T) {
	t.Parallel()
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
		t.Errorf("snapshot files after nine daily backups: %v, want one file per weekday", names)
	}
	// The eighth day replaced the first, the ninth the second.
	if got := f.file("snapshots/visitor-thursday.db"); got != "snapshot 8" {
		t.Errorf("content of visitor-thursday.db: %q, want \"snapshot 8\"", got)
	}
	if got := f.file("snapshots/visitor-saturday.db"); got != "snapshot 3" {
		t.Errorf("content of visitor-saturday.db: %q, want \"snapshot 3\"", got)
	}

	// The weekday is taken in the site's time zone: late Thursday evening in
	// New York is already Friday in UTC.
	if got := fileName(time.Date(2026, 12, 11, 3, 0, 0, 0, time.UTC).In(f.zone()).Weekday()); got != "visitor-thursday.db" {
		t.Errorf("file name for late Thursday evening in New York: %s, want visitor-thursday.db", got)
	}

	// Files left behind by an interrupted run are deleted at restart.
	for _, name := range []string{"new-visitor-monday.db", "download-ABC.db"} {
		if err := os.WriteFile(filepath.Join(f.dir, "snapshots", name), []byte("half"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.open()
	entries, err = os.ReadDir(filepath.Join(f.dir, "snapshots"))
	if err != nil || len(entries) != 7 {
		t.Errorf("snapshots folder after a restart: entries %v, error %v; want the 7 snapshot files and no partial file", entries, err)
	}
}

func TestDue(t *testing.T) {
	t.Parallel()
	// The schedule is 02:30 in New York, which is 07:30 UTC in December.
	slot := time.Date(2026, 12, 10, 7, 30, 0, 0, time.UTC)
	f := setup(t)
	if f.Due(slot.Add(time.Hour)) {
		t.Error("a backup is due while the schedule is off")
	}
	f.save(overSSH, "")

	// A schedule that was just turned on is due immediately.
	if !f.Due(start) {
		t.Error("no backup is due right after the schedule was turned on")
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

	// A failed backup is retried an hour later, not a minute later.
	f.fail = errors.New("exit status 255")
	if err := f.Run(t.Context(), next); err == nil {
		t.Fatal("Run returned no error although the copy program failed")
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
		t.Error("a backup is due again on the day of a successful backup")
	}

	// A manual backup before the scheduled time does not replace the
	// scheduled backup, and does not delay it either.
	third := next.Add(24 * time.Hour)
	if err := f.Run(t.Context(), third.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !f.Due(third) {
		t.Error("no backup is due at the scheduled time after a manual backup one minute earlier")
	}

	// A result stored under a clock that ran ahead does not stop the
	// schedule for as long as it did, whether a success or a failure.
	ahead := third.AddDate(1, 0, 0)
	for _, fail := range []error{nil, errors.New("exit status 255")} {
		f.fail = fail
		if err := f.Run(t.Context(), ahead); (err == nil) != (fail == nil) {
			t.Fatalf("Run: error %v, want %v", err, fail)
		}
		if !f.Due(third) {
			t.Errorf("no backup is due while the last result (error %v) is dated a year ahead", fail)
		}
	}
}

// A copy stopped at its time limit says so: the program that was stopped
// says only that it was killed.
func TestCopyStoppedAtItsLimitSaysSo(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.save(overSSH, "")
	f.fail, f.output = errors.New("signal: killed"), "visitor.db 12% 8MB"
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	err := f.Run(ctx, time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC))
	if err == nil || !strings.Contains(err.Error(), "scp: the copy did not finish within 2 minutes: visitor.db 12% 8MB") {
		t.Errorf("a copy stopped at its limit: error %v, want \"scp: the copy did not finish within 2 minutes\" and the program's last output", err)
	}
}

// One backup runs at a time.
func TestRunRejectsConcurrentBackup(t *testing.T) {
	t.Parallel()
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
		t.Errorf("a second backup while one is running: error %v, want ErrRunning", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The refused run does not become the last backup result.
	if f.Failed() {
		t.Errorf("the rejected run was saved as the last backup result: %+v", f.Last())
	}
}

func TestDownload(t *testing.T) {
	t.Parallel()
	f := setup(t)
	file, err := f.Download(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(file)
	if err != nil || string(body) != "snapshot 1" {
		t.Errorf("downloaded file: content %q, error %v; want \"snapshot 1\"", body, err)
	}
	// The file is already deleted, and it is not a backup: it changes
	// neither the seven snapshot files nor the last result.
	entries, err := os.ReadDir(filepath.Join(f.dir, "snapshots"))
	if err != nil || len(entries) != 0 {
		t.Errorf("snapshots folder after a download: entries %v, error %v; want no entries", entries, err)
	}
	if err := file.Close(); err != nil {
		t.Error(err)
	}
	if !f.Last().At.IsZero() {
		t.Errorf("a download was saved as the last backup result: %+v", f.Last())
	}
}

// A failed snapshot reports its own error, plus why its partial file could
// not be deleted, if it could not.
func TestSnapshotFailuresAreReported(t *testing.T) {
	t.Parallel()
	f := setup(t)
	full := errors.New("disk full")
	// folder puts a folder that is not empty where the snapshot belongs,
	// which cannot be deleted as a file is.
	folder := func(path string) error { return os.MkdirAll(filepath.Join(path, "inside"), 0o700) }

	f.Service.snapshot = func(context.Context, string) error { return full }
	if err := f.Run(t.Context(), start); err == nil || err.Error() != "disk full" || f.Last().Error != "disk full" {
		t.Errorf("a backup whose snapshot failed and left no file: error %q, last result %+v; want the error \"disk full\" alone in both", err, f.Last())
	}
	if file, err := f.Download(t.Context()); err == nil || err.Error() != "disk full" || file != nil {
		t.Errorf("a download whose snapshot failed and left no file: file %v, error %q; want no file and the error \"disk full\" alone", file, err)
	}

	for what, snapshot := range map[string]func(context.Context, string) error{
		"wrote no file":           func(context.Context, string) error { return nil },
		"cannot be deleted again": func(_ context.Context, path string) error { return folder(path) },
	} {
		f.Service.snapshot = snapshot
		file, err := f.Download(t.Context())
		if err == nil || file != nil {
			t.Errorf("a download whose snapshot %s: file %v, error %v; want no file and an error", what, file, err)
		}
		if file != nil {
			file.Close()
		}
	}

	f.Service.snapshot = func(_ context.Context, path string) error { return errors.Join(folder(path), full) }
	if err := f.Run(t.Context(), start); !errors.Is(err, full) || !strings.Contains(err.Error(), "new-visitor-thursday.db") {
		t.Errorf("a backup whose partial snapshot cannot be deleted: error %q, want the error of the snapshot and the error of deleting new-visitor-thursday.db", err)
	}
}

func TestRunReplacesLeftoverPartialSnapshot(t *testing.T) {
	t.Parallel()
	f := setup(t)
	partial := filepath.Join(f.dir, "snapshots", "new-visitor-thursday.db")
	if err := os.WriteFile(partial, []byte("half a snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Run(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	if got := f.file("snapshots/visitor-thursday.db"); got != "snapshot 1" {
		t.Errorf("content of visitor-thursday.db after a backup that found a partial file: %q, want \"snapshot 1\"", got)
	}
	if _, err := os.Stat(partial); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the partial file after the backup: Stat returned %v, want a not-exist error", err)
	}
}

// The output of a failed program is reported on one line, and of a long
// output only the last 400 bytes.
func TestProgramOutputIsCutToItsEnd(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.save(overSSH, "")
	f.fail = errors.New("exit status 1")
	end := strings.Repeat("b", 400)
	for _, output := range []string{end, "a" + end} {
		f.output = output
		if err := f.Run(t.Context(), start); err == nil || err.Error() != "scp: exit status 1: "+end {
			t.Errorf("a failed scp that printed %d bytes: error %q, want \"scp: exit status 1: \" and the last 400 bytes of the output", len(output), err)
		}
	}
}

// Unreadable or rejected stored settings schedule no backup, and the alert
// says why until the page is saved.
func TestUnusableStoredSettingsRaiseAlert(t *testing.T) {
	t.Parallel()
	for what, stored := range map[string]string{
		"are not JSON":                       "{",
		"name a host outside the allow-list": `{"schedule":"daily","time":"02:30","destination":"ssh","ssh_host":"-oProxyCommand=id","ssh_port":22,"ssh_user":"kiosk"}`,
	} {
		f := setup(t)
		if err := os.WriteFile(filepath.Join(f.dir, "backup", "settings.json"), []byte(stored), 0o600); err != nil {
			t.Fatal(err)
		}
		f.open()
		unset := Settings{Schedule: Off, Time: "01:00", Destination: Local, SSHPort: 22}
		if got, last := f.Settings(), f.Last(); got != unset || !f.Failed() || f.Due(start) ||
			!strings.HasPrefix(last.Error, "The stored backup settings could not be loaded, so no backup is scheduled: ") {
			t.Errorf("startup with stored settings that %s: settings %+v, last result %+v; want the settings of a new install and a failed result that says the settings could not be read", what, got, last)
		}
		f.save(overSSH, "")
		if f.Failed() || f.Settings() != overSSH {
			t.Errorf("after a save over stored settings that %s: settings %+v, last result %+v; want the saved settings and no failed result", what, f.Settings(), f.Last())
		}
	}
}

// The recorded host key is shown as the fingerprint ssh-keygen prints, and
// is deleted on request.
func TestHostKeys(t *testing.T) {
	t.Parallel()
	f := setup(t)
	// The real ssh-keygen generates a key pair and prints its fingerprint.
	f.Service.run = execute
	f.save(overSSH, "")
	public := f.PublicKey()
	fields := strings.Fields(public)
	if len(fields) != 3 || fields[0] != "ssh-ed25519" || fields[2] != "belvedere" {
		t.Fatalf("public key: %q, want three fields: ssh-ed25519, the key and belvedere", public)
	}
	if info, err := os.Stat(filepath.Join(f.dir, "backup", "id_ed25519")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("private key file: info %v, error %v; want mode 0600", info, err)
	}
	out, err := execute(t.Context(), f.dir, sshKeygen, "-l", "-f", filepath.Join(f.dir, "backup", "id_ed25519.pub"))
	if err != nil {
		t.Fatalf("ssh-keygen -l: %v: %s", err, out)
	}
	said := strings.Fields(string(out))
	if len(said) < 2 || !strings.HasPrefix(said[1], "SHA256:") {
		t.Fatalf("ssh-keygen -l printed %q, want a SHA256 fingerprint as the second field", out)
	}

	// The same key, written as a target's host key in ssh's known_hosts
	// file. A line that is empty, incomplete or commented out is no host
	// key, also where the comment is a complete entry.
	hosts := "# a comment\n\n#[old.example.com]:22 " + fields[0] + " " + fields[1] + "\ntwo fields\n" +
		"[backup.example.com]:2222 " + fields[0] + " " + fields[1] + "\nhalf a line\n"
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
		t.Errorf("host keys after a save that deletes them: %q, want none", got)
	}
	// Forgetting a host key that does not exist is not an error.
	if err := f.Save(t.Context(), overSSH, "", true); err != nil {
		t.Error(err)
	}
}

// Not parallel: it sets an environment variable of the test process.
func TestExec(t *testing.T) {
	t.Setenv("VISITOR_OIDC_CLIENT_SECRET", "not for a child")
	dir := t.TempDir()

	out, err := execute(t.Context(), dir, "/usr/bin/env")
	if err != nil || len(out) != 0 {
		t.Errorf("output of /usr/bin/env: %q, error %v; want an empty environment", out, err)
	}
	out, err = execute(t.Context(), dir, "/bin/pwd")
	if resolved, _ := filepath.EvalSymlinks(dir); err != nil || strings.TrimSpace(string(out)) != resolved {
		t.Errorf("output of /bin/pwd: %q, error %v; want the given folder", out, err)
	}
	// Shell syntax is passed through as plain arguments.
	out, err = execute(t.Context(), dir, "/bin/echo", "a; id", "$(id)", "`id`", "> file")
	if err != nil || string(out) != "a; id $(id) `id` > file\n" {
		t.Errorf("output of /bin/echo with shell syntax in its arguments: %q, error %v; want the arguments unchanged", out, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("an argument created a file: %v", entries)
	}
	// A program must be given by its absolute path; there is no PATH
	// lookup.
	if _, err := execute(t.Context(), dir, "echo", "found"); err == nil {
		t.Error("a program named without a path was run; want an error")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := execute(ctx, dir, "/bin/sleep", "30"); err == nil || time.Since(began) > 10*time.Second {
		t.Errorf("a program that runs past the timeout: error %v after %s; want an error within 10 seconds", err, time.Since(began))
	}
}
