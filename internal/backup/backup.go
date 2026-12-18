// Package backup takes snapshots of the database and copies them to the
// destination an Administrator chose: this container only, an SSH account
// or an SMB share. Backups are off until an Administrator turns them on.
//
// It is the only package in the service that starts external programs. The
// copy is done by the system's scp or smbclient, each started by its fixed
// path with a fixed argument list, an empty environment and a timeout, never
// through a shell. Every value an Administrator enters must pass an
// allow-list before it is stored, so no input on the page can become an
// option or a command.
//
// The settings, the SSH key pair, the recorded host key and the SMB
// credentials are files in the backup folder of the data directory. They are
// not in the database, so snapshots do not include them, and a restore or a
// reset leaves them unchanged. Of this module, the package imports only
// internal/atomicfile.
package backup

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/atomicfile"
)

// The schedules and destinations an Administrator can choose.
const (
	Off   = "off"
	Daily = "daily"

	Local = "local"
	SSH   = "ssh"
	SMB   = "smb"
)

// Settings is the data that the Backups page stores, except the SMB
// password, which is stored in a separate file and never leaves this
// package.
type Settings struct {
	Schedule string `json:"schedule"`
	// Time is the time of day of the daily backup, in 15:04 format, in the
	// time zone of the first configured site.
	Time        string `json:"time"`
	Destination string `json:"destination"`

	SSHHost   string `json:"ssh_host"`
	SSHPort   int    `json:"ssh_port"`
	SSHUser   string `json:"ssh_user"`
	SSHFolder string `json:"ssh_folder"`

	SMBServer string `json:"smb_server"`
	SMBShare  string `json:"smb_share"`
	SMBFolder string `json:"smb_folder"`
	SMBUser   string `json:"smb_user"`
	SMBDomain string `json:"smb_domain"`
}

// Problem is a validation error for settings entered by an Administrator,
// worded for display on the page.
type Problem string

func (p Problem) Error() string { return string(p) }

// ErrRunning is returned when a backup is requested while one is running.
var ErrRunning = errors.New("a backup is already running")

// allowed implements the allow-list: letters, digits, period, hyphen and
// underscore, plus the forward slash when the value is a folder. A leading
// hyphen is rejected, because it would turn the value into an option.
func allowed(s string, folder bool) bool {
	if s == "" || len(s) > 255 || s[0] == '-' {
		return false
	}
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		case c == '/' && folder:
		default:
			return false
		}
	}
	return true
}

// check validates the settings against the allow-list and requires the
// fields that the chosen destination needs.
func (s Settings) check() error {
	if s.Schedule != Off && s.Schedule != Daily {
		return Problem("Schedule is required.")
	}
	if _, err := time.Parse("15:04", s.Time); err != nil {
		return Problem("Time must be in HH:MM format, for example 02:30.")
	}
	if !slices.Contains([]string{Local, SSH, SMB}, s.Destination) {
		return Problem("Destination is required.")
	}
	if s.SSHPort < 1 || s.SSHPort > 65535 {
		return Problem("SSH port must be between 1 and 65535.")
	}
	fields := []struct {
		label, value   string
		folder, needed bool
	}{
		{"SSH hostname", s.SSHHost, false, s.Destination == SSH},
		{"SSH username", s.SSHUser, false, s.Destination == SSH},
		{"SSH folder", s.SSHFolder, true, false},
		{"SMB server", s.SMBServer, false, s.Destination == SMB},
		{"SMB share", s.SMBShare, false, s.Destination == SMB},
		{"SMB folder", s.SMBFolder, true, false},
		{"SMB username", s.SMBUser, false, s.Destination == SMB},
		{"SMB domain", s.SMBDomain, false, false},
	}
	for _, f := range fields {
		switch {
		case f.value == "" && f.needed:
			return Problem(f.label + " is required.")
		case f.value == "":
		case !allowed(f.value, f.folder) && f.folder:
			return Problem(f.label + " may contain only letters, digits, periods, hyphens, underscores, and forward slashes, and must not start with a hyphen.")
		case !allowed(f.value, f.folder):
			return Problem(f.label + " may contain only letters, digits, periods, hyphens, and underscores, and must not start with a hyphen.")
		}
	}
	return nil
}

// checkPassword rejects passwords that smbclient's credentials file cannot
// hold: the file is read one line at a time, and spaces around a value are
// stripped.
func checkPassword(p string) error {
	if len(p) > 255 || !utf8.ValidString(p) || p != strings.TrimSpace(p) || strings.ContainsFunc(p, unicode.IsControl) {
		return Problem("SMB password must be at most 255 characters, with no line breaks and no leading or trailing spaces.")
	}
	return nil
}

// Result is the outcome of the last backup. File is the backup's location
// at its destination, or its intended location if the backup failed.
type Result struct {
	// At is the time of the attempt; zero if no backup was attempted.
	At          time.Time `json:"at"`
	OK          bool      `json:"ok"`
	Error       string    `json:"error,omitempty"`
	File        string    `json:"file"`
	Destination string    `json:"destination"`
	// Succeeded is the time of the last successful backup, this one or an
	// earlier one.
	Succeeded time.Time `json:"succeeded"`
}

// Runner runs one program in a folder, waits for it, and returns its
// output.
type Runner func(ctx context.Context, dir, program string, args ...string) ([]byte, error)

// Exec is the service's Runner. It runs the program by its absolute path,
// with no PATH lookup, exactly the given arguments, an empty environment and
// no shell.
func Exec(ctx context.Context, dir, program string, args ...string) ([]byte, error) {
	if !filepath.IsAbs(program) {
		return nil, fmt.Errorf("%s is not the absolute path of a program", program)
	}
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir = dir
	cmd.Env = []string{}
	// If the program leaves a child process holding its output open, Exec
	// stops waiting after this delay.
	cmd.WaitDelay = 5 * time.Second
	return cmd.CombinedOutput()
}

// The external programs, by absolute path, as Exec requires.
const (
	scp       = "/usr/bin/scp"
	sshKeygen = "/usr/bin/ssh-keygen"
	smbclient = "/usr/bin/smbclient"
)

// The files, by their paths inside the data directory.
const (
	home         = "backup"
	settingsFile = home + "/settings.json"
	lastFile     = home + "/last.json"
	keyFile      = home + "/id_ed25519"
	hostsFile    = home + "/known_hosts"
	credsFile    = home + "/smb.credentials"
	snapshots    = "snapshots"
)

const (
	// copyTimeout ends a copy that hangs. A snapshot is a few megabytes.
	copyTimeout = 2 * time.Minute
	// retryAfter is the delay before a failed scheduled backup is retried,
	// so a destination that is down is tried once an hour, not once a
	// minute.
	retryAfter = time.Hour
)

// Options configures New.
type Options struct {
	// Root is the data directory. All file access goes through it.
	Root *os.Root
	// Snapshot writes a consistent copy of the database to a new file.
	Snapshot func(ctx context.Context, path string) error
	// Zone returns the time zone for the schedule's time of day and for the
	// weekday in a snapshot's file name. It is called on every use, so it
	// follows changes to the first site.
	Zone func() *time.Location
	// Run starts the programs. It defaults to Exec; tests replace it.
	Run Runner
}

// Service manages the backups of one data directory.
type Service struct {
	root     *os.Root
	snapshot func(ctx context.Context, path string) error
	zone     func() *time.Location
	run      Runner

	// running is held by the backup that is running.
	running sync.Mutex
	// saving serializes Save. Two concurrent saves would write the same
	// temporary file, and the settings in memory could end up from one save
	// while the file on disk is from the other.
	saving sync.Mutex

	mu       sync.Mutex
	settings Settings
	last     Result
	// unread reports that last is not a backup result but the error report
	// for stored settings that could not be read. The next Save clears it.
	unread bool
}

// New loads the stored settings. Without stored settings, everything starts
// turned off.
func New(o Options) (*Service, error) {
	s := &Service{root: o.Root, snapshot: o.Snapshot, zone: o.Zone, run: o.Run}
	if s.zone == nil {
		s.zone = func() *time.Location { return time.UTC }
	}
	if s.run == nil {
		s.run = Exec
	}
	unset := Settings{Schedule: Off, Time: "01:00", Destination: Local, SSHPort: 22}
	s.settings = unset
	for _, dir := range []string{home, snapshots} {
		if err := s.root.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("backup: %w", err)
		}
	}
	// Stored settings that cannot be read do not prevent the lobby from
	// opening. The service starts with no backup scheduled and reports this
	// as a failed backup, which raises an alert until an Administrator saves
	// the page.
	err := s.read(settingsFile, &s.settings)
	if err == nil {
		err = s.settings.check()
	}
	if err != nil {
		s.settings, s.unread = unset, true
		s.last = Result{At: time.Now(), Error: "The stored backup settings could not be loaded, so no backup is scheduled: " + err.Error()}
	} else if s.read(lastFile, &s.last) != nil {
		// The last result is informational only. If it cannot be read, the
		// service treats it as if no backup had been attempted.
		s.last = Result{}
	}
	// A public key or a recorded host key from an earlier release still has
	// the mode that ssh gave it. A file whose mode cannot be changed does
	// not prevent the lobby from opening.
	for _, name := range []string{keyFile + ".pub", hostsFile} {
		_ = s.own(name)
	}

	// A file in the snapshots folder that is not one of the seven snapshots
	// was left behind by an interrupted run, so it is removed.
	entries, err := fs.ReadDir(s.root.FS(), snapshots)
	if err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	kept := fileNames()
	for _, entry := range entries {
		if !slices.Contains(kept, entry.Name()) {
			if err := s.root.RemoveAll(path.Join(snapshots, entry.Name())); err != nil {
				return nil, fmt.Errorf("backup: %w", err)
			}
		}
	}
	return s, nil
}

// read decodes a JSON file into a value. If the file does not exist yet, it
// leaves the value unchanged.
func (s *Service) read(name string, into any) error {
	body, err := s.root.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = json.Unmarshal(body, into)
	}
	if err != nil {
		return fmt.Errorf("backup: %s: %w", name, err)
	}
	return nil
}

// abs returns the absolute path of a file in the data directory, for passing
// to an external program.
func (s *Service) abs(name string) string {
	return filepath.Join(s.root.Name(), filepath.FromSlash(name))
}

// FileName returns the name of the snapshot taken at the given time. There
// is one name per weekday, so seven snapshots are kept, and each replaces the
// one from a week before without any cleanup code.
func FileName(at time.Time) string {
	return fileName(at.Weekday())
}

// fileName returns the name of a weekday's snapshot.
func fileName(day time.Weekday) string {
	return "visitor-" + strings.ToLower(day.String()) + ".db"
}

// fileNames returns the names of the seven snapshots.
func fileNames() []string {
	var names []string
	for day := time.Sunday; day <= time.Saturday; day++ {
		names = append(names, fileName(day))
	}
	return names
}

// Settings returns the stored settings.
func (s *Service) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// Last returns the result of the last backup.
func (s *Service) Last() Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// Failed reports whether the last backup failed. It drives the
// backup_failed alert, which a failure raises and the next success clears.
func (s *Service) Failed() bool {
	last := s.Last()
	return !last.At.IsZero() && !last.OK
}

// Notice returns the statement that every admin page shows while no backup
// leaves the container, or "". It is a notice, not an alert, because it
// reflects a choice, not a fault.
func (s *Service) Notice() string {
	switch settings := s.Settings(); {
	case settings.Schedule == Off:
		return "Scheduled backups are disabled. Visit data is stored only on this server."
	case settings.Destination == Local:
		return "Backups are stored only on this server. Configure an SSH or SMB destination on the Backups page."
	}
	return ""
}

// Save validates and stores the settings. If password is not empty, it
// replaces the stored password; otherwise the stored password is kept. A
// password is stored only while the destination is SMB: a save with another
// destination deletes it. forget deletes the recorded SSH host key, for a
// target that was rebuilt.
func (s *Service) Save(ctx context.Context, settings Settings, password string, forget bool) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	if err := settings.check(); err != nil {
		return err
	}
	if err := checkPassword(password); err != nil {
		return err
	}
	if password == "" {
		password = s.password()
	}
	if settings.Destination == SMB && password == "" {
		return Problem("SMB password is required.")
	}
	if settings.Destination == SSH {
		if err := s.makeKey(ctx); err != nil {
			return err
		}
	}
	if settings.Destination == SMB {
		// smbclient reads the credentials from this file, so the password
		// never appears on a command line.
		body := "username = " + settings.SMBUser + "\npassword = " + password + "\ndomain = " + settings.SMBDomain + "\n"
		if err := atomicfile.Write(s.root, credsFile, []byte(body)); err != nil {
			return fmt.Errorf("backup: store the SMB credentials: %w", err)
		}
	} else {
		// Choosing another destination is the only way to stop using the SMB
		// account, so a password left here would stay on disk with nothing
		// to remove it.
		if err := s.root.Remove(credsFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("backup: remove the SMB credentials: %w", err)
		}
	}
	if forget {
		if err := s.root.Remove(hostsFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("backup: forget the host key: %w", err)
		}
	}
	body, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicfile.Write(s.root, settingsFile, body); err != nil {
		return fmt.Errorf("backup: store the settings: %w", err)
	}
	s.mu.Lock()
	s.settings = settings
	if s.unread {
		s.last, s.unread = Result{}, false
	}
	s.mu.Unlock()
	return nil
}

// password reads the stored SMB password, for a Save that changes the other
// account fields but not the password. No code outside this package can
// read it.
func (s *Service) password() string {
	body, err := s.root.ReadFile(credsFile)
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(body)) {
		if value, ok := strings.CutPrefix(line, "password = "); ok {
			return strings.TrimSuffix(value, "\n")
		}
	}
	return ""
}

// HasPassword reports whether an SMB password is stored.
func (s *Service) HasPassword() bool {
	return s.password() != ""
}

// makeKey generates the service's SSH key pair if it does not exist yet. The
// page shows the public key for installation on the target, so no secret is
// ever typed or shown.
func (s *Service) makeKey(ctx context.Context) error {
	if _, err := s.root.Stat(keyFile); err == nil {
		return nil
	}
	// ssh-keygen would prompt about a partly created pair, so any leftover
	// files are deleted first.
	for _, name := range []string{keyFile, keyFile + ".pub"} {
		if err := s.root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("backup: make the key pair: %w", err)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := s.run(ctx, s.abs(home), sshKeygen,
		"-q", "-t", "ed25519", "-N", "", "-C", "belvedere", "-f", s.abs(keyFile))
	if err != nil {
		return fmt.Errorf("backup: make the key pair: %w: %s", err, tail(out))
	}
	for _, name := range []string{keyFile, keyFile + ".pub"} {
		if err := s.own(name); err != nil {
			return err
		}
	}
	return nil
}

// own gives a file that ssh or ssh-keygen created the mode 0600, which
// every file in the backup folder has. Those programs create the public key
// and the recorded host key with the mode that the service's umask leaves.
// A file that does not exist is not an error.
func (s *Service) own(name string) error {
	if err := s.root.Chmod(name, 0o600); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("backup: %w", err)
	}
	return nil
}

// PublicKey returns the service's SSH public key, or "" if no key pair has
// been generated.
func (s *Service) PublicKey() string {
	body, err := s.root.ReadFile(keyFile + ".pub")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(body))
}

// HostKeys returns the host keys recorded at the first connection to each
// target, as ssh-keygen fingerprints, for an Administrator to compare. If a
// target's key changes later, the copy to it fails.
func (s *Service) HostKeys() []string {
	body, err := s.root.ReadFile(hostsFile)
	if err != nil {
		return nil
	}
	var list []string
	for line := range strings.Lines(string(body)) {
		fields := strings.Fields(line)
		if len(fields) < 3 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		key, err := base64.StdEncoding.DecodeString(fields[2])
		// A key blob starts with its key type, preceded by a 4-byte length.
		if kind := fields[1]; err != nil || len(key) < 4+len(kind) || string(key[4:4+len(kind)]) != kind {
			continue
		}
		sum := sha256.Sum256(key)
		list = append(list, fields[0]+" "+fields[1]+" SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:]))
	}
	return list
}

// Due reports whether the scheduled backup should run now: the schedule is
// on, no backup has succeeded since the most recent scheduled time, and any
// failed attempt is at least retryAfter old. A schedule that was just turned
// on is therefore due immediately, which also serves as its first test.
func (s *Service) Due(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settings.Schedule != Daily {
		return false
	}
	at, err := time.Parse("15:04", s.settings.Time)
	if err != nil {
		return false
	}
	local := now.In(s.zone())
	slot := time.Date(local.Year(), local.Month(), local.Day(), at.Hour(), at.Minute(), 0, 0, local.Location())
	if slot.After(now) {
		slot = slot.AddDate(0, 0, -1)
	}
	// Only a failure delays the next run. A successful manual backup just
	// before the scheduled time does not postpone the scheduled one.
	waiting := !s.last.OK && !s.last.At.IsZero() && now.Sub(s.last.At) < retryAfter
	return s.last.Succeeded.Before(slot) && !waiting
}

// Run performs every backup, scheduled or manual. It writes a snapshot to
// the file named for the weekday, then copies that file to the destination
// under the same name. The result is saved for the page and for the alert.
func (s *Service) Run(ctx context.Context, now time.Time) error {
	if !s.running.TryLock() {
		return ErrRunning
	}
	defer s.running.Unlock()

	settings := s.Settings()
	name := FileName(now.In(s.zone()))
	err := s.backUp(ctx, settings, name)
	// A run canceled by a service shutdown or by a browser that disconnected
	// did not fail. No result is saved, and the backup is still due.
	if err != nil && ctx.Err() != nil {
		return err
	}

	result := Result{At: now, OK: err == nil, File: s.place(settings, name), Destination: settings.Destination}
	s.mu.Lock()
	result.Succeeded = s.last.Succeeded
	if err == nil {
		result.Succeeded = now
	} else {
		result.Error = err.Error()
	}
	s.last = result
	s.mu.Unlock()

	body, jsonErr := json.MarshalIndent(result, "", "  ")
	if jsonErr == nil {
		jsonErr = atomicfile.Write(s.root, lastFile, body)
	}
	return errors.Join(err, jsonErr)
}

// place returns a snapshot's location at its destination, in the form a
// person looking for it would use: its path in this container, the scp
// target form, or the share path in Windows UNC form.
func (s *Service) place(settings Settings, name string) string {
	switch settings.Destination {
	case SSH:
		return sshTarget(settings, name)
	case SMB:
		return strings.ReplaceAll("//"+settings.SMBServer+"/"+settings.SMBShare+path.Join("/", settings.SMBFolder, name), "/", `\`)
	}
	return s.abs(path.Join(snapshots, name))
}

// sshTarget returns the file on the SSH target. If the settings name no
// folder, the file goes to the account's home folder.
func sshTarget(s Settings, name string) string {
	return s.SSHUser + "@" + s.SSHHost + ":" + path.Join(s.SSHFolder, name)
}

func (s *Service) backUp(ctx context.Context, settings Settings, name string) error {
	// VACUUM INTO refuses to overwrite an existing file, so the snapshot is
	// written to a temporary file and then renamed over the one from a week
	// before.
	fresh := path.Join(snapshots, "new-"+name)
	if err := s.root.Remove(fresh); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := s.snapshot(ctx, s.abs(fresh)); err != nil {
		return s.discard(fresh, err)
	}
	if err := s.root.Chmod(fresh, 0o600); err != nil {
		return s.discard(fresh, err)
	}
	if err := s.root.Rename(fresh, path.Join(snapshots, name)); err != nil {
		return s.discard(fresh, err)
	}

	ctx, cancel := context.WithTimeout(ctx, copyTimeout)
	defer cancel()
	switch settings.Destination {
	case SSH:
		err := s.program(ctx, "scp", scp, scpArgs(settings, name, s.abs(keyFile), s.abs(hostsFile))...)
		// ssh records the host key at the first connection, also when the
		// copy then fails.
		if owned := s.own(hostsFile); owned != nil {
			return errors.Join(err, owned)
		}
		return err
	case SMB:
		return s.program(ctx, "smbclient", smbclient, smbArgs(settings, name, s.abs(credsFile))...)
	}
	return nil
}

// program runs a copy program in the snapshots folder, so the file to send
// can be named without a path.
func (s *Service) program(ctx context.Context, label, program string, args ...string) error {
	out, err := s.run(ctx, s.abs(snapshots), program, args...)
	if err != nil {
		return fmt.Errorf("%s: %w: %s", label, err, tail(out))
	}
	return nil
}

// scpArgs returns the complete argument list for scp. It reads no
// configuration file and offers only the service's own key. The target's
// host key is recorded at the first connection and must match afterwards.
func scpArgs(s Settings, name, key, hosts string) []string {
	return []string{
		"-B", "-F", "none",
		"-P", strconv.Itoa(s.SSHPort),
		"-i", key,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=" + hosts,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=20",
		"--", "./" + name, sshTarget(s, name),
	}
}

// smbArgs returns the complete argument list for smbclient. smbclient needs
// no mount, which an unprivileged container could not create. The minimum
// protocol is SMB 3, and the session must be encrypted.
func smbArgs(s Settings, name, credentials string) []string {
	args := []string{
		"//" + s.SMBServer + "/" + s.SMBShare,
		"--configfile=/dev/null",
		"--authentication-file=" + credentials,
		"--option=client min protocol=SMB3",
		"--client-protection=encrypt",
		"--timeout=30",
	}
	if s.SMBFolder != "" {
		args = append(args, "--directory="+s.SMBFolder)
	}
	return append(args, "--command=put "+name)
}

// tail returns the end of a program's output, short enough to show on a
// page.
func tail(out []byte) string {
	text := strings.Join(strings.Fields(string(out)), " ")
	if len(text) > 400 {
		text = text[len(text)-400:]
	}
	return strings.ToValidUTF8(text, "?")
}

// discard deletes the partial file of a failed snapshot. SQLite leaves such
// a file in place, and it holds guests' details without being a usable
// backup. discard returns the snapshot's error.
func (s *Service) discard(name string, err error) error {
	if gone := s.root.Remove(name); gone != nil && !errors.Is(gone, fs.ErrNotExist) {
		return errors.Join(err, gone)
	}
	return err
}

// Download takes a new snapshot and returns it as an open, already deleted
// file, so it is gone once it is closed.
func (s *Service) Download(ctx context.Context) (*os.File, error) {
	name := path.Join(snapshots, "download-"+rand.Text()+".db")
	if err := s.snapshot(ctx, s.abs(name)); err != nil {
		return nil, s.discard(name, err)
	}
	file, err := s.root.Open(name)
	if removeErr := s.root.Remove(name); removeErr != nil && err == nil {
		file.Close()
		return nil, removeErr
	}
	return file, err
}
