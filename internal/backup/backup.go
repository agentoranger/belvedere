// Package backup makes the snapshots of the database and copies them to
// where an Administrator chose: this container only, an SSH account or an
// SMB share. Everything is off until an Administrator turns it on.
//
// It is the only package the service starts another program in. The copy is
// done by the system's own scp or smbclient, each started by its fixed path
// with a fixed list of arguments, an empty environment and a timeout, never
// through a shell. Every value an Administrator entered passes an allow-list
// before it is stored, so nothing typed on the page can become an option or
// a command.
//
// Its settings, the SSH key pair, the recorded host key and the SMB
// credentials are files in the backup folder of the data directory. They are
// not in the database, so no snapshot carries them, and a restore or a reset
// leaves them as they are. The package imports nothing else of this module.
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
)

// The schedules and the destinations an Administrator chooses from.
const (
	Off   = "off"
	Daily = "daily"

	Local = "local"
	SSH   = "ssh"
	SMB   = "smb"
)

// Settings is what the Backups page stores, but for the SMB password, which
// has a file of its own and never leaves this package.
type Settings struct {
	Schedule string `json:"schedule"`
	// Time is the time of day of the daily backup, as 15:04 on the clock of
	// the first configured site.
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

// Problem is why a setting an Administrator entered is not stored, in words
// for the page.
type Problem string

func (p Problem) Error() string { return string(p) }

// ErrRunning is the answer to a backup asked for while one is running.
var ErrRunning = errors.New("a backup is already running")

// allowed is the allow-list: letters, digits, dot, hyphen and underscore,
// and the forward slash where the value is a folder. A leading hyphen is
// refused, since that is how a value would turn into an option.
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

// check holds the settings to the allow-list, and asks for the fields the
// chosen destination needs.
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

// checkPassword refuses what smbclient's credentials file cannot hold: the
// file is read a line at a time, and the spaces around a value are dropped.
func checkPassword(p string) error {
	if len(p) > 255 || !utf8.ValidString(p) || p != strings.TrimSpace(p) || strings.ContainsFunc(p, unicode.IsControl) {
		return Problem("SMB password must be at most 255 characters, with no line breaks and no leading or trailing spaces.")
	}
	return nil
}

// Result is how the last backup went. File is where the backup lies at its
// destination, or was to lie where the backup failed.
type Result struct {
	// At is when it was tried; zero while none was.
	At          time.Time `json:"at"`
	OK          bool      `json:"ok"`
	Error       string    `json:"error,omitempty"`
	File        string    `json:"file"`
	Destination string    `json:"destination"`
	// Succeeded is when a backup last worked, this one or an earlier one.
	Succeeded time.Time `json:"succeeded"`
}

// Runner starts one program in a folder and waits for it. It returns what
// the program wrote.
type Runner func(ctx context.Context, dir, program string, args ...string) ([]byte, error)

// Exec is the Runner of the service: the program by its whole path, which is
// never looked for anywhere, exactly these arguments, an empty environment,
// no shell.
func Exec(ctx context.Context, dir, program string, args ...string) ([]byte, error) {
	if !filepath.IsAbs(program) {
		return nil, fmt.Errorf("%s is not the whole path of a program", program)
	}
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir = dir
	cmd.Env = []string{}
	// A program that leaves a child holding its output is not waited for
	// beyond this.
	cmd.WaitDelay = 5 * time.Second
	return cmd.CombinedOutput()
}

// The programs, by their whole paths, as Exec wants them.
const (
	scp       = "/usr/bin/scp"
	sshKeygen = "/usr/bin/ssh-keygen"
	smbclient = "/usr/bin/smbclient"
)

// The files, by their names inside the data directory.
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
	// retryAfter is how long a failed scheduled backup waits before the
	// next try, so that a destination that is down is asked once an hour and
	// not once a minute.
	retryAfter = time.Hour
)

// Options is what the service is made of.
type Options struct {
	// Root is the data directory. Every file is reached through it.
	Root *os.Root
	// Snapshot writes a consistent copy of the database to a new file.
	Snapshot func(ctx context.Context, path string) error
	// Zone returns the time zone the schedule's time of day is read in, and
	// the one the weekday of a snapshot's name is counted in. It is asked at
	// every use, so it follows the first site.
	Zone func() *time.Location
	// Run starts the programs; Exec unless a test stands in for them.
	Run Runner
}

// Service is the backups of one data directory.
type Service struct {
	root     *os.Root
	snapshot func(ctx context.Context, path string) error
	zone     func() *time.Location
	run      Runner

	// running is held by the one backup that runs.
	running sync.Mutex
	// saving is held by the one Save that writes. Two at one moment would
	// write the same new file, and what is held here could end as one's
	// while the file is the other's.
	saving sync.Mutex

	mu       sync.Mutex
	settings Settings
	last     Result
	// unread says that last is no backup's result but the report of stored
	// settings that could not be read, which a Save ends.
	unread bool
}

// New reads the stored settings, or starts with everything off.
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
	// Stored settings that cannot be read do not keep the lobby closed. The
	// service starts with no backup scheduled and says so as a backup that
	// failed, which is an alert until an Administrator saves the page.
	err := s.read(settingsFile, &s.settings)
	if err == nil {
		err = s.settings.check()
	}
	if err != nil {
		s.settings, s.unread = unset, true
		s.last = Result{At: time.Now(), Error: "The stored backup settings could not be read, so no backup is scheduled: " + err.Error()}
	} else if s.read(lastFile, &s.last) != nil {
		// How the last backup went is only a note: without it, none was tried.
		s.last = Result{}
	}

	// Whatever else is in the snapshots folder is what a run that was cut
	// short left behind.
	entries, err := fs.ReadDir(s.root.FS(), snapshots)
	if err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	for _, entry := range entries {
		if !slices.Contains(fileNames(), entry.Name()) {
			if err := s.root.RemoveAll(path.Join(snapshots, entry.Name())); err != nil {
				return nil, fmt.Errorf("backup: %w", err)
			}
		}
	}
	return s, nil
}

// read fills a value from a JSON file, and leaves it as it is when there is
// no such file yet.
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

// write replaces a file in one step, readable by the service alone.
func (s *Service) write(name string, body []byte) error {
	fresh := name + ".new"
	// On the disk before it has its name: a file a power cut left short
	// would be read at the next start.
	file, err := s.root.OpenFile(fresh, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(body)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	return s.root.Rename(fresh, name)
}

// abs is the path a program is given for a file of the data directory.
func (s *Service) abs(name string) string {
	return filepath.Join(s.root.Name(), filepath.FromSlash(name))
}

// FileName is the name of the snapshot made at the given time: one for each
// day of the week, so that seven are kept, each replacing the one of a week
// before, with no clean-up code.
func FileName(at time.Time) string {
	return "visitor-" + strings.ToLower(at.Weekday().String()) + ".db"
}

func fileNames() []string {
	var names []string
	for day := time.Sunday; day <= time.Saturday; day++ {
		names = append(names, "visitor-"+strings.ToLower(day.String())+".db")
	}
	return names
}

// Settings returns the stored settings.
func (s *Service) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// Last returns how the last backup went.
func (s *Service) Last() Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// Failed reports whether the last backup failed, which is the backup_failed
// alert: it is raised by a failure and cleared by the next success.
func (s *Service) Failed() bool {
	last := s.Last()
	return !last.At.IsZero() && !last.OK
}

// Notice is the plain statement every admin page carries while no backup
// leaves the container. It is a notice and not an alert: a choice, not a
// fault.
func (s *Service) Notice() string {
	switch settings := s.Settings(); {
	case settings.Schedule == Off:
		return "Scheduled backups are disabled. Visit data is stored only on this server."
	case settings.Destination == Local:
		return "Backups are stored only on this server. Configure an SSH or SMB destination on the Backups page."
	}
	return ""
}

// Save checks and stores the settings. A password is stored when one is
// given, and the stored one stays when none is. forget drops the recorded
// SSH host key, for a target that was rebuilt.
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
	if settings.SMBUser != "" && password != "" {
		// smbclient reads the account from this file, so the password is on
		// no command line.
		body := "username = " + settings.SMBUser + "\npassword = " + password + "\ndomain = " + settings.SMBDomain + "\n"
		if err := s.write(credsFile, []byte(body)); err != nil {
			return fmt.Errorf("backup: store the SMB credentials: %w", err)
		}
	}
	if settings.Destination == SSH {
		if err := s.makeKey(ctx); err != nil {
			return err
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
	if err := s.write(settingsFile, body); err != nil {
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

// password reads the stored SMB password back for a Save that changes the
// account around it. Nothing outside this package ever gets it.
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

// makeKey makes the service's own SSH key pair, once. The page shows the
// public half to install on the target, so no secret is typed or shown.
func (s *Service) makeKey(ctx context.Context) error {
	if _, err := s.root.Stat(keyFile); err == nil {
		return nil
	}
	// A half-made pair would be asked about; start from nothing.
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
	return nil
}

// PublicKey returns the public half of the service's SSH key, or the empty
// string while none was made.
func (s *Service) PublicKey() string {
	body, err := s.root.ReadFile(keyFile + ".pub")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(body))
}

// HostKeys returns the host keys recorded at the first connection to each
// target, as the fingerprints ssh-keygen prints, for an Administrator to
// compare. A target whose key changes afterwards fails its copy.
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
		// A key starts with its own kind, behind four bytes of length.
		if kind := fields[1]; err != nil || len(key) < 4+len(kind) || string(key[4:4+len(kind)]) != kind {
			continue
		}
		sum := sha256.Sum256(key)
		list = append(list, fields[0]+" "+fields[1]+" SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:]))
	}
	return list
}

// Due reports whether the scheduled backup is to run now: the schedule is
// on, the newest scheduled time has passed without a backup that worked, and
// a try that failed is long enough ago. A schedule that was just turned on is
// therefore due at once, which is also its first test.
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
	// Only a failure waits: a backup made by hand a moment before the day's
	// time does not hold the scheduled one back.
	waiting := !s.last.OK && !s.last.At.IsZero() && now.Sub(s.last.At) < retryAfter
	return s.last.Succeeded.Before(slot) && !waiting
}

// Run is the one job that does every backup, scheduled or by hand: it
// writes a snapshot to the file named for the weekday, then copies that file
// to the destination under the same name. How it went is kept for the page
// and for the alert.
func (s *Service) Run(ctx context.Context, now time.Time) error {
	if !s.running.TryLock() {
		return ErrRunning
	}
	defer s.running.Unlock()

	settings := s.Settings()
	name := FileName(now.In(s.zone()))
	err := s.backUp(ctx, settings, name)
	// A run that was told to stop, by the service's stop or by a browser that
	// left, did not fail: nothing is kept of it, and the backup is still due.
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
		jsonErr = s.write(lastFile, body)
	}
	return errors.Join(err, jsonErr)
}

// place is where a snapshot lies at its destination, as someone who goes
// looking for it would write it: its path in this container, the form scp
// takes, or the share's path as Windows writes it.
func (s *Service) place(settings Settings, name string) string {
	switch settings.Destination {
	case SSH:
		return sshTarget(settings, name)
	case SMB:
		return strings.ReplaceAll("//"+settings.SMBServer+"/"+settings.SMBShare+path.Join("/", settings.SMBFolder, name), "/", `\`)
	}
	return s.abs(path.Join(snapshots, name))
}

// sshTarget is the file on the SSH target, in the account's own folder
// where the settings name none.
func sshTarget(s Settings, name string) string {
	return s.SSHUser + "@" + s.SSHHost + ":" + path.Join(s.SSHFolder, name)
}

func (s *Service) backUp(ctx context.Context, settings Settings, name string) error {
	// VACUUM INTO refuses a file that exists, so the snapshot is written
	// beside its place and then moved over the one of a week before.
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
		return s.program(ctx, "scp", scp, scpArgs(settings, name, s.abs(keyFile), s.abs(hostsFile))...)
	case SMB:
		return s.program(ctx, "smbclient", smbclient, smbArgs(settings, name, s.abs(credsFile))...)
	}
	return nil
}

// program runs a copy from inside the snapshots folder, so that the file to
// send is named without a path.
func (s *Service) program(ctx context.Context, label, program string, args ...string) error {
	out, err := s.run(ctx, s.abs(snapshots), program, args...)
	if err != nil {
		return fmt.Errorf("%s: %w: %s", label, err, tail(out))
	}
	return nil
}

// scpArgs is everything scp is started with. It reads no configuration file
// and offers only the service's own key; the target's host key is recorded
// at the first connection and has to match from then on.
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

// smbArgs is everything smbclient is started with. It needs no mount, which
// an unprivileged container could not make. SMB 3 is the oldest protocol it
// may speak, and the session has to be encrypted.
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

// tail is the end of what a program wrote, short enough for a page.
func tail(out []byte) string {
	text := strings.Join(strings.Fields(string(out)), " ")
	if len(text) > 400 {
		text = text[len(text)-400:]
	}
	return strings.ToValidUTF8(text, "?")
}

// discard removes what a snapshot that failed had written, which SQLite
// leaves where it is: guests' details in a file that is no backup. It
// returns the snapshot's error.
func (s *Service) discard(name string, err error) error {
	if gone := s.root.Remove(name); gone != nil && !errors.Is(gone, fs.ErrNotExist) {
		return errors.Join(err, gone)
	}
	return err
}

// Download takes a fresh snapshot and returns it as an open file without a
// name: it is gone once it is closed.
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
