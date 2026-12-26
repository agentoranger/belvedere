// Package backup takes snapshots of the database and copies them to this
// container only, an SSH account or an SMB share. Backups are off until an
// Administrator turns them on.
//
// It is the only package of the service that starts external programs:
// ssh-keygen, scp or smbclient, by fixed path with fixed arguments, an empty
// environment and a timeout, never through a shell. Every entered value passes
// an allow-list before it is stored, so no input can become an option or a
// command.
//
// The settings, SSH key pair, recorded host key and SMB credentials are
// files in the backup folder, not the database, so snapshots exclude them
// and a restore or reset leaves them. Of this module, the package imports
// only internal/atomicfile, and internal/web for a rejected form's type.
package backup

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/agentoranger/belvedere/internal/web"
)

// The schedules and destinations an Administrator can choose.
const (
	Off   = "off"
	Daily = "daily"

	Local = "local"
	SSH   = "ssh"
	SMB   = "smb"
)

// Settings is what the Backups page stores, except the SMB password, which
// has its own file and never leaves this package.
type Settings struct {
	Schedule string `json:"schedule"`
	// Time is the daily backup's time of day (15:04), in the first site's
	// time zone.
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

// ErrRunning is returned when a backup is requested while one is running.
var ErrRunning = errors.New("a backup is already running")

// allowed is the allow-list. A leading hyphen would turn the value into an
// option.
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

func (s Settings) check() error {
	if s.Schedule != Off && s.Schedule != Daily {
		return web.Problem("Schedule is required.")
	}
	if _, err := time.Parse("15:04", s.Time); err != nil {
		return web.Problem("Time must be in HH:MM format, for example 02:30.")
	}
	if !slices.Contains([]string{Local, SSH, SMB}, s.Destination) {
		return web.Problem("Destination is required.")
	}
	if s.SSHPort < 1 || s.SSHPort > 65535 {
		return web.Problem("SSH port must be between 1 and 65535.")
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
			return web.Problem(f.label + " is required.")
		case f.value == "":
		case !allowed(f.value, f.folder) && f.folder:
			return web.Problem(f.label + " may contain only letters, digits, periods, hyphens, underscores, and forward slashes, and must not start with a hyphen.")
		case !allowed(f.value, f.folder):
			return web.Problem(f.label + " may contain only letters, digits, periods, hyphens, and underscores, and must not start with a hyphen.")
		}
	}
	return nil
}

// checkPassword rejects what smbclient's credentials file cannot hold: it
// is read by line, and spaces around a value are stripped.
func checkPassword(p string) error {
	if len(p) > 255 || !utf8.ValidString(p) || p != strings.TrimSpace(p) || strings.ContainsFunc(p, unicode.IsControl) {
		return web.Problem("SMB password must be at most 255 characters, with no line breaks and no leading or trailing spaces.")
	}
	return nil
}

// Result is the outcome of the last backup. File is its location at the
// destination, intended if it failed.
type Result struct {
	// At is the time of the attempt; zero if no backup was attempted.
	At          time.Time `json:"at"`
	OK          bool      `json:"ok"`
	Error       string    `json:"error,omitempty"`
	File        string    `json:"file"`
	Destination string    `json:"destination"`
	// Succeeded is the time of the last success, this one or earlier.
	Succeeded time.Time `json:"succeeded"`
}

// Runner runs one program in a folder and returns its output.
type Runner func(ctx context.Context, dir, program string, args ...string) ([]byte, error)

// execute is the service's Runner: absolute path, no PATH lookup, an empty
// environment and no shell.
func execute(ctx context.Context, dir, program string, args ...string) ([]byte, error) {
	if !filepath.IsAbs(program) {
		return nil, fmt.Errorf("%s is not the absolute path of a program", program)
	}
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir = dir
	cmd.Env = []string{}
	// A child process left holding the output open is not waited for.
	cmd.WaitDelay = 5 * time.Second
	return cmd.CombinedOutput()
}

// The external programs, by absolute path, as execute requires.
const (
	scp       = "/usr/bin/scp"
	sshKeygen = "/usr/bin/ssh-keygen"
	smbclient = "/usr/bin/smbclient"
)

// The files, inside the data directory.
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
	// copyTimeout ends a copy that hangs.
	copyTimeout = 2 * time.Minute
	// retryAfter spaces the retries of a failed scheduled backup, so a
	// destination that is down is tried hourly, not every minute.
	retryAfter = time.Hour
)

// Options configures New.
type Options struct {
	// Root is the data directory. All file access goes through it.
	Root *os.Root
	// Snapshot writes a consistent copy of the database to a new file.
	Snapshot func(ctx context.Context, path string) error
	// Zone returns the zone of the schedule and of a snapshot's weekday. It
	// is called on every use, so it follows changes to the first site.
	Zone func() *time.Location
	// Run starts the programs; tests replace it.
	Run Runner
}

// Service manages the backups of one data directory.
type Service struct {
	root     *os.Root
	snapshot func(ctx context.Context, path string) error
	zone     func() *time.Location
	run      Runner

	running sync.Mutex
	// saving serializes Save. Two concurrent saves would share a temporary
	// file, and memory and disk could end up from different saves.
	saving sync.Mutex

	mu       sync.Mutex
	settings Settings
	last     Result
	// unread marks last as the report of unreadable stored settings, which
	// the next Save clears.
	unread bool
}

// New loads the stored settings; without them, everything starts off.
func New(o Options) (*Service, error) {
	s := &Service{root: o.Root, snapshot: o.Snapshot, zone: o.Zone, run: o.Run}
	if s.zone == nil {
		s.zone = func() *time.Location { return time.UTC }
	}
	if s.run == nil {
		s.run = execute
	}
	unset := Settings{Schedule: Off, Time: "01:00", Destination: Local, SSHPort: 22}
	s.settings = unset
	for _, dir := range []string{home, snapshots} {
		if err := s.root.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("backup: %w", err)
		}
	}
	// Unreadable settings do not keep the lobby closed: no backup is
	// scheduled, and a failed backup raises the alert until the page is
	// saved.
	_, err := atomicfile.ReadJSON(s.root, settingsFile, &s.settings)
	if err != nil {
		err = fmt.Errorf("backup: %s: %w", settingsFile, err)
	} else {
		err = s.settings.check()
	}
	if err != nil {
		s.settings, s.unread = unset, true
		s.last = Result{At: time.Now(), Error: "The stored backup settings could not be loaded, so no backup is scheduled: " + err.Error()}
	} else if _, err := atomicfile.ReadJSON(s.root, lastFile, &s.last); err != nil {
		// An unreadable last result counts as no backup attempted.
		s.last = Result{}
	}
	// An existing public key or host key may still have the mode ssh gave
	// it. A failure here does not keep the lobby closed.
	for _, name := range []string{keyFile + ".pub", hostsFile} {
		_ = s.own(name)
	}

	// Any other file in the snapshots folder is an interrupted run's.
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

func (s *Service) abs(name string) string {
	return filepath.Join(s.root.Name(), filepath.FromSlash(name))
}

// fileName names a weekday's snapshot, so seven are kept and each replaces
// the one from a week before without cleanup code.
func fileName(day time.Weekday) string {
	return "visitor-" + strings.ToLower(day.String()) + ".db"
}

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

// Failed reports whether the last backup failed, which drives the
// backup_failed alert.
func (s *Service) Failed() bool {
	last := s.Last()
	return !last.At.IsZero() && !last.OK
}

// Notice returns what every admin page shows while no backup leaves the
// container, or "": a notice, not an alert, as it reflects a choice.
func (s *Service) Notice() string {
	switch settings := s.Settings(); {
	case settings.Schedule == Off:
		return "Scheduled backups are disabled. Visit data is stored only on this server. Configure a schedule on the Backups page."
	case settings.Destination == Local:
		return "Backups are stored only on this server. Configure an SSH or SMB destination on the Backups page."
	}
	return ""
}

// Save validates and stores the settings. An empty password keeps the
// stored one for the same SMB server, and a destination other than SMB
// deletes it. forget deletes the recorded SSH host key, for a target that
// was rebuilt.
func (s *Service) Save(ctx context.Context, settings Settings, password string, forget bool) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	if err := settings.check(); err != nil {
		return err
	}
	if err := checkPassword(password); err != nil {
		return err
	}
	// Otherwise anyone at an open session could have the stored password
	// sent to a server of their own.
	if password == "" && strings.EqualFold(settings.SMBServer, s.Settings().SMBServer) {
		password = s.password()
	}
	if settings.Destination == SMB && password == "" {
		return web.Problem("SMB password is required.")
	}
	if settings.Destination == SSH {
		if err := s.makeKey(ctx); err != nil {
			return err
		}
	}
	if settings.Destination == SMB {
		// A file keeps the password off the command line.
		body := "username = " + settings.SMBUser + "\npassword = " + password + "\ndomain = " + settings.SMBDomain + "\n"
		if err := atomicfile.Write(s.root, credsFile, []byte(body)); err != nil {
			return fmt.Errorf("backup: store the SMB credentials: %w", err)
		}
	} else {
		// Nothing else would ever remove a password no longer used.
		if err := s.root.Remove(credsFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("backup: remove the SMB credentials: %w", err)
		}
	}
	if forget {
		if err := s.root.Remove(hostsFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("backup: forget the host key: %w", err)
		}
	}
	if err := atomicfile.WriteJSON(s.root, settingsFile, settings); err != nil {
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

// password reads the stored SMB password, which no code outside this
// package can read.
func (s *Service) password() string {
	for line := range strings.Lines(atomicfile.ReadText(s.root, credsFile)) {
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

// makeKey generates the SSH key pair once. The page shows the public key
// to install on the target, so no secret is ever typed or shown.
func (s *Service) makeKey(ctx context.Context) error {
	if info, err := s.root.Stat(keyFile); err == nil && info.Size() > 0 && s.PublicKey() != "" {
		return nil
	}
	// A pair cut off by a stop or a power failure lacks a file or its
	// content. No target knows its public key yet, and ssh-keygen would prompt.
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

// own gives a file ssh or ssh-keygen created the mode 0600 of every file in
// the backup folder, as they follow the umask. A missing file is no error.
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

// HostKeys returns the host keys recorded at each target's first
// connection, as ssh-keygen fingerprints. A later change fails the copy.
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

// Due reports whether the schedule is on, nothing succeeded since the last
// scheduled time, and no failure is younger than retryAfter. A schedule
// just turned on is due at once, which serves as its first test.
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
	// Only a failure delays the next run; a manual success just before the
	// scheduled time does not. A time well ahead of now was stored
	// under a wrong clock and holds up nothing.
	ahead := now.Add(retryAfter)
	waiting := !s.last.OK && s.last.At.After(now.Add(-retryAfter)) && !s.last.At.After(ahead)
	return (s.last.Succeeded.Before(slot) || s.last.Succeeded.After(ahead)) && !waiting
}

// Run performs every backup, scheduled or manual: a snapshot named for the
// weekday, copied under the same name, its result saved for the page and
// the alert.
func (s *Service) Run(ctx context.Context, now time.Time) error {
	if !s.running.TryLock() {
		return ErrRunning
	}
	defer s.running.Unlock()

	settings := s.Settings()
	name := fileName(now.In(s.zone()).Weekday())
	result := Result{At: now, File: s.place(settings, name), Destination: settings.Destination}
	// Cut off by the end of the service, a run leaves a broken file at the
	// destination. The next start repeats one that is due, and learns of any
	// other only from this. A disk that refuses it refuses the result, too,
	// which is reported.
	if !s.Due(now) {
		cut := result
		cut.Error = "The service stopped before the backup was finished."
		_ = atomicfile.WriteJSON(s.root, lastFile, cut)
	}
	err := s.backUp(ctx, settings, name)
	// A run canceled by shutdown did not fail: no result is saved, and the
	// backup is still due.
	if err != nil && ctx.Err() != nil {
		return err
	}

	s.mu.Lock()
	result.OK, result.Succeeded = err == nil, s.last.Succeeded
	if err == nil {
		result.Succeeded = now
	} else {
		result.Error = err.Error()
	}
	s.last = result
	s.mu.Unlock()

	return errors.Join(err, atomicfile.WriteJSON(s.root, lastFile, result))
}

// place returns a snapshot's location as a person would look for it: a
// local path, an scp target, or a UNC path.
func (s *Service) place(settings Settings, name string) string {
	switch settings.Destination {
	case SSH:
		return sshTarget(settings, name)
	case SMB:
		return strings.ReplaceAll("//"+settings.SMBServer+"/"+settings.SMBShare+path.Join("/", settings.SMBFolder, name), "/", `\`)
	}
	return s.abs(path.Join(snapshots, name))
}

// sshTarget returns the file on the SSH target; without a folder, it goes
// to the account's home folder.
func sshTarget(s Settings, name string) string {
	return s.SSHUser + "@" + s.SSHHost + ":" + path.Join(s.SSHFolder, name)
}

func (s *Service) backUp(ctx context.Context, settings Settings, name string) error {
	// VACUUM INTO refuses to overwrite a file, so the snapshot is renamed
	// over the one from a week before.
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
		err := s.program(ctx, scp, scpArgs(settings, name, s.abs(keyFile), s.abs(hostsFile))...)
		// ssh records the host key even when the copy then fails.
		if owned := s.own(hostsFile); owned != nil {
			return errors.Join(err, owned)
		}
		return err
	case SMB:
		return s.program(ctx, smbclient, smbArgs(settings, name, s.abs(credsFile))...)
	}
	return nil
}

// program runs in the snapshots folder, so the file is named without a
// path.
func (s *Service) program(ctx context.Context, program string, args ...string) error {
	out, err := s.run(ctx, s.abs(snapshots), program, args...)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		// Stopped at the limit, the program says only that it was killed.
		return fmt.Errorf("%s: the copy did not finish within %d minutes: %s", path.Base(program), int(copyTimeout/time.Minute), tail(out))
	}
	if err != nil {
		return fmt.Errorf("%s: %w: %s", path.Base(program), err, tail(out))
	}
	return nil
}

// scpArgs reads no configuration file and offers only the service's key.
// The host key is recorded at the first connection and must match after.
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

// smbArgs requires SMB 3 and an encrypted session. smbclient needs no
// mount, which an unprivileged container could not create.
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

func tail(out []byte) string {
	text := strings.Join(strings.Fields(string(out)), " ")
	if len(text) > 400 {
		text = text[len(text)-400:]
	}
	return strings.ToValidUTF8(text, "?")
}

// discard deletes a failed snapshot's partial file, which SQLite leaves
// and which holds guests' details without being a usable backup.
func (s *Service) discard(name string, err error) error {
	if gone := s.root.Remove(name); gone != nil && !errors.Is(gone, fs.ErrNotExist) {
		return errors.Join(err, gone)
	}
	return err
}

// Download returns a new snapshot as an open, already deleted file, gone
// once it is closed.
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
