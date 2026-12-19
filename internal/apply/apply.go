// Package apply is root's side of the hand-over that internal/system
// describes. Root's cron starts it every minute, as `visitor system`, and it
// keeps running for that minute: it runs once, and again as soon as the
// service makes a request, so a change requested on a page starts within
// seconds. It is the only code in this binary that runs as root.
//
// It trusts nothing the service wrote. The request is parsed strictly, and
// every choice is checked against the fixed lists again; a certificate and
// its key are parsed and validated here as they were on the page. The files
// it writes for the web server are generated from those validated values by
// this binary's own code. Then Caddy validates the result, is restarted, and
// is queried for the service's health check; if any of that fails, the
// previous state is restored.
package apply

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/agentoranger/belvedere/internal/acme"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/system"
)

// Paths holds the locations of every file and folder. They are fixed in
// production; the tests use a temporary folder.
type Paths struct {
	// Data is the service's data directory, which contains the hand-over
	// folder. The service can write anything there, including a symbolic
	// link, so every file is opened through this folder as a root, never by
	// its full path.
	Data string
	// Answers is the folder where the service reads root's responses.
	Answers string
	// Web is root's own folder: the generated configuration, and the state
	// this run keeps for the next one.
	Web string
	// Certificate and Key are the two files the web server serves.
	Certificate, Key string
	// Options is the file that tells Caddy's service which configuration to
	// run.
	Options string
	// Caddy is the web server's program, as the package installs it, and
	// Process the file in which its supervisor keeps the process id, which
	// changes whenever the program starts again.
	Caddy, Process string
	// Lock is the update run's lock, so the two never change the web server
	// at the same time.
	Lock string
	// Watch is the lock that allows only one run to watch for requests.
	Watch string
	// Update is the update run's script. Repository is the file that names
	// the repository it follows, if that is not the project's own.
	Update     string
	Repository string
	// Group is the group that can read the key, which is Caddy's group. If
	// empty, the files' group is left unchanged.
	Group string
	// ACME is the folder of root's configuration for certificates from
	// Let's Encrypt, ACMEHome the home of ACMEUser, the user the ACME client
	// runs as, Webroot the folder of its HTTP-01 challenge files, and Lego
	// the client's program. Binary is this program, which starts the
	// client's run as that user.
	ACME, ACMEHome, ACMEUser, Webroot, Lego, Binary string
}

// Production holds the paths on a provisioned container.
var Production = Paths{
	Data:        "/var/lib/visitor",
	Answers:     "/var/lib/visitor-update",
	Web:         "/etc/visitor/web",
	Certificate: system.CertificateFile,
	Key:         system.KeyFile,
	Options:     "/etc/conf.d/caddy",
	Caddy:       "/usr/sbin/caddy",
	Lock:        "/run/visitor-update.lock",
	Watch:       "/run/visitor-system.lock",
	Update:      "/etc/periodic/daily/visitor-update",
	Repository:  "/etc/visitor/repository",
	Group:       "caddy",
	ACME:        "/etc/visitor/acme",
	ACMEHome:    acme.Home,
	ACMEUser:    "visitor-acme",
	Webroot:     system.Webroot,
	Lego:        "/usr/bin/lego",
	Binary:      "/usr/local/bin/visitor",
}

// toolset holds the programs and the health check this run needs. The tests
// replace them.
type toolset struct {
	// Run runs a program to completion and returns its output.
	Run func(ctx context.Context, name string, args ...string) (string, error)
	// Start starts a program without waiting for it.
	Start func(name string, args ...string) error
	// Healthy queries the service's health check through the web server,
	// using the given host name.
	Healthy func(ctx context.Context, host string) error
	// Verify connects to the web server as clients of each kind would and
	// reports what it served.
	Verify func(ctx context.Context, e expect) system.Verification
}

// real holds the programs and the health check of a container.
var real = toolset{
	Run: func(ctx context.Context, name string, args ...string) (string, error) {
		command := exec.CommandContext(ctx, name, args...)
		// If a service script leaves a child process holding its output
		// open, Run does not wait for it indefinitely.
		command.WaitDelay = 5 * time.Second
		out, err := command.CombinedOutput()
		return string(out), err
	},
	Start: func(name string, args ...string) error {
		command := exec.Command(name, args...)
		// A new session, so the started run outlives this process and
		// cron's.
		command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := command.Start(); err != nil {
			return err
		}
		return command.Process.Release()
	},
	Healthy: healthy,
	Verify:  verify,
}

// The files in root's own folder.
const (
	configFile = "Caddyfile"
	stateFile  = "state.json"
	// hostFile holds the host name the update run uses for its health check
	// while the web server responds only to certain names.
	hostFile = "host"
)

// state is the state a run keeps for the next run.
type state struct {
	// UpdateNow is the serial of the last update run request that was
	// handled, and Check the serial of the last update check request.
	UpdateNow int64 `json:"update_now"`
	Check     int64 `json:"check"`
	// Scheduled is the date of the last scheduled start.
	Scheduled string `json:"scheduled"`
	// Started is when an update run or an update check was last started.
	Started time.Time `json:"started,omitzero"`
	// Problem and Serial are the last result for the web server. It remains
	// in effect until another change is requested.
	Problem string `json:"problem,omitempty"`
	Serial  int64  `json:"serial"`
	// Caddy is the web server's version, and CaddyFile the size and
	// modification time of the program that reported it. The program is
	// asked again only when those have changed.
	Caddy     string `json:"caddy,omitempty"`
	CaddyFile string `json:"caddy_file,omitempty"`
	// Capabilities is what the program can do (inventory).
	Capabilities system.Capabilities `json:"capabilities,omitzero"`
	// Active holds the choices in force, or nil for the defaults. Tried is
	// the configuration that last failed or was not confirmed, which is
	// not tried again until the choices change or the request asks for it
	// with a Retry above Retried.
	Active  *system.Web `json:"active,omitempty"`
	Tried   string      `json:"tried,omitempty"`
	Retried int64       `json:"retried,omitempty"`
	// Verified is the last proof of what the web server serves, and Checked
	// what it was made against (mark).
	Verified *system.Verification `json:"verified,omitempty"`
	Checked  string               `json:"checked,omitempty"`
	// Pending is the change that waits for a browser, as the journal holds
	// it; each run reads it again.
	Pending *system.Pending `json:"-"`
	// ACME is what the step of certificates from Let's Encrypt keeps.
	ACME acmeKept `json:"acme,omitzero"`
}

// The timings of the root job. span is how long one start watches for
// requests, tick is the polling interval, and patience is the timeout of one
// run.
const (
	span     = 57 * time.Second
	tick     = time.Second
	patience = 4 * time.Minute
)

// rollback is the timeout under which a run that failed restarts the web
// server with the restored files. It is separate from the run's, which may
// be what expired, and a variable only because a test shortens it.
var rollback = time.Minute

// limit returns when a process that watches for span, with runs of patience,
// ends itself, because a hung run would keep holding the update run's lock.
// It is later than the latest moment at which a run that started in the
// last tick of the watch can still be restoring: ending the process there
// would leave the web server's files partly restored.
func limit(span, patience time.Duration) time.Duration {
	return span + patience + rollback + rollback/2
}

// Main is the root job: `visitor system`, as cron starts it, and
// `visitor system watch`, the process that takes the minute. args are the
// process's own, and the result is its exit code.
func Main(args []string) int {
	// Cron gives its jobs a short PATH that does not include the web server
	// or the service manager.
	os.Setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	if err := job(args, Production, real); err != nil {
		fmt.Fprintln(os.Stderr, "visitor system:", err)
		return 1
	}
	return 0
}

// job is one start of the root job. The process cron starts hands the minute
// to a separate process and returns: cron does not start a job while its
// previous start is still running, so a process that stayed for the whole
// minute would let the job start only every other minute.
func job(args []string, p Paths, tools toolset) error {
	if len(args) == 2 {
		return tools.Start(args[0], "system", "watch")
	}
	// The process has its own time limit, not only its programs.
	end := limit(span, patience)
	time.AfterFunc(end, func() {
		fmt.Fprintln(os.Stderr, "visitor system: gave up after", end)
		os.Exit(1)
	})
	return watch(context.Background(), p, tools, span, tick, patience)
}

// watch covers root's minute. It runs once when cron starts it, and again
// whenever the service makes a request, until the minute is nearly over and
// cron starts the next one. An idle second costs only a check of two files.
//
// span, tick and patience are the constants of those names, or a test's
// values. Only one process watches at a time: a start that finds another
// still running, for example during a slow web server change, waits five
// ticks for it and then leaves the minute to it.
func watch(ctx context.Context, p Paths, tools toolset, span, tick, patience time.Duration) error {
	only, err := os.OpenFile(p.Watch, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer only.Close()
	start := time.Now()
	for lockFile(only) != nil {
		if time.Since(start) > 5*tick {
			return nil
		}
		time.Sleep(tick)
	}
	data, err := os.OpenRoot(p.Data)
	if err != nil {
		return err
	}
	defer data.Close()

	var errs []error
	seen := ""
	for first := true; ; first = false {
		// A result of the ACME client is a reason to run as well, so that a
		// test's outcome reaches the page within seconds.
		if now := fingerprint(data) + stampOf(filepath.Join(p.ACMEHome, acme.ResultFile)); first || now != seen {
			seen = now
			limited, cancel := context.WithTimeout(ctx, patience)
			errs = append(errs, run(limited, p, tools, time.Now()))
			cancel()
		}
		if time.Since(start)+tick >= span {
			return errors.Join(errs...)
		}
		select {
		case <-ctx.Done():
			return errors.Join(errs...)
		case <-time.After(tick):
		}
	}
}

// fingerprint returns the size and the modification time of the two request
// files. A change in either one is a new request to process.
func fingerprint(data *os.Root) string {
	var b strings.Builder
	for _, name := range []string{system.RequestFile, system.Offered} {
		if info, err := data.Lstat(filepath.Join(system.Folder, name)); err == nil {
			fmt.Fprintf(&b, "%s %d %d\n", name, info.Size(), info.ModTime().UnixNano())
		}
	}
	return b.String()
}

// run performs one run: at most one web server change, at most one update
// run started, and the status written. The steps must stay in this order:
// load the previous run's state and the current request, read what a web
// server that was replaced can do, settle a change that an earlier run
// left, change the web server, take or order a certificate from Let's
// Encrypt, prove what it serves, copy the certificate
// for the service, start the update run (after releasing the lock), and
// finally write the state for the next run and the status for the pages.
func run(ctx context.Context, p Paths, tools toolset, now time.Time) error {
	if err := os.MkdirAll(p.Web, 0o755); err != nil {
		return err
	}
	// While an update run is in progress, this run defers to the next
	// minute.
	lock, err := os.OpenFile(p.Lock, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := lockFile(lock); err != nil {
		return nil
	}
	data, err := os.OpenRoot(p.Data)
	if err != nil {
		return err
	}
	defer data.Close()

	st, first := remembered(p)
	request, asked, problem := readRequest(data)
	st.inventory(ctx, p, tools)
	st.settle(ctx, p, tools, request, now)
	st.webServer(ctx, p, data, tools, request, asked, problem, now)
	st.acme(ctx, p, tools, request, problem != "", now)
	st.check(ctx, p, tools, now)
	served(p)
	// The update run acquires the lock itself.
	lock.Close()
	unstarted := st.updateRun(p, tools, request, first, problem != "", now)
	if err := st.remember(p); err != nil {
		return err
	}
	return errors.Join(st.answer(p, request, unstarted, now), unstarted)
}

// remembered loads the state the last run saved. first is true if there is
// no saved state, or it cannot be read.
func remembered(p Paths) (st *state, first bool) {
	st, first = &state{}, true
	if text, err := os.ReadFile(filepath.Join(p.Web, stateFile)); err == nil {
		first = json.Unmarshal(text, st) != nil
	}
	return st, first
}

func (st *state) remember(p Paths) error {
	text, err := json.MarshalIndent(st, "", "\t")
	if err != nil {
		return err
	}
	return keep(filepath.Join(p.Web, stateFile), append(text, '\n'), 0o600)
}

// webServer is the web server step: it applies the request's choices and
// any offered certificate. problem is the reason the request could not be
// read, or empty.
func (st *state) webServer(ctx context.Context, p Paths, data *os.Root, tools toolset, request system.Request, asked bool, problem string, now time.Time) {
	unread := problem != ""
	// The service writes an offered certificate first and then the request
	// that announces it, and the offer names that request's serial. A run
	// that falls between the two writes leaves the offer for the run that
	// the request starts a moment later, whether the request it finds was
	// already answered or is an earlier one that is still unanswered. The
	// result of an offer taken now would be written for that earlier
	// request, and the run for the announcing request would find nothing
	// wrong and report that.
	//
	// The offer is read once, so what decides whether this run takes it is
	// what is then parsed. Without the file, nothing is offered.
	offer, unfit := handed(data, system.Offered)
	offered := !errors.Is(unfit, fs.ErrNotExist) && st.Serial != request.Serial && system.Announced(offer) != request.Serial+1
	if _, err := os.Stat(filepath.Join(p.Web, configFile)); !asked && !offered && err != nil {
		// Nothing is requested and nothing was generated here, so no
		// problem remains.
		st.Problem = ""
		return
	}
	// A count that started again forgets the retry of the earlier count.
	if st.Retried > request.Serial {
		st.Retried = 0
	}
	// A release before the choices in force were kept left them unnamed. A
	// configuration generated here for the request that was answered without
	// a problem is that request's.
	if _, err := os.Stat(filepath.Join(p.Web, configFile)); err == nil && st.Active == nil && st.Problem == "" && problem == "" && st.Serial == request.Serial {
		st.Active = &request.Web
	}
	// Once the web server runs a configuration generated here, it always
	// does: without a request, that configuration is the defaults again.
	// That is the way back from choices that shut everyone out, so a change
	// made for a missing request waits for no browser.
	//
	// Choices that failed, or that no browser confirmed, are not tried
	// again every minute, which would restart the web server every minute,
	// nor by a request of another kind. They wait for other choices, a new
	// certificate, or the Administrator's retry.
	if wanted := tried(request.Web.Caddyfile()); problem == "" &&
		(offered || st.Problem == "" || wanted != st.Tried || request.Retry > st.Retried) {
		var bundle *certs.Bundle
		refused := ""
		if offered {
			bundle, refused = taken(data, offer, unfit, now)
		}
		if problem = st.apply(ctx, p, tools, request.Web, bundle, !asked, request.Serial, now); problem == "" {
			problem = refused
		}
		st.Problem, st.Tried, st.Retried = problem, "", request.Retry
		if problem != "" {
			st.Tried = wanted
		}
	} else if problem != "" {
		st.Problem = problem
	}
	st.Serial = request.Serial
	// A request that could not be read was not answered. Whatever replaces
	// it later counts as new, including no request at all, whose serial is
	// 0 like the defaults that stood in for the unreadable request. The
	// serial -1 matches neither.
	if unread {
		st.Serial = -1
	}
}

// updateRun starts at most one update run: a manually requested run first,
// else a requested update check, else the scheduled run. If a run cannot be
// started, the error is returned so that this run's status reports it
// (nobody reads this run's output), and the start is retried the next
// minute. unread reports a request that could not be read.
func (st *state) updateRun(p Paths, tools toolset, request system.Request, first, unread bool, now time.Time) (unstarted error) {
	// A saved serial exceeds the request's own only when the request's count
	// started again: the file was deleted, which is how to recover from
	// choices that lock everyone out, or the service replaced a request it
	// could not read. What was saved belongs to the earlier count and is
	// forgotten, so that an Update now of the new count is acted on, also
	// when it is that count's first request.
	if !unread && (st.UpdateNow > request.Serial || st.Check > request.Serial) {
		st.UpdateNow, st.Check = 0, 0
	}
	today := now.Format(time.DateOnly)
	switch {
	case first:
		// The first run does not start a scheduled run for a day whose hour
		// has already passed, so an installation does not update in the
		// minute this code first runs on it.
		if now.Hour() >= request.Updates.Hour {
			st.Scheduled = today
		}
		st.UpdateNow, st.Check = request.UpdateNow, request.Check
	case request.UpdateNow > st.UpdateNow:
		// An update run checks for a newer release itself, so it also
		// satisfies a pending check request.
		if unstarted = tools.Start(p.Update, "--now"); unstarted == nil {
			st.UpdateNow, st.Check, st.Started = request.UpdateNow, request.Check, now
		}
	case request.Check > st.Check:
		if unstarted = tools.Start(p.Update, "--check"); unstarted == nil {
			st.Check, st.Started = request.Check, now
		}
	case request.Updates.Due(now, st.Scheduled):
		if unstarted = tools.Start(p.Update, "--scheduled", strconv.Itoa(request.Updates.Delay)); unstarted == nil {
			st.Scheduled, st.Started = today, now
		}
	}
	return unstarted
}

// answer writes this run's status for the pages.
func (st *state) answer(p Paths, request system.Request, unstarted error, now time.Time) error {
	status := system.Status{Serial: request.Serial, At: now, Problem: st.Problem, Zone: zoneName(), Started: st.Started, Repository: repository(p.Repository), Caddy: st.Caddy,
		Web: system.WebState{Capabilities: st.Capabilities, Active: st.Active, Pending: st.Pending, Verified: st.Verified}, ACME: st.ACME.ACMEState}
	if leaf := first(chainOf(p)); leaf != nil {
		status.Web.Expiring = certs.Due(leaf, now)
	}
	if unstarted != nil && status.Problem == "" {
		status.Problem = "Failed to start the update: " + reason(unstarted)
	}
	text, err := json.MarshalIndent(status, "", "\t")
	if err != nil {
		return err
	}
	// A status that matches the last one, apart from its time, is not
	// written, so a minute in which nothing changed writes nothing.
	path := filepath.Join(p.Answers, system.StatusFile)
	var last system.Status
	if have, err := os.ReadFile(path); err == nil && json.Unmarshal(have, &last) == nil {
		last.At = status.At
		if same, err := json.MarshalIndent(last, "", "\t"); err == nil && bytes.Equal(same, text) {
			return nil
		}
	}
	return put(path, append(text, '\n'), 0o644, "")
}

// readRequest reads the service's request. asked is false when there is no
// request file. A request that cannot be accepted is reported as a problem
// and changes nothing.
func readRequest(data *os.Root) (request system.Request, asked bool, problem string) {
	text, err := handed(data, system.RequestFile)
	if errors.Is(err, fs.ErrNotExist) {
		return system.Defaults(), false, ""
	}
	if err == nil {
		request, err = system.ReadRequest(text)
	}
	// Nothing is assumed about a request written by a newer release, least
	// of all the schedule: this installation was rolled back by hand, and a
	// run on the default schedule would undo that the same night.
	if errors.Is(err, system.ErrNewer) {
		return system.Request{}, true, err.Error()
	}
	if err != nil {
		return system.Defaults(), true, "Failed to read the request: " + reason(err)
	}
	return request, true, ""
}

// reason returns an error's text as the end of the sentence that a page
// shows after "Failed to ...: ". A problem is worded that way already; the
// error of a program or of the system gets its full stop.
func reason(err error) string {
	return strings.TrimSuffix(err.Error(), ".") + "."
}

// lockFile acquires a file's lock, or fails immediately if another process
// holds it.
func lockFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

// handed reads a file from the hand-over folder inside the data directory.
// It rejects a symbolic link that leads outside the directory, anything that
// is not a regular file, and a file larger than system.MaxFile. The file is
// opened non-blocking, because a named pipe placed there by the service
// would otherwise block this run, and its lock, until something wrote to
// the pipe.
func handed(data *os.Root, name string) ([]byte, error) {
	file, err := data.OpenFile(filepath.Join(system.Folder, name), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("it is not a regular file")
	}
	text, err := io.ReadAll(io.LimitReader(file, system.MaxFile+1))
	if err == nil && len(text) > system.MaxFile {
		err = fmt.Errorf("the file exceeds the maximum size of %d MB", system.MaxFile>>20)
	}
	return text, err
}

// project is the project's own repository, which the update run follows if
// the container names no other. onGitHub matches a GitHub address in the
// forms git accepts: HTTPS or SSH, with or without a user, and git's
// scp-like short form.
const project = "https://github.com/agentoranger/belvedere"

var onGitHub = regexp.MustCompile(`^(?:(?:https|ssh)://(?:[^/@]+@)?github\.com/|(?:[^/@:]+@)?github\.com:)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$`)

// repository returns the web address of the repository the update run
// follows if it is on GitHub, or "" otherwise. The Updates page links to a
// release's changelog there. Only the repository owner and name are taken
// from the file, so a credential in the address is never passed to the
// service.
func repository(file string) string {
	text, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return project
	}
	if found := onGitHub.FindStringSubmatch(strings.TrimSpace(string(text))); err == nil && found != nil {
		return "https://github.com/" + found[1] + "/" + found[2]
	}
	return ""
}

// localtime is the symbolic link that provisioning creates to the
// container's time zone.
var localtime = "/etc/localtime"

// zoneName returns the name of the container's time zone, in which the
// schedule is read: the zone the link points to, or UTC for a container
// without one. Go's own name for the local zone is only "Local".
func zoneName() string {
	target, err := os.Readlink(localtime)
	if _, name, found := strings.Cut(target, "zoneinfo/"); err == nil && found {
		if _, err := time.LoadLocation(name); err == nil {
			return name
		}
	}
	return "UTC"
}
