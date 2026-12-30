// Package apply is root's side of the hand-over that internal/system
// describes, and the only code in this binary that runs as root. Root's cron
// starts it every minute as `visitor system`; it runs once, then again as
// soon as the service makes a request, so a change requested on a page
// starts within seconds.
//
// It trusts nothing the service wrote: the request is parsed strictly, every
// choice is checked against the fixed lists and limits again, and a certificate
// and key are validated here as on the page. The web server's files are
// generated from those values by this binary's own code; Caddy then validates
// them, is restarted and is queried for the service's health check, and if any
// of that fails, the previous state is restored.
package apply

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/agentoranger/belvedere/internal/acme"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/logfile"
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
	// Caddy is the web server's program, the update run's own build, and
	// Stock Alpine's, which runs until there is one. Shipped is the release's
	// configuration, which it runs until one is generated from choices.
	Caddy, Stock, Shipped string
	// Process is the pid file of the web server's supervisor, which every
	// start of its service writes again, and Processes the folder with every
	// process.
	Process, Processes string
	// Lock is the update run's lock, so the two never change the web server
	// at the same time.
	Lock string
	// Watch is the lock that allows only one run to watch for requests.
	Watch string
	// Update is the update run's script. Repository is the file that names
	// the repository it follows, if that is not the project's own.
	Update     string
	Repository string
	// Log is the service log, and Runs the log of the update run's output.
	Log, Runs logfile.Log
	// Group is the group that can read the key, which is Caddy's group. If
	// empty, the files' group is left unchanged.
	Group string
	// ACME is the folder of root's configuration for certificates from
	// Let's Encrypt, ACMEHome the home of ACMEUser, the user the ACME client
	// runs as, and Lego the client's program. Binary is this program, which
	// starts the client's run as that user.
	ACME, ACMEHome, ACMEUser, Lego, Binary string
}

// Production holds the paths on a provisioned container.
var Production = Paths{
	Data:        "/var/lib/visitor",
	Answers:     "/var/lib/visitor-update",
	Web:         "/etc/visitor/web",
	Certificate: system.CertificateFile,
	Key:         system.KeyFile,
	Options:     "/etc/conf.d/caddy",
	Caddy:       "/usr/local/bin/caddy",
	Stock:       "/usr/sbin/caddy",
	Shipped:     "/etc/caddy/Caddyfile",
	Process:     "/run/supervise-caddy.pid",
	Processes:   "/proc",
	Lock:        "/run/visitor-update.lock",
	Watch:       "/run/visitor-system.lock",
	Update:      "/etc/periodic/daily/visitor-update",
	Repository:  "/etc/visitor/repository",
	Log:         "/var/log/visitor/visitor.log",
	Runs:        "/var/log/visitor-update.log",
	Group:       "caddy",
	ACME:        "/etc/visitor/acme",
	ACMEHome:    acme.Home,
	ACMEUser:    "visitor-acme",
	Lego:        "/usr/bin/lego",
	Binary:      "/usr/local/bin/visitor",
}

// installed returns the paths with the web server's program that runs: the
// update run's build, or Alpine's until there is one.
func (p Paths) installed() Paths {
	if _, err := os.Stat(p.Caddy); err != nil {
		p.Caddy = p.Stock
	}
	return p
}

// toolset holds the programs and the health check this run needs. The tests
// replace them.
type toolset struct {
	Run func(ctx context.Context, name string, args ...string) (string, error)
	// Start starts a program without waiting for it.
	Start func(name string, args ...string) error
	// Healthy queries the service's health check through the web server,
	// using the given host name.
	Healthy func(ctx context.Context, host string) error
	// Verify connects to the web server as clients of each kind would and
	// reports what it served.
	Verify func(ctx context.Context, e expect) system.Verification
	// Local returns the container's own addresses.
	Local func() []netip.Addr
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
	Local:   system.Local,
}

// The files in root's own folder.
const (
	configFile = "Caddyfile"
	stateFile  = "state.json"
	// hostFile holds the host name the update run uses for its health check:
	// the web server may respond only to certain names.
	hostFile = "host"
)

// failedFile is the update run's record, beside its answers, of the builds
// of the web server that failed here and are not tried again.
const failedFile = "failed.caddy"

// state is the state a run keeps for the next run.
type state struct {
	// UpdateNow is the serial of the last update run request that was
	// handled, and Check the serial of the last update check request.
	UpdateNow int64 `json:"update_now"`
	Check     int64 `json:"check"`
	// Scheduled is the date on which the schedule last started an update
	// run, and Due is when that run starts, while it waits for its random
	// delay. Began is when that wait began. Asked is whether the last run
	// found a request file: the run that finds it gone starts the schedule of
	// the defaults as a first run does.
	Scheduled string    `json:"scheduled"`
	Began     time.Time `json:"began,omitzero"`
	Due       time.Time `json:"due,omitzero"`
	Asked     bool      `json:"asked,omitempty"`
	// Started is when an update run or an update check was last started,
	// and Updated when an update run was.
	Started time.Time `json:"started,omitzero"`
	Updated time.Time `json:"updated,omitzero"`
	// Problem and Serial are the last result for the web server, and Since
	// is when the problem arose. It remains in effect until another change is
	// requested.
	Problem string    `json:"problem,omitempty"`
	Since   time.Time `json:"since,omitzero"`
	Serial  int64     `json:"serial"`
	// Caddy is the web server's version, and CaddyFile the file, size and
	// modification time of the program that reported it. The program is
	// asked again only when those have changed.
	Caddy     string `json:"caddy,omitempty"`
	CaddyFile string `json:"caddy_file,omitempty"`
	// Capabilities is what the program can do (inventory), and Surveyed when
	// it was last asked.
	Capabilities system.Capabilities `json:"capabilities,omitzero"`
	Surveyed     time.Time           `json:"surveyed,omitzero"`
	// VerifyNow and RefreshNow are the serials of the Verification card's two
	// requests that were last handled.
	VerifyNow  int64 `json:"verify_now,omitempty"`
	RefreshNow int64 `json:"refresh_now,omitempty"`
	// Defaults is 1 on an installation that this release or a later one set
	// up, whose defaults are system.Defaults. Without it, an earlier release
	// set the installation up, and the defaults of a missing request keep
	// that release's Strict-Transport-Security header (system.Web.Earlier).
	Defaults int `json:"defaults,omitempty"`
	// Active holds the choices in force, or nil for the defaults. Tried is
	// the digest of those that last failed or were not confirmed, which are
	// not tried again until the choices change or the request asks for it
	// with a Retry above Retried. Offered is whether they came with a
	// certificate, which the problem may be about. Failed is the digest of
	// the configuration that last failed for Active while others wait.
	Active  *system.Web `json:"active,omitempty"`
	Tried   string      `json:"tried,omitempty"`
	Offered bool        `json:"offered,omitempty"`
	Failed  string      `json:"failed,omitempty"`
	Retried int64       `json:"retried,omitempty"`
	// Verified is the last proof of what the web server serves, and Checked
	// what it was made against (mark).
	Verified *system.Verification `json:"verified,omitempty"`
	Checked  string               `json:"checked,omitempty"`
	// Folder identifies the hand-over folder whose requests this state
	// answers (handOver).
	Folder string `json:"folder,omitempty"`
	// Pending is the change that waits for a browser, as the journal holds
	// it; each run reads it again.
	Pending *system.Pending `json:"-"`
	// ACME is what the step of certificates from Let's Encrypt keeps.
	ACME acmeKept `json:"acme,omitzero"`
	// LogDays is how many days the logs are kept.
	LogDays int `json:"log_days,omitempty"`
}

// The retention periods of the logs until one is requested, in days. Before
// the period could be chosen, the service log was kept for two years and the
// update log for one; no update shortens either.
const (
	newLogDays     = 90
	earlierLogDays = 2 * 365
)

// The timings of the root job. span is how long one start watches for
// requests, tick is the polling interval, and patience is the timeout of one
// run. rollback is the timeout under which a run that failed restarts the web
// server with the restored files: a separate one, because the run's may be
// what expired.
const (
	span     = 57 * time.Second
	tick     = time.Second
	patience = 4 * time.Minute
	rollback = time.Minute
)

// limit returns when a watching process ends itself, since a hung run would
// keep holding the update run's lock. It falls after the latest moment a run
// started in the watch's last tick can still be restoring, so ending there
// never leaves the web server's files partly restored.
func limit(span, patience time.Duration) time.Duration {
	return span + patience + rollback + rollback/2
}

// Main is the root job: `visitor system`, as cron starts it, and
// `visitor system watch`, the process that takes the minute. `visitor system
// setup` is for a person, and the other words are the update run's questions.
// args are the process's own, and the result is its exit code.
func Main(args []string) int {
	// Cron gives its jobs a short PATH that does not include the web server
	// or the service manager.
	os.Setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	var err error
	if words := args[2:]; len(words) == 0 || words[0] == "watch" {
		err = job(args, Production, real)
	} else {
		var answer string
		ctx, cancel := context.WithTimeout(context.Background(), patience)
		if answer, err = question(ctx, Production, real, words, time.Now()); answer != "" {
			fmt.Println(answer)
		}
		cancel()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "visitor system:", err)
		return 1
	}
	return 0
}

// setUp puts a new setup code in force, in place of every earlier one, and
// returns the text for the console, which alone ever shows the code. No
// account changes until the code is used.
func setUp(p Paths, now time.Time) (string, error) {
	code, file, err := system.NewSetup(now)
	if err == nil {
		err = put(filepath.Join(p.Answers, system.SetupFile), file, 0o644, "")
	}
	if err != nil {
		return "", fmt.Errorf("no setup code was issued: %w", err)
	}
	return fmt.Sprintf(`Setup code: %s

Open /admin/setup at this server's address, and enter the code within %d minutes,
with a new password for the account admin. The code works once, and no earlier
one works any more. Until it is used, no account changes.`, code, system.SetupLife/time.Minute), nil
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

// errHeld says that an update run is in progress, which alone changes the
// web server meanwhile.
var errHeld = errors.New("an update run is in progress")

// watch covers root's minute: it runs once, then again whenever the service
// makes a request, until cron starts the next minute. An idle second costs
// only a check of two files. Only one process watches at a time: a start
// that finds another still running (during a slow web server change, say)
// waits five ticks for it, then leaves the minute to it.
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
	due, seen := true, ""
	for {
		// A result of the ACME client is a reason to run as well, so that a
		// test's outcome reaches the page within seconds.
		if now := fingerprint(data) + stampOf(filepath.Join(p.ACMEHome, acme.ResultFile)); due || now != seen {
			limited, cancel := context.WithTimeout(ctx, patience)
			err := run(limited, p, tools, time.Now())
			cancel()
			// What an update run holds up is due as soon as that run ends, so
			// that the pages show the web server it started at once.
			due, seen = errors.Is(err, errHeld), now
			if !due {
				errs = append(errs, err)
			}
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
// leave everything to an update run that was cut short, load the previous
// state and the request, read what a replaced web server can do, settle a
// change an earlier run left, repair what the web server starts from, change
// it, take or order a certificate from Let's Encrypt, prove what it serves,
// copy the certificate for the service, delete the expired logs, write the
// state for the next run and start the update run (after releasing the
// lock), write the status for the pages, and list the ACME client's DNS
// providers for the TLS Certificate page, which nothing waits for.
func run(ctx context.Context, p Paths, tools toolset, now time.Time) error {
	if err := os.MkdirAll(p.Web, 0o755); err != nil {
		return err
	}
	lock, err := os.OpenFile(p.Lock, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	// Whoever can open the file can hold the lock, and with it every update
	// run and this job: a file that an earlier release's script made for
	// all to read is closed here.
	if err := lock.Chmod(0o600); err != nil {
		return err
	}
	if err := lockFile(lock); err != nil {
		return errHeld
	}
	// An update run that was cut short between starting a build and its
	// verdict left the file that names the build, which may not work. The run
	// started here gives the verdict.
	if pending, _ := filepath.Glob(filepath.Join(p.Answers, "pending*")); len(pending) > 0 {
		lock.Close()
		return tools.Start(p.Update)
	}
	data, err := os.OpenRoot(p.Data)
	if err != nil {
		return err
	}
	defer data.Close()

	p = p.installed()
	st, first := remembered(p)
	// What the service asks for from here on is another run's to answer.
	found := fingerprint(data)
	request, asked, problem := readRequest(data)
	if !asked && st.Defaults == 0 {
		request.Web = request.Web.Earlier()
	}
	copied := problem == "" && st.adopt(handOver(data), request)
	refresh, again := st.asked(request, problem != "")
	program := st.CaddyFile
	st.inventory(ctx, p, tools, refresh, now)
	// The defaults of a missing request are tried with every program, since
	// the one that they failed with may have been missing, and at every hour:
	// they are the way back for an Administrator whom no page lets ask again.
	if !asked && (st.CaddyFile != program || now.Minute() == 0) {
		st.Tried = ""
	}
	st.settle(ctx, p, tools, request, now)
	// The defaults of a missing request end FIPS mode, too. While no web
	// server is left to apply them, the next one must start without the mode,
	// in which perhaps none does.
	if !asked && st.CaddyFile == "" && st.inForce(p).FIPS != "" {
		_ = put(p.Options, []byte(options(p, request.Web)), 0o644, "")
	}
	st.repair(ctx, p, tools, request, problem != "")
	st.webServer(ctx, p, data, tools, request, asked, !asked || copied, problem, now)
	st.acme(ctx, p, data, tools, request, problem != "", now)
	st.check(ctx, p, tools, again, now)
	served(p)
	published(p)
	left := st.expire(p, request, now)
	// The update run acquires the lock itself.
	lock.Close()
	gone := st.Asked && !asked
	st.Asked = asked
	failed := cmp.Or(st.updateRun(p, tools, request, first || gone, problem != "", now), left)
	err = st.answer(p, request, failed, now)
	if failed != "" {
		err = errors.Join(err, errors.New(failed))
	}
	st.ACME.catalog(ctx, p, tools, func() error { return st.remember(p) }, func() bool { return fingerprint(data) != found })
	return err
}

// remembered loads the state the last run saved. first is true if there is
// no saved state, or it cannot be read. Then the last answer still names the
// choices in force, unless those wait for a confirmation.
func remembered(p Paths) (st *state, first bool) {
	st, first = &state{}, true
	text, err := os.ReadFile(filepath.Join(p.Web, stateFile))
	if err == nil {
		first = json.Unmarshal(text, st) != nil
	}
	if first {
		last := answered(p).Web
		if st.Active = last.Active; last.Pending != nil || digest(last.Active) == digest(system.Defaults().Web) {
			st.Active = nil
		}
	}
	if st.LogDays == 0 {
		st.LogDays = earlierLogDays
		// Only a new installation has no state.
		if errors.Is(err, fs.ErrNotExist) {
			st.LogDays = newLogDays
		}
	}
	// A new installation has neither a state nor an answer. One whose state
	// was lost has the answer, in which an earlier release's choices name no
	// header.
	if last := answered(p); errors.Is(err, fs.ErrNotExist) && (last.At.IsZero() || last.Web.Active != nil && last.Web.Active.HSTS != "") {
		st.Defaults = 1
	}
	return st, first
}

// asked reports which of the Verification card's two requests are new, and
// takes both as handled, whatever becomes of them: neither is made again by
// a later run. A count that started again forgets the earlier count's
// serials, and a request that could not be read asks for nothing.
func (st *state) asked(request system.Request, unread bool) (refresh, verify bool) {
	if unread {
		return false, false
	}
	if st.RefreshNow > request.Serial || st.VerifyNow > request.Serial {
		st.RefreshNow, st.VerifyNow = 0, 0
	}
	refresh, verify = request.RefreshNow > st.RefreshNow, request.VerifyNow > st.VerifyNow
	st.RefreshNow, st.VerifyNow = request.RefreshNow, request.VerifyNow
	return refresh, verify
}

// handOver identifies the hand-over folder by its device and inode, or
// returns "" if it cannot be read. The service makes the folder once, so
// another one is a data directory copied from another container.
func handOver(data *os.Root) string {
	info, err := data.Stat(system.Folder)
	if err != nil {
		return ""
	}
	sys, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d:%d", sys.Dev, sys.Ino)
}

// adopt records the hand-over folder, and reports whether it is another
// than the one this state answered: a data directory copied from an old
// container. Its request's counters were acted on there, so they are taken
// as handled, and no browser waits to confirm its choices.
func (st *state) adopt(folder string, request system.Request) bool {
	if folder == "" {
		return false
	}
	// A state from before Folder was kept takes the folder it finds.
	copied := st.Folder != "" && st.Folder != folder
	if copied {
		st.UpdateNow, st.Check, st.Retried = request.UpdateNow, request.Check, request.Retry
		st.VerifyNow, st.RefreshNow = request.VerifyNow, request.RefreshNow
		st.ACME.Test, st.ACME.Renew = request.ACME.Test, request.ACME.Renew
	}
	st.Folder = folder
	return copied
}

func (st *state) remember(p Paths) error {
	text, err := json.MarshalIndent(st, "", "\t")
	if err != nil {
		return err
	}
	return keep(filepath.Join(p.Web, stateFile), append(text, '\n'), 0o600)
}

// webServer is the web server step: it applies the request's choices and
// any offered certificate. unattended marks choices no browser waits to
// confirm, and problem is the reason the request could not be read, or
// empty.
func (st *state) webServer(ctx context.Context, p Paths, data *os.Root, tools toolset, request system.Request, asked, unattended bool, problem string, now time.Time) {
	unread := problem != ""
	// The service writes an offered certificate, then the request that
	// announces it, and the offer names that request's serial. A run that
	// falls between the two writes leaves the offer to the run the request
	// starts a moment later: taken now, its result would be reported for an
	// earlier request, and the announcing request's run would report nothing
	// wrong. The offer is read once, so what decides whether to take it is
	// what is then parsed.
	offer, unfit := handed(data, filepath.Join(system.Folder, system.Offered))
	offered := !errors.Is(unfit, fs.ErrNotExist) && st.Serial != request.Serial && system.Announced(offer) != request.Serial+1
	// A count that started again forgets the retry of the earlier count.
	if st.Retried > request.Serial {
		st.Retried = 0
	}
	// Once the web server runs a configuration generated here, it always
	// does: without a request, that is the defaults again. That is the way
	// back from choices that shut everyone out, so a change made for a
	// missing request waits for no browser.
	//
	// Choices that failed, or that no browser confirmed, are not tried again
	// every minute (restarting the web server each time) nor by a request of
	// another kind: they wait for other choices, a new certificate, or the
	// Administrator's retry. The defaults of a missing request do not wait,
	// and neither does one that follows a request that could not be read.
	wanted := digest(request.Web)
	fresh := st.Serial != request.Serial && (wanted != st.Tried || !asked || st.Serial < 0) || !asked && wanted != st.Tried
	switch {
	case problem != "":
		// The same request is found again every minute.
		if st.Problem != problem {
			st.Problem, st.Since = problem, now
		}
	case offered || fresh || st.Problem == "" || request.Retry > st.Retried:
		var bundle *certs.Bundle
		refused := ""
		if offered {
			bundle, refused = taken(data, offer, unfit, now)
		}
		if problem = cmp.Or(st.closes(p, request), absent(tools, request)); problem == "" {
			problem = st.apply(ctx, p, tools, request.Web, bundle, unattended, request.Serial, now)
		}
		if problem == "" {
			problem = refused
		}
		st.Problem, st.Since, st.Tried, st.Offered, st.Retried = problem, time.Time{}, "", offered, request.Retry
		if problem != "" {
			st.Since, st.Tried = now, wanted
		}
	default:
		// They go on waiting. A state from before release 0.30 names them by
		// the text its release wrote for them.
		st.Tried = wanted
		// The choices in force get this release's text, unless it failed
		// already, or a change is still to be confirmed or undone, or there is
		// no web server.
		choices, proof := st.inForce(p), st.Verified
		text := digest(choices.Caddyfile())
		if st.Active == nil || st.Failed == text || readJournal(p) != nil || st.CaddyFile == "" {
			break
		}
		if problem = st.apply(ctx, p, tools, choices, nil, true, request.Serial, now); problem != "" {
			st.Problem, st.Since, st.Failed = problem, now, text
		} else if digest(choices) == wanted && !st.Offered && (st.Verified != proof || strings.HasSuffix(st.Problem, notHere) && absent(tools, request) == "") {
			// They are the request's own, and only the first attempt failed,
			// or the selected address that was missing is the container's
			// again: nothing was tried without it.
			st.Problem, st.Since, st.Tried = "", time.Time{}, ""
		}
	}
	st.Serial = request.Serial
	// An unreadable request was not answered. Serial -1 makes whatever
	// replaces it count as new, including no request at all, whose serial 0
	// equals that of the defaults that stood in for it.
	if unread {
		st.Serial = -1
	}
}

// closes returns why the request's choices may not close port 80 or give
// each hostname to one audience, or "": certificates from Let's Encrypt are
// validated on that port, and are ordered for one hostname. The service
// refuses to save either pair, and this is the same rule for a request that
// it wrote all the same. A port that is closed already stays closed, and
// hostnames that are separate stay so: the step for Let's Encrypt says why it
// orders nothing.
func (st *state) closes(p Paths, request system.Request) string {
	if request.Web.HTTP == system.HTTPOff && request.ACME.HTTP01() && st.inForce(p).HTTP != system.HTTPOff {
		return "Failed to apply the web server change: " + string(system.PortClosed)
	}
	if request.Web.Split && request.ACME.Name != "" && !st.inForce(p).Split {
		return "Failed to apply the web server change: " + string(system.SplitOrdered)
	}
	return ""
}

// absent returns why the request's choices cannot be applied here, or "": a
// selected address is none of the container's. The page lists the addresses
// and refuses another, and this is the same rule for a request that the
// service wrote all the same, or whose address is gone since.
func absent(tools toolset, request system.Request) string {
	if address := request.Web.Unassigned(tools.Local()); address != "" {
		return "Failed to apply the web server change: " + address + notHere
	}
	return ""
}

// notHere ends the problem of a selected address that is none of the
// container's. A later run knows the problem by it, and ends it once the
// container has the address again.
const notHere = " is not an address of this server. Select addresses that the Web Server page lists for this server."

// expire deletes the logs past their retention period and returns a failure
// for this run's status to report. A request without a period leaves the one
// in force.
func (st *state) expire(p Paths, request system.Request, now time.Time) (failed string) {
	st.LogDays = cmp.Or(request.LogDays, st.LogDays)
	oldest := time.Date(now.Year(), now.Month(), now.Day()-st.LogDays, 0, 0, 0, 0, now.Location())
	if err := cmp.Or(p.Log.Expire(oldest), p.Runs.Expire(oldest)); err != nil {
		return "Failed to delete the expired logs: " + reason(err)
	}
	return ""
}

// delayed draws the wait of a scheduled run of up to so many minutes, so that
// installations do not all reach the mirrors at once.
func delayed(minutes int) time.Duration {
	return time.Duration(rand.IntN(minutes+1)) * time.Minute
}

// updateRun saves the state and starts at most one update run: a requested
// run first, else a requested check, else the scheduled run. The start is
// saved before it is made: a state that cannot be saved would otherwise start
// the same run again every minute. A failure is returned for this run's
// status to report (nobody reads this run's output) and is retried the next
// minute. first reports a schedule that begins with this run: the root job's
// first run, or the one that finds the request file removed, whose schedule
// is the defaults' from now on. unread reports a request that could not be
// read, whose stand-in schedule starts nothing.
//
// A scheduled run waits for its random delay here, not by itself, so that
// none starts once the schedule was turned off, or moved to other days or to
// an hour that had not come when the wait began. One that could not start when
// its wait was over is made up for (Updates.Waited).
func (st *state) updateRun(p Paths, tools toolset, request system.Request, first, unread bool, now time.Time) (failed string) {
	// A saved serial exceeds the request's only when the count started
	// again: the file was deleted (the way to recover from choices that lock
	// everyone out) or the service replaced a request it could not read. The
	// earlier count's serials are forgotten, so an Update now of the new
	// count is acted on, even as its first request.
	if !unread && (st.UpdateNow > request.Serial || st.Check > request.Serial) {
		st.UpdateNow, st.Check = 0, 0
	}
	before := *st
	// A wait is dropped once the schedule in force would not have begun it: its
	// run would start on a day or at an hour that the schedule does not name.
	// One that began in the future, by a clock that ran ahead, is dropped as
	// well: the Updates page would announce that run. No run started on that
	// day, so the schedule can still start one.
	if !unread && !st.Due.IsZero() && (now.Before(st.Began) || !request.Updates.Due(st.Began, "")) {
		st.Scheduled, st.Due = "", time.Time{}
	}
	if !unread && request.Updates.Due(now, st.Scheduled) {
		st.Scheduled, st.Began, st.Due = now.Format(time.DateOnly), now, now.Truncate(time.Minute).Add(delayed(request.Updates.Delay))
	}
	var due []string
	switch {
	case first:
		st.Scheduled, st.Due = request.Updates.Unstarted(now), time.Time{}
		st.UpdateNow, st.Check = request.UpdateNow, request.Check
	case request.UpdateNow > st.UpdateNow:
		// An update run checks for a newer release itself, so it also
		// satisfies a pending check request, and a scheduled run that waits.
		due = []string{"--now"}
		st.UpdateNow, st.Check, st.Started, st.Updated, st.Due = request.UpdateNow, request.Check, now, now, time.Time{}
	case request.Check > st.Check:
		due = []string{"--check"}
		st.Check, st.Started = request.Check, now
	case !unread && request.Updates.Waited(now, st.Scheduled, st.Due):
		due = []string{"--scheduled"}
		st.Started, st.Updated, st.Due = now, now, time.Time{}
	}
	if err := st.remember(p); err != nil {
		*st = before
		return "Failed to save the root job's state, so no update starts: " + reason(err)
	}
	if due == nil {
		return ""
	}
	if err := tools.Start(p.Update, due...); err != nil {
		*st = before
		return "Failed to start the update: " + reason(errors.Join(err, st.remember(p)))
	}
	return ""
}

// answered returns the status that the last run wrote for the pages, or the
// zero value if there is none that can be read.
func answered(p Paths) (last system.Status) {
	if text, err := os.ReadFile(filepath.Join(p.Answers, system.StatusFile)); err != nil || json.Unmarshal(text, &last) != nil {
		return system.Status{}
	}
	return last
}

// answer writes this run's status for the pages.
func (st *state) answer(p Paths, request system.Request, failed string, now time.Time) error {
	active := st.inForce(p)
	status := system.Status{Serial: request.Serial, At: now, Problem: st.Problem, Since: st.Since, Zone: zoneName(), Started: st.Started, Updated: st.Updated, Scheduled: st.Scheduled, Due: st.Due, Repository: repository(p.Repository), Caddy: st.Caddy,
		Web: system.WebState{Capabilities: st.Capabilities, Active: &active, Pending: st.Pending, Verified: st.Verified}, ACME: st.ACME.ACMEState, LogDays: st.LogDays}
	if leaf := first(chainOf(p)); leaf != nil {
		status.Web.Expiring = certs.Due(leaf, now)
	}
	// The web server's problem goes last: the page shows Since after the text.
	status.Problem = strings.TrimSpace(failed + " " + status.Problem)
	text, err := json.MarshalIndent(status, "", "\t")
	if err != nil {
		return err
	}
	// A status that matches the last one, apart from its time, is not
	// written, so a minute in which nothing changed writes nothing.
	last := answered(p)
	last.At = status.At
	if same, err := json.MarshalIndent(last, "", "\t"); err == nil && bytes.Equal(same, text) {
		return nil
	}
	return put(filepath.Join(p.Answers, system.StatusFile), append(text, '\n'), 0o644, "")
}

// readRequest reads the service's request. asked is false when there is no
// request file. A request that cannot be accepted is reported as a problem
// and changes nothing.
func readRequest(data *os.Root) (request system.Request, asked bool, problem string) {
	text, err := handed(data, filepath.Join(system.Folder, system.RequestFile))
	if errors.Is(err, fs.ErrNotExist) {
		// In the form of a saved request, whose choices have the same digest.
		request, _ = system.Defaults().Clean()
		return request, false, ""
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
		return system.Defaults(), true, "Failed to read the saved settings: " + reason(err)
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

// handed reads a file that the service or the ACME user wrote. It rejects a
// symbolic link that leads outside the folder root, anything not a regular file, and a
// file over system.MaxFile. It opens non-blocking, so a named pipe
// placed there cannot block this run, and its lock, until something
// writes to it.
func handed(root *os.Root, name string) ([]byte, error) {
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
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

// project is the repository the update run follows if the container names
// no other. onGitHub matches a GitHub address in the forms git accepts:
// HTTPS or SSH, with or without a user, and the scp-like short form.
const project = "https://github.com/agentoranger/belvedere"

var onGitHub = regexp.MustCompile(`^(?:(?:https|ssh)://(?:[^/@]+@)?github\.com/|(?:[^/@:]+@)?github\.com:)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$`)

// repository returns the web address of the repository the update run
// follows if it is on GitHub, for the Updates page's changelog link, or "".
// Only the owner and name are taken from the file, so a credential in the
// address never reaches the service.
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
