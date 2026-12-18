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
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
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
	// Caddy is the web server's program, as the package installs it. It is
	// asked for its version.
	Caddy string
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
}

// Tools are the programs and the health check this run needs. The tests
// replace them.
type Tools struct {
	// Run runs a program to completion and returns its output.
	Run func(ctx context.Context, name string, args ...string) (string, error)
	// Start starts a program without waiting for it.
	Start func(name string, args ...string) error
	// Healthy queries the service's health check through the web server,
	// using the given host name.
	Healthy func(ctx context.Context, host string) error
}

// System holds the real tools.
var System = Tools{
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
}

// healthy tries fifteen times, two seconds apart: half a minute if the web
// server refuses connections immediately, longer if attempts hit their
// five-second timeout. The request never leaves the container, so the
// certificate is not verified here; it was validated before it was
// installed.
func healthy(ctx context.Context, host string) error {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:443")
			},
		},
	}
	defer client.CloseIdleConnections()
	err := errors.New("no answer")
	for range 15 {
		var request *http.Request
		if request, err = http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/healthz", nil); err != nil {
			return err
		}
		var response *http.Response
		if response, err = client.Do(request); err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("the service answered %d", response.StatusCode)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return err
}

// The files in root's own folder.
const (
	configFile = "Caddyfile"
	stateFile  = "state.json"
	// hostFile holds the host name the update run uses for its health check
	// while the web server responds only to certain names.
	hostFile = "host"
)

// options returns the file content that tells Caddy's service to run the
// configuration generated here.
func options(p Paths) string {
	return "# Written by " + brand.Name + " (visitor system). Caddy runs the configuration\n" +
		"# that is made from the choices on the Web server page.\n" +
		"caddy_opts=\"--config " + filepath.Join(p.Web, configFile) + " --adapter caddyfile\"\n"
}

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
}

// The timings of the root job. Span is how long one start watches for
// requests, Tick is the polling interval, and Patience is the timeout of one
// run. A run that fails restores the previous state and restarts the web
// server with it, under a separate timeout (rollback). Limit is when the
// process kills itself, because a hung run would keep holding the update
// run's lock. Limit is later than the latest moment at which a run that
// started in the last second of the watch could still be restoring.
const (
	Span     = 57 * time.Second
	Tick     = time.Second
	Patience = 4 * time.Minute
	rollback = time.Minute
	Limit    = Span + Patience + rollback + 30*time.Second
)

// Watch covers root's minute. It runs once when cron starts it, and again
// whenever the service makes a request, until the minute is nearly over and
// cron starts the next one. An idle second costs only a check of two files.
//
// span, tick and patience are Span, Tick and Patience, or a test's values.
// Only one process watches at a time: a start that finds another still
// running, for example during a slow web server change, waits five ticks
// for it and then leaves the minute to it.
func Watch(ctx context.Context, p Paths, tools Tools, span, tick, patience time.Duration) error {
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
		if now := fingerprint(data); first || now != seen {
			seen = now
			run, cancel := context.WithTimeout(ctx, patience)
			errs = append(errs, Run(run, p, tools, time.Now()))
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

// Run performs one run: at most one web server change, at most one update
// run started, and the status written. The steps must stay in this order:
// load the previous run's state and the current request, change the web
// server, copy the certificate for the service, start the update run (after
// releasing the lock), ask a web server that was replaced for its version,
// and finally write the state for the next run and the status for the pages.
func Run(ctx context.Context, p Paths, tools Tools, now time.Time) error {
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
	st.webServer(ctx, p, data, tools, request, asked, problem, now)
	served(p)
	// The update run acquires the lock itself.
	lock.Close()
	unstarted := st.updateRun(p, tools, request, first, problem != "", now)
	st.version(ctx, p, tools)
	if err := st.remember(p); err != nil {
		return err
	}
	return errors.Join(st.answer(p, request, unstarted, now), unstarted)
}

// version keeps the web server's version in the state. Only a package
// upgrade changes it, and that replaces the program, so the program is
// started when its file is not the one that was asked last, not in every
// run.
func (st *state) version(ctx context.Context, p Paths, tools Tools) {
	file := ""
	if info, err := os.Stat(p.Caddy); err == nil {
		file = fmt.Sprintf("%d %d", info.Size(), info.ModTime().UnixNano())
	}
	if file == st.CaddyFile {
		return
	}
	// An answer that did not come is asked for again in the next run, and
	// until then no version is shown in place of one that may be wrong.
	st.Caddy, st.CaddyFile = "", ""
	if file == "" {
		return
	}
	if out, err := tools.Run(ctx, p.Caddy, "version"); err == nil {
		st.Caddy, _, _ = strings.Cut(strings.TrimSpace(out), " ")
		st.CaddyFile = file
	}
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
func (st *state) webServer(ctx context.Context, p Paths, data *os.Root, tools Tools, request system.Request, asked bool, problem string, now time.Time) {
	unread := problem != ""
	// The service writes an offered certificate first and then the request
	// that announces it, and the offer names that request's serial. A run
	// that falls between the two writes leaves the offer for the run that
	// the request starts a moment later, whether the request it finds was
	// already answered or is an earlier one that is still unanswered. The
	// result of an offer taken now would be written for that earlier
	// request, and the run for the announcing request would find nothing
	// wrong and report that.
	offered := exists(data, system.Offered) && st.Serial != request.Serial && announced(data) != request.Serial+1
	if _, err := os.Stat(filepath.Join(p.Web, configFile)); !asked && !offered && err != nil {
		// Nothing is requested and nothing was generated here, so no
		// problem remains.
		st.Problem = ""
		return
	}
	// Once the web server runs a configuration generated here, it always
	// does: without a request, that configuration is the defaults again.
	//
	// A failed request is not retried every minute, which would restart the
	// web server every minute. It waits for the next change.
	if problem == "" && (offered || st.Problem == "" || st.Serial != request.Serial) {
		problem = web(ctx, p, data, tools, request.Web, offered, now)
	}
	if problem != "" || st.Serial != request.Serial || offered {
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
func (st *state) updateRun(p Paths, tools Tools, request system.Request, first, unread bool, now time.Time) (unstarted error) {
	// The saved serials never exceed the request's. A request file that was
	// deleted, which is how to recover from choices that lock everyone out,
	// counts from one again, and its Update now request is acted on.
	if !unread {
		st.UpdateNow, st.Check = min(st.UpdateNow, request.UpdateNow), min(st.Check, request.Check)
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
	status := system.Status{Serial: request.Serial, At: now, Problem: st.Problem, Zone: zoneName(), Started: st.Started, Repository: repository(p.Repository), Caddy: st.Caddy}
	if unstarted != nil && status.Problem == "" {
		status.Problem = "Failed to start the update: " + unstarted.Error() + "."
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
		return system.Defaults(), true, "Failed to read the request: " + err.Error()
	}
	return request, true, ""
}

// lockFile acquires a file's lock, or fails immediately if another process
// holds it.
func lockFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func exists(data *os.Root, name string) bool {
	_, err := data.Lstat(filepath.Join(system.Folder, name))
	return err == nil
}

// announced returns the serial of the request that announces the offered
// certificate, or 0 for an offer that names none or cannot be read.
func announced(data *os.Root) int64 {
	offer, _ := handed(data, system.Offered)
	return system.Announced(offer)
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
		return nil, errors.New("not a file")
	}
	text, err := io.ReadAll(io.LimitReader(file, system.MaxFile+1))
	if err == nil && len(text) > system.MaxFile {
		err = errors.New("too large")
	}
	return text, err
}

// saved is a copy of a file as it was before a change, for a rollback.
type saved struct {
	path string
	body []byte
	mode fs.FileMode
	was  bool
}

func save(path string) saved {
	s := saved{path: path}
	if info, err := os.Stat(path); err == nil {
		if body, err := os.ReadFile(path); err == nil {
			s.body, s.mode, s.was = body, info.Mode().Perm(), true
		}
	}
	return s
}

func (s saved) restore(group string) {
	if !s.was {
		_ = os.Remove(s.path)
		return
	}
	_ = put(s.path, s.body, s.mode, group)
}

// keep writes a file as put does, unless it already has that content.
func keep(path string, body []byte, mode fs.FileMode) error {
	if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, body) {
		return nil
	}
	return put(path, body, mode, "")
}

// put writes a file atomically: the data is synced to disk before the file
// is renamed into place. It sets the mode and, if group is not empty, the
// group.
func put(path string, body []byte, mode fs.FileMode, group string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	fresh := path + ".new"
	_ = os.Remove(fresh)
	file, err := os.OpenFile(fresh, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = file.Write(body)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Chmod(fresh, mode); err != nil {
		return err
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return err
		}
		gid, err := strconv.Atoi(g.Gid)
		if err != nil {
			return err
		}
		if err := os.Chown(fresh, 0, gid); err != nil {
			return err
		}
	}
	return os.Rename(fresh, path)
}

// web applies the choices to the web server and, if offered reports a
// certificate handed over with this request, installs it. On failure it
// restores the previous state and returns the reason, worded for the page.
func web(ctx context.Context, p Paths, data *os.Root, tools Tools, choices system.Web, offered bool, now time.Time) string {
	config := filepath.Join(p.Web, configFile)
	wanted := choices.Caddyfile()

	// An offered certificate is read once and then deleted from the
	// service's folder, whether or not it is accepted, so a key does not
	// stay there after the run that answers its request.
	var bundle *certs.Bundle
	refused := ""
	if offered {
		offer, err := handed(data, system.Offered)
		if err == nil {
			bundle, _, err = certs.Handed(offer, now)
		}
		if err != nil {
			refused = "Failed to apply the certificate: " + err.Error()
		}
		_ = data.Remove(filepath.Join(system.Folder, system.Offered))
	}

	live, _ := os.ReadFile(config)
	have, _ := os.ReadFile(p.Options)
	if string(live) == wanted && string(have) == options(p) && bundle == nil {
		return refused
	}
	// An installation with the default choices already runs this text, as
	// the file shipped with its release, so there is no reason to restart.
	if live == nil && bundle == nil && wanted == system.Defaults().Web.Caddyfile() {
		return refused
	}

	before := []saved{save(config), save(p.Options), save(filepath.Join(p.Web, hostFile))}
	back := func() {
		for _, file := range before {
			file.restore("")
		}
	}
	err := errors.Join(put(config, []byte(wanted), 0o644, ""), put(p.Options, []byte(options(p)), 0o644, ""))
	if bundle != nil && err == nil {
		pair := []saved{save(p.Certificate), save(p.Key)}
		previous := back
		back = func() {
			previous()
			for _, file := range pair {
				file.restore(p.Group)
			}
		}
		var certificate, key []byte
		if certificate, key, err = bundle.PEM(); err == nil {
			err = errors.Join(put(p.Certificate, certificate, 0o640, p.Group), put(p.Key, key, 0o640, p.Group))
		}
	}
	if err != nil {
		back()
		return "Failed to write the files of the web server: " + err.Error()
	}

	// Caddy validates the configuration as the user it runs as, which also
	// proves that it can read the key.
	if out, err := tools.Run(ctx, "su", "-s", "/bin/sh", "caddy", "-c", "caddy validate --config "+config+" --adapter caddyfile"); err != nil {
		back()
		return "Failed to apply the change: the web server rejected it and was left unchanged. Web server output: " + lastLine(out)
	}
	// The host name for the health check, used here and by the update run,
	// which reads it from the file.
	host, named := "localhost", ""
	if choices.Restrict {
		host, named = choices.Names[0], choices.Names[0]
	}
	if err := put(filepath.Join(p.Web, hostFile), []byte(named+"\n"), 0o644, ""); err != nil {
		back()
		return "Failed to write the files of the web server: " + err.Error()
	}
	_, err = tools.Run(ctx, "rc-service", "caddy", "restart")
	if err == nil {
		err = tools.Healthy(ctx, host)
	}
	if err != nil {
		back()
		// The restart with the restored files gets its own timeout, because
		// the failure may have been this run's timeout expiring.
		again, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollback)
		defer cancel()
		if _, failed := tools.Run(again, "rc-service", "caddy", "restart"); failed != nil {
			return "Failed to apply the change: the web server did not respond. The previous settings were restored, but the web server still did not start. Check it from the container's console. (" + err.Error() + ")"
		}
		return "Failed to apply the change: the web server did not respond. The previous settings were restored. (" + err.Error() + ")"
	}
	return refused
}

// lastLine returns the last line of a program's output, which is where
// Caddy reports what it rejects.
func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	line := lines[len(lines)-1]
	if len(line) > 400 {
		line = line[:400]
	}
	return line
}

// served copies the web server's certificate, without its key, to the
// folder where the service reads it.
func served(p Paths) {
	certificate, err := os.ReadFile(p.Certificate)
	if err != nil {
		return
	}
	_ = keep(filepath.Join(p.Answers, system.ServedFile), certificate, 0o644)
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
