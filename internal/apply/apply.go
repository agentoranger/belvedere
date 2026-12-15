// Package apply is root's side of the hand-over that internal/system
// describes. Root's cron starts it each minute, as `visitor system`, and it
// stays for that minute: it runs once, and again the moment the service
// asks for something, so that what a page asks for is under way within
// seconds. It is the only code of this binary that ever runs as root.
//
// It trusts nothing the service wrote. The request is read strictly and
// every choice is checked against the fixed lists again; a certificate and
// its key are parsed and checked here as they were on the page. What it
// writes for the web server is made from those checked values by this
// binary's own code. Then Caddy is asked whether it takes the result, is
// started again, and is asked for the service's health; when any of that
// fails, what there was before is put back.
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

// Paths are where everything is. They are fixed in production; the tests
// put them in a temporary folder.
type Paths struct {
	// Data is the service's data directory, which holds the hand-over
	// folder. The service can write anything there, a link included, so
	// every file is reached through this one folder and never by its path.
	Data string
	// Answers is the folder the service reads root's answers in.
	Answers string
	// Web is root's own folder: the configuration made here, and what this
	// run remembers.
	Web string
	// Certificate and Key are the two files the web server serves.
	Certificate, Key string
	// Options is the file that tells Caddy's service which configuration to
	// run.
	Options string
	// Lock is the update run's lock: the two never change the web server at
	// once.
	Lock string
	// Watch is the lock of the one run that watches for what is asked.
	Watch string
	// Update is the update run's script, and Repository the file that names
	// the repository it follows, where that is not the project's own.
	Update     string
	Repository string
	// Group is the group that reads the key, which is Caddy's. Empty leaves
	// the files' group as it is.
	Group string
}

// Production is where everything is on a provisioned container.
var Production = Paths{
	Data:        "/var/lib/visitor",
	Answers:     "/var/lib/visitor-update",
	Web:         "/etc/visitor/web",
	Certificate: system.CertificateFile,
	Key:         system.KeyFile,
	Options:     "/etc/conf.d/caddy",
	Lock:        "/run/visitor-update.lock",
	Watch:       "/run/visitor-system.lock",
	Update:      "/etc/periodic/daily/visitor-update",
	Repository:  "/etc/visitor/repository",
	Group:       "caddy",
}

// Tools are the programs and the one question this run needs. The tests
// replace them.
type Tools struct {
	// Run runs a program to its end and returns what it wrote.
	Run func(ctx context.Context, name string, args ...string) (string, error)
	// Start starts a program and does not wait for it.
	Start func(name string, args ...string) error
	// Healthy asks the service for its health through the web server, under
	// the given name.
	Healthy func(ctx context.Context, host string) error
}

// System is the real tools.
var System = Tools{
	Run: func(ctx context.Context, name string, args ...string) (string, error) {
		command := exec.CommandContext(ctx, name, args...)
		// A service script that leaves a child holding its output is not
		// waited for without end.
		command.WaitDelay = 5 * time.Second
		out, err := command.CombinedOutput()
		return string(out), err
	},
	Start: func(name string, args ...string) error {
		command := exec.Command(name, args...)
		// A session of its own: the run outlives this one and cron's.
		command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := command.Start(); err != nil {
			return err
		}
		return command.Process.Release()
	},
	Healthy: healthy,
}

// healthy asks fifteen times, two seconds apart: half a minute where the web
// server refuses at once, longer where a try runs into its five seconds. The
// request never leaves the container, so the certificate is not checked
// here: it was, before it was put in place.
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

// The files of root's own folder.
const (
	configFile = "Caddyfile"
	stateFile  = "state.json"
	// hostFile is the name the update run asks its health question under,
	// while the web server answers only certain names.
	hostFile = "host"
)

// options is what tells Caddy's service to run the configuration made here.
func options(p Paths) string {
	return "# Written by " + brand.Name + " (visitor system). Caddy runs the configuration\n" +
		"# that is made from the choices on the Web server page.\n" +
		"caddy_opts=\"--config " + filepath.Join(p.Web, configFile) + " --adapter caddyfile\"\n"
}

// state is what a run remembers for the next.
type state struct {
	// UpdateNow is the last request for an update run that was answered, and
	// Check the last one for a look at whether there is anything newer.
	UpdateNow int64 `json:"update_now"`
	Check     int64 `json:"check"`
	// Scheduled is the day of the last scheduled start.
	Scheduled string `json:"scheduled"`
	// Started is when an update run, or a look, was last started.
	Started time.Time `json:"started,omitzero"`
	// Problem and Serial are the last answer about the web server, which
	// stands until another change is asked for.
	Problem string `json:"problem,omitempty"`
	Serial  int64  `json:"serial"`
}

// The times of root's run. Span is how long a start watches, Tick how often
// it looks, and Patience what one run gets. A run that fails puts back what
// there was and starts the web server with it, in time of its own. Limit is
// when the process gives itself up, a run that hangs being one that keeps
// the update run's lock: it is past the latest moment a run that began in
// the watch's last second can still be putting things back.
const (
	Span     = 57 * time.Second
	Tick     = time.Second
	Patience = 4 * time.Minute
	rollback = time.Minute
	Limit    = Span + Patience + rollback + 30*time.Second
)

// Watch is root's minute. It runs once, as cron's start of it asks, and
// again whenever the service asks for something, until the minute is nearly
// over and cron starts the next: what an Administrator asks for on a page
// happens within a second or two, and the seconds in which nobody asks cost
// a look at two files.
//
// span, tick and patience are Span, Tick and Patience, or a test's. Only
// one watches at a time: a start that finds another at work, as a slow
// change of the web server keeps it, waits a moment for it and then leaves
// the minute to it.
func Watch(ctx context.Context, p Paths, tools Tools, span, tick, patience time.Duration) error {
	only, err := os.OpenFile(p.Watch, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer only.Close()
	start := time.Now()
	for lockFile(only) != nil {
		if time.Since(start) > 5*time.Second {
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
		if now := asked(data); first || now != seen {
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

// asked is the files the service asks with, as they are now: a change of
// either is something to look at.
func asked(data *os.Root) string {
	var b strings.Builder
	for _, name := range []string{system.RequestFile, system.Offered} {
		if info, err := data.Lstat(filepath.Join(system.Folder, name)); err == nil {
			fmt.Fprintf(&b, "%s %d %d\n", name, info.Size(), info.ModTime().UnixNano())
		}
	}
	return b.String()
}

// Run is one run: at most one change of the web server, at most one update
// run started, and the answer written. Its steps stand here in the order
// they have to keep: what the last run left and what is asked now, the web
// server, the certificate's copy for the service, then the update run, for
// which the lock is given up first, and last what the next run and the
// pages read.
func Run(ctx context.Context, p Paths, tools Tools, now time.Time) error {
	if err := os.MkdirAll(p.Web, 0o755); err != nil {
		return err
	}
	// While an update run is under way this run waits for the next minute.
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
	// The update run takes the lock itself.
	lock.Close()
	unstarted := st.updateRun(p, tools, request, first, problem != "", now)
	if err := st.remember(p); err != nil {
		return err
	}
	return errors.Join(st.answer(ctx, p, tools, request, unstarted, now), unstarted)
}

// remembered is what the last run left for this one. first is a run that
// finds nothing left, or nothing it can read.
func remembered(p Paths) (st *state, first bool) {
	st, first = &state{}, true
	if text, err := os.ReadFile(filepath.Join(p.Web, stateFile)); err == nil {
		first = json.Unmarshal(text, st) != nil
	}
	return st, first
}

// remember leaves the state for the next run.
func (st *state) remember(p Paths) error {
	text, err := json.MarshalIndent(st, "", "\t")
	if err != nil {
		return err
	}
	return keep(filepath.Join(p.Web, stateFile), append(text, '\n'), 0o600)
}

// webServer is the step of the web server: the choices of the request and a
// certificate that is offered. problem is why the request could not be
// read, where it could not.
func (st *state) webServer(ctx context.Context, p Paths, data *os.Root, tools Tools, request system.Request, asked bool, problem string, now time.Time) {
	unread := problem != ""
	// A certificate is looked at wherever it lies, with or without a request.
	offered := exists(data, system.Offered)
	if _, err := os.Stat(filepath.Join(p.Web, configFile)); !asked && !offered && err != nil {
		// Nothing is asked and nothing was made here: no problem is left.
		st.Problem = ""
		return
	}
	// Once the web server runs a configuration made here it always does:
	// without a request, that is the defaults again.
	//
	// A request that failed is not tried again each minute, which would
	// start the web server again each minute: it waits for the next change.
	if problem == "" && (offered || st.Problem == "" || st.Serial != request.Serial) {
		problem = web(ctx, p, data, tools, request.Web, now)
	}
	if problem != "" || st.Serial != request.Serial || offered {
		st.Problem = problem
	}
	st.Serial = request.Serial
	// A request that could not be read was not answered. Whatever stands
	// in its place afterwards is new, no request at all included, which
	// counts from nothing as the one that stood in for it did.
	if unread {
		st.Serial = -1
	}
}

// updateRun starts at most one update run: the one asked for by hand, else
// the look that was asked for, else the schedule's. A run that cannot be
// started is returned, to be said in this run's answer, since nobody reads
// what this run prints, and is tried again the next minute. unread is a
// request that could not be read.
func (st *state) updateRun(p Paths, tools Tools, request system.Request, first, unread bool, now time.Time) (unstarted error) {
	// What is remembered never counts higher than the request does. A request
	// that was removed, which is the way back from choices that shut everyone
	// out, counts from one again, and its Update now is one to act on.
	if !unread {
		st.UpdateNow, st.Check = min(st.UpdateNow, request.UpdateNow), min(st.Check, request.Check)
	}
	today := now.Format(time.DateOnly)
	switch {
	case first:
		// The first run starts nothing for a day whose hour has passed: an
		// installation does not update the minute this first runs on it.
		if now.Hour() >= request.Updates.Hour {
			st.Scheduled = today
		}
		st.UpdateNow, st.Check = request.UpdateNow, request.Check
	case request.UpdateNow > st.UpdateNow:
		// An update run looks for what is newer itself.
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

// answer writes what the pages read of this run.
func (st *state) answer(ctx context.Context, p Paths, tools Tools, request system.Request, unstarted error, now time.Time) error {
	status := system.Status{Serial: request.Serial, At: now, Problem: st.Problem, Zone: zoneName(), Started: st.Started, Repository: repository(p.Repository)}
	if unstarted != nil && status.Problem == "" {
		status.Problem = "The update run could not be started: " + unstarted.Error() + "."
	}
	if out, err := tools.Run(ctx, "caddy", "version"); err == nil {
		status.Caddy, _, _ = strings.Cut(strings.TrimSpace(out), " ")
	}
	text, err := json.MarshalIndent(status, "", "\t")
	if err != nil {
		return err
	}
	// An answer that says what the last one said is the last one, with its
	// time: a minute in which nothing changed writes nothing.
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

// readRequest reads what the service asks for. asked is false when there is
// no request at all. A request that cannot be taken is a problem, and
// changes nothing.
func readRequest(data *os.Root) (request system.Request, asked bool, problem string) {
	text, err := handed(data, system.RequestFile)
	if errors.Is(err, fs.ErrNotExist) {
		return system.Defaults(), false, ""
	}
	if err == nil {
		request, err = system.ReadRequest(text)
	}
	// Of a request that a newer release wrote nothing is guessed at, the
	// schedule least of all: this installation was set back by hand, and a
	// run by the default schedule would undo that the same night.
	if errors.Is(err, system.ErrNewer) {
		return system.Request{}, true, err.Error()
	}
	if err != nil {
		return system.Defaults(), true, "The request could not be read: " + err.Error()
	}
	return request, true, ""
}

// lockFile takes a file's lock, or fails at once when another process has it.
func lockFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func exists(data *os.Root, name string) bool {
	_, err := data.Lstat(filepath.Join(system.Folder, name))
	return err == nil
}

// handed reads a file of the hand-over folder, inside the data directory: a
// link that leads anywhere else is refused, and so is anything that is no
// file or is larger than such a file gets. It is opened without waiting,
// since a pipe the service put there would otherwise hold this run, and
// the lock with it, until someone wrote to it.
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

// saved is a file as it was before a change, to put back.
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

// keep writes a file as put does, unless the file holds that already.
func keep(path string, body []byte, mode fs.FileMode) error {
	if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, body) {
		return nil
	}
	return put(path, body, mode, "")
}

// put writes a file whole or not at all, on the disk before it has its
// name, with its mode and, where one is named, its group.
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

// web brings the web server to the choices and, when one was handed over,
// to the new certificate. It returns what kept it from that, in words for
// the page, after putting back what there was.
func web(ctx context.Context, p Paths, data *os.Root, tools Tools, choices system.Web, now time.Time) string {
	config := filepath.Join(p.Web, configFile)
	wanted := choices.Caddyfile()

	// A certificate is looked at once and then removed from the service's
	// folder, taken or not: a key does not lie there waiting.
	var bundle *certs.Bundle
	refused := ""
	if exists(data, system.Offered) {
		offer, err := handed(data, system.Offered)
		if err == nil {
			bundle, _, err = certs.Handed(offer, now)
		}
		if err != nil {
			refused = "Certificate rejected: " + err.Error()
		}
		_ = data.Remove(filepath.Join(system.Folder, system.Offered))
	}

	live, _ := os.ReadFile(config)
	have, _ := os.ReadFile(p.Options)
	if string(live) == wanted && string(have) == options(p) && bundle == nil {
		return refused
	}
	// An installation whose choices are the defaults already runs this text,
	// as the file its release brought: there is nothing to start again for.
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
		return "The web server's files could not be written: " + err.Error()
	}

	// Caddy reads the configuration as the user it runs as, which also shows
	// that it can read the key.
	if out, err := tools.Run(ctx, "su", "-s", "/bin/sh", "caddy", "-c", "caddy validate --config "+config+" --adapter caddyfile"); err != nil {
		back()
		return "The web server rejected the change and was left as it was. It says: " + lastLine(out)
	}
	// The name the health question is asked under, here and by the update
	// run, which reads it from the file.
	host, named := "localhost", ""
	if choices.Restrict {
		host, named = choices.Names[0], choices.Names[0]
	}
	if err := put(filepath.Join(p.Web, hostFile), []byte(named+"\n"), 0o644, ""); err != nil {
		back()
		return "The web server's files could not be written: " + err.Error()
	}
	_, err = tools.Run(ctx, "rc-service", "caddy", "restart")
	if err == nil {
		err = tools.Healthy(ctx, host)
	}
	if err != nil {
		back()
		// The start with what was put back gets time of its own: what failed
		// may have been this run's time running out.
		again, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollback)
		defer cancel()
		if _, failed := tools.Run(again, "rc-service", "caddy", "restart"); failed != nil {
			return "The web server did not respond after the change. The previous settings were restored, but it still did not start: check it from the container's console. (" + err.Error() + ")"
		}
		return "The web server did not respond after the change, so the previous settings were restored. (" + err.Error() + ")"
	}
	return refused
}

// lastLine is the line a program ended on, which is where Caddy says what it
// does not take.
func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	line := lines[len(lines)-1]
	if len(line) > 400 {
		line = line[:400]
	}
	return line
}

// served copies the certificate the web server has, without its key, to
// where the service reads it.
func served(p Paths) {
	certificate, err := os.ReadFile(p.Certificate)
	if err != nil {
		return
	}
	_ = keep(filepath.Join(p.Answers, system.ServedFile), certificate, 0o644)
}

// The project's own repository, which the update run follows where the
// container names no other, and an address on GitHub in the forms git takes:
// over HTTPS or SSH, with or without a user, and git's own short form.
const project = "https://github.com/agentoranger/belvedere"

var onGitHub = regexp.MustCompile(`^(?:(?:https|ssh)://(?:[^/@]+@)?github\.com/|(?:[^/@:]+@)?github\.com:)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$`)

// repository returns the web address of the repository the update run
// follows, where that is one on GitHub, and nothing where it is not: the
// Updates page links to a release's changelog there. Only the owner and the
// name are taken from what the file holds, so a credential in the address
// stays with root.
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

// localtime is the link provisioning makes to the container's time zone.
var localtime = "/etc/localtime"

// zoneName is the name of the container's clock, which the schedule is read
// on: the zone the link leads to, and UTC for a container that has none.
// The clock's own name for itself is only "Local".
func zoneName() string {
	target, err := os.Readlink(localtime)
	if _, name, found := strings.Cut(target, "zoneinfo/"); err == nil && found {
		if _, err := time.LoadLocation(name); err == nil {
			return name
		}
	}
	return "UTC"
}
