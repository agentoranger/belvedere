package apply

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/logfile"
	"github.com/agentoranger/belvedere/internal/system"
)

// box is a container in a temporary folder, with fake programs that only
// record that they ran.
type box struct {
	t     *testing.T
	paths Paths
	desk  *system.Desk
	// ran lists every program that ran or was started, in order.
	ran []string
	// refuse makes Caddy reject the configuration, and down makes the health
	// check fail.
	refuse, down bool
	// asked is the host name used for the last health check, and hosts
	// every name asked.
	asked string
	hosts []string
	// version is Caddy's answer for its version, and mute makes it fail, or
	// halfway only the answer for its build. restless replaces the program
	// after every answer, as a package upgrade does, so every run asks again.
	// queries counts the times it was asked.
	version                 string
	mute, halfway, restless bool
	queries                 int
	// wrong is what the verification finds wrong, and proved lists what
	// each verification expected.
	wrong  string
	proved []expect
	// info is what Caddy answers for its build, reject the names its
	// validation refuses, and weak makes a ChaCha20-only TLS 1.3 handshake
	// succeed, as it does outside FIPS mode.
	info   string
	reject []string
	weak   bool
	// vague names what its validation gives no definite answer about, as
	// one that ran out of time, and broken makes every validation fail so.
	vague  []string
	broken bool
	// quic is what OpenSSL's QUIC client prints for the web server, and
	// quicFails makes it end with an error. Without either, OpenSSL has no
	// QUIC client.
	quic      string
	quicFails bool
	// local are the container's addresses.
	local []string
	// rooted makes a change of owner fail, as for a run cut off before it.
	rooted bool
	// offline makes the installation of a package fail, and silent names
	// the DNS provider about which the ACME client does not answer. during
	// is called with each program before it runs.
	offline bool
	silent  string
	during  func(line string)
	// serves is the configuration that the web server started with, and mode
	// its FIPS mode. Both are empty while it could not start.
	serves, mode string
}

func newBox(t *testing.T) *box {
	t.Helper()
	folder := t.TempDir()
	b := &box{t: t, version: "v2.11.9 h1:abc=\n", paths: Paths{
		Data:        filepath.Join(folder, "data"),
		Answers:     filepath.Join(folder, "answers"),
		Web:         filepath.Join(folder, "etc", "web"),
		Certificate: filepath.Join(folder, "etc", "tls", "cert.pem"),
		Key:         filepath.Join(folder, "etc", "tls", "key.pem"),
		Options:     filepath.Join(folder, "etc", "conf.d", "caddy"),
		Caddy:       filepath.Join(folder, "local", "caddy"),
		Stock:       filepath.Join(folder, "sbin", "caddy"),
		Shipped:     filepath.Join(folder, "etc", "caddy", "Caddyfile"),
		Lock:        filepath.Join(folder, "lock"),
		Watch:       filepath.Join(folder, "watch"),
		Process:     filepath.Join(folder, "caddy.pid"),
		Processes:   filepath.Join(folder, "proc"),
		Update:      "visitor-update",
		Log:         logfile.Log(filepath.Join(folder, "log", "visitor", "visitor.log")),
		Runs:        logfile.Log(filepath.Join(folder, "log", "visitor-update.log")),
		ACME:        filepath.Join(folder, "etc", "acme"),
		ACMEHome:    filepath.Join(folder, "acme"),
		Lego:        filepath.Join(folder, "bin", "lego"),
	}, info: "go\tgo1.27.4\n"}
	for _, dir := range []string{b.paths.Data, b.paths.Answers, filepath.Dir(b.paths.Certificate), filepath.Dir(b.paths.Caddy), filepath.Dir(string(b.paths.Log))} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(b.paths.Data)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	if b.desk, err = system.Open(root, b.paths.Answers, ""); err != nil {
		t.Fatal(err)
	}
	// The certificate installed by provisioning, and the web server's
	// program.
	b.write(b.paths.Certificate, "the first certificate\n")
	b.write(b.paths.Key, "the first key\n")
	b.write(b.paths.Caddy, "the web server\n")
	b.write(b.paths.Process, "41\n")
	b.process("42", "41", b.paths.Caddy)
	// The ACME client, which every kiosk has from its first minute, and its
	// user's home. acmeBox takes both away again.
	b.write(b.paths.Lego, "the ACME client\n")
	if err := os.Mkdir(b.paths.ACMEHome, 0o700); err != nil {
		t.Fatal(err)
	}
	return b
}

// process adds a process that another one started and that runs a program.
func (b *box) process(id, parent, program string) {
	b.t.Helper()
	b.write(filepath.Join(b.paths.Processes, id, "status"), "Name:\tcaddy\nPid:\t"+id+"\nPPid:\t"+parent+"\nTracerPid:\t0\n")
	exe := filepath.Join(b.paths.Processes, id, "exe")
	_ = os.Remove(exe)
	if err := os.Symlink(program, exe); err != nil {
		b.t.Fatal(err)
	}
}

// start starts the web server as its service does: with what the options
// file names, or the release's configuration without the mode. One that is
// missing is refused, and the web server goes on as before.
func (b *box) start() error {
	options, mode, config := b.read(b.paths.Options), "off", "the release's"
	if strings.Contains(options, "\ncaddy_fips=on\n") {
		mode = "on"
	}
	if strings.Contains(options, "\ncaddy_opts=\"--config "+filepath.Join(b.paths.Web, configFile)+" ") {
		config = b.config()
	}
	if config == "" {
		return errors.New("exit status 1")
	}
	b.serves, b.mode = config, mode
	return nil
}

func (b *box) tools() toolset {
	return toolset{
		Run: func(_ context.Context, name string, args ...string) (string, error) {
			if name == b.paths.Caddy || name == b.paths.Stock {
				b.t.Errorf("root itself ran the web server's program with %q", args)
			}
			// The web server's program is recorded by its name, whatever
			// folder the test has it in, and a question to it without the
			// user it runs as.
			line := strings.NewReplacer(b.paths.Caddy, "caddy", b.paths.Stock, "caddy").Replace(strings.Join(append([]string{name}, args...), " "))
			question := strings.TrimPrefix(line, "su -s /bin/sh caddy -c ")
			if inventoried(question) {
				line = question
			}
			// Every proof with HTTP/3 on asks OpenSSL what it can do: the
			// question is no step of a change, and is not recorded.
			if line == "openssl s_client -help" {
				if b.quic != "" || b.quicFails {
					return "Usage: s_client [options] [host:port]\n -quic  Use QUIC\n", nil
				}
				return "Usage: s_client [options] [host:port]\n", nil
			}
			b.ran = append(b.ran, line)
			if b.during != nil {
				b.during(line)
			}
			switch {
			case name == "su" && slices.Contains(args, "nobody"):
				if b.quicFails {
					return b.quic, errors.New("exit status 1")
				}
				return b.quic, nil
			case line == "caddy version" || line == "caddy build-info":
				if line == "caddy version" {
					b.queries++
				}
				if b.restless {
					// A file of another size is another program.
					_ = os.WriteFile(b.paths.Caddy, []byte(strings.Repeat("x", 100+b.queries)), 0o644)
				}
				if b.mute || b.halfway && line == "caddy build-info" {
					return "", errors.New("exit status 1")
				}
				if line == "caddy build-info" {
					return b.info, nil
				}
				return b.version, nil
			case name == "su" && strings.Contains(args[len(args)-1], probeFile):
				// Caddy names the first name it does not know, in these
				// words for a group; a validation cut off names none.
				probe := b.read(filepath.Join(b.paths.Web, probeFile))
				if b.broken {
					return "", errors.New("signal: killed")
				}
				for _, word := range strings.Fields(probe) {
					if slices.Contains(b.vague, word) {
						return "", errors.New("signal: killed")
					}
					if slices.Contains(b.reject, word) {
						return "Error: adapting config using caddyfile: parsing caddyfile tokens for 'tls': Wrong curve name or curve not supported: '" + word + "'", errors.New("exit status 1")
					}
				}
			case name == "openssl" && !b.weak && slices.Contains(args, "TLS_CHACHA20_POLY1305_SHA256"):
				return "80AB:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:SSL alert number 40\n", errors.New("exit status 1")
			case name == "su" && b.refuse:
				return "2026/12/10 info\nError: adapting config: unrecognized directive\n", errors.New("exit status 1")
			case name == "chown" && b.rooted:
				return "", errors.New("exit status 1")
			case name == "apk" && args[0] == "add":
				if b.offline {
					return "ERROR: unable to select packages:\n  lego (no such package)\n", errors.New("exit status 1")
				}
				b.write(b.paths.Lego, "the ACME client\n")
			case name == b.paths.Lego && args[0] == "dnshelp":
				if b.silent != "" && args[len(args)-1] == b.silent {
					return "", errors.New("signal: killed")
				}
				return legoHelp(args[1:]), nil
			case name == b.paths.Lego:
				return "lego version v5.5.2 linux/amd64\n", nil
			case line == "rc-service caddy restart":
				return "", b.start()
			}
			return "", nil
		},
		Start: func(name string, args ...string) error {
			b.ran = append(b.ran, "started "+strings.Join(append([]string{name}, args...), " "))
			return nil
		},
		Healthy: func(_ context.Context, host string) error {
			b.asked, b.hosts = host, append(b.hosts, host)
			if b.down {
				return errors.New("connection refused")
			}
			return nil
		},
		Verify: func(_ context.Context, e expect) system.Verification {
			b.proved = append(b.proved, e)
			return system.Verification{Version: "TLS 1.3", Group: "x25519mlkem768", Checks: 9, Problem: b.wrong}
		},
		Local: func() []netip.Addr {
			var all []netip.Addr
			for _, address := range b.local {
				all = append(all, netip.MustParseAddr(address))
			}
			return all
		},
	}
}

// run performs one run of the root job. It returns the programs that ran,
// without the queries for Caddy's version and to the ACME client, which a
// run makes only of a program it has not asked yet; asked returns those to
// the client.
func (b *box) run(now time.Time) string {
	b.t.Helper()
	b.ran = nil
	if err := run(context.Background(), b.paths, b.tools(), now); err != nil {
		b.t.Fatal(err)
	}
	var ran []string
	for _, line := range b.ran {
		if !inventoried(line) && !strings.HasPrefix(line, b.paths.Lego+" ") {
			ran = append(ran, line)
		}
	}
	return strings.Join(ran, "\n")
}

// client returns what the last run asked the ACME client, each question
// without the program's folder and on a line of its own.
func (b *box) client() string {
	var asked strings.Builder
	for _, line := range b.ran {
		if question, found := strings.CutPrefix(line, b.paths.Lego+" "); found {
			asked.WriteString("lego " + question + "\n")
		}
	}
	return asked.String()
}

// kept returns what the root job keeps about the ACME client.
func (b *box) kept() acmeKept {
	b.t.Helper()
	st, first := remembered(b.paths)
	if first {
		b.t.Fatal("the root job's state cannot be read")
	}
	return st.ACME
}

// announce stores the request again under the next serial, as Desk.Offer
// does: root takes an offer only with a request it has not answered.
func (b *box) announce() {
	b.t.Helper()
	if err := b.desk.SaveWeb(b.desk.Request().Web); err != nil {
		b.t.Fatal(err)
	}
}

func (b *box) write(path, body string) {
	b.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

func (b *box) read(path string) string {
	body, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(body)
}

func (b *box) config() string { return b.read(filepath.Join(b.paths.Web, configFile)) }

// scheduled runs the root job in every minute from the hour of the schedule,
// until it starts the run of the day, and returns that minute. By default,
// the run waits for up to 30 minutes, and the status says until when.
func (b *box) scheduled(hour time.Time) time.Time {
	b.t.Helper()
	last := hour.Add(30 * time.Minute)
	for at := hour; !at.After(last); at = at.Add(time.Minute) {
		if ran := b.run(at); ran == "started visitor-update --scheduled" {
			return at
		} else if due := b.desk.Status().Due; ran != "" || !due.After(at) || due.After(last) {
			b.t.Fatalf("the run at %v ran %q and reported the start at %v; want \"started visitor-update --scheduled\", or no program and a start up to %v", at, ran, due, last)
		}
	}
	b.t.Fatalf("no scheduled run started from %v to %v", hour, last)
	return hour
}

// waits saves a schedule and leaves a run of it that waits from one time until
// another.
func (b *box) waits(updates system.Updates, from, until time.Time) {
	b.t.Helper()
	if err := b.desk.SaveUpdates(updates); err != nil {
		b.t.Fatal(err)
	}
	b.run(noon)
	path := filepath.Join(b.paths.Web, stateFile)
	var st state
	if err := json.Unmarshal([]byte(b.read(path)), &st); err != nil {
		b.t.Fatal(err)
	}
	st.Scheduled, st.Began, st.Due = from.Format(time.DateOnly), from, until
	text, err := json.Marshal(st)
	if err != nil {
		b.t.Fatal(err)
	}
	b.write(path, string(text))
}

var noon = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) // a Thursday

func TestRunWithoutRequestChangesNothing(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	if ran := b.run(noon); ran != "" {
		t.Errorf("the first run without a request ran %q, want no program", ran)
	}
	if b.config() != "" || b.read(b.paths.Options) != "" {
		t.Error("a Caddyfile or an options file for Caddy was written without a request")
	}
	// The status and the certificate copy are written anyway.
	status := b.desk.Status()
	if status.Serial != 0 || status.Web.Capabilities.Caddy != "v2.11.9" || status.Problem != "" || !status.At.Equal(noon) {
		t.Errorf("status after the first run: %+v, want serial 0, Caddy v2.11.9, no problem and the time of the run", status)
	}
	if b.read(filepath.Join(b.paths.Answers, system.ServedFile)) != "the first certificate\n" {
		t.Error("the installed certificate was not copied to the answers folder for the service")
	}
	// A minute in which nothing changed writes nothing: neither file is
	// rewritten, and the status keeps the time it was first written.
	stat := func(path string) os.FileInfo {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	state, answer := filepath.Join(b.paths.Web, stateFile), filepath.Join(b.paths.Answers, system.StatusFile)
	first := []os.FileInfo{stat(state), stat(answer)}
	b.run(noon.Add(time.Minute))
	if !os.SameFile(first[0], stat(state)) || !os.SameFile(first[1], stat(answer)) || !b.desk.Status().At.Equal(noon) {
		t.Errorf("a run in which nothing changed rewrote the state file or the status file, or changed the time in the status: %+v", b.desk.Status())
	}
}

func TestWebSettingsAppliedOnceAndRolledBackOnFailure(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	web := system.Defaults().Web
	web.TLS12 = true
	if err := b.desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	ran := b.run(noon.Add(time.Minute))
	if !strings.HasPrefix(ran, "su -s /bin/sh caddy -c GODEBUG=fips140=off caddy validate --config ") || !strings.HasSuffix(ran, "\nrc-service caddy restart") || b.asked != "localhost" {
		t.Errorf("applying saved web settings ran %q and checked the health of host %q; want caddy validate first, rc-service caddy restart last, and host localhost", ran, b.asked)
	}
	clean, _ := web.Clean()
	if b.config() != clean.Caddyfile() || !strings.Contains(b.read(b.paths.Options), "caddy_opts=\"--config "+filepath.Join(b.paths.Web, configFile)+" --adapter caddyfile\"") {
		t.Error("the Caddyfile does not match the saved web settings, or the options file for Caddy does not name it")
	}
	if status := b.desk.Status(); status.Serial != 1 || status.Problem != "" || b.desk.Look().Waiting() {
		t.Errorf("status after applying web settings: %+v, want serial 1, no problem and no request waiting", status)
	}
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" {
		t.Errorf("the run after an applied request ran %q, want no program", ran)
	}

	// Caddy rejects the configuration: nothing is restarted, and the files
	// are unchanged.
	good := b.config()
	web.Names, web.Restrict = []string{"visitor.example.com", "192.0.2.5"}, true
	if err := b.desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	b.refuse = true
	if ran := b.run(noon.Add(3 * time.Minute)); strings.Contains(ran, "restart") || b.config() != good {
		t.Errorf("a configuration that Caddy rejects: ran %q; want no restart and the Caddyfile unchanged", ran)
	}
	if status := b.desk.Status(); status.Serial != 2 || !strings.Contains(status.Problem, "unrecognized directive") {
		t.Errorf("status after a rejected configuration: %+v, want serial 2 and a problem that contains \"unrecognized directive\"", status)
	}
	// It is not retried every minute.
	if ran := b.run(noon.Add(4 * time.Minute)); ran != "" || !strings.Contains(b.desk.Status().Problem, "unrecognized directive") {
		t.Errorf("the run after a rejected configuration ran %q; want no program and the problem still in the status", ran)
	}

	// The web server does not respond: the files are restored, and it is
	// restarted with them.
	b.refuse, b.down = false, true
	if err := b.desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(5 * time.Minute)); strings.Count(ran, "rc-service caddy restart") != 2 || b.config() != good ||
		!slices.Contains(b.hosts, "visitor.example.com") || b.asked != "localhost" {
		t.Errorf("a failed health check: ran %q and checked the health of %q; want two restarts, the earlier Caddyfile restored, "+
			"and the health of visitor.example.com checked, then of localhost after the restore", ran, b.hosts)
	}
	if status := b.desk.Status(); !strings.Contains(status.Problem, "The previous settings were restored") || b.read(filepath.Join(b.paths.Web, hostFile)) != "localhost\n" {
		t.Errorf("status after a failed health check: %+v, want a problem that contains \"The previous settings were restored\" and localhost in the host file", status)
	}

	// It works: the host file gives the update run the health check's host
	// name.
	b.down = false
	if err := b.desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(6 * time.Minute))
	if b.desk.Status().Problem != "" || b.read(filepath.Join(b.paths.Web, hostFile)) != "visitor.example.com\n" || !strings.Contains(b.config(), "@stranger not host visitor.example.com 192.0.2.5") {
		t.Errorf("status after applying host names: %+v; want no problem, visitor.example.com in the host file and the host matcher in the Caddyfile", b.desk.Status())
	}

	// The recovery path: without the request file, the defaults apply.
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(7 * time.Minute))
	if b.config() != system.Defaults().Web.Caddyfile() || b.read(filepath.Join(b.paths.Web, hostFile)) != "localhost\n" {
		t.Error("after the request file was deleted, the Caddyfile is not the default one or the host file still names another host than localhost")
	}
}

func TestOfferedCertificateIsValidatedInstalledAndRemoved(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	offered := func(name string) string { return filepath.Join(b.paths.Data, system.Folder, name) }
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", noon)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.desk.Offer(bundle); err != nil {
		t.Fatal(err)
	}
	certificate, key, _ := bundle.PEM()
	if ran := b.run(noon); !strings.Contains(ran, "validate") || !strings.Contains(ran, "restart") {
		t.Errorf("installing an offered certificate ran %q, want a validate and a restart", ran)
	}
	if b.read(b.paths.Certificate) != string(certificate) || b.read(b.paths.Key) != string(key) {
		t.Error("the offered certificate and key were not installed")
	}
	if info, err := os.Stat(b.paths.Key); err != nil {
		t.Errorf("installed key file: os.Stat error %v; want no error and mode 0640", err)
	} else if info.Mode().Perm() != 0o640 {
		t.Errorf("installed key file: mode %04o, want 0640", info.Mode().Perm())
	}
	if b.read(offered(system.Offered)) != "" {
		t.Error("the offered file with the key is still in the service's folder")
	}
	if b.read(filepath.Join(b.paths.Answers, system.ServedFile)) != string(certificate) || b.desk.Status().Problem != "" {
		t.Error("the certificate copy for the service is not the new certificate, or the status has a problem")
	}
	// A self-signed certificate may not be trusted by the browser that
	// installed it, so it is kept once a browser confirms it.
	pending := b.desk.Status().Web.Pending
	if pending == nil || pending.Serial != 1 {
		t.Fatalf("the change that installed a self-signed certificate waits for %+v, want serial 1", pending)
	}
	if err := b.desk.Confirm(pending.Serial); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(30 * time.Second)); ran != "" || b.desk.Status().Web.Pending != nil || b.read(b.paths.Certificate) != string(certificate) {
		t.Errorf("the run after the confirmation ran %q and left %+v pending; want no program, nothing pending and the certificate kept", ran, b.desk.Status().Web.Pending)
	}

	// The service's folder is validated here again, whatever the page
	// checked.
	other, _ := certs.SelfSigned([]string{"other.example.com"}, "", noon)
	_, otherKey, _ := other.PEM()
	old, _ := certs.SelfSigned([]string{"old.example.com"}, "", noon.AddDate(-3, 0, 0))
	oldCert, oldKey, _ := old.PEM()
	for want, pair := range map[string][2]string{
		"The private key does not match":   {string(certificate), string(otherKey)},
		"expired on":                       {string(oldCert), string(oldKey)},
		"Expected one certificate":         {"caddy_opts=--config /etc/shadow\n", string(key)},
		"certificate with its private key": {string(certificate), ""},
		"exceeds the maximum size of 1 MB": {strings.Repeat("A", system.MaxFile+1), string(key)},
		"Failed to apply the certificate":  {string(certificate) + "\nabort\n}\n{\n", string(otherKey)},
	} {
		b.write(offered(system.Offered), pair[0]+pair[1])
		b.announce()
		ran := b.run(noon.Add(time.Minute))
		if strings.Contains(ran, "restart") || b.read(b.paths.Certificate) != string(certificate) || b.read(b.paths.Key) != string(key) {
			t.Errorf("an offer that must be rejected with %s: ran %q; want no restart and the installed certificate and key unchanged", want, ran)
		}
		if problem := b.desk.Status().Problem; !strings.Contains(problem, want) {
			t.Errorf("want a problem in the status that contains %s, got %s", want, problem)
		}
		if b.read(offered(system.Offered)) != "" {
			t.Errorf("an offer that must be rejected with %s was not removed from the service's folder", want)
		}
	}

	// A certificate with which the web server does not start is removed
	// again.
	next, _ := certs.SelfSigned([]string{"next.example.com"}, "", noon)
	if err := b.desk.Offer(next); err != nil {
		t.Fatal(err)
	}
	b.down = true
	b.run(noon.Add(2 * time.Minute))
	if b.read(b.paths.Certificate) != string(certificate) || b.read(b.paths.Key) != string(key) || !strings.Contains(b.desk.Status().Problem, "The previous settings were restored") {
		t.Errorf("status after a certificate with which the web server did not start: %+v; want the earlier certificate and key restored and a problem that contains \"The previous settings were restored\"", b.desk.Status())
	}
}

// A run between the offer's write and its request's leaves the offer to the
// request's run. Taken early, its refusal would be written for the answered
// request, and the page would show as applied a certificate root refused.
func TestOfferFoundBeforeItsRequestIsAnsweredWithThatRequest(t *testing.T) {
	t.Parallel()
	other, _ := certs.SelfSigned([]string{"other.example.com"}, "", noon)
	_, otherKey, _ := other.PEM()
	good, _ := certs.SelfSigned([]string{"visitor.example.com"}, "", noon)
	certificate, key, _ := good.PEM()
	for name, c := range map[string]struct {
		// saved makes the installation one whose request root has answered;
		// without it, the offer is the first request the installation makes.
		saved bool
		offer string
		// down makes the web server fail its health check with the offered
		// certificate.
		down bool
		want string
	}{
		"a certificate root refuses, as the first request":    {offer: string(certificate) + string(otherKey), want: "The private key does not match"},
		"a certificate root refuses, after an answered one":   {saved: true, offer: string(certificate) + string(otherKey), want: "The private key does not match"},
		"a certificate the web server does not start with":    {saved: true, offer: string(certificate) + string(key), down: true, want: "The previous settings were restored"},
		"a certificate that does not start, as the first one": {offer: string(certificate) + string(key), down: true, want: "The previous settings were restored"},
	} {
		b := newBox(t)
		if c.saved {
			web := system.Defaults().Web
			web.TLS12 = true
			if err := b.desk.SaveWeb(web); err != nil {
				t.Fatal(err)
			}
		}
		b.run(noon)
		b.down = c.down
		answered := b.desk.Status().Serial
		path := filepath.Join(b.paths.Data, system.Folder, system.Offered)

		// Between the two writes: the offer is there, its request is not.
		b.write(path, c.offer)
		if ran := b.run(noon.Add(time.Second)); ran != "" || b.read(path) != c.offer {
			t.Errorf("%s: the run before the offer's request ran %q and left the offer %v; want no program and the offer in place", name, ran, b.read(path) == c.offer)
		}
		if status := b.desk.Status(); status.Problem != "" || status.Serial != answered {
			t.Errorf("%s: status before the offer's request: %+v, want no problem and serial %d", name, status, answered)
		}

		// The request arrives. Its answer holds what became of the offer.
		b.announce()
		b.run(noon.Add(2 * time.Second))
		status := b.desk.Status()
		if status.Serial != answered+1 || b.desk.Look().Waiting() || !strings.Contains(status.Problem, c.want) {
			t.Errorf("%s: status for the offer's request: %+v; want serial %d, no request waiting and a problem that contains %q", name, status, answered+1, c.want)
		}
		if b.read(path) != "" || b.read(b.paths.Certificate) != "the first certificate\n" || b.read(b.paths.Key) != "the first key\n" {
			t.Errorf("%s: want the offer removed from the service's folder and the installed certificate and key unchanged", name)
		}
		// The removal of the offer starts one more run, which keeps the
		// answer.
		if ran := b.run(noon.Add(3 * time.Second)); ran != "" || !strings.Contains(b.desk.Status().Problem, c.want) {
			t.Errorf("%s: the run after the answer ran %q, status %+v; want no program and the problem still in the status", name, ran, b.desk.Status())
		}
	}
}

// A run between the two writes while an earlier request is unanswered
// answers that request and leaves the offer, so the refusal is written for
// the announcing request. An offer whose request a later one overtook is
// taken with the later one.
func TestOfferFoundBesideAnEarlierUnansweredRequestWaitsForItsOwn(t *testing.T) {
	t.Parallel()
	other, _ := certs.SelfSigned([]string{"other.example.com"}, "", noon)
	_, otherKey, _ := other.PEM()
	good, _ := certs.SelfSigned([]string{"visitor.example.com"}, "", noon)
	certificate, _, _ := good.PEM()
	const want = "The private key does not match"
	for name, later := range map[string]bool{"answered with its own request": false, "answered with a request that overtook its own": true} {
		b := newBox(t)
		b.run(noon)
		// A request that root has not answered yet, and then the offer for
		// the request after it.
		web := system.Defaults().Web
		web.TLS12 = true
		if err := b.desk.SaveWeb(web); err != nil {
			t.Fatal(err)
		}
		earlier := b.desk.Request().Serial
		path := filepath.Join(b.paths.Data, system.Folder, system.Offered)
		offer := fmt.Sprintf("request %d\n%s%s", earlier+1, certificate, otherKey)
		b.write(path, offer)
		b.run(noon.Add(time.Second))
		if status := b.desk.Status(); status.Serial != earlier || status.Problem != "" || b.read(path) != offer {
			t.Errorf("%s: status for the earlier request: %+v, offer left %v; want serial %d, no problem and the offer in place", name, status, b.read(path) == offer, earlier)
		}

		b.announce()
		if later {
			b.announce()
		}
		b.run(noon.Add(2 * time.Second))
		status, last := b.desk.Status(), b.desk.Request().Serial
		if status.Serial != last || !strings.Contains(status.Problem, want) || b.read(path) != "" {
			t.Errorf("%s: status for the last request: %+v, offer removed %v; want serial %d, a problem that contains %q and the offer removed", name, status, b.read(path) == "", last, want)
		}
	}
}

// Without a request, and with no configuration generated here, nothing of an
// earlier request is left to act on. The refusal of a certificate goes with
// the request file that was removed, or the page would show it for good.
func TestRemovedRequestLeavesNoProblemOfARefusedCertificate(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	other, _ := certs.SelfSigned([]string{"other.example.com"}, "", noon)
	_, otherKey, _ := other.PEM()
	good, _ := certs.SelfSigned([]string{"visitor.example.com"}, "", noon)
	certificate, _, _ := good.PEM()
	b.write(filepath.Join(b.paths.Data, system.Folder, system.Offered), string(certificate)+string(otherKey))
	b.announce()
	if b.run(noon); !strings.Contains(b.desk.Status().Problem, "The private key does not match") {
		t.Fatalf("status after an offer whose key does not match: %+v, want the refusal as its problem", b.desk.Status())
	}
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(time.Minute)); ran != "" || b.desk.Status().Problem != "" {
		t.Errorf("the run after the request file was removed ran %q and reported %q, want no program and no problem", ran, b.desk.Status().Problem)
	}
}

// A request file that was removed starts its count again, so the request
// that follows may bear a serial this state answered before. A certificate
// offered with it is still new: left alone, its key would wait in the
// service's folder and the status would report nothing wrong.
func TestCertificateOfferedAfterARemovedRequestIsInstalled(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	if err := b.desk.SaveUpdates(system.Updates{Hour: 2, Days: []string{"sat"}}); err != nil {
		t.Fatal(err)
	}
	b.run(noon)
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(time.Minute))
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", noon)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.desk.Offer(bundle); err != nil {
		t.Fatal(err)
	}
	certificate, key, _ := bundle.PEM()
	b.run(noon.Add(2 * time.Minute))
	if b.read(b.paths.Certificate) != string(certificate) || b.read(b.paths.Key) != string(key) {
		t.Error("the certificate offered with the first request of a new count was not installed")
	}
	if b.read(filepath.Join(b.paths.Data, system.Folder, system.Offered)) != "" {
		t.Error("the offered file with the key is still in the service's folder")
	}
}

func TestRunDoesNotFollowLinksInServiceFolder(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	secret := filepath.Join(t.TempDir(), "shadow")
	b.write(secret, "root's own\n")
	folder := filepath.Join(b.paths.Data, system.Folder)

	// A symbolic link instead of a file.
	if err := os.Symlink(secret, filepath.Join(folder, system.Offered)); err != nil {
		t.Skip("symbolic links cannot be created here")
	}
	b.announce()
	b.run(noon)
	if b.read(secret) != "root's own\n" || b.read(b.paths.Certificate) != "the first certificate\n" || !strings.Contains(b.desk.Status().Problem, "Failed to apply the certificate") {
		t.Errorf("status after a symbolic link in place of the offered file: %+v; want the target of the link and the certificate unchanged, and a problem that contains \"Failed to apply the certificate\"", b.desk.Status())
	}
	if _, err := os.Lstat(filepath.Join(folder, system.Offered)); err == nil {
		t.Error("the symbolic link was not removed from the service's folder")
	}

	// A named pipe instead of a file: opening it does not wait for a writer,
	// which would block this run and its lock indefinitely.
	if err := syscall.Mkfifo(filepath.Join(folder, system.Offered), 0o600); err != nil {
		t.Fatal(err)
	}
	b.announce()
	b.run(noon.Add(time.Minute))
	if _, err := os.Lstat(filepath.Join(folder, system.Offered)); err == nil || !strings.Contains(b.desk.Status().Problem, "Failed to apply the certificate") {
		t.Errorf("status after a named pipe in place of the offered file: %+v; want the pipe removed and a problem that contains \"Failed to apply the certificate\"", b.desk.Status())
	}
	// The pipe is rejected for what it is, and nothing is read from it.
	if problem := b.desk.Status().Problem; !strings.HasSuffix(problem, ": it is not a regular file.") {
		t.Errorf("the problem in the status after a named pipe in place of the offered file is %q, want one that ends with \": it is not a regular file.\"", problem)
	}

	// A symbolic link instead of the folder: root deletes nothing through
	// it.
	if err := os.RemoveAll(folder); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(b.paths.Certificate), folder); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(time.Minute))
	if b.read(b.paths.Certificate) != "the first certificate\n" || b.read(b.paths.Key) != "the first key\n" {
		t.Error("the run followed a symbolic link out of the data directory and changed the installed certificate or key")
	}
}

func TestUpdateRunStartsOnScheduleAndOnRequest(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	// The very first run starts nothing for an hour that has already
	// passed.
	if ran := b.run(noon); ran != "" {
		t.Errorf("the first run ran %q, want no program", ran)
	}
	night := time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC)
	if ran := b.run(night.Add(-time.Minute)); ran != "" {
		t.Errorf("the run one minute before the scheduled hour ran %q, want no program", ran)
	}
	started := b.scheduled(night)
	if ran := b.run(started.Add(time.Minute)); ran != "" || !b.desk.Status().Started.Equal(started) || !b.desk.Status().Updated.Equal(started) || !b.desk.Status().Due.IsZero() {
		t.Errorf("the run one minute after the scheduled start ran %q with %+v; want no program, the time of the start in the status and no run waiting", ran, b.desk.Status())
	}

	// A manual request starts one run.
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(night.Add(time.Hour)); ran != "started visitor-update --now" {
		t.Errorf("the run after an Update now request ran %q, want \"started visitor-update --now\"", ran)
	}
	if ran := b.run(night.Add(time.Hour + time.Minute)); ran != "" {
		t.Errorf("the run one minute after the requested update run ran %q, want no program", ran)
	}

	// With automatic updates off, nothing starts on schedule, but a manual
	// request still works.
	if err := b.desk.SaveUpdates(system.Updates{Hour: 2, Days: []string{"sat"}}); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(night.AddDate(0, 0, 1)); ran != "" {
		t.Errorf("with automatic updates off, the run at the scheduled hour ran %q, want no program", ran)
	}
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(night.AddDate(0, 0, 1).Add(time.Minute)); ran != "started visitor-update --now" {
		t.Errorf("with automatic updates off, the run after an Update now request ran %q, want \"started visitor-update --now\"", ran)
	}

	// The saved state is readable only by root.
	var st state
	if err := json.Unmarshal([]byte(b.read(filepath.Join(b.paths.Web, stateFile))), &st); err != nil || st.UpdateNow != 3 || st.Scheduled != "2026-12-11" || !st.Began.Equal(night) {
		t.Errorf("saved state: %+v, error %v; want UpdateNow 3, Scheduled 2026-12-11 and a wait that began at %v", st, err, night)
	}
	info, err := os.Stat(filepath.Join(b.paths.Web, stateFile))
	if err != nil {
		t.Errorf("state file: os.Stat error %v; want no error and mode 0600", err)
	} else if info.Mode().Perm() != 0o600 {
		t.Errorf("state file: mode %04o, want 0600", info.Mode().Perm())
	}

	// An update check is requested the same way and started once. When a
	// check and a run are both requested, the run handles both.
	later := night.AddDate(0, 0, 1).Add(time.Hour)
	updated := b.desk.Status().Updated
	if err := b.desk.CheckNow(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(later); ran != "started visitor-update --check" || !b.desk.Status().Started.Equal(later) || !b.desk.Status().Updated.Equal(updated) || updated.IsZero() {
		t.Errorf("the run after an update check request ran %q, status %+v; want \"started visitor-update --check\", the time of the start in the status, and the last update still %v", ran, b.desk.Status(), updated)
	}
	if ran := b.run(later.Add(time.Minute)); ran != "" {
		t.Errorf("the run one minute after the update check ran %q, want no program", ran)
	}
	if err := errors.Join(b.desk.CheckNow(), b.desk.UpdateNow()); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(later.Add(2 * time.Minute)); ran != "started visitor-update --now" {
		t.Errorf("the run after an update check request and an Update now request ran %q, want \"started visitor-update --now\"", ran)
	}
	if ran := b.run(later.Add(3 * time.Minute)); ran != "" {
		t.Errorf("the run one minute after the two requests ran %q, want no program", ran)
	}

	// Deleting the request file restores the default schedule, which begins
	// as on a first run: whoever removes the file to get back in is not met
	// by an update run in the same hour. The next Update now, counting from
	// one again, is acted on.
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(later.Add(4 * time.Minute)); ran != "" {
		t.Errorf("the run after the request file was deleted, an hour past the default schedule's, ran %q, want no program", ran)
	}
	later = b.scheduled(night.AddDate(0, 0, 2))
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(later.Add(5 * time.Minute)); ran != "started visitor-update --now" {
		t.Errorf("the run after the first Update now request since the request file was deleted ran %q, want \"started visitor-update --now\"", ran)
	}
}

// A failed change of the web server stays in the status with the time at
// which it failed, so that no page shows it as the answer to what was saved
// days later.
func TestProblemKeepsTheTimeItArose(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	since := func(when string, now, want time.Time) {
		t.Helper()
		b.run(now)
		if status := b.desk.Status(); status.Problem == "" || !status.Since.Equal(want) {
			t.Errorf("%s: the problem %q since %v, want one since %v", when, status.Problem, status.Since, want)
		}
	}
	web := system.Defaults().Web
	web.TLS12 = true
	b.save(web)
	b.refuse = true
	failed := noon.Add(time.Minute)
	since("a configuration that Caddy rejects", failed, failed)

	monday := noon.AddDate(0, 0, 4)
	if err := b.desk.SaveUpdates(system.Updates{Hour: 3, Days: []string{"sat"}}); err != nil {
		t.Fatal(err)
	}
	since("a schedule saved four days later", monday, failed)
	if status := b.desk.Status(); status.Serial != 2 || !status.At.Equal(monday) {
		t.Errorf("the answer to that schedule: %+v, want serial 2 and its own time", status)
	}

	// What a run could not do itself is reported beside it, and first: the
	// time after the two is that of the older one.
	old := b.desk.Status().Problem
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	tools := b.tools()
	tools.Start = func(string, ...string) error { return errors.New("exec format error") }
	if err := run(context.Background(), b.paths, tools, monday.Add(time.Minute)); err == nil {
		t.Error("the run returned no error although the update run could not be started")
	}
	if status := b.desk.Status(); status.Problem != "Failed to start the update: exec format error. "+old || !status.Since.Equal(failed) {
		t.Errorf("a start that fails beside it: %+v, want both problems, the older one last, and its time", status)
	}
	since("once the update has started", monday.Add(2*time.Minute), failed)
	if problem := b.desk.Status().Problem; problem != old {
		t.Errorf("once the update has started, the problem is %q, want %q alone", problem, old)
	}

	b.save(web)
	again := monday.Add(3 * time.Minute)
	since("the same choices saved again, and rejected again", again, again)

	b.write(filepath.Join(b.paths.Data, system.Folder, system.RequestFile), "not a request\n")
	unread := again.Add(time.Minute)
	since("a request that cannot be read", unread, unread)
	since("that request in the next minute", unread.Add(time.Minute), unread)
	b.refuse = false
	b.save(web)
	b.run(unread.Add(2 * time.Minute))
	if status := b.desk.Status(); status.Problem != "" || !status.Since.IsZero() {
		t.Errorf("once the choices are in force: %+v, want no problem and no time of one", status)
	}
}

// An installation does not update in the minutes after this code first runs
// on it, even in the scheduled hour; the next day's run starts.
func TestFirstRunInScheduledHourStartsNoRun(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	night := time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC)
	if ran := b.run(night); ran != "" {
		t.Errorf("the first run, at the scheduled hour, ran %q, want no program", ran)
	}
	if ran := b.run(night.Add(time.Minute)); ran != "" {
		t.Errorf("the run one minute after a first run at the scheduled hour ran %q, want no program", ran)
	}
	b.scheduled(night.AddDate(0, 0, 1))
}

// The root job asks the schedule in every run while a scheduled one waits out
// its random delay, so that none starts once automatic updates were turned
// off. Here the hour is late enough for a wait into the next day, which is
// none of the schedule's.
func TestScheduledRunWaitsOutItsDelay(t *testing.T) {
	t.Parallel()
	const friday, scheduled = "2026-12-11", "started visitor-update --scheduled"
	night := time.Date(2026, 12, 11, 23, 0, 0, 0, time.UTC)
	until := night.Add(100 * time.Minute)
	on := system.Updates{Automatic: true, Hour: 23, Delay: 120, Days: []string{"fri"}}
	off := on
	off.Automatic = false
	request := func(b *box) string { return filepath.Join(b.paths.Data, system.Folder, system.RequestFile) }
	for name, c := range map[string]struct {
		// meanwhile happens during the wait, and asked is what the root job
		// runs for it at once.
		meanwhile func(b *box) error
		asked     string
		// at is when the root job runs next, and ran is what it runs then.
		at  time.Time
		ran string
	}{
		"nothing happens meanwhile":                  {at: until, ran: scheduled},
		"the container is off for less than an hour": {at: until.Add(59 * time.Minute), ran: scheduled},
		"the container is off for an hour":           {at: until.Add(time.Hour)},
		"automatic updates are turned off":           {meanwhile: func(b *box) error { return b.desk.SaveUpdates(off) }, at: until},
		"they are turned off and on again": {meanwhile: func(b *box) error {
			return errors.Join(b.desk.SaveUpdates(off), b.desk.SaveUpdates(on))
		}, at: until, ran: scheduled},
		"an Administrator selects Update now": {meanwhile: func(b *box) error { return b.desk.UpdateNow() }, asked: "started visitor-update --now", at: until},
		"an Administrator checks for updates": {meanwhile: func(b *box) error { return b.desk.CheckNow() }, asked: "started visitor-update --check", at: until, ran: scheduled},
		"the request can no longer be read":   {meanwhile: func(b *box) error { return os.WriteFile(request(b), []byte("not a request\n"), 0o644) }, at: until},
		"the request file is removed":         {meanwhile: func(b *box) error { return os.Remove(request(b)) }, at: until},
	} {
		b := newBox(t)
		b.waits(on, night, until)
		if ran := b.run(night.Add(time.Minute)); ran != "" || !b.desk.Status().Due.Equal(until) {
			t.Errorf("%s: a run in the wait ran %q and reported the start at %v, want no program and %v", name, ran, b.desk.Status().Due, until)
		}
		if c.meanwhile != nil {
			if err := c.meanwhile(b); err != nil {
				t.Fatal(err)
			}
		}
		if ran := b.run(night.Add(2 * time.Minute)); ran != c.asked {
			t.Errorf("%s: the next run in the wait ran %q, want %q", name, ran, c.asked)
		}
		if ran := b.run(until.Add(-time.Minute)); ran != "" {
			t.Errorf("%s: the last run in the wait ran %q, want no program", name, ran)
		}
		if ran := b.run(c.at); ran != c.ran {
			t.Errorf("%s: the run at %v ran %q, want %q", name, c.at, ran, c.ran)
		}
		if ran := b.run(c.at.Add(time.Minute)); ran != "" {
			t.Errorf("%s: the run one minute later ran %q, want no program", name, ran)
		}
	}

	// A start that fails is made again in the next minute, and the run is
	// the one of the day on which the wait began: the next Friday has its own.
	b := newBox(t)
	b.waits(on, night, until)
	tools := b.tools()
	tools.Start = func(string, ...string) error { return errors.New("exec format error") }
	if err := run(context.Background(), b.paths, tools, until); err == nil {
		t.Error("the run returned no error although the update run could not be started")
	}
	if ran := b.run(until.Add(time.Minute)); ran != scheduled || b.desk.Status().Scheduled != friday {
		t.Errorf("the run after a start that failed ran %q with %+v, want %q and the date on which the wait began", ran, b.desk.Status(), scheduled)
	}
	waited := 0
	for week := range 10 {
		at := night.AddDate(0, 0, 7*(week+1))
		ran := b.run(at)
		status := b.desk.Status()
		if status.Scheduled != at.Format(time.DateOnly) || ran == "" && !status.Due.After(at) || status.Due.After(at.Add(2*time.Hour)) {
			t.Errorf("the run at %v ran %q with %+v, want the run of that Friday started or waiting for up to two hours", at, ran, status)
		}
		if ran == "" {
			waited++
		}
	}
	if waited == 0 {
		t.Error("none of ten scheduled runs waited, with a random delay of up to two hours")
	}

	// The schedule that stands in for a request that cannot be read begins no
	// wait either, which would outlast the damage.
	b = newBox(t)
	if err := b.desk.SaveUpdates(on); err != nil {
		t.Fatal(err)
	}
	b.run(noon)
	saved := b.read(request(b))
	b.write(request(b), "not a request\n")
	b.run(night.Add(-21 * time.Hour))
	b.write(request(b), saved)
	b.run(night.Add(-21*time.Hour + time.Minute))
	if status := b.desk.Status(); status.Problem != "" || status.Scheduled != "" || !status.Due.IsZero() {
		t.Errorf("after a request that could not be read at the hour of the defaults: %+v, want no problem and no run of the day", status)
	}
}

// A wait counts only while the schedule in force would have begun it. A
// schedule that is turned off, loses the day or gets an hour that had not come
// when the wait began ends it, and can then start a run on that day anew, as
// the Updates page says. Any other change keeps the start that the page
// announced.
func TestWaitEndsWithTheScheduleThatBeganIt(t *testing.T) {
	t.Parallel()
	const friday, scheduled = "2026-12-11", "started visitor-update --scheduled"
	five := time.Date(2026, 12, 11, 17, 0, 0, 0, time.UTC)
	until := five.Add(80 * time.Minute)
	on := system.Updates{Automatic: true, Hour: 17, Delay: 120, Days: []string{"fri", "sat"}}
	later, off := on, on
	later.Hour, off.Automatic = 23, false
	save := func(b *box, updates system.Updates) {
		t.Helper()
		if err := b.desk.SaveUpdates(updates); err != nil {
			t.Fatal(err)
		}
	}
	// This kiosk was switched on at six, and its wait began then.
	six := five.Add(time.Hour)
	for name, c := range map[string]struct {
		updates system.Updates
		kept    bool
	}{
		"the same schedule":            {on, true},
		"no random delay":              {system.Updates{Automatic: true, Hour: 17, Days: on.Days}, true},
		"an earlier hour":              {system.Updates{Automatic: true, Hour: 3, Delay: 120, Days: on.Days}, true},
		"a later hour, which had come": {system.Updates{Automatic: true, Hour: 18, Delay: 120, Days: on.Days}, true},
		"one more day":                 {system.Updates{Automatic: true, Hour: 17, Delay: 120, Days: []string{"fri", "sat", "sun"}}, true},
		"a later hour, which had not":  {later, false},
		"without this day":             {system.Updates{Automatic: true, Hour: 17, Delay: 120, Days: []string{"sat"}}, false},
		"turned off":                   {off, false},
	} {
		date, due, ends := friday, until, scheduled
		if !c.kept {
			date, due, ends = "", time.Time{}, ""
		}
		b := newBox(t)
		b.waits(on, six, until)
		save(b, c.updates)
		ran := b.run(six.Add(10 * time.Minute))
		if status := b.desk.Status(); ran != "" || status.Scheduled != date || !status.Due.Equal(due) {
			t.Errorf("%s, saved in the wait: ran %q with %+v; want no program, the date %q and the start at %v", name, ran, status, date, due)
		}
		if ran := b.run(until); ran != ends {
			t.Errorf("%s, saved in the wait: the run at its end ran %q, want %q", name, ran, ends)
		}
	}

	// The root job runs between two saves, and the second one comes half an
	// hour after the end of the wait. The page names Sunday then.
	b := newBox(t)
	b.waits(on, five, until)
	save(b, off)
	b.run(five.Add(10 * time.Minute))
	b.run(until)
	save(b, system.Updates{Automatic: true, Hour: 3, Delay: 120, Days: []string{"sun"}})
	if ran := b.run(until.Add(30 * time.Minute)); ran != "" {
		t.Errorf("turned on again after the wait, for Sundays: ran %q, want no program", ran)
	}
	// This day in the schedule again draws a new wait, which may be of no
	// minutes.
	save(b, on)
	again := until.Add(31 * time.Minute)
	ran := b.run(again)
	if status := b.desk.Status(); status.Scheduled != friday || !(ran == "" && status.Due.After(again) || ran == scheduled && status.Due.IsZero()) {
		t.Errorf("turned on again for this day: ran %q with %+v, want its run started or waiting", ran, status)
	}

	// A day whose run has started has no other one at a later hour.
	b = newBox(t)
	b.waits(on, five, until)
	b.run(until)
	save(b, later)
	ran = b.run(five.Add(6 * time.Hour))
	if status := b.desk.Status(); ran != "" || status.Scheduled != friday || !status.Due.IsZero() {
		t.Errorf("a later hour, saved after the start: ran %q with %+v, want no program and no run waiting", ran, status)
	}

	// A request that cannot be read is nobody's schedule: the wait goes on.
	b = newBox(t)
	b.waits(on, five, until)
	path := filepath.Join(b.paths.Data, system.Folder, system.RequestFile)
	saved := b.read(path)
	b.write(path, `{"version":99}`)
	b.run(five.Add(10 * time.Minute))
	b.write(path, saved)
	if ran := b.run(until); ran != scheduled {
		t.Errorf("after a request that could not be read in the wait: ran %q at its end, want %q", ran, scheduled)
	}

	// The clock ran a year ahead when the wait began, and has been set right.
	// The page would name that start for a year.
	b = newBox(t)
	b.waits(on, five.AddDate(1, 0, 0), until.AddDate(1, 0, 0))
	ran = b.run(five.Add(-time.Hour))
	if status := b.desk.Status(); ran != "" || status.Scheduled != "" || !status.Due.IsZero() {
		t.Errorf("after a wait that began in the future: ran %q with %+v, want no program and no run waiting", ran, status)
	}
	b.run(five)
	if status := b.desk.Status(); status.Scheduled != friday {
		t.Errorf("at the hour of the schedule after it: %+v, want the run of that day", status)
	}
}

// A run that could not start when its wait was over, because the container was
// off or the start failed, is made up for until its day ends, and after
// midnight within an hour of the end of its wait. A wait that goes past
// midnight is in TestScheduledRunWaitsOutItsDelay.
func TestMissedRunIsMadeUpForOnItsDay(t *testing.T) {
	t.Parallel()
	const scheduled = "started visitor-update --scheduled"
	five := time.Date(2026, 12, 11, 17, 0, 0, 0, time.UTC) // a Friday
	until, midnight := five.Add(80*time.Minute), five.Add(7*time.Hour)
	late := midnight.Add(-10 * time.Minute)
	on := system.Updates{Automatic: true, Hour: 17, Delay: 120, Days: []string{"fri"}}
	for _, c := range []struct {
		until, back time.Time
		want        string
	}{
		{until, midnight.Add(-time.Minute), scheduled},
		{until, midnight, ""},
		{late, late.Add(59 * time.Minute), scheduled},
		{late, late.Add(time.Hour), ""},
	} {
		b := newBox(t)
		b.waits(on, c.until.Add(-80*time.Minute), c.until)
		if ran := b.run(c.back); ran != c.want {
			t.Errorf("a wait until %v, and the container is off until %v: ran %q, want %q", c.until, c.back, ran, c.want)
		}
		if ran := b.run(c.back.Add(time.Minute)); ran != "" {
			t.Errorf("one minute after %v: ran %q, want no program", c.back, ran)
		}
	}

	b := newBox(t)
	b.waits(on, five, until)
	tools := b.tools()
	tools.Start = func(string, ...string) error { return errors.New("exec format error") }
	for _, at := range []time.Time{until, until.Add(time.Minute), until.Add(3 * time.Hour)} {
		err := run(context.Background(), b.paths, tools, at)
		if status := b.desk.Status(); err == nil || status.Problem != "Failed to start the update: exec format error." {
			t.Errorf("a start that fails at %v: error %v and %+v, want the failure in both", at, err, status)
		}
	}
	later := until.Add(3*time.Hour + time.Minute)
	if ran := b.run(later); ran != scheduled || b.desk.Status().Problem != "" {
		t.Errorf("once a program can be started: ran %q with %+v, want %q and no problem", ran, b.desk.Status(), scheduled)
	}
	if ran := b.run(later.Add(time.Minute)); ran != "" {
		t.Errorf("one minute after the start: ran %q, want no program", ran)
	}
}

// The wait is a whole number of minutes up to the limit, each as likely, and
// without a limit there is none.
func TestDelayIsDrawnUpToItsLimit(t *testing.T) {
	t.Parallel()
	seen := map[time.Duration]bool{}
	for range 5000 {
		seen[delayed(15)] = true
	}
	for minutes := range 16 {
		if !seen[time.Duration(minutes)*time.Minute] {
			t.Errorf("no wait of %d minutes in 5,000 draws of up to 15", minutes)
		}
	}
	if len(seen) != 16 || delayed(0) != 0 {
		t.Errorf("%d different waits of up to 15 minutes, and one of %v without a delay; want 16, and none", len(seen), delayed(0))
	}
}

// A file the service hands over may be as large as system.MaxFile, and no
// larger.
func TestRequestFileSizeLimit(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	web := system.Defaults().Web
	web.TLS12 = true
	if err := b.desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(b.paths.Data, system.Folder, system.RequestFile)
	request := b.read(path)
	// Line breaks after a request change nothing but the size of its file.
	b.write(path, request+strings.Repeat("\n", system.MaxFile-len(request)))
	b.run(noon.Add(time.Minute))
	if status := b.desk.Status(); status.Serial != 1 || status.Problem != "" || !strings.Contains(b.config(), "tls1.2") {
		t.Errorf("status after a request file of exactly system.MaxFile bytes: %+v; want serial 1, no problem and TLS 1.2 in the Caddyfile", status)
	}
	b.write(path, request+strings.Repeat("\n", system.MaxFile+1-len(request)))
	b.run(noon.Add(2 * time.Minute))
	if status := b.desk.Status(); !strings.Contains(status.Problem, "Failed to read the saved settings: the file exceeds the maximum size of 1 MB.") {
		t.Errorf("status after a request file of system.MaxFile+1 bytes: %+v, want the problem that the file exceeds the maximum size of 1 MB", status)
	}
}

// What Caddy says about a rejected configuration is shown on a page, so a
// long last line is cut to 400 bytes.
func TestLastLineKeepsAtMost400Bytes(t *testing.T) {
	t.Parallel()
	for n, want := range map[int]int{1: 1, 400: 400, 401: 400, 900: 400} {
		if got := lastLine("an earlier line\n" + strings.Repeat("x", n) + "\n"); got != strings.Repeat("x", want) {
			t.Errorf("lastLine of output whose last line has %d bytes returned %d bytes, want the first %d bytes of that line", n, len(got), want)
		}
	}
}

// A request in a newer format, after a rollback, is not guessed at: the web
// server is unchanged, no run starts, the status explains why, and the
// service does not overwrite the request.
func TestRequestInNewerFormatIsIgnored(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	path := filepath.Join(b.paths.Data, system.Folder, system.RequestFile)
	newer := `{"version":99,"serial":4,"update_now":4,"later":true,"updates":{"automatic":true,"hour":0,"days":["fri"]}}` + "\n"
	b.write(path, newer)
	friday := noon.Add(24 * time.Hour)
	if ran := b.run(friday); ran != "" || b.config() != "" {
		t.Errorf("a request in a newer format: ran %q; want no program and no Caddyfile", ran)
	}
	if status := b.desk.Status(); status.Problem != string(system.ErrNewer) || status.Serial != 0 {
		t.Errorf("status for a request in a newer format: %+v, want the ErrNewer text as the problem and serial 0", status)
	}
	if err := b.desk.UpdateNow(); !errors.Is(err, system.ErrNewer) || b.read(path) != newer {
		t.Errorf("UpdateNow over a request in a newer format: error %v; want ErrNewer and the request file unchanged", err)
	}
	// The way out is to delete the file: the defaults apply, the problem
	// goes, and the default schedule starts its first run the next night.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(friday.Add(time.Minute)); ran != "" || b.desk.Status().Problem != "" {
		t.Errorf("after the request file was deleted: ran %q, status %+v; want no program and no problem", ran, b.desk.Status())
	}
	b.scheduled(friday.Add(14 * time.Hour))
}

// A request that an earlier release could not read during a rollback counts
// as new once this one is back: the problem reported then goes, and choices
// that had failed are tried again, which brings back their own.
func TestRequestReadAgainAfterARollbackIsNew(t *testing.T) {
	t.Parallel()
	b, choices, _ := waiting(t)
	b.run(noon.Add(5 * time.Minute))
	path := filepath.Join(b.paths.Data, system.Folder, system.RequestFile)
	request := b.read(path)
	b.write(path, `{"version":99}`)
	b.run(noon.Add(6 * time.Minute))
	if problem := b.desk.Status().Problem; problem != string(system.ErrNewer) {
		t.Fatalf("the problem with a request in a newer format: %q, want the ErrNewer text", problem)
	}
	b.write(path, request)
	b.run(noon.Add(7 * time.Minute))
	if status := b.desk.Status(); status.Problem != "" || status.Web.Pending == nil || b.config() != choices.Caddyfile() {
		t.Errorf("status once the request can be read again: %+v, want no problem and its choices waiting for a confirmation", status)
	}
}

// A check for updates is not an update, also before the first one: the page
// would show the check's time as the last update's.
func TestCheckIsNotCountedAsAnUpdate(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	if err := b.desk.CheckNow(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(time.Minute)); ran != "started visitor-update --check" {
		t.Fatalf("the run after an update check request ran %q, want \"started visitor-update --check\"", ran)
	}
	b.run(noon.Add(2 * time.Minute))
	if status := b.desk.Status(); !status.Updated.IsZero() || !status.Started.Equal(noon.Add(time.Minute)) {
		t.Errorf("a minute after a check, the last update started at %v and the last run at %v; want no update, and the check's time", status.Updated, status.Started)
	}
}

// An unreadable request was not answered, so whatever replaces it is new,
// including no request at all once the file is deleted.
func TestNextRequestAppliesAfterUnreadableRequest(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	web := system.Defaults().Web
	web.TLS12 = true
	if err := b.desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(time.Minute))
	chosen := b.config()
	path := filepath.Join(b.paths.Data, system.Folder, system.RequestFile)
	b.write(path, "not a request\n")
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" || b.config() != chosen || b.desk.Status().Problem != "Failed to read the saved settings: the request file is not valid." {
		t.Errorf("an unreadable request: ran %q, status %+v; want no program, the Caddyfile unchanged and the problem \"Failed to read the saved settings: the request file is not valid.\"", ran, b.desk.Status())
	}
	// The defaults stand in for it, and their schedule starts nothing: not
	// a day later, past its hour, and not in the run that finds the file
	// removed.
	if ran := b.run(noon.Add(24 * time.Hour)); ran != "" {
		t.Errorf("a day later, the run over the unreadable request ran %q, want no program", ran)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	clean, _ := system.Defaults().Web.Clean()
	if ran := b.run(noon.Add(24*time.Hour + time.Minute)); !strings.HasSuffix(ran, "\nrc-service caddy restart") || strings.Contains(ran, "visitor-update") || b.config() != clean.Caddyfile() || b.desk.Status().Problem != "" {
		t.Errorf("after the request file was deleted: ran %q, status %+v; want a restart of Caddy, the default Caddyfile and no problem", ran, b.desk.Status())
	}
}

// The count starts again when the service replaces an unreadable request or
// writes one after the file was deleted. The new count's first request, with
// a lower serial than the last one root acted on, is acted on all the same,
// whether or not a run saw the file damaged or missing in between.
func TestUpdateRunIsStartedByFirstRequestAfterCountStartedAgain(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		// damaged leaves a request that cannot be read, which a run sees.
		// Without it the file is deleted, and no run sees it missing.
		damaged bool
		ask     func(*system.Desk) error
		want    string
	}{
		"Update now over a damaged request":             {true, (*system.Desk).UpdateNow, "started visitor-update --now"},
		"Update now after the request was deleted":      {false, (*system.Desk).UpdateNow, "started visitor-update --now"},
		"an update check over a damaged request":        {true, (*system.Desk).CheckNow, "started visitor-update --check"},
		"an update check after the request was deleted": {false, (*system.Desk).CheckNow, "started visitor-update --check"},
	} {
		b := newBox(t)
		b.run(noon)
		// The serials that root saves: 1 for the check and 2 for the run.
		if err := errors.Join(b.desk.CheckNow(), b.desk.UpdateNow()); err != nil {
			t.Fatal(err)
		}
		if ran := b.run(noon.Add(time.Minute)); ran != "started visitor-update --now" {
			t.Fatalf("%s: the run after the first two requests ran %q, want \"started visitor-update --now\"", name, ran)
		}
		path := filepath.Join(b.paths.Data, system.Folder, system.RequestFile)
		if c.damaged {
			b.write(path, "not a request\n")
			if ran := b.run(noon.Add(2 * time.Minute)); ran != "" {
				t.Errorf("%s: the run that found the damaged request ran %q, want no program", name, ran)
			}
		} else if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := c.ask(b.desk); err != nil {
			t.Fatal(err)
		}
		if ran := b.run(noon.Add(3 * time.Minute)); ran != c.want {
			t.Errorf("%s: the run after the first request of the new count ran %q, want %q", name, ran, c.want)
		}
	}
}

// Nobody reads the output of the root job, so an update run that cannot be
// started is reported in the status the pages show, until a run starts.
func TestUpdateRunStartFailureIsReportedInStatus(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	tools := b.tools()
	tools.Start = func(string, ...string) error {
		var st state
		if err := json.Unmarshal([]byte(b.read(filepath.Join(b.paths.Web, stateFile))), &st); err != nil || st.UpdateNow != 1 {
			t.Errorf("saved state when the update run is started: %+v, error %v; want the request recorded as acted on", st, err)
		}
		return errors.New("exec format error")
	}
	if err := run(context.Background(), b.paths, tools, noon.Add(time.Minute)); err == nil {
		t.Error("Run returned no error although the update run could not be started")
	}
	if status := b.desk.Status(); status.Problem != "Failed to start the update: exec format error." || !status.Since.IsZero() {
		t.Errorf("status after the update run could not be started: %+v, want the problem \"Failed to start the update: exec format error.\" and no time but the status's own", status)
	}
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "started visitor-update --now" || b.desk.Status().Problem != "" {
		t.Errorf("the next run ran %q, status %+v; want \"started visitor-update --now\" and no problem", ran, b.desk.Status())
	}
}

// A start that could not be saved would be made again every minute, so none
// is made until the state can be saved.
func TestNoUpdateRunStartsWhileTheStateCannotBeSaved(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	// A folder in the place of the new copy fails the write, also for root.
	blocked := filepath.Join(b.paths.Web, stateFile+".new")
	if err := os.MkdirAll(filepath.Join(blocked, "inside"), 0o755); err != nil {
		t.Fatal(err)
	}
	for minute := range 2 {
		b.ran = nil
		err := run(context.Background(), b.paths, b.tools(), noon.Add(time.Duration(1+minute)*time.Minute))
		if err == nil || slices.Contains(b.ran, "started visitor-update --now") {
			t.Errorf("a run that cannot save its state: error %v, programs %q; want an error and no update run", err, b.ran)
		}
		if status := b.desk.Status(); !strings.HasPrefix(status.Problem, "Failed to save the root job's state, so no update starts: ") || !status.Updated.IsZero() || !status.Started.IsZero() {
			t.Errorf("status after a run that cannot save its state: %+v, want the problem and no start", status)
		}
	}
	if err := os.RemoveAll(blocked); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(3 * time.Minute)); ran != "started visitor-update --now" || b.desk.Status().Problem != "" {
		t.Errorf("the run after the state can be saved again ran %q, status %+v; want \"started visitor-update --now\" and no problem", ran, b.desk.Status())
	}
	if ran := b.run(noon.Add(4 * time.Minute)); ran != "" {
		t.Errorf("the run one minute later ran %q, want no program", ran)
	}
}

// Both logs are kept for their whole period: 90 days on a new installation,
// two years on one that an earlier release left a state, and on either the
// period requested, also once the request file is gone.
func TestLogsAreKeptForTheirPeriod(t *testing.T) {
	t.Parallel()
	today := time.Date(2026, 12, 10, 0, 5, 0, 0, time.Local)
	for name, c := range map[string]struct {
		state string
		days  int
	}{
		"a new installation":                    {"", 90},
		"an installation of an earlier release": {`{"serial":0}`, 730},
		"a state that cannot be read":           {"no state", 730},
	} {
		b := newBox(t)
		if c.state != "" {
			b.write(filepath.Join(b.paths.Web, stateFile), c.state)
		}
		keeps := func(when string, days int) {
			t.Helper()
			for _, log := range []logfile.Log{b.paths.Log, b.paths.Runs} {
				for _, age := range []int{days, days + 1} {
					b.write(string(log)+"-"+today.AddDate(0, 0, -age).Format("20060102")+".gz", "a line\n")
				}
			}
			b.run(today)
			for _, log := range []logfile.Log{b.paths.Log, b.paths.Runs} {
				for _, age := range []int{days, days + 1} {
					if left := b.read(string(log)+"-"+today.AddDate(0, 0, -age).Format("20060102")+".gz") != ""; left != (age == days) {
						t.Errorf("%s, %s: a file of %s that is %d days old is still there: %v", name, when, filepath.Base(string(log)), age, left)
					}
				}
			}
			if status := b.desk.Status(); status.LogDays != days || status.Problem != "" {
				t.Errorf("%s, %s: the status reports a period of %d days and the problem %q, want %d days and none", name, when, status.LogDays, status.Problem, days)
			}
		}
		keeps("before any request", c.days)
		keeps("in a later run", c.days)
		for _, days := range []int{30, 400} {
			if err := b.desk.SaveLogDays(days); err != nil {
				t.Fatal(err)
			}
			keeps("after a request", days)
		}
		if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
			t.Fatal(err)
		}
		keeps("after the request file was removed", 400)
	}
}

// A file that cannot be deleted keeps no other from being deleted.
func TestFailureToDeleteExpiredLogsIsReported(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	stuck, next, other := string(b.paths.Log)+"-20200101", string(b.paths.Log)+"-20200102.gz", string(b.paths.Runs)+"-20200102.gz"
	b.write(filepath.Join(stuck, "inside"), "a folder in the place of a log\n")
	b.write(next, "a line\n")
	b.write(other, "a line\n")
	if err := run(context.Background(), b.paths, b.tools(), noon); err == nil {
		t.Error("a run that cannot delete an expired log returned no error")
	}
	if status := b.desk.Status(); !strings.HasPrefix(status.Problem, "Failed to delete the expired logs: remove "+stuck+": ") || b.read(next) != "" || b.read(other) != "" {
		t.Errorf("status %+v, the next expired file left: %v, the other log's: %v; want the problem that names the file, and both others deleted", status, b.read(next) != "", b.read(other) != "")
	}
	if err := os.RemoveAll(stuck); err != nil {
		t.Fatal(err)
	}
	if b.run(noon.Add(time.Minute)); b.desk.Status().Problem != "" {
		t.Errorf("the problem in the status once the file is gone: %q, want none", b.desk.Status().Problem)
	}
}

// Cron's start runs nothing itself: it starts the process that takes the
// minute and returns, so that cron can start the next minute's.
func TestCronStartHandsMinuteToWatchingProcess(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	err := job([]string{"/usr/local/bin/visitor", "system"}, b.paths, b.tools())
	if ran := strings.Join(b.ran, "\n"); err != nil || ran != "started /usr/local/bin/visitor system watch" {
		t.Errorf("cron's start ran %q and returned the error %v; want \"started /usr/local/bin/visitor system watch\" and no error", ran, err)
	}
}

func TestWatchRunsAgainOnNewRequest(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	// No scheduled run, whatever the time of day this test runs at.
	if err := b.desk.SaveUpdates(system.Updates{Hour: 2, Days: []string{"sat"}}); err != nil {
		t.Fatal(err)
	}
	// Every run finds the web server's program replaced and asks for its
	// version, so the queries count the runs.
	b.restless = true
	b.run(noon)
	b.ran = nil
	// Without it, the watch's first run writes the status, which a run does
	// once it has done all that a request asks for.
	if err := os.Remove(filepath.Join(b.paths.Answers, system.StatusFile)); err != nil {
		t.Fatal(err)
	}
	until := func(what string, yes func(system.Status) bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !yes(b.desk.Status()); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("waited 10 seconds for the status of %s", what)
			}
		}
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- watch(ctx, b.paths, b.tools(), time.Minute, 5*time.Millisecond, time.Minute)
	}()
	until("the first run", func(s system.Status) bool { return !s.At.IsZero() })
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	until("the run for the request", func(s system.Status) bool { return s.Serial == b.desk.Request().Serial })
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if ran := strings.Join(shown(b.ran), "\n"); ran != "caddy version\ncaddy version\nstarted visitor-update --now" {
		t.Errorf("Watch ran %q; want two runs, one at the start and one for the Update now request", ran)
	}
	if status := b.desk.Status(); status.Serial != b.desk.Request().Serial || b.desk.Look().Waiting() {
		t.Errorf("status after Watch: %+v, want the serial of the request and no request waiting", status)
	}
}

// Two watchers would change the web server in the same minute.
func TestWatchLeavesMinuteToWatcherThatIsStillRunning(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	other, err := os.OpenFile(b.paths.Watch, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := lockFile(other); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := watch(context.Background(), b.paths, b.tools(), time.Minute, 10*time.Millisecond, time.Minute); err != nil {
		t.Errorf("Watch beside a running watcher returned the error %v, want none", err)
	}
	if waited := time.Since(start); waited < 50*time.Millisecond || waited > 3*time.Second {
		t.Errorf("Watch waited %v for the running watcher, want five ticks of 10 ms", waited)
	}
	if b.ran != nil {
		t.Errorf("Watch beside a running watcher ran %q, want no program", b.ran)
	}
}

// Otherwise a slow change that ended a moment after the minute began would
// leave that minute without a watcher.
func TestWatchTakesOverFromWatcherThatEndsWithinWait(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	other, err := os.OpenFile(b.paths.Watch, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := lockFile(other); err != nil {
		t.Fatal(err)
	}
	// The wait is five ticks, which is one second here, and the span ends
	// the watch after its first run.
	tick := 200 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		done <- watch(context.Background(), b.paths, b.tools(), tick, tick, time.Minute)
	}()
	time.Sleep(tick)
	other.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if ran := strings.Join(shown(b.ran), "\n"); ran != "caddy version" {
		t.Errorf("Watch after the other watcher ended ran %q, want one run, which asks the web server for its version", ran)
	}
}

func TestCaddyVersionIsAskedOnlyOfProgramNotAskedBefore(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	minute := 0
	check := func(what string, queries int, version string) {
		t.Helper()
		before := b.queries
		b.run(noon.Add(time.Duration(minute) * time.Minute))
		minute++
		if got, has := b.queries-before, b.desk.Status().Web.Capabilities.Caddy; got != queries || has != version {
			t.Errorf("%s: the program was asked %d times and the status has the version %q; want %d times and %q", what, got, has, queries, version)
		}
	}
	check("the first run", 1, "v2.11.9")
	for range 3 {
		check("a run with the program that was asked before", 0, "v2.11.9")
	}
	b.version = "v2.12.0 h1:def=\n"
	b.write(b.paths.Caddy, "a newer web server\n")
	check("the run after an upgrade replaced the program", 1, "v2.12.0")
	check("the run after that", 0, "v2.12.0")

	// A program that does not answer has no version, which is better than
	// the version of the program it replaced, and is asked again.
	b.mute = true
	b.write(b.paths.Caddy, "a web server that does not start\n")
	check("a run with a replaced program that does not answer", 1, "")
	check("the next run, with the same program still not answering", 1, "")
	b.mute, b.halfway = false, true
	check("the run in which that program answers, but not for its build", 1, "")
	b.halfway = false
	check("the run in which that program answers", 1, "v2.12.0")
	check("the run after that", 0, "v2.12.0")

	// Without the program there is nothing to ask.
	if err := os.Remove(b.paths.Caddy); err != nil {
		t.Fatal(err)
	}
	check("a run without the program", 0, "")
	b.write(b.paths.Caddy, "the web server\n")
	check("the run after the program was installed again", 1, "v2.12.0")
}

// What waits for an update run is done when that run ends, not in the next
// minute: until then the pages describe the web server it replaced.
func TestWatchWaitsForUpdateRunThatHoldsLock(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	web := system.Defaults().Web
	web.HTTP3 = true
	if err := b.desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	held, err := os.OpenFile(b.paths.Lock, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := lockFile(held); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), b.paths, b.tools(), noon); !errors.Is(err, errHeld) || b.ran != nil || b.config() != "" {
		t.Errorf("a run while the lock is held ran %q and returned the error %v; want no program, no Caddyfile and %v", b.ran, err, errHeld)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() {
		done <- watch(ctx, b.paths, b.tools(), time.Minute, 5*time.Millisecond, time.Minute)
	}()
	time.Sleep(50 * time.Millisecond)
	if status := b.desk.Status(); !status.At.IsZero() {
		t.Errorf("Watch wrote the status %+v while the lock is held, want none", status)
	}
	held.Close()
	for deadline := time.Now().Add(10 * time.Second); b.desk.Status().At.IsZero(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("waited 10 seconds for the status after the lock was released")
		}
	}
	stop()
	if err := <-done; err != nil {
		t.Errorf("Watch beside an update run returned the error %v, want none", err)
	}
	if ran := strings.Join(b.ran, "\n"); strings.Count(ran, "restart") != 1 {
		t.Errorf("Watch after the lock was released ran %q, want one restart of Caddy", ran)
	}
}

func TestRepositoryReturnsOnlyGitHubURLWithoutCredential(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "repository")
	if got := repository(file); got != project {
		t.Errorf("repository without a repository file: %q, want the address of the project", got)
	}
	for text, want := range map[string]string{
		"https://github.com/example/visitor-kiosk.git\n":     "https://github.com/example/visitor-kiosk",
		"https://reader:s3cret@github.com/example/kiosk\n":   "https://github.com/example/kiosk",
		"git@github.com:example/visitor-kiosk.git\n":         "https://github.com/example/visitor-kiosk",
		"ssh://git@github.com/example/visitor-kiosk.git\n":   "https://github.com/example/visitor-kiosk",
		"builder.example.com:/srv/git/visitor\n":             "",
		"builder.example.com:x@github.com:example/kiosk\n":   "",
		"https://git.example.com/github.com/example/kiosk\n": "",
		"https://github.com.example.com/example/kiosk\n":     "",
		"https://github.com/example/kiosk/tree/main\n":       "",
		"": "",
	} {
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := repository(file); got != want {
			t.Errorf("repository for a file that contains %q: got %q, want %q", text, got, want)
		}
	}
}

// Not parallel: it replaces the package's path of the link that names the
// clock, which every run in this package reads.
func TestZoneNameReadsLocaltimeLink(t *testing.T) {
	was := localtime
	t.Cleanup(func() { localtime = was })
	localtime = filepath.Join(t.TempDir(), "localtime")
	if got := zoneName(); got != "UTC" {
		t.Errorf("zone name without a localtime link: %s, want UTC", got)
	}
	if err := os.Symlink("/usr/share/zoneinfo/America/Chicago", localtime); err != nil {
		t.Fatal(err)
	}
	if got := zoneName(); got != "America/Chicago" {
		t.Errorf("zone name for a link to America/Chicago: %s, want America/Chicago", got)
	}
	if err := os.Remove(localtime); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/zoneinfo/Not/AZone", localtime); err != nil {
		t.Fatal(err)
	}
	if got := zoneName(); got != "UTC" {
		t.Errorf("zone name for a link to a zone that does not exist: %s, want UTC", got)
	}
	// A link that does not lead into a zoneinfo folder names no zone.
	if err := os.Remove(localtime); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/zones/America/Chicago", localtime); err != nil {
		t.Fatal(err)
	}
	if got := zoneName(); got != "UTC" {
		t.Errorf("zone name for a link that does not lead into a zoneinfo folder: %q, want UTC", got)
	}
}

// A limit that fell into a run's rollback would end the process with the web
// server's files partly restored. Here a change is requested before the last
// tick of the watch, and each restart of Caddy hangs until its timeout: the
// first until the run's, the second, with the restored files, until the
// rollback's.
func TestWatchReturnsBeforeLimitWhenEveryRestartHangs(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBox(t)
		tools, restarts := b.tools(), 0
		other := tools.Run
		tools.Run = func(ctx context.Context, name string, args ...string) (string, error) {
			if name != "rc-service" {
				return other(ctx, name, args...)
			}
			restarts++
			<-ctx.Done()
			return "", ctx.Err()
		}
		const last = span - tick
		time.AfterFunc(last-tick/2, func() {
			web := system.Defaults().Web
			web.TLS12 = true
			if err := b.desk.SaveWeb(web); err != nil {
				t.Error(err)
			}
		})
		start := time.Now()
		if err := watch(t.Context(), b.paths, tools, span, tick, patience); err != nil {
			t.Fatal(err)
		}
		took := time.Since(start)
		if problem := b.desk.Status().Problem; restarts != 2 || took != last+patience+rollback || !strings.Contains(problem, "still did not start") || b.config() != "" {
			t.Fatalf("the watch took %v, restarted Caddy %d times and reported %q; want %v, two restarts, the problem that the web server still did not start, and no Caddyfile left", took, restarts, problem, last+patience+rollback)
		}
		if end := limit(span, patience); took >= end {
			t.Errorf("a watch whose restarts of Caddy hang took %v, want less than its limit of %v", took, end)
		}
	})
}

// A data directory copied from an old container brings a request this job
// never saw. Its Update now, check and Let's Encrypt test were acted on
// there; its choices go in force with no browser to confirm them. A copy
// whose request cannot be read at first is taken the same way by the run that
// reads it: nothing was learned of its counters before.
func TestCopiedDataDirectoryIsNotActedOnAsNew(t *testing.T) {
	t.Parallel()
	for what, damaged := range map[string]bool{"a request that is read at once": false, "a request that cannot be read at first": true} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			b, _ := acmeBox(t)
			b.run(noon)
			old := newBox(t)
			narrow := system.Defaults().Web
			narrow.Groups = []string{"x25519"}
			if err := errors.Join(old.desk.CheckNow(), old.desk.UpdateNow(), old.desk.SaveACME(system.ACME{Name: acmeName}), old.desk.SaveWeb(narrow)); err != nil {
				t.Fatal(err)
			}
			if err := old.desk.TestACME(); err != nil {
				t.Fatal(err)
			}
			request := old.read(filepath.Join(old.paths.Data, system.Folder, system.RequestFile))
			folder := filepath.Join(b.paths.Data, system.Folder)
			if err := os.RemoveAll(folder); err != nil {
				t.Fatal(err)
			}
			at := noon.Add(time.Minute)
			if damaged {
				b.write(filepath.Join(folder, system.RequestFile), "{")
				if ran := b.run(at); strings.Contains(ran, "visitor-update") || strings.Contains(ran, startedRun) ||
					!strings.HasPrefix(b.desk.Status().Problem, "Failed to read the saved settings: ") {
					t.Errorf("the run over a copied request that cannot be read ran %q and reported %q; want the problem, and neither an update run, a check nor a test",
						ran, b.desk.Status().Problem)
				}
				at = at.Add(time.Minute)
			}
			b.write(filepath.Join(folder, system.RequestFile), request)
			ran := b.run(at)
			if strings.Contains(ran, "visitor-update") || strings.Contains(ran, startedRun) || !strings.Contains(ran, "rc-service caddy restart") {
				t.Errorf("the run over a copied data directory ran %q; want the web server restarted, and neither an update run, a check nor a test", ran)
			}
			if status := b.desk.Status(); status.Web.Pending != nil || status.Web.Active == nil || !slices.Equal(status.Web.Active.Groups, narrow.Groups) {
				t.Errorf("the web server after a copied data directory: %+v; want its choices in force without a wait for a confirmation", status.Web)
			}
			// A request made here afterwards is acted on.
			if err := b.desk.UpdateNow(); err != nil {
				t.Fatal(err)
			}
			if ran := b.run(at.Add(time.Minute)); !strings.Contains(ran, "started visitor-update --now") {
				t.Errorf("the run after an Update now on the new container ran %q, want the update run started", ran)
			}
		})
	}
}

// A put that fails, here a rename over a folder, leaves no copy of a key.
func TestFailedPutLeavesNoCopy(t *testing.T) {
	t.Parallel()
	key := filepath.Join(t.TempDir(), "tls", "key.pem")
	if err := os.MkdirAll(filepath.Join(key, "inside"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := put(key, []byte("a private key\n"), 0o640, ""); err == nil {
		t.Error("put over a folder returned no error")
	}
	if _, err := os.Stat(key + ".new"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("after a failed put, key.pem.new: stat error %v; want it removed", err)
	}
}

// A path left empty in production turns off what reads it, and nothing
// fails: without Process, a restart of Caddy is not proven until the hour
// is up.
func TestProductionNamesEveryPath(t *testing.T) {
	t.Parallel()
	paths := reflect.ValueOf(Production)
	for i := range paths.NumField() {
		if paths.Field(i).String() == "" {
			t.Errorf("Production.%s is empty", paths.Type().Field(i).Name)
		}
	}
}

// Nothing else would notice a path changed on one side only. With two paths
// for the lock, both programs always succeed, and the root job restarts
// Caddy in the middle of an update run's health check.
func TestScriptsNameRootJobPaths(t *testing.T) {
	t.Parallel()
	p := Production
	for file, wants := range map[string][]string{
		"../../deploy/update/visitor-update": {
			"exec 9>" + p.Lock + "\n",
			"state=" + p.Answers + "\n",
			"    record=$state/" + failedFile + "\n",
			"[ -f " + p.Repository + " ]",
			"[ -f " + filepath.Join(p.Web, hostFile) + " ]",
			" -e " + filepath.ToSlash(filepath.Join(p.Web, journalDir)) + " ]",
			"[ -x " + p.Stock + " ]",
			"ln -sfn \"$builds/current/caddy\" " + p.Caddy + "\n",
			fipsVariable + "//p' " + p.Options + " ",
			" '*\t*\t*\t*\t*\t/usr/local/bin/visitor system' ",
			" '@reboot\t" + p.Update + "'; do\n",
			"exec >>" + string(p.Runs) + " 2>&1\n",
		},
		"../../deploy/openrc/visitor":           {"print >>file; close(file) }' file=" + string(p.Log) + "; do "},
		"../../deploy/openrc/visitor.logrotate": {"\n" + string(p.Log) + " " + string(p.Runs) + " {\n"},
		"../../deploy/provision/provision.sh": {
			"exec 9>" + p.Lock + "\n",
			"folder " + p.Data + " visitor:visitor 0700\n",
			"folder " + p.Answers + " root:root 0755\n",
			" " + p.Certificate + " root:" + p.Group + " 0640\n",
			" " + p.Key + " root:" + p.Group + " 0640\n",
			" " + p.Repository + " root:root 0600\n",
			"link \"$releases/current/visitor-update\" " + p.Update + "\n",
		},
	} {
		script, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(string(script), want) {
				t.Errorf("%s does not contain %q", file, want)
			}
		}
	}
}

// inventoried reports a program that only the inventory runs.
func inventoried(line string) bool {
	return line == "caddy version" || line == "caddy build-info" || strings.Contains(line, probeFile) && strings.Contains(line, "caddy validate")
}

// shown leaves out of a list of programs what the inventory runs besides
// asking for the version, by which some tests count the runs, and what a
// kiosk's first run asks the ACME client.
func shown(ran []string) []string {
	var list []string
	for _, line := range ran {
		if line == "caddy version" || !inventoried(line) && !strings.Contains(line, "/bin/lego ") {
			list = append(list, line)
		}
	}
	return list
}
