package apply

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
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
	// version is what Caddy answers when it is asked for its version, and
	// mute makes it fail in place of an answer. restless replaces the
	// program after every answer, as a package upgrade does, so that every
	// run asks again. queries counts the times it was asked.
	version        string
	mute, restless bool
	queries        int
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
		Caddy:       filepath.Join(folder, "sbin", "caddy"),
		Lock:        filepath.Join(folder, "lock"),
		Watch:       filepath.Join(folder, "watch"),
		Process:     filepath.Join(folder, "caddy.pid"),
		Update:      "visitor-update",
	}, info: "go\tgo1.27.4\n"}
	for _, dir := range []string{b.paths.Data, b.paths.Answers, filepath.Dir(b.paths.Certificate), filepath.Dir(b.paths.Caddy)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(b.paths.Data)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	if b.desk, err = system.Open(root, b.paths.Answers); err != nil {
		t.Fatal(err)
	}
	// The certificate installed by provisioning, and the web server's
	// program.
	b.write(b.paths.Certificate, "the first certificate\n")
	b.write(b.paths.Key, "the first key\n")
	b.write(b.paths.Caddy, "the web server\n")
	return b
}

func (b *box) tools() toolset {
	return toolset{
		Run: func(_ context.Context, name string, args ...string) (string, error) {
			// The web server's program is recorded by its name, whatever
			// folder the test has it in.
			if name == b.paths.Caddy {
				name = "caddy"
			}
			b.ran = append(b.ran, strings.Join(append([]string{name}, args...), " "))
			switch {
			case name == "caddy":
				if args[0] == "version" {
					b.queries++
				}
				if b.restless {
					// A file of another size is another program.
					_ = os.WriteFile(b.paths.Caddy, []byte(strings.Repeat("x", 100+b.queries)), 0o644)
				}
				if b.mute {
					return "", errors.New("exit status 1")
				}
				if args[0] == "build-info" {
					return b.info, nil
				}
				return b.version, nil
			case name == "su" && strings.Contains(args[len(args)-1], probeFile):
				probe := b.read(filepath.Join(b.paths.Web, probeFile))
				for _, rejected := range b.reject {
					if strings.Contains(probe, rejected) {
						return "Error: Wrong curve name or curve not supported", errors.New("exit status 1")
					}
				}
			case name == "openssl" && !b.weak:
				return "handshake failure", errors.New("exit status 1")
			case name == "su" && b.refuse:
				return "2026/12/10 info\nError: adapting config: unrecognized directive\n", errors.New("exit status 1")
			case name == "apk" && args[0] == "add":
				b.write(b.paths.Lego, "the ACME client\n")
			case name == b.paths.Lego && args[0] == "dnshelp":
				return legoHelp(args[1:]), nil
			case name == b.paths.Lego:
				return "lego version v5.5.2 linux/amd64\n", nil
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
	}
}

// run performs one run of the root job. It returns the programs that ran,
// without the query for Caddy's version, which a run makes only for a
// program it has not asked yet.
func (b *box) run(now time.Time) string {
	b.t.Helper()
	b.ran = nil
	if err := run(context.Background(), b.paths, b.tools(), now); err != nil {
		b.t.Fatal(err)
	}
	var ran []string
	for _, line := range b.ran {
		if !inventoried(line) {
			ran = append(ran, line)
		}
	}
	return strings.Join(ran, "\n")
}

// announce stores the request again under the next serial, which is what
// Desk.Offer does after it wrote the offer. A test that writes an offer
// file itself calls it, because root takes an offer only with a request it
// has not answered.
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
	if status.Serial != 0 || status.Caddy != "v2.11.9" || status.Problem != "" || !status.At.Equal(noon) {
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
	if !strings.HasPrefix(ran, "su -s /bin/sh caddy -c caddy validate --config ") || !strings.HasSuffix(ran, "\nrc-service caddy restart") || b.asked != "localhost" {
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
	if status := b.desk.Status(); !strings.Contains(status.Problem, "The previous settings were restored") || b.read(filepath.Join(b.paths.Web, hostFile)) != "\n" {
		t.Errorf("status after a failed health check: %+v, want a problem that contains \"The previous settings were restored\" and a host file without a name", status)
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
	if b.config() != system.Defaults().Web.Caddyfile() || b.read(filepath.Join(b.paths.Web, hostFile)) != "\n" {
		t.Error("after the request file was deleted, the Caddyfile is not the default one or the host file still has a name")
	}
}

func TestOfferedCertificateIsValidatedInstalledAndRemoved(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	offered := func(name string) string { return filepath.Join(b.paths.Data, system.Folder, name) }
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, noon)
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
	// installed it, so it is kept once that browser confirms it.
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

	// The content of the service's folder is validated here again,
	// regardless of the page's checks: a key that belongs to another
	// certificate, an expired certificate, arbitrary text.
	other, _ := certs.SelfSigned([]string{"other.example.com"}, noon)
	_, otherKey, _ := other.PEM()
	old, _ := certs.SelfSigned([]string{"old.example.com"}, noon.AddDate(-3, 0, 0))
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
	next, _ := certs.SelfSigned([]string{"next.example.com"}, noon)
	if err := b.desk.Offer(next); err != nil {
		t.Fatal(err)
	}
	b.down = true
	b.run(noon.Add(2 * time.Minute))
	if b.read(b.paths.Certificate) != string(certificate) || b.read(b.paths.Key) != string(key) || !strings.Contains(b.desk.Status().Problem, "The previous settings were restored") {
		t.Errorf("status after a certificate with which the web server did not start: %+v; want the earlier certificate and key restored and a problem that contains \"The previous settings were restored\"", b.desk.Status())
	}
}

// The service writes an offered certificate first and the request that
// announces it second. A run that falls between the two writes leaves the
// offer for the run that the request starts. If it took the offer, its
// refusal would be written for the request that was already answered, and
// the run for the announcing request would find nothing wrong: the page
// would show a certificate as applied that root refused.
func TestOfferFoundBeforeItsRequestIsAnsweredWithThatRequest(t *testing.T) {
	t.Parallel()
	other, _ := certs.SelfSigned([]string{"other.example.com"}, noon)
	_, otherKey, _ := other.PEM()
	good, _ := certs.SelfSigned([]string{"visitor.example.com"}, noon)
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

// The offer names the request that announces it. A run that falls between
// the two writes while an earlier request is still unanswered answers that
// request and leaves the offer, so that the refusal is written for the
// announcing request. An offer whose request was overtaken by a later one
// is taken with the later one.
func TestOfferFoundBesideAnEarlierUnansweredRequestWaitsForItsOwn(t *testing.T) {
	t.Parallel()
	other, _ := certs.SelfSigned([]string{"other.example.com"}, noon)
	_, otherKey, _ := other.PEM()
	good, _ := certs.SelfSigned([]string{"visitor.example.com"}, noon)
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
	if ran := b.run(night); ran != "started visitor-update --scheduled 30" {
		t.Errorf("the run at the scheduled hour ran %q, want \"started visitor-update --scheduled 30\"", ran)
	}
	if ran := b.run(night.Add(time.Minute)); ran != "" || !b.desk.Status().Started.Equal(night) {
		t.Errorf("the run one minute after the scheduled start ran %q; want no program and the time of the start in the status", ran)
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
	if err := json.Unmarshal([]byte(b.read(filepath.Join(b.paths.Web, stateFile))), &st); err != nil || st.UpdateNow != 3 || st.Scheduled != "2026-12-11" {
		t.Errorf("saved state: %+v, error %v; want UpdateNow 3 and Scheduled 2026-12-11", st, err)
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
	if err := b.desk.CheckNow(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(later); ran != "started visitor-update --check" || !b.desk.Status().Started.Equal(later) {
		t.Errorf("the run after an update check request ran %q; want \"started visitor-update --check\" and the time of the start in the status", ran)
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

	// Deleting the request file, the way to recover from choices that lock
	// everyone out, restores the default schedule, and the next Update now,
	// which counts from one again, is acted on.
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(later.Add(4 * time.Minute)); ran != "started visitor-update --scheduled 30" {
		t.Errorf("the run after the request file was deleted ran %q, want \"started visitor-update --scheduled 30\"", ran)
	}
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(later.Add(5 * time.Minute)); ran != "started visitor-update --now" {
		t.Errorf("the run after the first Update now request since the request file was deleted ran %q, want \"started visitor-update --now\"", ran)
	}
}

// The first run counts the day's scheduled run as started when it runs in
// the scheduled hour itself, so an installation does not update in the
// minutes after this code first runs on it. The next day's run starts.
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
	if ran := b.run(night.AddDate(0, 0, 1)); ran != "started visitor-update --scheduled 30" {
		t.Errorf("the run at the scheduled hour of the next day ran %q, want \"started visitor-update --scheduled 30\"", ran)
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
	if status := b.desk.Status(); !strings.Contains(status.Problem, "Failed to read the request: the file exceeds the maximum size of 1 MB.") {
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

// A request in a newer format than this release's means the installation
// was rolled back to an older release. Its choices cannot be read here, so
// none of them is guessed: the web server is unchanged, no run starts, and
// the status explains why. The service does not overwrite the request
// either.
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
	// Without the newer release, the way out is to delete the file. The
	// defaults then apply, the problem goes away with the file, and the
	// day's run on the default schedule, which had not started, starts.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(friday.Add(time.Minute)); ran != "started visitor-update --scheduled 30" || b.desk.Status().Problem != "" {
		t.Errorf("after the request file was deleted: ran %q, status %+v; want \"started visitor-update --scheduled 30\" and no problem", ran, b.desk.Status())
	}
}

// A request that could not be read was not answered, so whatever replaces
// it later is treated as new, including no request at all (the defaults)
// once the file is deleted.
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
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" || b.config() != chosen || b.desk.Status().Problem != "Failed to read the request: the request file is not valid." {
		t.Errorf("an unreadable request: ran %q, status %+v; want no program, the Caddyfile unchanged and the problem \"Failed to read the request: the request file is not valid.\"", ran, b.desk.Status())
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	clean, _ := system.Defaults().Web.Clean()
	if ran := b.run(noon.Add(3 * time.Minute)); !strings.HasSuffix(ran, "\nrc-service caddy restart") || b.config() != clean.Caddyfile() || b.desk.Status().Problem != "" {
		t.Errorf("after the request file was deleted: ran %q, status %+v; want a restart of Caddy, the default Caddyfile and no problem", ran, b.desk.Status())
	}
}

// The request's count starts again when the service replaces a request that
// cannot be read, or writes one after the file was deleted. The first
// request of the new count then has a lower serial than the last Update now
// that root acted on, and is acted on all the same, whether or not a run saw
// the file damaged or missing in between.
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
	tools.Start = func(string, ...string) error { return errors.New("exec format error") }
	if err := run(context.Background(), b.paths, tools, noon.Add(time.Minute)); err == nil {
		t.Error("Run returned no error although the update run could not be started")
	}
	if status := b.desk.Status(); status.Problem != "Failed to start the update: exec format error." {
		t.Errorf("status after the update run could not be started: %+v, want the problem \"Failed to start the update: exec format error.\"", status)
	}
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "started visitor-update --now" || b.desk.Status().Problem != "" {
		t.Errorf("the next run ran %q, status %+v; want \"started visitor-update --now\" and no problem", ran, b.desk.Status())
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

// Root's minute watches for requests: it runs once when cron starts it, and
// again as soon as the service makes a request, and not in between.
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
	done := make(chan error, 1)
	go func() {
		done <- watch(context.Background(), b.paths, b.tools(), 600*time.Millisecond, 5*time.Millisecond, time.Minute)
	}()
	time.Sleep(150 * time.Millisecond)
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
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

// Only one process watches at a time, or two would change the web server
// in the same minute. A start that finds another watcher waits five ticks
// for it. It then leaves the minute to the other and runs nothing.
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

// A start that finds another watcher takes the minute over when the other
// ends within the wait, or a slow change that ended a moment after the
// minute began would leave that minute without a watcher.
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

// The web server's version is asked of its program once and kept for the
// runs that follow. It is asked again when the program was replaced, as a
// package upgrade does, and in the run after one in which it did not
// answer.
func TestCaddyVersionIsAskedOnlyOfProgramNotAskedBefore(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	minute := 0
	// check performs the next minute's run. It compares how often the
	// program was asked in that run, and the version the status then has.
	check := func(what string, queries int, version string) {
		t.Helper()
		before := b.queries
		b.run(noon.Add(time.Duration(minute) * time.Minute))
		minute++
		if got, has := b.queries-before, b.desk.Status().Caddy; got != queries || has != version {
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
	b.mute = false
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

func TestRunDoesNothingWhileUpdateRunHoldsLock(t *testing.T) {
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
	if ran := b.run(noon); ran != "" || b.config() != "" {
		t.Errorf("a run while the lock is held ran %q; want no program and no Caddyfile", ran)
	}
	held.Close()
	if ran := b.run(noon.Add(time.Minute)); !strings.Contains(ran, "restart") {
		t.Errorf("the run after the lock was released ran %q, want a restart of Caddy", ran)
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

// The process outlives the latest run it can start, including that run's
// rollback: a limit that fell into the rollback would end the process with
// the web server's files only partly restored. Here the watch's first run is
// also its last, and each restart of Caddy hangs until its timeout: the
// first until the run's, the second, with the restored files, until the
// rollback's.
//
// Not parallel: it shortens the rollback's timeout, which every run in this
// package reads.
func TestWatchReturnsBeforeLimitWhenEveryRestartHangs(t *testing.T) {
	was := rollback
	t.Cleanup(func() { rollback = was })
	rollback = 400 * time.Millisecond
	const tick, patience = 10 * time.Millisecond, 200 * time.Millisecond

	b := newBox(t)
	web := system.Defaults().Web
	web.TLS12 = true
	if err := b.desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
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
	start := time.Now()
	if err := watch(context.Background(), b.paths, tools, tick, tick, patience); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	if problem := b.desk.Status().Problem; restarts != 2 || took < patience+rollback || !strings.Contains(problem, "still did not start") || b.config() != "" {
		t.Fatalf("the watch took %v, restarted Caddy %d times and reported %q; want two restarts that hang for %v together, the problem that the web server still did not start, and no Caddyfile left", took, restarts, problem, patience+rollback)
	}
	if end := limit(tick, patience); took >= end {
		t.Errorf("a watch whose restarts of Caddy hang took %v, want less than its limit of %v", took, end)
	}
}

// The root job and the two scripts name the same files, and nothing else
// would notice a path that changed on one side only. With two paths for the
// lock, each program takes its own, both always succeed, and the root job
// restarts Caddy in the middle of an update run's health check.
func TestScriptsNameRootJobPaths(t *testing.T) {
	t.Parallel()
	p := Production
	for file, wants := range map[string][]string{
		"../../deploy/update/visitor-update": {
			"exec 9>" + p.Lock + "\n",
			"state=" + p.Answers + "\n",
			"[ -f " + p.Repository + " ]",
			"[ -f " + filepath.Join(p.Web, hostFile) + " ]",
			"stat -c '%i %s %Y' " + p.Caddy + ")",
			"echo '*\t*\t*\t*\t*\t/usr/local/bin/visitor system'\n",
		},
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
	return line == "caddy version" || line == "caddy build-info" || strings.Contains(line, probeFile)
}

// shown leaves out of a list of programs what the inventory runs besides
// asking for the version, by which some tests count the runs.
func shown(ran []string) []string {
	var list []string
	for _, line := range ran {
		if line == "caddy version" || !inventoried(line) {
			list = append(list, line)
		}
	}
	return list
}
