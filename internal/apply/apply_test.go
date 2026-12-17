package apply

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
	// asked is the host name used for the last health check.
	asked string
}

func newBox(t *testing.T) *box {
	t.Helper()
	folder := t.TempDir()
	b := &box{t: t, paths: Paths{
		Data:        filepath.Join(folder, "data"),
		Answers:     filepath.Join(folder, "answers"),
		Web:         filepath.Join(folder, "etc", "web"),
		Certificate: filepath.Join(folder, "etc", "tls", "cert.pem"),
		Key:         filepath.Join(folder, "etc", "tls", "key.pem"),
		Options:     filepath.Join(folder, "etc", "conf.d", "caddy"),
		Lock:        filepath.Join(folder, "lock"),
		Watch:       filepath.Join(folder, "watch"),
		Update:      "visitor-update",
	}}
	for _, dir := range []string{b.paths.Data, b.paths.Answers, filepath.Dir(b.paths.Certificate)} {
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
	// The certificate installed by provisioning.
	b.write(b.paths.Certificate, "the first certificate\n")
	b.write(b.paths.Key, "the first key\n")
	return b
}

func (b *box) tools() Tools {
	return Tools{
		Run: func(_ context.Context, name string, args ...string) (string, error) {
			b.ran = append(b.ran, strings.Join(append([]string{name}, args...), " "))
			switch {
			case name == "caddy":
				return "v2.11.9 h1:abc=\n", nil
			case name == "su" && b.refuse:
				return "2026/12/10 info\nError: adapting config: unrecognized directive\n", errors.New("exit status 1")
			}
			return "", nil
		},
		Start: func(name string, args ...string) error {
			b.ran = append(b.ran, "started "+strings.Join(append([]string{name}, args...), " "))
			return nil
		},
		Healthy: func(_ context.Context, host string) error {
			b.asked = host
			if b.down {
				return errors.New("connection refused")
			}
			return nil
		},
	}
}

// run performs one run of the root job. It returns the programs that ran,
// without the Caddy version query that every run makes.
func (b *box) run(now time.Time) string {
	b.t.Helper()
	b.ran = nil
	if err := Run(context.Background(), b.paths, b.tools(), now); err != nil {
		b.t.Fatal(err)
	}
	var ran []string
	for _, line := range b.ran {
		if line != "caddy version" {
			ran = append(ran, line)
		}
	}
	return strings.Join(ran, "\n")
}

func (b *box) write(path, body string) {
	b.t.Helper()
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

func TestAnInstallationNobodyChangedIsLeftAsItIs(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	if ran := b.run(noon); ran != "" {
		t.Errorf("ran %q", ran)
	}
	if b.config() != "" || b.read(b.paths.Options) != "" {
		t.Error("a configuration was made without a request")
	}
	// The status and the certificate copy are written anyway.
	status := b.desk.Status()
	if status.Serial != 0 || status.Caddy != "v2.11.9" || status.Problem != "" || !status.At.Equal(noon) {
		t.Errorf("the answer: %+v", status)
	}
	if b.read(filepath.Join(b.paths.Answers, system.ServedFile)) != "the first certificate\n" {
		t.Error("the certificate was not copied for the service")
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
		t.Errorf("a minute in which nothing changed wrote its files again: %+v", b.desk.Status())
	}
}

func TestChoicesAreAppliedOnceAndPutBackWhenTheyFail(t *testing.T) {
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
		t.Errorf("ran %q, asked %q", ran, b.asked)
	}
	clean, _ := web.Clean()
	if b.config() != clean.Caddyfile() || !strings.Contains(b.read(b.paths.Options), "caddy_opts=\"--config "+filepath.Join(b.paths.Web, configFile)+" --adapter caddyfile\"") {
		t.Error("the configuration and Caddy's options")
	}
	if status := b.desk.Status(); status.Serial != 1 || status.Problem != "" || b.desk.Waiting() {
		t.Errorf("the answer: %+v", status)
	}
	// The next minute has nothing to do.
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" {
		t.Errorf("a second run ran %q", ran)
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
		t.Errorf("a refused configuration: ran %q", ran)
	}
	if status := b.desk.Status(); status.Serial != 2 || !strings.Contains(status.Problem, "unrecognized directive") {
		t.Errorf("the answer: %+v", status)
	}
	// It is not retried every minute.
	if ran := b.run(noon.Add(4 * time.Minute)); ran != "" || !strings.Contains(b.desk.Status().Problem, "unrecognized directive") {
		t.Errorf("the minute after a refusal ran %q", ran)
	}

	// The web server does not respond: the files are restored, and it is
	// restarted with them.
	b.refuse, b.down = false, true
	if err := b.desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(5 * time.Minute)); strings.Count(ran, "rc-service caddy restart") != 2 || b.config() != good || b.asked != "visitor.example.com" {
		t.Errorf("no answer: ran %q, asked %q", ran, b.asked)
	}
	if status := b.desk.Status(); !strings.Contains(status.Problem, "the previous settings were restored") || b.read(filepath.Join(b.paths.Web, hostFile)) != "\n" {
		t.Errorf("the answer: %+v", status)
	}

	// It works: the host file gives the update run the health check's host
	// name.
	b.down = false
	if err := b.desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(6 * time.Minute))
	if b.desk.Status().Problem != "" || b.read(filepath.Join(b.paths.Web, hostFile)) != "visitor.example.com\n" || !strings.Contains(b.config(), "@stranger not host visitor.example.com 192.0.2.5") {
		t.Errorf("the names: %+v", b.desk.Status())
	}

	// The recovery path: without the request file, the defaults apply.
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(7 * time.Minute))
	if b.config() != system.Defaults().Web.Caddyfile() || b.read(filepath.Join(b.paths.Web, hostFile)) != "\n" {
		t.Error("the defaults after the request was removed")
	}
}

func TestACertificateIsTakenCheckedAndRemovedFromTheServicesFolder(t *testing.T) {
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
		t.Errorf("ran %q", ran)
	}
	if b.read(b.paths.Certificate) != string(certificate) || b.read(b.paths.Key) != string(key) {
		t.Error("the certificate and key were not put in place")
	}
	if info, err := os.Stat(b.paths.Key); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("the key's mode: %v", err)
	}
	if b.read(offered(system.Offered)) != "" {
		t.Error("the key still lies in the service's folder")
	}
	if b.read(filepath.Join(b.paths.Answers, system.ServedFile)) != string(certificate) || b.desk.Status().Problem != "" {
		t.Error("the service was not told")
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
		"too large":                        {strings.Repeat("A", system.MaxFile+1), string(key)},
		"Certificate rejected":             {string(certificate) + "\nabort\n}\n{\n", string(otherKey)},
	} {
		b.write(offered(system.Offered), pair[0]+pair[1])
		ran := b.run(noon.Add(time.Minute))
		if strings.Contains(ran, "restart") || b.read(b.paths.Certificate) != string(certificate) || b.read(b.paths.Key) != string(key) {
			t.Errorf("%s: ran %q", want, ran)
		}
		if problem := b.desk.Status().Problem; !strings.Contains(problem, want) {
			t.Errorf("%s: %s", want, problem)
		}
		if b.read(offered(system.Offered)) != "" {
			t.Errorf("%s: the refused files stayed", want)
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
	if b.read(b.paths.Certificate) != string(certificate) || b.read(b.paths.Key) != string(key) || !strings.Contains(b.desk.Status().Problem, "the previous settings were restored") {
		t.Errorf("after a certificate that failed: %+v", b.desk.Status())
	}
}

func TestALinkInTheServicesFolderLeadsNowhere(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	secret := filepath.Join(t.TempDir(), "shadow")
	b.write(secret, "root's own\n")
	folder := filepath.Join(b.paths.Data, system.Folder)

	// A symbolic link instead of a file.
	if err := os.Symlink(secret, filepath.Join(folder, system.Offered)); err != nil {
		t.Skip("no links here")
	}
	b.run(noon)
	if b.read(secret) != "root's own\n" || b.read(b.paths.Certificate) != "the first certificate\n" || !strings.Contains(b.desk.Status().Problem, "Certificate rejected") {
		t.Errorf("a linked file: %+v", b.desk.Status())
	}
	if _, err := os.Lstat(filepath.Join(folder, system.Offered)); err == nil {
		t.Error("the link stayed")
	}

	// A named pipe instead of a file: opening it does not wait for a writer,
	// which would block this run and its lock indefinitely.
	if err := syscall.Mkfifo(filepath.Join(folder, system.Offered), 0o600); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(time.Minute))
	if _, err := os.Lstat(filepath.Join(folder, system.Offered)); err == nil || !strings.Contains(b.desk.Status().Problem, "Certificate rejected") {
		t.Errorf("a pipe: %+v", b.desk.Status())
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
		t.Error("root followed a link out of the data directory")
	}
}

func TestWhenAnUpdateRunStarts(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	// The very first run starts nothing for an hour that has already
	// passed.
	if ran := b.run(noon); ran != "" {
		t.Errorf("the first run ran %q", ran)
	}
	night := time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC)
	if ran := b.run(night.Add(-time.Minute)); ran != "" {
		t.Errorf("before the hour ran %q", ran)
	}
	if ran := b.run(night); ran != "started visitor-update --scheduled 30" {
		t.Errorf("at the hour ran %q", ran)
	}
	if ran := b.run(night.Add(time.Minute)); ran != "" || !b.desk.Status().Started.Equal(night) {
		t.Errorf("the minute after ran %q", ran)
	}

	// A manual request starts one run.
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(night.Add(time.Hour)); ran != "started visitor-update --now" {
		t.Errorf("asked for ran %q", ran)
	}
	if ran := b.run(night.Add(time.Hour + time.Minute)); ran != "" {
		t.Errorf("a minute later ran %q", ran)
	}

	// With automatic updates off, nothing starts on schedule, but a manual
	// request still works.
	if err := b.desk.SaveUpdates(system.Updates{Hour: 2, Days: []string{"sat"}}); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(night.AddDate(0, 0, 1)); ran != "" {
		t.Errorf("turned off ran %q", ran)
	}
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(night.AddDate(0, 0, 1).Add(time.Minute)); ran != "started visitor-update --now" {
		t.Errorf("by hand while off ran %q", ran)
	}

	// The saved state is readable only by root.
	var st state
	if err := json.Unmarshal([]byte(b.read(filepath.Join(b.paths.Web, stateFile))), &st); err != nil || st.UpdateNow != 3 || st.Scheduled != "2026-12-11" {
		t.Errorf("remembered: %+v %v", st, err)
	}
	info, err := os.Stat(filepath.Join(b.paths.Web, stateFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("its mode: %v", err)
	}

	// An update check is requested the same way and started once. When a
	// check and a run are both requested, the run handles both.
	later := night.AddDate(0, 0, 1).Add(time.Hour)
	if err := b.desk.CheckNow(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(later); ran != "started visitor-update --check" || !b.desk.Status().Started.Equal(later) {
		t.Errorf("a look ran %q", ran)
	}
	if ran := b.run(later.Add(time.Minute)); ran != "" {
		t.Errorf("a minute after the look ran %q", ran)
	}
	if err := errors.Join(b.desk.CheckNow(), b.desk.UpdateNow()); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(later.Add(2 * time.Minute)); ran != "started visitor-update --now" {
		t.Errorf("a look and a run ran %q", ran)
	}
	if ran := b.run(later.Add(3 * time.Minute)); ran != "" {
		t.Errorf("after the two ran %q", ran)
	}

	// Deleting the request file, the way to recover from choices that lock
	// everyone out, restores the default schedule, and the next Update now,
	// which counts from one again, is acted on.
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(later.Add(4 * time.Minute)); ran != "started visitor-update --scheduled 30" {
		t.Errorf("without a request ran %q", ran)
	}
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(later.Add(5 * time.Minute)); ran != "started visitor-update --now" {
		t.Errorf("Update now after the request was removed ran %q", ran)
	}
}

// A request in a newer format than this release's means the installation
// was rolled back to an older release. Its choices cannot be read here, so
// none of them is guessed: the web server is unchanged, no run starts, and
// the status explains why. The service does not overwrite the request
// either.
func TestARequestOfANewerReleaseIsLeftAlone(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	path := filepath.Join(b.paths.Data, system.Folder, system.RequestFile)
	newer := `{"version":99,"serial":4,"update_now":4,"later":true,"updates":{"automatic":true,"hour":0,"days":["fri"]}}` + "\n"
	b.write(path, newer)
	friday := noon.Add(24 * time.Hour)
	if ran := b.run(friday); ran != "" || b.config() != "" {
		t.Errorf("ran %q", ran)
	}
	if status := b.desk.Status(); status.Problem != string(system.ErrNewer) || status.Serial != 0 {
		t.Errorf("the answer: %+v", status)
	}
	if err := b.desk.UpdateNow(); !errors.Is(err, system.ErrNewer) || b.read(path) != newer {
		t.Errorf("the service wrote over it: %v", err)
	}
	// Without the newer release, the way out is to delete the file. The
	// defaults then apply, the problem goes away with the file, and the
	// day's run on the default schedule, which had not started, starts.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(friday.Add(time.Minute)); ran != "started visitor-update --scheduled 30" || b.desk.Status().Problem != "" {
		t.Errorf("without the file: ran %q, and the answer is %+v", ran, b.desk.Status())
	}
}

// A request that could not be read was not answered, so whatever replaces
// it later is treated as new, including no request at all (the defaults)
// once the file is deleted.
func TestAfterARequestThatCouldNotBeReadTheNextIsTaken(t *testing.T) {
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
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" || b.config() != chosen || !strings.HasPrefix(b.desk.Status().Problem, "The request could not be read: ") {
		t.Errorf("a request that cannot be read: ran %q, and the answer is %+v", ran, b.desk.Status())
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	clean, _ := system.Defaults().Web.Clean()
	if ran := b.run(noon.Add(3 * time.Minute)); !strings.HasSuffix(ran, "\nrc-service caddy restart") || b.config() != clean.Caddyfile() || b.desk.Status().Problem != "" {
		t.Errorf("without the file: ran %q, and the answer is %+v", ran, b.desk.Status())
	}
}

// Nobody reads the output of the root job, so an update run that cannot be
// started is reported in the status the pages show, until a run starts.
func TestAnUpdateRunThatCannotBeStartedIsSaid(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	tools := b.tools()
	tools.Start = func(string, ...string) error { return errors.New("exec format error") }
	if err := Run(context.Background(), b.paths, tools, noon.Add(time.Minute)); err == nil {
		t.Error("a run that started nothing reports no error")
	}
	if status := b.desk.Status(); status.Problem != "The update run could not be started: exec format error." {
		t.Errorf("the answer: %+v", status)
	}
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "started visitor-update --now" || b.desk.Status().Problem != "" {
		t.Errorf("the minute after ran %q, and the answer is %+v", ran, b.desk.Status())
	}
}

// Root's minute watches for requests: it runs once when cron starts it, and
// again as soon as the service makes a request, and not in between.
func TestTheMinuteRunsAgainWhenTheServiceAsks(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	// No scheduled run, whatever the time of day this test runs at.
	if err := b.desk.SaveUpdates(system.Updates{Hour: 2, Days: []string{"sat"}}); err != nil {
		t.Fatal(err)
	}
	b.run(noon)
	b.ran = nil
	done := make(chan error, 1)
	go func() {
		done <- Watch(context.Background(), b.paths, b.tools(), 600*time.Millisecond, 5*time.Millisecond, time.Minute)
	}()
	time.Sleep(150 * time.Millisecond)
	if err := b.desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Two runs: the one at the start, and the one the request triggered.
	if ran := strings.Join(b.ran, "\n"); ran != "caddy version\nstarted visitor-update --now\ncaddy version" {
		t.Errorf("the minute ran %q", ran)
	}
	if status := b.desk.Status(); status.Serial != b.desk.Request().Serial || b.desk.Waiting() {
		t.Errorf("the answer: %+v", status)
	}
}

func TestARunWaitsWhileTheUpdateRunHoldsTheLock(t *testing.T) {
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
		t.Errorf("under the lock ran %q", ran)
	}
	held.Close()
	if ran := b.run(noon.Add(time.Minute)); !strings.Contains(ran, "restart") {
		t.Errorf("after the lock ran %q", ran)
	}
}

func TestOnlyARepositoryOnGitHubIsNamedAndNeverItsCredential(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "repository")
	if got := repository(file); got != project {
		t.Errorf("a container that names no repository: %q", got)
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
			t.Errorf("%q: %q", text, got)
		}
	}
}

// Not parallel: it replaces the package's path of the link that names the
// clock, which every run in this package reads.
func TestTheContainersClockIsNamedByItsLink(t *testing.T) {
	was := localtime
	t.Cleanup(func() { localtime = was })
	localtime = filepath.Join(t.TempDir(), "localtime")
	if got := zoneName(); got != "UTC" {
		t.Errorf("a container without a zone: %s", got)
	}
	if err := os.Symlink("/usr/share/zoneinfo/America/Chicago", localtime); err != nil {
		t.Fatal(err)
	}
	if got := zoneName(); got != "America/Chicago" {
		t.Errorf("a container in Chicago: %s", got)
	}
	if err := os.Remove(localtime); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/zoneinfo/Not/AZone", localtime); err != nil {
		t.Fatal(err)
	}
	if got := zoneName(); got != "UTC" {
		t.Errorf("a link to no zone: %s", got)
	}
}

// The process outlives the latest run it can start, including that run's
// rollback. An earlier limit could kill it with the web server's files only
// partly restored.
func TestTheLimitCoversTheLastRun(t *testing.T) {
	t.Parallel()
	if latest := Span + Patience + rollback; Limit <= latest {
		t.Errorf("the limit, %v, falls inside the last run, which can take until %v", Limit, latest)
	}
}
