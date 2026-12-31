package apply

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/system"
)

func (b *box) save(web system.Web) {
	b.t.Helper()
	if err := b.desk.SaveWeb(web); err != nil {
		b.t.Fatal(err)
	}
}

// Without a confirmation over a new connection, the first run after the
// deadline goes back; a request of another kind does not try the change
// again, and saving the same choices again does.
func TestNarrowingChangeIsKeptOnlyOnceConfirmed(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	web := system.Defaults().Web
	web.TLS12 = true
	b.save(web)
	b.run(noon)
	wide := b.config()
	if status := b.desk.Status(); status.Web.Pending != nil || status.Problem != "" || status.Web.Active == nil || !status.Web.Active.TLS12 {
		t.Fatalf("a change that refuses nothing: %+v, want it kept at once, without a problem", status.Web)
	}

	web.TLS12 = false
	b.save(web)
	if ran := b.run(noon.Add(time.Minute)); !strings.HasSuffix(ran, "rc-service caddy restart") {
		t.Errorf("turning TLS 1.2 off ran %q, want a restart", ran)
	}
	narrow := b.config()
	pending := b.desk.Status().Web.Pending
	if pending == nil || pending.Serial != 2 || !pending.Deadline.Equal(noon.Add(time.Minute+system.ConfirmWithin)) || narrow == wide {
		t.Fatalf("turning TLS 1.2 off waits for %+v, want serial 2 until three minutes after the run, with the new file in force", pending)
	}
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" || b.desk.Status().Web.Pending == nil {
		t.Errorf("a run before the deadline ran %q, want no program and the change still waiting", ran)
	}
	ran := b.run(noon.Add(5 * time.Minute))
	status := b.desk.Status()
	if !strings.Contains(ran, "rc-service caddy restart") || b.config() != wide || status.Web.Pending != nil || !status.Web.Active.TLS12 ||
		!strings.Contains(status.Problem, "no browser confirmed it within 3 minutes. The previous settings were restored.") {
		t.Fatalf("the run after the deadline ran %q with %+v; want a restart, the earlier file and choices back, and the problem", ran, status)
	}
	// The schedule saved below is answered on a page that shows this, too: it
	// names what failed.
	if !strings.HasPrefix(status.Problem, "Failed to keep the web server change: ") {
		t.Errorf("the problem %q does not name the web server's change", status.Problem)
	}

	if err := b.desk.SaveUpdates(system.Updates{Hour: 2, Days: []string{"sat"}}); err != nil {
		t.Fatal(err)
	}
	ran = b.run(noon.Add(6 * time.Minute))
	if status := b.desk.Status(); ran != "" || !strings.Contains(status.Problem, "no browser confirmed") || !status.Since.Equal(noon.Add(5*time.Minute)) {
		t.Errorf("a request of another kind ran %q with %+v, want no program and the problem kept, with the time of the undo", ran, status)
	}
	b.save(web)
	if ran := b.run(noon.Add(7 * time.Minute)); !strings.Contains(ran, "restart") || b.desk.Status().Problem != "" {
		t.Errorf("saving the same choices again ran %q, want the change tried again without a problem", ran)
	}
	serial := b.desk.Status().Web.Pending.Serial
	if err := b.desk.Confirm(serial); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(8 * time.Minute)); ran != "" || b.desk.Status().Web.Pending != nil || b.config() != narrow {
		t.Errorf("the run after the confirmation ran %q, want no program, nothing waiting and the change kept", ran)
	}
	if b.run(noon.Add(20*time.Minute)) != "" || b.config() != narrow {
		t.Error("a confirmed change was undone after its deadline")
	}
}

// A run that stopped between copying the files and proving the new ones
// left the journal without a deadline. The next run restores its files.
func TestInterruptedChangeIsUndone(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	web := system.Defaults().Web
	web.HTTP3 = true
	b.save(web)
	b.run(noon)
	good := b.config()
	config := filepath.Join(b.paths.Web, configFile)
	if _, _, err := begin(b.paths, &state{}, 9, b.desk.Request().Web, []kept{{Path: config}, {Path: b.paths.Certificate}}); err != nil {
		t.Fatal(err)
	}
	b.write(config, "broken\n")
	b.write(b.paths.Certificate, "a certificate that never worked\n")
	ran := b.run(noon.Add(time.Minute))
	if !strings.Contains(ran, "rc-service caddy restart") || b.config() != good || b.read(b.paths.Certificate) != "the first certificate\n" ||
		!strings.Contains(b.desk.Status().Problem, "it was interrupted. The previous settings were restored.") {
		t.Errorf("the run after an interrupted change ran %q with %q; want a restart, both files restored and the problem", ran, b.desk.Status().Problem)
	}
	if _, err := os.Stat(filepath.Join(b.paths.Web, journalDir)); err == nil {
		t.Error("the journal is still there after the change was undone")
	}
}

// A file that cannot be restored keeps the journal, and nothing is changed
// before its copy could be read: the web server never starts with files of
// both. A later run restores all of them.
func TestUndoThatCannotRestoreAFileIsTriedAgain(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	config := filepath.Join(b.paths.Web, configFile)
	b.write(config, "the earlier configuration\n")
	if _, _, err := begin(b.paths, &state{}, 9, system.Defaults().Web, []kept{{Path: config}, {Path: b.paths.Certificate}}); err != nil {
		t.Fatal(err)
	}
	b.write(config, "a configuration that never worked\n")
	b.write(b.paths.Certificate, "a certificate that never worked\n")
	saved := filepath.Join(b.paths.Web, journalDir, "1")
	if err := os.Rename(saved, saved+".away"); err != nil {
		t.Fatal(err)
	}
	st := &state{}
	st.settle(t.Context(), b.paths, b.tools(), system.Request{}, noon)
	if !strings.Contains(st.Problem, "The previous settings are not restored yet") || len(b.ran) != 0 || b.config() != "a configuration that never worked\n" {
		t.Errorf("an undo that cannot restore the certificate reported %q, ran %q and left the configuration %q, want that it is tried again, no program and no file changed", st.Problem, b.ran, b.config())
	}
	if err := os.Rename(saved+".away", saved); err != nil {
		t.Fatal(err)
	}
	st.settle(t.Context(), b.paths, b.tools(), system.Request{}, noon.Add(time.Minute))
	if !strings.Contains(st.Problem, "The previous settings were restored.") || !slices.Contains(b.ran, "rc-service caddy restart") ||
		b.config() != "the earlier configuration\n" || b.read(b.paths.Certificate) != "the first certificate\n" || readJournal(b.paths) != nil {
		t.Errorf("the next undo reported %q and ran %q, want both files restored, a restart and no journal", st.Problem, b.ran)
	}
}

// The journal of a change that was undone goes only once the saved state no
// longer names that change: the next run would take it for confirmed.
func TestUndoneChangeIsNotTakenForConfirmed(t *testing.T) {
	t.Parallel()
	b, _, runs := waiting(t)
	blocked := filepath.Join(b.paths.Web, stateFile+".new")
	if err := os.MkdirAll(filepath.Join(blocked, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), b.paths, b.tools(), noon.Add(5*time.Minute)); err == nil {
		t.Error("a run that cannot save its state reported no error")
	}
	if err := os.RemoveAll(blocked); err != nil {
		t.Fatal(err)
	}
	runs(6, 1, "the run after one that could not save its state")
	runs(7, 0, "the run after that")
}

// A run that is stopped right after an undo leaves a state that says what was
// undone: the next run does not put it in force again, also when it answers a
// request of another kind.
func TestUndoneChangeIsNotTriedAgainAfterAStop(t *testing.T) {
	t.Parallel()
	b, _, runs := waiting(t)
	st, _ := remembered(b.paths)
	st.settle(t.Context(), b.paths, b.tools(), b.desk.Request(), noon.Add(5*time.Minute))
	if len(b.ran) == 0 || readJournal(b.paths) != nil {
		t.Fatalf("the undo ran %q, want a restart and no journal", b.ran)
	}
	if err := b.desk.SaveUpdates(system.Updates{Hour: 2, Days: []string{"sat"}}); err != nil {
		t.Fatal(err)
	}
	runs(6, 0, "the run after one that was stopped after its undo")
}

// An undo that cannot write a file has not taken the configuration away: the
// web server goes on, and is not restarted every minute.
func TestUndoThatCannotWriteAFileRestartsNothing(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.write(b.paths.Options, "# An operator's line.\n")
	narrower := system.Defaults().Web
	narrower.Groups = []string{"x25519mlkem768"}
	b.save(narrower)
	b.run(noon)
	blocked := b.paths.Options + ".new"
	if err := os.MkdirAll(filepath.Join(blocked, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	for minute := 3; minute < 6; minute++ {
		ran := b.run(noon.Add(time.Duration(minute) * time.Minute))
		if problem := b.desk.Status().Problem; ran != "" || b.config() != narrower.Caddyfile() || !strings.Contains(problem, "not restored yet") {
			t.Errorf("minute %d, in which the options file cannot be written: the run ran %q with the problem %q, want no program, the configuration as it was, and that it is tried again", minute, ran, problem)
		}
	}
	if err := os.RemoveAll(blocked); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(6 * time.Minute)); strings.Count(ran, "restart") != 1 || b.config() != "" || !strings.Contains(b.desk.Status().Problem, "The previous settings were restored.") {
		t.Errorf("the run that can write it ran %q with the problem %q, want one restart with the configuration of the release", ran, b.desk.Status().Problem)
	}
}

// Restoring a file that did not exist removes it, also when it is gone
// already, and reports one it cannot remove.
func TestRestoreRemovesAFileThatWasNotThere(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	file := kept{Path: filepath.Join(folder, "new")}
	if err := file.restore(nil); err != nil {
		t.Errorf("restoring a file that is gone already: error %v, want none", err)
	}
	// A folder that holds something cannot be removed as a file is.
	if err := os.MkdirAll(filepath.Join(file.Path, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := file.restore(nil); err == nil {
		t.Error("restoring a file that cannot be removed: no error, want one")
	}
}

// A run stopped after it kept a change and before it saved its state leaves
// a state that names the earlier choices. The next run takes the ones in
// force, so the web server is not measured against the earlier policy.
func TestChangeKeptWithoutItsStateIsTakenAsInForce(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	earlier := b.read(filepath.Join(b.paths.Web, stateFile))
	web := system.Defaults().Web
	web.TLS12 = true
	b.save(web)
	b.run(noon.Add(time.Minute))
	b.write(filepath.Join(b.paths.Web, stateFile), earlier)
	ran := b.run(noon.Add(2 * time.Minute))
	if status := b.desk.Status(); strings.Contains(ran, "restart") || status.Problem != "" || status.Web.Active == nil || !status.Web.Active.TLS12 {
		t.Errorf("the run after a lost state ran %q with %+v, want no restart and the choices with TLS 1.2 in force", ran, status.Web)
	}
	if e := b.proved[len(b.proved)-1]; !e.Effective.TLS12 {
		t.Errorf("the web server was checked against %+v, want a policy with TLS 1.2", e.Effective)
	}
}

// The web server answered, but a connection found something other than the
// choices: the change is undone, as for a web server that did not answer.
func TestChangeThatDoesNotServeItsPolicyIsUndone(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	web := system.Defaults().Web
	web.HTTP = system.HTTPOff
	b.save(web)
	b.wrong = "Port 80 accepts connections, but it is disabled."
	ran := b.run(noon.Add(time.Minute))
	problem := b.desk.Status().Problem
	if strings.Count(ran, "rc-service caddy restart") != 2 || b.config() != "" ||
		problem != "Failed to apply the web server change: the web server did not serve what was expected. Port 80 accepts connections, but it is disabled. The previous settings were restored." {
		t.Errorf("a change whose proof failed ran %q and reported %q; want two restarts, no generated file left and the reason", ran, problem)
	}
	if !slices.ContainsFunc(b.proved, func(e expect) bool {
		return e.Effective.HTTP == system.HTTPOff && e.Host == "localhost" && e.Address == "127.0.0.1:443"
	}) {
		t.Errorf("the proofs expected %+v, want one with port 80 off on localhost", b.proved)
	}
}

// Caddy validates the new files where they are staged, so a rejected
// change touches nothing in force.
func TestRejectedChangeTouchesNothingInForce(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.write(b.paths.Options, "caddy_opts=\"the package's\"\n")
	web := system.Defaults().Web
	web.TLS12 = true
	b.save(web)
	b.refuse = true
	ran := b.run(noon)
	if !strings.Contains(ran, filepath.Join(b.paths.Web, stageDir, configFile)) || strings.Contains(ran, "restart") ||
		b.config() != "" || b.read(b.paths.Options) != "caddy_opts=\"the package's\"\n" {
		t.Errorf("a change Caddy rejects ran %q; want the staged file validated, no restart and the files in force unchanged", ran)
	}
	for _, dir := range []string{stageDir, journalDir} {
		if _, err := os.Stat(filepath.Join(b.paths.Web, dir)); err == nil {
			t.Errorf("the folder %s is left after a rejected change", dir)
		}
	}
}

// Caddy validates the certificate that is about to be installed, with its
// key, where they are staged. Validated with the files in force instead, a
// certificate Caddy cannot load would pass, and the web server would not
// start with it.
func TestOfferedCertificateIsValidatedWhereItIsStaged(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", noon)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.desk.Offer(bundle); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(b.paths.Web, stageDir)
	staged := map[string]string{}
	tools := b.tools()
	other := tools.Run
	tools.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "su" && strings.Contains(args[len(args)-1], stage) {
			for _, file := range []string{configFile, "cert.pem", "key.pem"} {
				staged[file] = b.read(filepath.Join(stage, file))
			}
		}
		return other(ctx, name, args...)
	}
	if err := run(context.Background(), b.paths, tools, noon); err != nil {
		t.Fatal(err)
	}
	certificate, key, _ := bundle.PEM()
	if staged["cert.pem"] != string(certificate) || staged["key.pem"] != string(key) {
		t.Errorf("when Caddy validated the change, the staged certificate was %q and its key matched: %v; want the offered certificate and key",
			staged["cert.pem"], staged["key.pem"] == string(key))
	}
	if want := b.desk.Request().Web.CaddyfileWith(filepath.Join(stage, "cert.pem"), filepath.Join(stage, "key.pem")); staged[configFile] != want {
		t.Errorf("when Caddy validated the change, the staged configuration was %q, want the choices with the staged certificate and key: %q", staged[configFile], want)
	}
	if _, err := os.Stat(stage); err == nil {
		t.Error("the staging folder is left after the change")
	}
}

// The inventory asks Caddy which names it accepts, one at a time once the
// whole list fails, and the choices are held to what it accepts.
func TestCapabilitiesLimitTheChoices(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.reject = []string{"secp256r1mlkem768", "secp384r1mlkem1024"}
	b.run(noon)
	caps := b.desk.Status().Web.Capabilities
	if want := []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1", "secp521r1"}; !slices.Equal(caps.Groups, want) ||
		len(caps.Suites) != len(system.Suites) || caps.Caddy != "v2.11.9" || caps.Go != "go1.27.4" || caps.Module != "" {
		t.Fatalf("capabilities: %+v; want groups %v, every suite, Caddy v2.11.9 built with go1.27.4 and no module", caps, want)
	}
	web := system.Defaults().Web
	web.Groups = []string{"secp256r1mlkem768", "secp256r1"}
	b.save(web)
	if ran := b.run(noon.Add(time.Minute)); ran != "" || b.desk.Status().Problem != "Failed to apply the web server change: Caddy does not support the key exchange group NIST P-256 + ML-KEM-768." {
		t.Errorf("a group Caddy rejects ran %q and reported %q, want no program and the group named", ran, b.desk.Status().Problem)
	}
	web.FIPS = system.FIPSRequired
	web.Groups = []string{"x25519mlkem768", "secp256r1"}
	b.save(web)
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" || !strings.Contains(b.desk.Status().Problem, "FIPS mode is unavailable: Caddy has no validated FIPS module.") {
		t.Errorf("FIPS mode on a stock Caddy ran %q and reported %q, want no program and the prerequisite", ran, b.desk.Status().Problem)
	}
}

// What `caddy build-info` says decides whether FIPS mode is offered: the
// module is read from its own setting among the others, and a program built
// with the module off, or with Go's development module, has none.
func TestBuildInfoNamesTheGoVersionAndTheModule(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what, out, goVersion, module string
	}{
		{"no output", "", "", ""},
		{"a program built without the setting", "path\texample.com/caddy\ngo\tgo1.27.4\nbuild\tCGO_ENABLED=0\nbuild\tGOOS=linux\n", "go1.27.4", ""},
		{"a frozen module among other settings", "go\tgo1.27.5\nbuild\t-trimpath=true\nbuild\tGOFIPS140=v1.26.0-cd900eea\nbuild\tGOOS=linux\n", "go1.27.5", "v1.26.0-cd900eea"},
		{"the module turned off", "go\tgo1.27.4\nbuild\tGOFIPS140=off\n", "go1.27.4", ""},
		{"the development module", "go\tgo1.27.4\nbuild\tGOFIPS140=latest\n", "go1.27.4", ""},
	} {
		if goVersion, module := buildInfo(c.out); goVersion != c.goVersion || module != c.module {
			t.Errorf("%s: build-info was read as Go %q with the module %q, want %q and %q", c.what, goVersion, module, c.goVersion, c.module)
		}
	}
}

// Whether a new certificate may shut out the browser that installed it. One
// from the authority that issued the last is trusted wherever that one was,
// so a renewal waits for nobody. A self-signed one, or one from another
// authority, may not be trusted, also where the authority's name alone or
// its key alone is the same.
func TestCertificateFromAnotherAuthorityNarrows(t *testing.T) {
	t.Parallel()
	authority := func(name string, like *testCA) *testCA {
		t.Helper()
		if like == nil {
			return newCA(t, name)
		}
		ca := &testCA{root: like.root, rootKey: like.rootKey, middleKey: like.middleKey}
		ca.middle = ca.sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign}, like.root, like.rootKey, like.middleKey.Public())
		return ca
	}
	ca := authority("Test Intermediate", nil)
	from := func(ca *testCA) []*x509.Certificate {
		t.Helper()
		certificate, _ := ca.issue(t, ecKey(t), acmeName)
		chain, err := certs.ReadChain(certificate)
		if err != nil {
			t.Fatal(err)
		}
		return chain
	}
	selfSigned := func() []*x509.Certificate {
		t.Helper()
		bundle, err := certs.SelfSigned([]string{acmeName}, "", noon)
		if err != nil {
			t.Fatal(err)
		}
		return []*x509.Certificate{bundle.Leaf}
	}
	inForce := from(ca)
	for _, c := range []struct {
		what             string
		installed, chain []*x509.Certificate
		narrows          bool
	}{
		{"the certificate in force", inForce, inForce, false},
		{"a renewal from the same authority", inForce, from(ca), false},
		{"the first certificate that can be read", nil, from(ca), true},
		{"a self-signed certificate after one of the same name", selfSigned(), selfSigned(), true},
		{"an authority of the same name with another key", inForce, from(authority("Test Intermediate", nil)), true},
		{"an authority of another name with the same key", inForce, from(authority("Renamed Intermediate", ca)), true},
	} {
		st := &state{}
		next, err := st.inForce(Paths{}).Resolve(st.Capabilities, first(c.chain))
		if err != nil {
			t.Fatal(err)
		}
		if narrows := st.narrows(Paths{}, next, c.installed, c.chain); narrows != c.narrows {
			t.Errorf("%s: the change waits for a browser: %v, want %v", c.what, narrows, c.narrows)
		}
	}
}

// With a Caddy built with a validated module, FIPS mode is applied, and a
// connection proves the module refuses what its approved mode refuses.
func TestFIPSModeIsProvenInForce(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.info = validatedInfo
	b.run(noon)
	if caps := b.desk.Status().Web.Capabilities; caps.FIPSReady() != "" || caps.Certificate() != "5581" {
		t.Fatalf("a Caddy built with a validated module: %q, certificate %q; want FIPS ready with certificate 5581", caps.FIPSReady(), caps.Certificate())
	}
	web := system.Defaults().Web
	web.FIPS, web.Groups = system.FIPSRequired, []string{"x25519mlkem768", "secp256r1", "secp384r1"}
	b.save(web)
	b.weak = true
	b.run(noon.Add(time.Minute))
	if problem := b.desk.Status().Problem; !strings.Contains(problem, "not in its approved mode") || !strings.Contains(problem, "restored") || strings.Contains(b.read(b.paths.Options), "caddy_fips=on") {
		t.Errorf("FIPS mode whose module accepts ChaCha20: %q with the options %q, want the change undone", problem, b.read(b.paths.Options))
	}
	b.weak = false
	b.save(web)
	ran := b.run(noon.Add(2 * time.Minute))
	status := b.desk.Status()
	const client = "openssl s_client -connect 127.0.0.1:443 -servername localhost -tls1_3 -groups X25519MLKEM768:secp256r1:secp384r1 -ciphersuites "
	if !strings.Contains(ran, "GODEBUG=fips140=on caddy validate") || !strings.Contains(ran, client+"TLS_AES_128_GCM_SHA256 -brief\n"+client+"TLS_CHACHA20_POLY1305_SHA256 -brief") ||
		status.Problem != "" || status.Web.Pending == nil || status.Web.Verified.Checks != 11 || !strings.HasSuffix(b.read(b.paths.Options), "\ncaddy_fips=on\n") {
		t.Errorf("FIPS mode ran %q with %+v and the options %q; want the configuration validated in that mode, AES-GCM and then ChaCha20 offered, no problem, the change waiting for a browser, eleven checks and the mode in the options",
			ran, status.Web, b.read(b.paths.Options))
	}
}

// validatedInfo is what a Caddy built with a validated module says of its
// build.
const validatedInfo = "go\tgo1.27.5\nbuild\tGOFIPS140=v1.26.0-cd900eea\n"

// Only the server's refusal of ChaCha20 to a client that connects otherwise
// shows approved mode. A client that is missing, cannot connect at all or
// fails for a reason of its own shows nothing.
func TestApprovedModeNeedsTheServersRefusal(t *testing.T) {
	t.Parallel()
	refused, failed := "SSL routines:ssl/tls alert handshake failure:SSL alert number 40\n", errors.New("exit status 1")
	for what, c := range map[string]struct {
		control, output string
		connects        error
		err             error
		want            string
	}{
		"the refusal":                         {"", refused, nil, failed, ""},
		"a server that accepts it":            {"", "Ciphersuite: TLS_CHACHA20_POLY1305_SHA256\n", nil, nil, "not in its approved mode"},
		"a client that is not installed":      {"", "", exec.ErrNotFound, exec.ErrNotFound, "AES-GCM failed to connect: " + exec.ErrNotFound.Error()},
		"a server that refuses every client":  {refused, refused, failed, failed, "AES-GCM failed to connect: SSL routines"},
		"a client that then fails by itself":  {"", "s_client: unknown option\n", nil, failed, "without the web server's refusal: s_client: unknown option"},
		"a refusal for another reason":        {"", "SSL alert number 80\n", nil, failed, "without the web server's refusal: SSL alert number 80"},
		"a client that then runs out of time": {"", "", nil, context.DeadlineExceeded, "without the web server's refusal: " + context.DeadlineExceeded.Error()},
	} {
		tools := toolset{Run: func(ctx context.Context, _ string, args ...string) (string, error) {
			if _, limited := ctx.Deadline(); !limited {
				t.Errorf("%s: the client runs without a time limit", what)
			}
			if slices.Contains(args, "TLS_AES_128_GCM_SHA256") {
				return c.control, c.connects
			}
			return c.output, c.err
		}}
		e := expect{Host: "localhost", Address: "127.0.0.1:443", Effective: system.Effective{FIPS: true, Groups: []string{"secp256r1"}}}
		if got := unapproved(t.Context(), tools, e); (got == "") != (c.want == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", what, got, c.want)
		}
	}
}

// Choices that FIPS mode allows already make the same configuration with it
// and without it. Requiring the mode is a change all the same: it is proven,
// and in force only then.
func TestFIPSModeAloneIsAChange(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.info = validatedInfo
	web := system.Defaults().Web
	web.Groups = []string{"x25519mlkem768", "secp256r1", "secp384r1"}
	b.save(web)
	b.run(noon)
	if err := b.desk.Confirm(1); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(time.Minute))
	allowed := b.config()

	web.FIPS = system.FIPSRequired
	b.save(web)
	b.weak = true
	if b.run(noon.Add(2 * time.Minute)); !strings.Contains(b.desk.Status().Problem, "not in its approved mode") || b.desk.Status().Web.Active.FIPS != "" {
		t.Errorf("FIPS mode alone, whose module accepts ChaCha20: %+v, want the problem and the mode not in force", b.desk.Status())
	}
	// Without the mode, the same configuration is no failed change.
	web.FIPS = ""
	b.save(web)
	if b.run(noon.Add(3 * time.Minute)); b.desk.Status().Problem != "" {
		t.Errorf("the same choices without FIPS mode: problem %q, want none", b.desk.Status().Problem)
	}
	b.weak, web.FIPS = false, system.FIPSRequired
	b.save(web)
	b.run(noon.Add(4 * time.Minute))
	if status := b.desk.Status(); status.Problem != "" || status.Web.Active.FIPS != system.FIPSRequired || b.config() != allowed {
		t.Errorf("FIPS mode alone: %+v, want the mode in force with the same configuration", status)
	}
}

// The program that is installed is the one that must serve. An earlier one
// that did not end, or no process at all, is found whatever the connections
// show. Only a process of the web server's supervisor counts: another one of
// that name could otherwise keep every new build from being accepted.
func TestInstalledProgramMustBeTheOneThatServes(t *testing.T) {
	t.Parallel()
	for want, change := range map[string]func(*box){
		"": func(b *box) {
			b.process("7", "1", b.paths.Stock)
			b.process("12", "411", b.paths.Stock)
			b.process("9", "41", filepath.Join(b.paths.Data, "ended"))
		},
		"The web server's process runs another program than the installed one.": func(b *box) { b.process("42", "41", b.paths.Stock) },
		"The web server's supervisor has no process.":                           func(b *box) { b.process("42", "1", b.paths.Caddy) },
	} {
		b := newBox(t)
		b.write(b.paths.Stock, "Alpine's web server\n")
		change(b)
		b.run(noon)
		if verified := b.desk.Status().Web.Verified; verified == nil || verified.Problem != want || (want == "") != (len(b.proved) == 1) {
			t.Errorf("verification with %d connections: %+v, want the problem %q, found before a connection", len(b.proved), verified, want)
		}
	}
	b := newBox(t)
	if err := os.Remove(b.paths.Caddy); err != nil {
		t.Fatal(err)
	}
	if b.run(noon); b.desk.Status().Web.Verified.Problem != "The web server's program is missing." || b.read(b.paths.Options) != "" {
		t.Errorf("without any program: %+v and the options %q, want that it is missing, and no options where nothing was chosen", b.desk.Status().Web.Verified, b.read(b.paths.Options))
	}
}

// Until the update run has built the web server, Alpine's runs, and the page
// names that one's version and capabilities.
func TestAlpinesWebServerServesUntilOneIsBuilt(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.write(b.paths.Stock, "Alpine's web server\n")
	if err := os.Remove(b.paths.Caddy); err != nil {
		t.Fatal(err)
	}
	b.process("42", "41", b.paths.Stock)
	b.run(noon)
	status := b.desk.Status()
	stock := fmt.Sprintf("%x", sha256.Sum256([]byte("Alpine's web server\n")))
	if caps := status.Web.Capabilities; caps.Caddy != "v2.11.9" || caps.Build != "" || caps.SHA256 != stock || status.Web.Verified.Problem != "" {
		t.Errorf("with Alpine's web server only: %+v, want its version and digest, no build name and no problem", status)
	}
	name := "v2.12.0-go1.27.5+v4_0a1b2c3d"
	build := filepath.Join(b.paths.Data, "builds", name, "caddy")
	b.write(build, "a build\n")
	if err := os.Symlink(build, b.paths.Caddy); err != nil {
		t.Fatal(err)
	}
	b.version = "v2.12.0 h1:def=\n"
	b.process("42", "41", b.paths.Caddy)
	b.run(noon.Add(time.Minute))
	status = b.desk.Status()
	if caps := status.Web.Capabilities; caps.Caddy != "v2.12.0" || caps.Build != name || caps.SHA256 != digestOf(build) || status.Web.Verified.Problem != "" {
		t.Errorf("after the first build: %+v, want its version, name and digest and no problem", status)
	}
}

// required returns a box in which FIPS mode is required, confirmed and in
// force since noon.
func required(t *testing.T) (*box, system.Web) {
	t.Helper()
	b := newBox(t)
	b.info = validatedInfo
	web := system.Defaults().Web
	web.FIPS, web.Groups = system.FIPSRequired, []string{"x25519mlkem768", "secp384r1"}
	b.save(web)
	b.run(noon.Add(-time.Minute))
	if err := b.desk.Confirm(1); err != nil {
		t.Fatal(err)
	}
	b.run(noon)
	if status := b.desk.Status(); status.Problem != "" || status.Web.Pending != nil || status.Web.Active.FIPS != system.FIPSRequired {
		t.Fatalf("FIPS mode after its confirmation: %+v, want it in force", status)
	}
	return b, web
}

// What the web server starts from may be lost in part or as a whole, with the
// saved state, and beside any request. What is left puts the choices back in
// force without a confirmation, FIPS mode among them. The trouble is that the
// web server started without the files, and that the service does not answer
// for two runs. With a request that is gone, all choices go back to the
// defaults, and so they do with the next request after a damaged one.
func TestLostFilesChangeNothingInForce(t *testing.T) {
	t.Parallel()
	for _, fips := range []bool{false, true} {
		for _, lost := range []string{"", "options", "config", "host", "state", "options config", "options state", "config host state"} {
			for _, request := range []string{"kept", "refused", "damaged", "removed", "removed before"} {
				for _, trouble := range []bool{false, true} {
					when := fmt.Sprintf("FIPS mode %t, lost %q, the request %s, trouble %t", fips, lost, request, trouble)
					b, web := required(t)
					if !fips {
						b = newBox(t)
						web = system.Defaults().Web
						web.TLS12, web.Restrict, web.Names = true, true, []string{"visitor.example.com"}
						b.save(web)
						b.run(noon.Add(-time.Minute))
						if err := b.desk.Confirm(1); err != nil {
							t.Fatal(err)
						}
						b.run(noon)
					}
					saved, wants := filepath.Join(b.paths.Data, system.Folder, system.RequestFile), web
					switch request {
					case "refused":
						b.refuse = true
						web.HTTP3 = true
						b.save(web)
					case "damaged":
						b.write(saved, "{")
					case "removed", "removed before":
						wants = system.Defaults().Web
						if err := os.Remove(saved); err != nil {
							t.Fatal(err)
						}
					}
					if request == "refused" || request == "removed before" {
						b.run(noon.Add(time.Minute))
					}
					for _, file := range strings.Fields(lost) {
						if err := os.Remove(map[string]string{"options": b.paths.Options, "config": filepath.Join(b.paths.Web, configFile), "host": filepath.Join(b.paths.Web, hostFile), "state": filepath.Join(b.paths.Web, stateFile)}[file]); err != nil {
							t.Fatal(err)
						}
					}
					if trouble {
						b.serves, b.mode = "", ""
					}
					ran := ""
					for i, minute := range []int{2, 3, 4, 5, 6, 7, 8, 60, 61} {
						if b.down = trouble && i < 2; b.serves == "" {
							_ = b.start()
						}
						ran = b.run(noon.Add(time.Duration(minute) * time.Minute))
					}
					modes := map[string]string{"": "off", system.FIPSRequired: "on"}
					status, config := b.desk.Status(), b.config()
					if active := status.Web.Active; strings.Contains(ran, "restart") || status.Web.Pending != nil || active == nil || active.FIPS != wants.FIPS || b.mode != modes[wants.FIPS] || config == "" || b.serves != config {
						t.Errorf("%s: the last run ran %q with %+v waiting and %+v in force, and the web server is in FIPS mode %q with the generated configuration %t; want no restart, nothing waiting, and what was in force served",
							when, ran, status.Web.Pending, active, b.mode, config != "" && b.serves == config)
					}
					if host := b.read(filepath.Join(b.paths.Web, hostFile)); config != wants.Caddyfile() || host != checkedHost(wants)+"\n" {
						t.Errorf("%s: left another configuration than that of %+v, or the health check at %q", when, wants, host)
					}
					b.refuse = false
					if request == "damaged" {
						wants = system.Defaults().Web
					}
					if err := b.desk.CheckNow(); err != nil {
						t.Fatal(err)
					}
					b.run(noon.Add(62 * time.Minute))
					if active := b.desk.Status().Web.Active; active == nil || active.FIPS != wants.FIPS || b.mode != modes[wants.FIPS] || b.config() != wants.Caddyfile() {
						t.Errorf("%s: a check for updates left %+v in force and the web server in FIPS mode %q, want %+v", when, active, b.mode, wants)
					}
				}
			}
		}
	}
}

// Without the root job's folder, the last answer does not make a change of
// one that no browser had confirmed, nor of the defaults that every
// installation starts with.
func TestLostStateKeepsNoUnconfirmedChange(t *testing.T) {
	t.Parallel()
	b, choices, _ := waiting(t)
	if err := os.RemoveAll(b.paths.Web); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(2 * time.Minute))
	if b.desk.Status().Web.Pending == nil || b.config() != choices.Caddyfile() {
		t.Errorf("after the folder was lost, choices that waited for a confirmation left %+v, want them waiting again", b.desk.Status().Web)
	}

	b = newBox(t)
	b.run(noon)
	if err := os.RemoveAll(b.paths.Web); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(time.Minute)); ran != "" || b.config() != "" {
		t.Errorf("after an installation without choices lost the folder, the run ran %q and wrote a configuration: %t; want neither", ran, b.config() != "")
	}
}

// A removed request ends FIPS mode with the other choices. Where that is cut
// short, the next run finishes it. Where the defaults do not come into force,
// the mode stays with the rest until they are tried again.
func TestRemovedRequestEndsFIPSMode(t *testing.T) {
	t.Parallel()
	for _, trouble := range []string{"none", "cut short", "no answer"} {
		b, web := required(t)
		if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
			t.Fatal(err)
		}
		if trouble == "cut short" {
			config := filepath.Join(b.paths.Web, configFile)
			if _, _, err := begin(b.paths, &state{Active: b.desk.Status().Web.Active}, 0, system.Defaults().Web, []kept{{Path: config}, {Path: b.paths.Options}}); err != nil {
				t.Fatal(err)
			}
			b.write(config, "half of the def")
		}
		wants, mode := system.Defaults().Web, "off"
		if b.down = trouble == "no answer"; b.down {
			wants, mode = web, "on"
		}
		for minute := 1; minute < 5; minute++ {
			b.run(noon.Add(time.Duration(minute) * time.Minute))
			b.down = false
			if status := b.desk.Status(); (status.Problem != "") != (mode == "on") || status.Web.Pending != nil || status.Web.Active.FIPS != wants.FIPS || b.mode != mode || b.serves != wants.Caddyfile() {
				t.Errorf("trouble %q, minute %d after the request was removed: %+v and the web server in FIPS mode %q, want it %s", trouble, minute, status, b.mode, mode)
			}
		}
		b.run(noon.Add(time.Hour))
		if status := b.desk.Status(); status.Problem != "" || status.Web.Active.FIPS != "" || b.mode != "off" || b.serves != system.Defaults().Web.Caddyfile() || !strings.HasSuffix(b.read(b.paths.Options), "\ncaddy_fips=off\n") {
			t.Errorf("trouble %q, an hour later: %+v with the options %q, want the defaults without FIPS mode", trouble, status, b.read(b.paths.Options))
		}
	}
}

// Where no web server is left, perhaps because none serves in FIPS mode, what
// is built next must serve in it, also beside a request that cannot be read.
// Only once the request is removed is the build judged without the mode, and
// then the defaults follow, which could not be applied before.
func TestRemovedRequestEndsFIPSModeWithoutAWebServer(t *testing.T) {
	t.Parallel()
	for _, request := range []string{"kept", "damaged", "removed"} {
		b, _ := required(t)
		if err := os.Remove(b.paths.Caddy); err != nil {
			t.Fatal(err)
		}
		saved := filepath.Join(b.paths.Data, system.Folder, system.RequestFile)
		wants, mode := system.FIPSRequired, "on"
		switch request {
		case "damaged":
			b.write(saved, "{")
		case "removed":
			wants, mode = "", "off"
			if err := os.Remove(saved); err != nil {
				t.Fatal(err)
			}
		}
		b.refuse, b.down = true, true
		b.run(noon.Add(time.Minute))
		if status := b.desk.Status(); (status.Problem == "") != (request == "kept") || status.Web.Active.FIPS != wants || !strings.HasSuffix(b.read(b.paths.Options), "\ncaddy_fips="+mode+"\n") {
			t.Errorf("without a web server, the request %s: %+v with the options %q, want the mode %s", request, status, b.read(b.paths.Options), mode)
		}
		if ran := b.run(noon.Add(2 * time.Minute)); strings.Contains(ran, "validate") {
			t.Errorf("the run after that, the request %s, ran %q, want no further attempt without a program", request, ran)
		}
		b.refuse, b.down, b.weak = false, false, true
		b.write(b.paths.Caddy, "the next build of the web server\n")
		b.serves, b.mode = b.config(), mode
		if judged, proven := b.ask("verify", b.paths.Caddy), b.ask("verify"); judged != "" || (proven == "") != (mode == "off") {
			t.Errorf("a build that serves only without the mode, the request %s: %q and %q, want it accepted exactly while the mode is off", request, judged, proven)
		}
		if b.run(noon.Add(3 * time.Minute)); mode == "on" {
			continue
		}
		if status := b.desk.Status(); status.Problem != "" || status.Web.Verified.Problem != "" || status.Web.Active.FIPS != "" || b.config() != system.Defaults().Web.Caddyfile() {
			t.Errorf("after the build: %+v, want the defaults in force without FIPS mode", status)
		}
	}
}

// Caddy may have started without the mode since the line that states it was
// lost, so the line is not only written again.
func TestLostFIPSModeIsStatedWithARestart(t *testing.T) {
	t.Parallel()
	b, _ := required(t)
	// The saved state alone is no such loss: the web server's own files say
	// what is in force, and nobody has to confirm it again.
	if err := os.Remove(filepath.Join(b.paths.Web, stateFile)); err != nil {
		t.Fatal(err)
	}
	ran := b.run(noon)
	if status := b.desk.Status(); strings.Contains(ran, "restart") || status.Problem != "" || status.Web.Pending != nil ||
		status.Web.Active == nil || status.Web.Active.FIPS != system.FIPSRequired {
		t.Errorf("after the saved state was lost, the run ran %q with %+v, want no restart and FIPS mode in force", ran, status)
	}

	stated := b.read(b.paths.Options)
	if err := os.Remove(b.paths.Options); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(time.Minute)); strings.Count(ran, "rc-service caddy restart") != 1 || b.mode != "on" || b.read(b.paths.Options) != stated || b.desk.Status().Problem != "" {
		t.Errorf("after the options file was lost, the run ran %q and left %q, want one restart, in the mode that is required", ran, b.read(b.paths.Options))
	}
}

// A request removed while a change waits for its confirmation ends FIPS mode,
// too, whether that change turned the mode on or was made under it.
func TestRemovedRequestEndsFIPSModeDuringAChange(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.info = validatedInfo
	web := system.Defaults().Web
	web.FIPS, web.Groups = system.FIPSRequired, []string{"secp256r1"}
	b.save(web)
	b.run(noon)
	if b.desk.Status().Web.Pending == nil {
		t.Fatal("requiring FIPS mode did not wait for a browser")
	}
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(time.Minute))
	if status := b.desk.Status(); status.Problem != "" || status.Web.Active.FIPS != "" || b.config() != system.Defaults().Web.Caddyfile() {
		t.Errorf("after an unconfirmed change to FIPS mode lost its request: %+v, want the defaults without it", status)
	}

	b, web = required(t)
	web.Groups = []string{"secp384r1"}
	b.save(web)
	b.run(noon.Add(time.Minute))
	if b.desk.Status().Web.Pending == nil {
		t.Fatal("taking a group away did not wait for a browser")
	}
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(2 * time.Minute))
	if status := b.desk.Status(); status.Problem != "" || status.Web.Active.FIPS != "" || b.mode != "off" || b.config() != system.Defaults().Web.Caddyfile() {
		t.Errorf("after an unconfirmed change under FIPS mode lost its request: %+v, want the defaults without it", status)
	}
}

// The options file keeps what an operator wrote there, before the lines that
// state the choices, so that these count. A line that states the mode
// otherwise is put right, with a restart.
func TestOptionsKeepAnOperatorsLines(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.write(b.paths.Options, "GODEBUG=gctrace=1\ncaddy_opts=\"--config /srv/other\"\ncaddy_fips=\"on\"\nrc_ulimit=\"-n 9000\"")
	web := system.Defaults().Web
	web.HTTP3 = true
	b.save(web)
	b.run(noon)
	want := "GODEBUG=gctrace=1\ncaddy_opts=\"--config /srv/other\"\nrc_ulimit=\"-n 9000\"\n" +
		"# Written by Belvedere (visitor system). Caddy runs the configuration\n# that is made from the choices on the Web server page.\n" +
		"caddy_opts=\"--config " + filepath.Join(b.paths.Web, configFile) + " --adapter caddyfile\"\ncaddy_fips=off\n"
	if got := b.read(b.paths.Options); got != want || b.desk.Status().Problem != "" {
		t.Errorf("the options after a change:\n%s\nwant the operator's lines and then the choices':\n%s", got, want)
	}
	if ran := b.run(noon.Add(time.Minute)); ran != "" {
		t.Errorf("a run with nothing to change ran %q, want no program", ran)
	}
	b.write(b.paths.Options, want+"caddy_fips=on\n")
	if ran := b.run(noon.Add(2 * time.Minute)); !strings.HasSuffix(ran, "rc-service caddy restart") || b.read(b.paths.Options) != want {
		t.Errorf("with FIPS mode stated after the choices, the run ran %q and left the options\n%s\nwant a restart with the choices last", ran, b.read(b.paths.Options))
	}
}

// Off is off also where nothing was ever chosen: an options file that states
// FIPS mode beside a request without it is put right.
func TestStatedFIPSModeFollowsTheRequest(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.write(b.paths.Options, "caddy_fips=on\n")
	b.save(system.Defaults().Web)
	if ran := b.run(noon); !strings.HasSuffix(ran, "rc-service caddy restart") || !strings.HasSuffix(b.read(b.paths.Options), "\ncaddy_fips=off\n") {
		t.Errorf("the defaults beside a stated FIPS mode ran %q and left the options %q, want a restart and the mode off", ran, b.read(b.paths.Options))
	}
	b = newBox(t)
	b.write(b.paths.Options, "rc_ulimit=\"-n 9000\"\n")
	b.save(system.Defaults().Web)
	if ran := b.run(noon); ran != "" || b.read(b.paths.Options) != "rc_ulimit=\"-n 9000\"\n" {
		t.Errorf("the defaults beside an operator's options ran %q and left %q, want no program and the file as it was", ran, b.read(b.paths.Options))
	}
}

// FIPS mode that an earlier release put in force is stated in the options
// file before the web server is replaced, also while the web server cannot
// be changed: the update run's build starts in the mode that is stated there.
func TestFIPSModeOfAnEarlierReleaseIsStated(t *testing.T) {
	t.Parallel()
	b, web := required(t)
	earlier := strings.TrimSuffix(b.read(b.paths.Options), "caddy_fips=on\n")
	b.write(b.paths.Options, earlier)
	b.older(filepath.Join(b.paths.Web, configFile))
	b.info = "go\tgo1.27.4\nbuild\tGOFIPS140=v1.26.0\n"
	b.write(b.paths.Caddy, "a program whose module is not named exactly\n")
	b.run(noon.Add(time.Minute))
	if status := b.desk.Status(); b.mode != "on" || b.read(b.paths.Options) != earlier+"caddy_fips=on\n" ||
		!strings.Contains(status.Problem, "FIPS mode is unavailable: FIPS module v1.26.0 is not validated.") || status.Web.Active.FIPS != web.FIPS {
		t.Errorf("the run left %+v, the web server in FIPS mode %q and the options %q; want the mode stated and in force, and the problem named", status, b.mode, b.read(b.paths.Options))
	}
}

// Deleting the request file is the way back from choices that shut every
// browser out, so the defaults wait for no confirmation.
func TestRemovedRequestRestoresDefaultsWithoutConfirmation(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	web := system.Defaults().Web
	web.Groups = []string{"x25519mlkem768"}
	web.PQC = system.PQCRequire
	b.save(web)
	b.run(noon.Add(time.Minute))
	if b.desk.Status().Web.Pending == nil {
		t.Fatal("requiring post-quantum key exchange did not wait for a browser")
	}
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(2 * time.Minute))
	status := b.desk.Status()
	if b.config() != system.Defaults().Web.Caddyfile() || status.Web.Pending != nil || status.Problem != "" {
		t.Errorf("after the request file was removed: %+v; want the defaults in force, nothing waiting and no problem", status)
	}
	if b.run(noon.Add(10*time.Minute)) != "" || b.config() != system.Defaults().Web.Caddyfile() {
		t.Error("the defaults were undone after the deadline of the change they replaced")
	}
}

// So it is when the defaults are what no browser confirmed before.
func TestRemovedRequestRestoresDefaultsThatWereRefused(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	web := system.Defaults().Web
	web.TLS12 = true
	b.save(web)
	b.run(noon)
	defaults, err := system.Defaults().Web.Clean()
	if err != nil {
		t.Fatal(err)
	}
	b.save(defaults)
	b.run(noon.Add(time.Minute))
	b.run(noon.Add(5 * time.Minute))
	if status := b.desk.Status(); b.config() == defaults.Caddyfile() || !strings.Contains(status.Problem, "no browser confirmed it") {
		t.Fatalf("defaults that no browser confirmed: %+v, want the earlier choices in force", status)
	}
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	// A web server that does not start with them is not restarted every
	// minute.
	b.down = true
	b.run(noon.Add(6 * time.Minute))
	b.down = false
	if ran, status := b.run(noon.Add(59*time.Minute)), b.desk.Status(); ran != "" || !strings.Contains(status.Problem, "the web server did not respond") {
		t.Errorf("the run after defaults that the web server did not start with ran %q with the status %+v, want no program and that problem", ran, status)
	}
	// Nobody can ask for another attempt, so there is one at every hour.
	b.run(noon.Add(time.Hour))
	if status := b.desk.Status(); b.config() != defaults.Caddyfile() || status.Web.Pending != nil || status.Problem != "" {
		t.Errorf("after the request file was removed: %+v; want the defaults in force, nothing waiting and no problem", status)
	}
}

// The web server is proven again when the program starts again, and every
// hour. A failure is reported and changes nothing.
func TestServedPolicyIsProvenAgain(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	if len(b.proved) != 1 || b.desk.Status().Web.Verified == nil {
		t.Fatalf("the first run proved %d times, want once, with the result in the status", len(b.proved))
	}
	b.run(noon.Add(time.Minute))
	b.write(b.paths.Process, "51\n")
	b.process("52", "51", b.paths.Caddy)
	b.run(noon.Add(2 * time.Minute))
	b.run(noon.Add(3 * time.Minute))
	if len(b.proved) != 2 {
		t.Errorf("after Caddy started again, the runs proved %d times in all, want twice", len(b.proved))
	}
	proven := noon.Add(2 * time.Minute)
	if b.run(proven.Add(time.Hour - time.Nanosecond)); len(b.proved) != 2 {
		t.Errorf("within the hour after the last proof, the runs proved %d times in all, want twice", len(b.proved))
	}
	b.wrong = "A client that offers only x25519 could not connect."
	if ran := b.run(proven.Add(time.Hour)); ran != "" || len(b.proved) != 3 {
		t.Errorf("a run an hour later ran %q and proved %d times in all; want no program and three", ran, len(b.proved))
	}
	if status := b.desk.Status(); status.Problem != "" || status.Web.Verified.Problem != b.wrong {
		t.Errorf("a failed proof outside a change: %+v, want no problem and the proof's reason", status)
	}
	// A failure is proven again the next minute, so one that passes clears
	// the alert at once.
	b.wrong = ""
	b.run(proven.Add(time.Hour + time.Minute))
	if verified := b.desk.Status().Web.Verified; len(b.proved) != 4 || verified.Problem != "" {
		t.Errorf("the minute after a failed proof: proved %d times in all, result %+v; want four, and no problem", len(b.proved), verified)
	}
	// A proof that the clock dates in the future says nothing of the hour to
	// come: a clock that was set back does not hold the next proof back.
	if b.run(proven); len(b.proved) != 5 {
		t.Errorf("a run an hour before the last proof: proved %d times in all, want five", len(b.proved))
	}
}

// The alert for a certificate that expires soon is the root job's, relative
// to the certificate's lifetime.
func TestStatusReportsCertificateWithinItsWarning(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", noon.AddDate(-2, 0, 20))
	if err != nil {
		t.Fatal(err)
	}
	certificate, _, _ := bundle.PEM()
	b.write(b.paths.Certificate, string(certificate))
	b.run(noon)
	if !b.desk.Status().Web.Expiring {
		t.Error("a certificate of two years with 20 days left is not reported as expiring")
	}
}

// State without the choices in force takes the request's, so the first
// change after the upgrade compares with what it runs.
func TestUpgradeTakesTheRequestAsTheChoicesInForce(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	web := system.Defaults().Web
	web.TLS12 = true
	b.save(web)
	b.write(filepath.Join(b.paths.Web, configFile), "an older release's text\n")
	b.write(filepath.Join(b.paths.Web, stateFile), `{"serial": 1}`)
	if ran := b.run(noon); !strings.Contains(ran, "restart") || b.desk.Status().Web.Pending != nil {
		t.Errorf("the first run after the upgrade ran %q and left %+v waiting; want the text renewed without a confirmation", ran, b.desk.Status().Web.Pending)
	}
	if _, err := os.Stat(filepath.Join(b.paths.Web, journalDir)); err == nil {
		t.Error("a journal is left after a change that needed no confirmation")
	}
}

// Where the new text of the choices in force cannot be served at first, the
// problem that the pages show goes with the attempt that works.
func TestUpgradeForgetsAFirstAttemptThatFailed(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	web := system.Defaults().Web
	web.TLS12 = true
	b.save(web)
	b.run(noon)
	b.older(filepath.Join(b.paths.Web, configFile))
	b.down = true
	if b.run(noon.Add(time.Minute)); b.desk.Status().Problem == "" {
		t.Error("the first attempt, without an answer, reported no problem")
	}
	b.down = false
	b.run(noon.Add(2 * time.Minute))
	if status := b.desk.Status(); b.config() != web.Caddyfile() || status.Problem != "" || !status.Since.IsZero() {
		t.Errorf("the second attempt left the choices in this release's text: %t, with the problem %q since %v; want them, and no problem", b.config() == web.Caddyfile(), status.Problem, status.Since)
	}
}

// A web server that failed here can work with other settings or another
// certificate, so the update run's record of those that did is deleted with
// the change that is put in force, and only then. What an operator holds back
// stays.
func TestChangeForgetsWebServersThatFailed(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	record := filepath.Join(b.paths.Answers, "failed.caddy")
	const held = "v2.13.0\nv2.11.9 go1.27.5_4e5f6a7b\n"
	b.write(record, "v2.12.0 go1.27.5_0a1b2c3d No answer.\n"+held)
	web := system.Defaults().Web
	web.TLS12 = true
	b.save(web)
	b.down = true
	b.run(noon)
	if !strings.Contains(b.read(record), "v2.12.0") {
		t.Error("a change that was undone deleted the record")
	}
	b.down = false
	b.save(web)
	b.run(noon.Add(time.Minute))
	if left := b.read(record); left != held || b.desk.Status().Problem != "" {
		t.Errorf("a change in force left the record %q, want what an operator holds back, %q", left, held)
	}
}

// older makes the configuration in a file what a release that writes it
// differently would have left. A record is given for a release before 0.30,
// which named the choices it tried by the text it wrote for them.
func (b *box) older(config string, record ...string) {
	b.t.Helper()
	b.write(config, "# An older release's text.\n"+b.read(config))
	for _, path := range record {
		b.write(path, strings.ReplaceAll(b.read(path), digest(b.desk.Request().Web), "older"))
	}
}

// waiting returns a box in which choices that no browser will confirm wait
// for one until four minutes past noon. runs performs the run of a minute in
// which the choices before them are in force: it checks the restarts of the
// web server, their text, and that the problem is kept.
func waiting(t *testing.T) (b *box, choices system.Web, runs func(minute, restarts int, when string)) {
	t.Helper()
	b = newBox(t)
	inForce := system.Defaults().Web
	inForce.HTTP3 = true
	b.save(inForce)
	b.run(noon)
	choices = inForce
	choices.Groups = []string{"x25519mlkem768"}
	b.save(choices)
	b.run(noon.Add(time.Minute))
	return b, choices, func(minute, restarts int, when string) {
		t.Helper()
		ran := b.run(noon.Add(time.Duration(minute) * time.Minute))
		if status := b.desk.Status(); strings.Count(ran, "rc-service caddy restart") != restarts || b.config() != inForce.Caddyfile() ||
			status.Web.Pending != nil || !strings.Contains(status.Problem, "no browser confirmed it") {
			t.Errorf("%s ran %q with %+v and the configuration\n%s\nwant %d restarts, the choices in force in this release's text, and the problem kept",
				when, ran, status, b.config(), restarts)
		}
	}
}

// A release that writes the configuration differently does not try choices
// again that failed or went unconfirmed under the one before, also when the
// first request it finds is a new one of another kind. It brings the text of
// those in force up to date, once.
func TestUpgradeLeavesChoicesThatFailed(t *testing.T) {
	t.Parallel()
	b, refused, runs := waiting(t)
	config, journal := filepath.Join(b.paths.Web, configFile), filepath.Join(b.paths.Web, journalDir)
	other := func() {
		t.Helper()
		if err := b.desk.SaveUpdates(system.Updates{Hour: 2, Days: []string{"sat"}}); err != nil {
			t.Fatal(err)
		}
	}
	b.older(filepath.Join(journal, "0"), filepath.Join(journal, journalFile))
	runs(5, 2, "the first run, which finds the deadline passed")
	runs(6, 0, "the second run")
	b.older(config, filepath.Join(b.paths.Web, stateFile))
	runs(7, 1, "the first run after an upgrade from a release before 0.30")
	other()
	runs(8, 0, "a request of another kind")
	b.older(config)
	other()
	runs(9, 1, "the first run after an upgrade, with a request of another kind")
	b.save(refused)
	if b.run(noon.Add(10 * time.Minute)); b.desk.Status().Web.Pending == nil {
		t.Error("the same choices saved again were not tried again")
	}
	runs(13, 1, "the run after their deadline")

	b.older(config)
	b.down = true
	upgraded := noon.Add(14 * time.Minute)
	ran := b.run(upgraded)
	problem := b.desk.Status().Problem
	if strings.Count(ran, "restart") != 2 || !strings.HasPrefix(problem, "Failed to apply the web server change: the web server did not respond.") {
		t.Errorf("a new text that the web server does not start with ran %q and reported %q; want it tried and undone, and that problem", ran, problem)
	}
	b.down = false
	ran = b.run(upgraded.Add(time.Minute))
	if status := b.desk.Status(); ran != "" || status.Problem != problem || !status.Since.Equal(upgraded) {
		t.Errorf("the run after it ran %q and reported %+v, want the text not tried again and the problem kept, with the time of that attempt", ran, status)
	}
}

// Choices that wait for a confirmation during an upgrade are renewed with a
// new deadline. Once that has passed, those in force before them are renewed
// too: the journal holds them in the older release's text.
func TestUpgradeRenewsWhatAnUnconfirmedChangeRestores(t *testing.T) {
	t.Parallel()
	b, choices, runs := waiting(t)
	b.older(filepath.Join(b.paths.Web, configFile))
	b.older(filepath.Join(b.paths.Web, journalDir, "0"))
	ran := b.run(noon.Add(3 * time.Minute))
	if pending := b.desk.Status().Web.Pending; strings.Count(ran, "restart") != 1 || b.config() != choices.Caddyfile() || pending == nil || !pending.Deadline.Equal(noon.Add(6*time.Minute)) {
		t.Errorf("the first run after the upgrade ran %q with %+v waiting; want one restart, the choices in this release's text and three more minutes", ran, pending)
	}
	runs(6, 2, "the run after the deadline")
	runs(7, 0, "the run after that")
}

// While an undo cannot restore a file, the choices in force are not written
// over it: that would end the undo with the other files as the change left
// them.
func TestUnfinishedUndoIsLeftToTheNextRun(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	web := system.Defaults().Web
	web.HTTP3 = true
	b.save(web)
	b.run(noon)
	good, config := b.config(), filepath.Join(b.paths.Web, configFile)
	if _, _, err := begin(b.paths, &state{Active: &web}, 1, b.desk.Request().Web, []kept{{Path: config}}); err != nil {
		t.Fatal(err)
	}
	b.write(config, "broken\n")
	saved := filepath.Join(b.paths.Web, journalDir, "0")
	if err := os.Rename(saved, saved+".away"); err != nil {
		t.Fatal(err)
	}
	ran := b.run(noon.Add(time.Minute))
	if problem := b.desk.Status().Problem; ran != "" || b.config() != "broken\n" || !strings.Contains(problem, "not restored yet") {
		t.Errorf("the run that cannot restore the configuration ran %q and reported %q, want no program and that it is tried again", ran, problem)
	}
	if err := os.Rename(saved+".away", saved); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "rc-service caddy restart" || b.config() != good {
		t.Errorf("the run that can restore it ran %q, want a restart with the earlier configuration", ran)
	}
}

// A change that waits for its confirmation is not kept by an upgrade, also
// when the problem reported is that of a certificate offered meanwhile.
func TestUpgradeKeepsNoUnconfirmedChange(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	narrower := system.Defaults().Web
	narrower.Groups = []string{"x25519mlkem768"}
	b.save(narrower)
	b.run(noon)
	b.write(filepath.Join(b.paths.Data, system.Folder, system.Offered), "no certificate\n")
	b.announce()
	b.run(noon.Add(time.Minute))
	b.older(filepath.Join(b.paths.Web, configFile))
	ran := b.run(noon.Add(2 * time.Minute))
	if status := b.desk.Status(); ran != "" || status.Web.Pending == nil || !strings.HasPrefix(status.Problem, "Failed to apply the certificate") {
		t.Errorf("the first run after the upgrade ran %q with %+v; want no program, the change still waiting and the certificate's problem", ran, status)
	}
}

// The problem of a certificate stays when an upgrade brings the choices in
// force up to date: the certificate is still not in force.
func TestUpgradeKeepsTheProblemOfACertificate(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	web := system.Defaults().Web
	web.TLS12 = true
	b.save(web)
	b.run(noon)
	b.write(filepath.Join(b.paths.Data, system.Folder, system.Offered), "no certificate\n")
	b.announce()
	b.run(noon.Add(time.Minute))
	b.older(filepath.Join(b.paths.Web, configFile))
	b.run(noon.Add(2 * time.Minute))
	if problem := b.desk.Status().Problem; b.config() != web.Caddyfile() || !strings.HasPrefix(problem, "Failed to apply the certificate") {
		t.Errorf("the first run after the upgrade left the choices in this release's text: %t, with the problem %q; want them, and the certificate's problem", b.config() == web.Caddyfile(), problem)
	}
}

// Only choices answered without a problem, with a configuration generated
// here, are taken as in force; otherwise the defaults are, so narrower
// choices wait for a confirmation. Beside choices answered with a problem,
// nothing says which are in force, so the file is left as it is.
func TestUpgradeTakesOnlyAnsweredChoices(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		config, state string
		waits, stays  bool
	}{
		"answered":                 {"an older release's text\n", `{"serial": 1}`, false, false},
		"no generated text":        {"", `{"serial": 1}`, true, false},
		"answered with a problem":  {"an older release's text\n", `{"serial": 1, "problem": "Failed."}`, false, true},
		"not answered":             {"an older release's text\n", `{"serial": 0}`, true, false},
		"choices in force already": {"an older release's text\n", `{"serial": 1, "active": {"groups": ["x25519mlkem768", "x25519", "secp256r1", "secp384r1"]}}`, true, false},
	} {
		b := newBox(t)
		web := system.Defaults().Web
		web.Groups = []string{"x25519mlkem768", "x25519"}
		b.save(web)
		if c.config != "" {
			b.write(filepath.Join(b.paths.Web, configFile), c.config)
		}
		b.write(filepath.Join(b.paths.Web, stateFile), c.state)
		b.run(noon)
		if waits, stays := b.desk.Status().Web.Pending != nil, b.config() == c.config; waits != c.waits || stays != c.stays {
			t.Errorf("%s: the narrower choices wait for a confirmation: %v, and the file stays as it was: %v, want %v and %v", name, waits, stays, c.waits, c.stays)
		}
	}
}
