package apply

import (
	"encoding/json"
	"os"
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

	if err := b.desk.SaveUpdates(system.Updates{Hour: 2, Days: []string{"sat"}}); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(6 * time.Minute)); ran != "" || !strings.Contains(b.desk.Status().Problem, "no browser confirmed") {
		t.Errorf("a request of another kind ran %q, want no program and the problem kept", ran)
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

// A file that cannot be restored keeps the journal, and the web server is
// not restarted with files of both: a later run restores all of them.
func TestUndoThatCannotRestoreAFileIsTriedAgain(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	config := filepath.Join(b.paths.Web, configFile)
	b.write(config, "the earlier configuration\n")
	if _, _, err := begin(b.paths, &state{}, 9, system.Defaults().Web, []kept{{Path: config}, {Path: b.paths.Certificate}}); err != nil {
		t.Fatal(err)
	}
	b.write(b.paths.Certificate, "a certificate that never worked\n")
	saved := filepath.Join(b.paths.Web, journalDir, "1")
	if err := os.Rename(saved, saved+".away"); err != nil {
		t.Fatal(err)
	}
	st := &state{}
	st.settle(t.Context(), b.paths, b.tools(), system.Request{}, noon)
	if !strings.Contains(st.Problem, "The previous settings are not restored yet") || len(b.ran) != 0 {
		t.Errorf("an undo that cannot restore the certificate reported %q and ran %q, want that it is tried again and no program", st.Problem, b.ran)
	}
	if err := os.Rename(saved+".away", saved); err != nil {
		t.Fatal(err)
	}
	st.settle(t.Context(), b.paths, b.tools(), system.Request{}, noon.Add(time.Minute))
	if !strings.Contains(st.Problem, "The previous settings were restored.") || !slices.Contains(b.ran, "rc-service caddy restart") ||
		b.read(b.paths.Certificate) != "the first certificate\n" || readJournal(b.paths) != nil {
		t.Errorf("the next undo reported %q and ran %q, want both files restored, a restart and no journal", st.Problem, b.ran)
	}
}

// Restoring a file that did not exist removes it, also when it is gone
// already, and reports one it cannot remove.
func TestRestoreRemovesAFileThatWasNotThere(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	file := kept{Path: filepath.Join(folder, "new")}
	if err := file.restore(""); err != nil {
		t.Errorf("restoring a file that is gone already: error %v, want none", err)
	}
	// A folder that holds something cannot be removed as a file is.
	if err := os.MkdirAll(filepath.Join(file.Path, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := file.restore(""); err == nil {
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
	b.wrong = "Port 80 accepts connections, but it is off."
	ran := b.run(noon.Add(time.Minute))
	problem := b.desk.Status().Problem
	if strings.Count(ran, "rc-service caddy restart") != 2 || b.config() != "" ||
		problem != "Failed to apply the change: the web server did not serve what was expected. Port 80 accepts connections, but it is off. The previous settings were restored." {
		t.Errorf("a change whose proof failed ran %q and reported %q; want two restarts, no generated file left and the reason", ran, problem)
	}
	if !slices.ContainsFunc(b.proved, func(e expect) bool { return e.HTTPOff && e.Host == "localhost" && e.Address == "127.0.0.1:443" }) {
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
	if ran := b.run(noon.Add(time.Minute)); ran != "" || b.desk.Status().Problem != "Failed to apply the change: The installed web server does not support the key exchange group NIST P-256 with ML-KEM-768." {
		t.Errorf("a group Caddy rejects ran %q and reported %q, want no program and the group named", ran, b.desk.Status().Problem)
	}
	web.FIPS = system.FIPSRequired
	web.Groups = []string{"x25519mlkem768", "secp256r1"}
	b.save(web)
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" || !strings.Contains(b.desk.Status().Problem, "FIPS mode is unavailable: Caddy has no validated FIPS module.") {
		t.Errorf("FIPS mode on a stock Caddy ran %q and reported %q, want no program and the prerequisite", ran, b.desk.Status().Problem)
	}
}

// A state written before capabilities were recorded names the program's file
// with no capabilities: the inventory still runs, or FIPS mode would wait
// for a Caddy upgrade that may not come for months.
func TestStateWithoutCapabilitiesIsInventoried(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	file := filepath.Join(b.paths.Web, stateFile)
	text, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var older map[string]any
	if err := json.Unmarshal(text, &older); err != nil || older["capabilities"] == nil || older["caddy_file"] == nil {
		t.Fatalf("the state after an inventory: %s, error %v; want capabilities and the program's file", text, err)
	}
	delete(older, "capabilities")
	text, _ = json.Marshal(older)
	b.write(file, string(text))
	b.run(noon.Add(time.Minute))
	if caps := b.desk.Status().Web.Capabilities; !caps.Known() || caps.Go != "go1.27.4" {
		t.Errorf("capabilities after a state that named the program without them: %+v, want them read again", caps)
	}
}

// With a Caddy built with a validated module, FIPS mode is applied, and a
// connection proves the module refuses what its approved mode refuses.
func TestFIPSModeIsProvenInForce(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.info = "go\tgo1.27.5\nbuild\tGOFIPS140=v1.26.0\n"
	b.run(noon)
	if caps := b.desk.Status().Web.Capabilities; caps.FIPSReady() != "" || caps.Certificate() != "5581" {
		t.Fatalf("a Caddy built with v1.26.0 by go1.27.5: %q, certificate %q; want FIPS ready with certificate 5581", caps.FIPSReady(), caps.Certificate())
	}
	web := system.Defaults().Web
	web.FIPS, web.Groups = system.FIPSRequired, []string{"x25519mlkem768", "secp256r1", "secp384r1"}
	b.save(web)
	b.weak = true
	b.run(noon.Add(time.Minute))
	if problem := b.desk.Status().Problem; !strings.Contains(problem, "not in its approved mode") || !strings.Contains(problem, "restored") {
		t.Errorf("FIPS mode whose module accepts ChaCha20: %q, want the change undone", problem)
	}
	b.weak = false
	b.save(web)
	ran := b.run(noon.Add(2 * time.Minute))
	status := b.desk.Status()
	if !strings.Contains(ran, "openssl s_client -connect 127.0.0.1:443 -servername localhost -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256") ||
		status.Problem != "" || status.Web.Pending == nil || status.Web.Verified.Checks != 10 {
		t.Errorf("FIPS mode ran %q with %+v; want the ChaCha20 probe, no problem, the change waiting for a browser and ten checks", ran, status.Web)
	}
}

// Choices that FIPS mode allows already make the same configuration with it
// and without it. Requiring the mode is a change all the same: it is proven,
// and in force only then.
func TestFIPSModeAloneIsAChange(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.info = "go\tgo1.27.5\nbuild\tGOFIPS140=v1.26.0\n"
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
	b.write(b.paths.Process, "42\n")
	b.run(noon.Add(2 * time.Minute))
	b.run(noon.Add(3 * time.Minute))
	if len(b.proved) != 2 {
		t.Errorf("after Caddy started again, the runs proved %d times in all, want twice", len(b.proved))
	}
	b.wrong = "A client that offers only x25519 could not connect."
	if ran := b.run(noon.Add(2*time.Hour + time.Minute)); ran != "" || len(b.proved) != 3 {
		t.Errorf("a run an hour later ran %q and proved %d times in all; want no program and three", ran, len(b.proved))
	}
	if status := b.desk.Status(); status.Problem != "" || status.Web.Verified.Problem != b.wrong {
		t.Errorf("a failed proof outside a change: %+v, want no problem and the proof's reason", status)
	}
	// A failure is proven again the next minute, so one that passes clears
	// the alert at once.
	b.wrong = ""
	b.run(noon.Add(2*time.Hour + 2*time.Minute))
	if verified := b.desk.Status().Web.Verified; len(b.proved) != 4 || verified.Problem != "" {
		t.Errorf("the minute after a failed proof: proved %d times in all, result %+v; want four, and no problem", len(b.proved), verified)
	}
}

// The alert for a certificate that expires soon is the root job's, relative
// to the certificate's lifetime.
func TestStatusReportsCertificateWithinItsWarning(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, noon.AddDate(-2, 0, 20))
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

// Only choices answered without a problem, with a configuration generated
// here, are taken as in force; otherwise the defaults are, so narrower
// choices wait for a confirmation.
func TestUpgradeTakesOnlyAnsweredChoices(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		config, state string
		waits         bool
	}{
		"answered":                 {"an older release's text\n", `{"serial": 1}`, false},
		"no generated text":        {"", `{"serial": 1}`, true},
		"answered with a problem":  {"an older release's text\n", `{"serial": 1, "problem": "Failed."}`, true},
		"not answered":             {"an older release's text\n", `{"serial": 0}`, true},
		"choices in force already": {"an older release's text\n", `{"serial": 1, "active": {"groups": ["x25519mlkem768", "x25519", "secp256r1", "secp384r1"]}}`, true},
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
		if waits := b.desk.Status().Web.Pending != nil; waits != c.waits {
			t.Errorf("%s: the narrower choices wait for a confirmation: %v, want %v", name, waits, c.waits)
		}
	}
}
