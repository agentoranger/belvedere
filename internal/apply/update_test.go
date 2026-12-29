package apply

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/system"
)

// ask asks one of the update run's questions, and returns the answer or the
// reason against.
func (b *box) ask(words ...string) string {
	b.t.Helper()
	b.ran = nil
	answer, err := question(b.t.Context(), b.paths, b.tools(), words, noon)
	if err != nil {
		return err.Error()
	}
	return answer
}

// The web server is built with the newest validated module whose archive the
// installed Go carries, unchanged. An archive that was changed is reported,
// and no older module taken in its place.
func TestModuleIsTheNewestValidatedOneOfTheInstalledGo(t *testing.T) {
	t.Parallel()
	sum := func(text string) string {
		digest := sha256.Sum256([]byte(text))
		return hex.EncodeToString(digest[:])
	}
	validated := []system.Module{{Version: "v2.0.0-aaaaaaaa", Archive: sum("newer")}, {Version: "v1.0.0-bbbbbbbb", Archive: sum("older")}}
	b := newBox(t)
	root := filepath.Join(b.paths.Data, "go")
	archives := filepath.Join(root, "lib", "fips140")
	for _, c := range []struct{ when, file, text, module, problem string }{
		{"a Go with a module that has no certificate", "v3.0.0-cccccccc.zip", "newest", "", "the installed Go has no validated FIPS module"},
		{"a Go that only names a validated one", "v2.0.0.txt", "v2.0.0-aaaaaaaa\n", "", "the installed Go has no validated FIPS module"},
		{"a Go with the older one", "v1.0.0-bbbbbbbb.zip", "older", "v1.0.0-bbbbbbbb", ""},
		{"a Go with both", "v2.0.0-aaaaaaaa.zip", "newer", "v2.0.0-aaaaaaaa", ""},
		{"a Go whose newer archive was changed", "v2.0.0-aaaaaaaa.zip", "changed", "", "the installed Go's archive of the FIPS module v2.0.0-aaaaaaaa is not the validated one"},
	} {
		b.write(filepath.Join(archives, c.file), c.text)
		module, err := moduleIn(root, validated)
		if problem := fmt.Sprint(err); module != c.module || (err == nil) != (c.problem == "") || err != nil && problem != c.problem {
			t.Errorf("%s: the module %q, error %v; want %q and %q", c.when, module, err, c.module, c.problem)
		}
	}
	unreadable := filepath.Join(archives, "v2.0.0-aaaaaaaa.zip")
	if err := errors.Join(os.Remove(unreadable), os.Mkdir(unreadable, 0o755)); err != nil {
		t.Fatal(err)
	}
	if module, err := moduleIn(root, validated); err == nil {
		t.Errorf("a Go whose newer archive cannot be read: the module %q, want an error", module)
	}
	if got := b.ask("module", root); got != "the installed Go has no validated FIPS module" {
		t.Errorf("the update run is told %q, want an answer from the list of validated modules", got)
	}
}

// The trust list names an archive by its whole digest, and Go's own release
// by its exact version: a line that was cut or mistyped would trust nothing,
// or something else. The newest is named first, since the first that the
// installed Go carries is taken.
func TestValidatedModulesAreNamedExactly(t *testing.T) {
	t.Parallel()
	above := 1 << 30
	for _, module := range system.Validated {
		var minor, patch int
		var suffix string
		if n, err := fmt.Sscanf(module.Version, "v1.%d.%d-%s", &minor, &patch, &suffix); n != 3 || err != nil || len(suffix) != 8 {
			t.Errorf("%+v: want a version v1 with its suffix", module)
		}
		if digest, err := hex.DecodeString(module.Archive); err != nil || len(digest) != sha256.Size || module.Certificate == "" {
			t.Errorf("%+v: want a SHA-256 digest and a certificate", module)
		}
		if place := minor*1000 + patch; place >= above {
			t.Errorf("%s comes after an older one, want the newest first", module.Version)
		} else {
			above = place
		}
	}
}

// A build is judged before it is installed: as Caddy's user, with the
// configuration and in the FIPS mode in force, whatever program runs now.
func TestBuildIsJudgedBeforeItIsInstalled(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.write(b.paths.Shipped, "the release's configuration\n")
	if got := b.ask("verify", b.paths.Stock); got != "The web server's program does not answer." {
		t.Errorf("a program that is not there: %q, want that it does not answer", got)
	}
	b.write(b.paths.Stock, "a new build\n")
	if got := b.ask("verify", b.paths.Stock); got != "Caddy has no validated FIPS module." {
		t.Errorf("a build without a validated module: %q, want it refused for that", got)
	}
	b.info = validatedInfo
	if got, ran := b.ask("verify", b.paths.Stock), strings.Join(b.ran, "\n"); got != "" ||
		!strings.Contains(ran, "su -s /bin/sh caddy -c GODEBUG=fips140=off caddy validate --config "+b.paths.Shipped+" --adapter caddyfile") {
		t.Errorf("a build on an installation without choices: %q after %q, want it accepted with the release's configuration", got, ran)
	}
	b.refuse = true
	if got := b.ask("verify", b.paths.Stock); got != "The active configuration was rejected: Error: adapting config: unrecognized directive" {
		t.Errorf("a build that rejects the configuration: %q, want Caddy's reason", got)
	}
	b.refuse = false

	web := system.Defaults().Web
	web.FIPS, web.Groups = system.FIPSRequired, []string{"x25519mlkem768", "secp256r1"}
	b.save(web)
	b.run(noon)
	if err := b.desk.Confirm(1); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(time.Minute))
	if got, ran := b.ask("verify", b.paths.Stock), strings.Join(b.ran, "\n"); got != "" ||
		!strings.Contains(ran, "GODEBUG=fips140=on caddy validate --config "+filepath.Join(b.paths.Web, configFile)) {
		t.Errorf("a build while FIPS mode is required: %q after %q, want it accepted with the configuration and the mode in force", got, ran)
	}
	b.reject = []string{"x25519mlkem768"}
	if got := b.ask("verify", b.paths.Stock); !strings.Contains(got, "does not support the key exchange group X25519 + ML-KEM-768") {
		t.Errorf("a build without a group in force: %q, want the group named", got)
	}
	// A build that was cut off while it was asked is not judged by what a
	// program before it answered.
	b.reject, b.vague = nil, []string{"secp384r1mlkem1024"}
	if got := b.ask("verify", b.paths.Stock); got != "The web server's program gave no definite answer about secp384r1mlkem1024." {
		t.Errorf("a build that gave no definite answer about a group: %q, want it refused for that", got)
	}
	b.vague, b.broken = nil, true
	if got := b.ask("verify", b.paths.Stock); got != "The web server's program does not answer." {
		t.Errorf("a build whose validation does not run: %q, want that it does not answer", got)
	}
}

// After it started a build, the update run asks whether the web server serves
// what is in force. The program must be the one installed, and the answer
// leaves the state to the root job's next run.
func TestUpdateRunAsksWhatTheWebServerServes(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	state := b.read(filepath.Join(b.paths.Web, stateFile))
	b.write(b.paths.Caddy, "the next build of the web server\n")
	if got := b.ask("verify"); got != "" || b.read(filepath.Join(b.paths.Web, stateFile)) != state {
		t.Errorf("a web server that serves what is in force: %q, want no reason against it and the state unchanged", got)
	}
	b.wrong = "A client that offers only x25519 could not connect."
	if got := b.ask("verify"); got != b.wrong {
		t.Errorf("a web server that does not: %q, want what the verification found", got)
	}
	b.wrong, b.down = "", true
	if got := b.ask("verify"); !strings.Contains(got, "The health check through the web server failed: connection refused.") {
		t.Errorf("a web server that does not answer: %q, want that the health check failed", got)
	}

	// The state still has the capabilities of the program before it.
	b, _ = required(t)
	b.info = "go\tgo1.27.4\n"
	b.write(b.paths.Caddy, "a web server without the module\n")
	b.run(noon.Add(time.Minute))
	if got := b.desk.Status().Web.Verified.Problem; !strings.Contains(got, "Caddy has no validated FIPS module.") {
		t.Fatalf("a program without the module that FIPS mode requires: %q, want that reported", got)
	}
	b.info = validatedInfo
	b.write(b.paths.Caddy, "the next build of the web server\n")
	if got := b.ask("verify"); got != "" {
		t.Errorf("the build that has the module: %q, want no reason against it", got)
	}
}

// An update run that was cut short left a build without a verdict. It is
// started again before anything else, without an argument, and gives it.
func TestUpdateRunCutShortIsFinishedFirst(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"pending", "pending.caddy"} {
		b := newBox(t)
		web := system.Defaults().Web
		web.TLS12 = true
		b.save(web)
		if err := b.desk.UpdateNow(); err != nil {
			t.Fatal(err)
		}
		b.write(filepath.Join(b.paths.Answers, name), "v2.12.0 v2.11.9\n")
		if ran := b.run(noon); ran != "started visitor-update" || b.config() != "" {
			t.Errorf("with %s, the run ran %q, want only an update run without an argument", name, ran)
		}
		if err := os.Remove(filepath.Join(b.paths.Answers, name)); err != nil {
			t.Fatal(err)
		}
		if ran := b.run(noon.Add(time.Minute)); !strings.Contains(ran, "rc-service caddy restart") || b.config() == "" {
			t.Errorf("after the verdict, the run ran %q, want the request applied", ran)
		}
	}
}
