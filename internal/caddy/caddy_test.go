package caddy

import (
	"archive/zip"
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// program is upstream's main.go in small.
const program = `package main

import (
	caddycmd "` + Module + `/cmd"
	_ "` + Module + `/modules/standard"
)

func main() { caddycmd.Main() }
`

// proxy is a folder that the real go command reads as a module proxy, with
// releases that only the tests know.
type proxy struct {
	t      *testing.T
	folder string
}

// add publishes a version of a module, whose files are given as pairs of a
// name and a text. The list names it if it is a release; one named for a
// commit is the latest, which counts for a module without releases.
func (p proxy) add(module, version, gomod string, files ...string) {
	p.t.Helper()
	gomod = "module " + module + "\n" + gomod
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	for i := 0; i < len(files)+2; i += 2 {
		pair := append([]string{"go.mod", gomod}, files...)[i : i+2]
		w, err := z.Create(module + "@" + version + "/" + pair[0])
		if err == nil {
			_, err = w.Write([]byte(pair[1]))
		}
		if err != nil {
			p.t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		p.t.Fatal(err)
	}
	info := `{"Version": "` + version + `", "Time": "2026-12-01T00:00:00Z"}`
	p.put(module, version+".info", info)
	p.put(module, version+".mod", gomod)
	p.put(module, version+".zip", archive.String())
	listed, _ := os.ReadFile(p.path(module, "list"))
	if commit.MatchString(version) {
		p.put(module, "../@latest", info)
	} else {
		listed = append(listed, version+"\n"...)
	}
	p.put(module, "list", string(listed))
}

// path returns where the go command looks for a module's file: the paths of
// a proxy have a capital letter as ! and the small one.
func (p proxy) path(module, name string) string {
	return filepath.Join(p.folder, capital.ReplaceAllStringFunc(module, func(letter string) string { return "!" + strings.ToLower(letter) }), "@v", name)
}

func (p proxy) put(module, name, text string) {
	p.t.Helper()
	file := p.path(module, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		p.t.Fatal(err)
	}
}

// caddy publishes a release of Caddy that is built from the test's modules.
// It names young at v1.0.0, unless another version is given.
func (p proxy) caddy(version, gomod string, young ...string) {
	p.t.Helper()
	if !strings.Contains(gomod, "\ngo ") {
		gomod += "\ngo 1.26\n"
	}
	p.add(Module, version, gomod+`
require (
	example.com/plain v1.0.0
	example.com/quic v0.1.0
	example.com/user v1.0.0
	example.com/young `+append(young, "v1.0.0")[0]+`
	example.com/untagged v0.0.0-20260101000000-aaaaaaaaaaaa
)
`, "cmd/caddy/main.go", program,
		"cmd/cmd.go", "package caddycmd\n\nfunc Main() {}\n",
		"modules/standard/standard.go", `package standard

import (
	"example.com/plain"
	"example.com/quic"
	"example.com/untagged"
	"example.com/user"
	"example.com/young"
)

var Sum int = plain.Number + quic.Number() + user.Number + young.Number + untagged.Number
`)
}

// number publishes a module with one package, whose source declares Number.
func (p proxy) number(module, version, gomod, source string) {
	p.t.Helper()
	name := module[strings.LastIndex(module, "/")+1:]
	p.add(module, version, gomod, name+".go", "package "+name+"\n\n"+source+"\n")
}

// constant is the source of a package that everything compiles with.
const constant = "const Number = 1"

// upstream returns a proxy with the state of the world that most tests start
// from. Each module has a newest version that must not be taken for another
// reason: plain has a prerelease, young's last two releases need a newer Go,
// untagged has only versions named for a commit, quic's releases changed what
// Caddy calls, and user, which calls it too, has a release that fits none
// before.
func upstream(t *testing.T) proxy {
	p := proxy{t, t.TempDir()}
	p.caddy("v2.1.0", "")
	p.caddy("v2.2.0", "")
	p.number("example.com/plain", "v1.0.0", "", constant)
	p.number("example.com/plain", "v1.1.0", "", constant)
	p.number("example.com/plain", "v1.2.0-rc.1", "", constant)
	p.number("example.com/young", "v1.0.0", "", constant)
	p.number("example.com/young", "v1.1.0", "", constant)
	p.number("example.com/young", "v1.2.0", "\ngo 1.99\n", constant)
	p.number("example.com/young", "v1.3.0", "\ngo 1.99\n", constant)
	p.number("example.com/untagged", "v0.0.0-20260101000000-aaaaaaaaaaaa", "", constant)
	p.number("example.com/quic", "v0.1.0", "", "func Number() int { return 1 }")
	p.number("example.com/quic", "v0.2.0", "", "func Number() int { return 2 }")
	p.number("example.com/user", "v1.0.0", "", constant)
	p.number("example.com/user", "v1.1.0", "", constant)
	return p
}

// kiosk is where one choice is made.
type kiosk struct {
	chooser
	t     *testing.T
	shown *strings.Builder
}

func (p proxy) kiosk() *kiosk {
	k := &kiosk{t: p.t, shown: &strings.Builder{}}
	k.chooser = chooser{
		folder: p.t.TempDir(), running: p.t.TempDir(), service: p.t.TempDir(), failed: filepath.Join(p.t.TempDir(), "failed.caddy"),
		out: k.shown, now: time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC),
		// Nothing vouches for the made-up modules, and nothing leaves this
		// computer. The module folder can be deleted afterwards.
		env: []string{"GOPROXY=file://" + p.folder, "GOSUMDB=off", "GONOSUMDB=*", "GOFLAGS=-mod=mod -modcacherw", "GOTOOLCHAIN=local",
			"GOWORK=off", "GO111MODULE=", "CGO_ENABLED=0"},
	}
	k.empty()
	golang, err := k.run(p.t.Context(), "env", "GOVERSION")
	if err != nil {
		p.t.Fatal(err)
	}
	k.golang = strings.TrimPrefix(strings.TrimSpace(golang), "go")
	return k
}

// ask answers one line, and returns what it printed and why it failed.
func (k *kiosk) ask(line string) (string, string) {
	k.t.Helper()
	k.shown.Reset()
	k.version, k.own, k.start, k.passed = "", nil, nil, nil
	if err := k.answer(k.t.Context(), strings.Fields(line)); err != nil {
		return k.shown.String(), err.Error()
	}
	return k.shown.String(), ""
}

// wants fails the test unless the line succeeds and the folder then holds
// exactly these versions, beside Caddy's, and lines of the record.
func (k *kiosk) wants(when, line string, versions map[string]string, held ...string) {
	k.t.Helper()
	if _, problem := k.ask(line); problem != "" {
		k.t.Fatalf("%s: %s: %s", when, line, problem)
	}
	named, err := k.selected(k.t.Context())
	if err != nil {
		k.t.Fatal(err)
	}
	for module, version := range versions {
		if named[module] != version {
			k.t.Errorf("%s: %s chose %s %q, want %q", when, line, module, named[module], version)
		}
	}
	if len(named) != len(versions) {
		k.t.Errorf("%s: %s chose %v, want only %v", when, line, named, versions)
	}
	if record, want := k.read(heldFile), strings.Join(append(held, ""), "\n"); record != want {
		k.t.Errorf("%s: %s left the record\n%swant\n%s", when, line, record, want)
	}
}

// built makes what was chosen the running build, as the update run does, and
// leaves the module folder empty, as it is before every choice.
func (k *kiosk) built() {
	k.t.Helper()
	inputs, err := k.run(k.t.Context(), "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Sum}}{{end}}{{end}}", ".")
	if err != nil {
		k.t.Fatal(err)
	}
	for name, text := range map[string]string{inputsFile: "go-1.27.5-r0\ngo build .\n" + inputs, "go.sum": k.read("go.sum"), heldFile: k.read(heldFile)} {
		if err := os.WriteFile(filepath.Join(k.running, name), []byte(text), 0o644); err != nil {
			k.t.Fatal(err)
		}
	}
	k.folder = k.t.TempDir()
	k.empty()
}

// empty gives the go command an empty module folder.
func (k *kiosk) empty() {
	k.t.Helper()
	k.cache = k.t.TempDir()
	k.env = append(slices.Clone(k.env), "GOMODCACHE="+k.cache)
}

// unpacked returns the modules whose source the module folder holds.
func (k *kiosk) unpacked() []string {
	k.t.Helper()
	modules, err := filepath.Glob(filepath.Join(k.cache, "*", "*@*"))
	if err != nil {
		k.t.Fatal(err)
	}
	for i := range modules {
		modules[i] = filepath.Base(modules[i])
	}
	return modules
}

// newest holds the newest release of each module that can be taken.
func newest() map[string]string {
	return map[string]string{Module: "v2.2.0", "example.com/plain": "v1.1.0", "example.com/young": "v1.1.0", "example.com/quic": "v0.2.0",
		"example.com/user": "v1.1.0", "example.com/untagged": "v0.0.0-20260101000000-aaaaaaaaaaaa"}
}

// The release to build is the newest stable one: not a prerelease, not one
// that its author retracted, not one that failed here with its own modules
// or that an operator holds back, and none that needs a newer Go. Each that
// is passed over is named, with the reason if there is one. A list without
// the running release does not lead back to an older one.
func TestReleaseIsTheNewestThatCanBeBuiltHere(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	k := p.kiosk()
	p.caddy("v2.3.0", "")
	p.caddy("v2.3.1", "")
	p.caddy("v2.10.0-beta.2", "")
	p.caddy("v2.10.0", "\nretract v2.3.1\n")
	p.caddy("v2.11.0", "\ngo 1.99\n\nretract v2.3.1\n")
	const newer = "Caddy v2.11.0 needs a newer Go and is skipped.\n"
	for _, c := range []struct{ when, line, failed, want string }{
		{"a kiosk without a build", "release", "", newer + "v2.10.0\n"},
		{"a kiosk with an older one", "release v2.2.0", "", newer + "v2.10.0\n"},
		{"a kiosk with the newest", "release v2.10.0", "", newer + "v2.10.0\n"},
		{"a release that failed only with newer modules", "release v2.2.0", "v2.10.0 go1.27.5_0a1b2c3d modules It does not answer.\n\nv2.10.0 go1.27.5_1b2c3d4e source\n", newer + "v2.10.0\n"},
		{"a release that failed", "release v2.2.0", "v2.10.0 go1.27.5_0a1b2c3d modules No.\nv2.10.0 go1.27.5_1b2c3d4e It does not answer.\n",
			newer + "Caddy v2.10.0 failed previously and is skipped. It does not answer.\nv2.3.0\n"},
		{"a release that an operator holds back", "release v2.2.0", "v2.10.0\n", newer + "Caddy v2.10.0 failed previously and is skipped.\nv2.3.0\n"},
		{"the running release, which failed when it was built again", "release v2.10.0", "v2.10.0 go1.27.5_0a1b2c3d It does not answer.\n", newer + "v2.10.0\n"},
		{"a running release that was retracted", "release v2.3.1", "v2.10.0 go1.27.5_0a1b2c3d\n",
			"Caddy v2.3.1 is no longer offered.\n" + newer + "Caddy v2.10.0 failed previously and is skipped.\nv2.3.1\n"},
	} {
		if err := os.WriteFile(k.failed, []byte(c.failed), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, problem := k.ask(c.line); got != c.want || problem != "" {
			t.Errorf("%s: %s printed\n%s%s\nwant\n%s", c.when, c.line, got, problem, c.want)
		}
	}
	p.add(next, "v3.0.0-beta.1", "")
	if got, problem := k.ask("release v2.3.1"); strings.Contains(got, "Caddy v3") || !strings.HasSuffix(got, "\nv2.3.1\n") {
		t.Errorf("with a prerelease of Caddy 3, release printed\n%s%s\nwant a release of Caddy 2 alone", got, problem)
	}
	p.add(next, "v3.0.0", "")
	if got, _ := k.ask("release v2.3.0"); !strings.HasSuffix(got, "Caddy v3.0.0 is another major version: not taken.\nv2.3.0\n") {
		t.Errorf("with a release of Caddy 3, release printed\n%swant it named, and a release of Caddy 2", got)
	}
}

// Every module comes at its newest release, unless that is a prerelease or
// needs a newer Go, and a release that the chosen set does not have is
// recorded. The program is upstream's own.
func TestNewestModulesAreChosen(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	k := p.kiosk()
	// Listed after the release was chosen, it changes nothing.
	p.caddy("v2.3.0", "")
	k.wants("a first build", "newest v2.2.0", newest(), "2026-12-25 "+k.golang+" v2.2.0 example.com/young v1.3.0 v1.1.0")
	if text, err := os.ReadFile(filepath.Join(k.folder, "main.go")); err != nil || string(text) != program {
		t.Errorf("main.go holds %q (%v), want upstream's", text, err)
	}
	sums := k.read("go.sum")
	k.built()
	k.now = k.now.Add(24 * time.Hour)
	k.wants("the next night, with nothing new", "newest v2.2.0", newest(), "2026-12-25 "+k.golang+" v2.2.0 example.com/young v1.3.0 v1.1.0")
	if k.read("go.sum") != sums {
		t.Error("the same modules gave another go.sum the next night")
	}
	own := map[string]string{Module: "v2.2.0", "example.com/plain": "v1.0.0", "example.com/young": "v1.0.0", "example.com/quic": "v0.1.0",
		"example.com/user": "v1.0.0", "example.com/untagged": "v0.0.0-20260101000000-aaaaaaaaaaaa"}
	k.folder = t.TempDir()
	k.wants("the release's own modules", "own v2.2.0", own)
}

// A prerelease is only taken if a module's newest release asks for it, and
// one after it is no news.
func TestPrereleaseThatAModuleNeeds(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	k := p.kiosk()
	p.number("example.com/plain", "v1.2.0-rc.2", "", "const Number, More = 1, 1")
	p.number("example.com/plain", "v1.2.0-rc.3", "", "const Number, More = 1, 1")
	p.number("example.com/user", "v1.2.0", "\nrequire example.com/plain v1.2.0-rc.2\n", "import \"example.com/plain\"\n\nconst Number = plain.More")
	needed := newest()
	needed["example.com/plain"], needed["example.com/user"] = "v1.2.0-rc.2", "v1.2.0"
	k.wants("a first build", "newest v2.2.0", needed, "2026-12-25 "+k.golang+" v2.2.0 example.com/young v1.3.0 v1.1.0")
	k.built()
	if _, problem := k.ask("unchanged"); problem != "" {
		t.Errorf("the next night: %q, want no reason to build", problem)
	}
}

// Of a module whose newest releases Caddy cannot be built with, whatever the
// reason, the newest before them is taken: but none below the version that
// Caddy names, which can be a commit.
func TestReleaseBeforeThoseThatCannotBeTaken(t *testing.T) {
	t.Parallel()
	const after = "v1.1.1-0.20260101000000-bbbbbbbbbbbb"
	for name, c := range map[string]struct {
		publish func(p proxy)
		version string
		also    map[string]string
		held    []string
	}{
		"they lack a package": {func(p proxy) {
			// Between the module's two packages comes one of another module, but
			// the record names each module once.
			const source = "package one\n\nconst Number = 1\n"
			const second = "package two\n\nimport \"example.com/young\"\n\nconst Number = young.Number\n"
			for version, name := range map[string]string{"v1.0.0": "two", "v1.1.0": "two", "v1.2.0": "three", "v1.3.0": "three"} {
				p.add("example.com/several", version, "\nrequire example.com/young v1.0.0\n", "one/one.go", source, name+"/two.go", second)
			}
			p.number("example.com/user", "v1.2.0", "\nrequire example.com/several v1.0.0\n",
				"import (\n\t\"example.com/several/one\"\n\t\"example.com/several/two\"\n)\n\nconst Number = one.Number + two.Number")
		}, "v2.2.0", map[string]string{"example.com/user": "v1.2.0", "example.com/several": "v1.1.0"}, []string{"several v1.3.0 v1.1.0", "young v1.3.0 v1.1.0"}},
		"Caddy names a commit after the last that could be": {func(p proxy) {
			p.number("example.com/young", after, "", constant)
			p.caddy("v2.2.1", "", after)
		}, "v2.2.1", map[string]string{Module: "v2.2.1", "example.com/young": after}, []string{"young v1.3.0 " + after}},
		"a module's first release after its commits needs a newer Go": {func(p proxy) {
			p.number("example.com/untagged", "v1.0.0", "\ngo 1.99\n", constant)
		}, "v2.2.0", nil, []string{"untagged v1.0.0 v0.0.0-20260101000000-aaaaaaaaaaaa", "young v1.3.0 v1.1.0"}},
	} {
		p := upstream(t)
		c.publish(p)
		k := p.kiosk()
		lines := []string{}
		for _, held := range c.held {
			lines = append(lines, "2026-12-25 "+k.golang+" "+c.version+" example.com/"+held)
		}
		versions := newest()
		maps.Copy(versions, c.also)
		k.wants(name, "newest "+c.version, versions, lines...)
	}
}

// A module without releases is in no list. If its newest commit lacks one of
// the packages, the commit that Caddy names is taken.
func TestCommitBeforeOneThatLacksAPackage(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	const named, newer = "v0.0.0-20260101000000-aaaaaaaaaaaa", "v0.0.0-20260201000000-bbbbbbbbbbbb"
	for _, c := range [][2]string{{named, "two"}, {newer, "three"}} {
		p.add("example.com/loose", c[0], "", "one/one.go", "package one\n\nconst Number = 1\n", c[1]+"/two.go", "package two\n\nconst Number = 1\n")
	}
	p.add(Module, "v2.4.0", "\ngo 1.26\n\nrequire example.com/loose "+named+"\n", "cmd/caddy/main.go", program, "cmd/cmd.go", "package caddycmd\n\nfunc Main() {}\n",
		"modules/standard/standard.go", "package standard\n\nimport (\n\t\"example.com/loose/one\"\n\t\"example.com/loose/two\"\n)\n\nvar Sum = one.Number + two.Number\n")
	k := p.kiosk()
	k.wants("a package that moved", "newest v2.4.0", map[string]string{Module: "v2.4.0", "example.com/loose": named},
		"2026-12-25 "+k.golang+" v2.4.0 example.com/loose "+newer+" "+named)
}

// A release that is published while a choice is made is not recorded as one
// that was tried, so the next night finds it.
func TestReleaseDuringAChoiceIsNews(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	p.number("example.com/Loud", "v1.0.0", "", constant)
	p.number("example.com/Loud", "v1.1.0", "\ngo 1.99\n", constant)
	p.number("example.com/user", "v1.2.0", "\nrequire example.com/Loud v1.0.0\n", "import \"example.com/Loud\"\n\nconst Number = Loud.Number")
	k := p.kiosk()
	if _, problem := k.ask("newest v2.2.0"); problem != "" {
		t.Fatal(problem)
	}
	p.number("example.com/plain", "v1.3.0", "", constant)
	if err := k.record(t.Context()); err != nil {
		t.Fatal(err)
	}
	day := "2026-12-25 " + k.golang + " v2.2.0 "
	if got, want := k.read(heldFile), day+"example.com/Loud v1.1.0 v1.0.0\n"+day+"example.com/young v1.3.0 v1.1.0\n"; got != want {
		t.Errorf("with a release since the choice, the record holds\n%swant\n%s", got, want)
	}
	k.built()
	if _, problem := k.ask("unchanged"); problem != "there is a newer release: example.com/plain v1.3.0 v1.1.0" {
		t.Errorf("the next night: %q, want the release named", problem)
	}
}

// The checksum database is asked about every module that the running build
// does not vouch for, and nothing is taken without an answer.
func TestUnknownModulesAreVerified(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	k := p.kiosk()
	if _, problem := k.ask("newest v2.2.0"); problem != "" {
		t.Fatal(problem)
	}
	k.built()
	k.env = append(k.env, "GONOSUMDB=", "GOSUMDB=sum.golang.org http://127.0.0.1:9")
	if got, problem := k.ask("release"); got != "v2.2.0\n" || problem != "" {
		t.Errorf("with only the running build's release, release printed %q %s", got, problem)
	}
	p.caddy("v2.3.0", "")
	for _, line := range []string{"release", "newest v2.3.0", "own v2.3.0"} {
		if _, problem := k.ask(line); !strings.Contains(problem, ": verifying go.mod: ") {
			t.Errorf("%s with a release that nobody vouches for: %q, want it refused", line, problem)
		}
	}
}

// Whether there is anything newer than the running build is known without the
// source of any of its modules. What the build holds back is no news, for a
// week.
func TestNewerModulesAreNoticedWithoutTheirSource(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	k := p.kiosk()
	if _, problem := k.ask("unchanged"); problem != "the running build does not name its modules" {
		t.Errorf("without a running build: %q, want that it does not name its modules", problem)
	}
	k.wants("a first build", "newest v2.2.0", newest(), "2026-12-25 "+k.golang+" v2.2.0 example.com/young v1.3.0 v1.1.0")
	k.built()
	k.now = k.now.Add(6 * 24 * time.Hour)
	if _, problem := k.ask("unchanged"); problem != "" {
		t.Errorf("with nothing newer: %q, want no reason to build", problem)
	}
	if unpacked := k.unpacked(); len(unpacked) > 0 {
		t.Errorf("the question fetched %v, want no module's source", unpacked)
	}
	held := k.now
	for when, now := range map[string]time.Time{
		"a week after it held a module back":                held.Add(24 * time.Hour),
		"with a module held back a week ahead of the clock": held.Add(-13*24*time.Hour - 4*time.Hour),
	} {
		k.now = now
		if _, problem := k.ask("unchanged"); problem != "there is a newer release: example.com/young v1.3.0 v1.1.0" {
			t.Errorf("%s: %q, want that module named", when, problem)
		}
	}
	k.now = held
	p.number("example.com/plain", "v1.3.0", "", "const Number = 1")
	if _, problem := k.ask("unchanged"); problem != "there is a newer release: example.com/plain v1.3.0 v1.1.0" {
		t.Errorf("after a module's next release: %q, want it named", problem)
	}
}

// full is the output on a full disk.
type full struct{}

func (full) Write([]byte) (int, error) { return 0, syscall.ENOSPC }

// The list says of each module what is newest, whether the next build takes
// that, and which project the module proxy names. Caddy's own release is none
// of its modules': whatever there is, it is no reason to build. The service's
// modules are listed in the same way.
func TestModulesAreListed(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	k := p.kiosk()
	k.wants("a first build", "newest v2.2.0", newest(), "2026-12-25 "+k.golang+" v2.2.0 example.com/young v1.3.0 v1.1.0")
	k.built()
	p.caddy("v2.3.0", "")
	p.put("example.com/quic", "v0.2.0.info", `{"Version": "v0.2.0", "Origin": {"VCS": "git", "URL": "https://git.example.com/quic", "Subdir": "go"}}`)
	p.put("example.com/user", "v1.1.0.info", `{"Version": "v1.1.0", "Origin": {"VCS": "git", "URL": "https://git.example.com/user"}}`)
	const list = `example.com/plain v1.1.0 - - - -
example.com/quic v0.2.0 - - https://git.example.com/quic go
example.com/untagged v0.0.0-20260101000000-aaaaaaaaaaaa - - - -
example.com/user v1.1.0 - - https://git.example.com/user -
example.com/young v1.1.0 v1.3.0 held - -
` + Module + ` v2.2.0 v2.3.0 program - -
`
	if listed, problem := k.ask("unchanged"); listed != list || problem != "" {
		t.Errorf("the modules of Caddy are\n%s%s\nwant\n%s", listed, problem, list)
	}
	k.out = full{}
	if _, problem := k.ask("unchanged"); problem != syscall.ENOSPC.Error() {
		t.Errorf("a list that a full disk cut off: %q, want %q, not the answer that nothing is newer", problem, syscall.ENOSPC)
	}
	k.out = k.shown
	p.number("example.com/plain", "v1.3.0", "", constant)
	if listed, problem := k.ask("unchanged"); listed != strings.Replace(list, "plain v1.1.0 -", "plain v1.1.0 v1.3.0", 1) || problem == "" {
		t.Errorf("with a newer release of one, they are\n%s%s", listed, problem)
	}

	if listed, problem := k.ask("unchanged visitor"); listed != "" || problem != "the running build does not name its modules" {
		t.Errorf("without a build of the service: %q, %q, want that it does not name its modules", listed, problem)
	}
	for name, text := range map[string]string{inputsFile: "go-1.27.5-r0\ngo build .\nexample.com/young v1.0.0 h1:x=\nexample.com/plain v1.3.0 h1:x=\n", "go.sum": ""} {
		if err := os.WriteFile(filepath.Join(k.service, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	running := k.running
	if listed, problem := k.ask("unchanged visitor"); listed != "example.com/plain v1.3.0 - - - -\nexample.com/young v1.0.0 v1.3.0 - - -\n" || problem != "there is a newer release: example.com/young v1.3.0 v1.0.0" {
		t.Errorf("the modules of the service are\n%s%s", listed, problem)
	}
	k.running = running
	if listed, problem := k.ask("unchanged again"); listed != "" || problem != `"again" is not a program that the update run builds` {
		t.Errorf("another program: %q, %q, want it refused", listed, problem)
	}
}

// A release that its author retracted after a build took it is left again,
// for the newest one that was not. A module that has no other keeps it, and
// that is found out once a week.
func TestRetractedModulesAreLeft(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	k := p.kiosk()
	young := " " + k.golang + " v2.2.0 example.com/young v1.3.0 v1.1.0"
	p.number("example.com/plain", "v1.3.0", "", "const Number = 1")
	taken := newest()
	taken["example.com/plain"] = "v1.3.0"
	k.wants("before", "newest v2.2.0", taken, "2026-12-25"+young)
	k.built()
	p.number("example.com/plain", "v1.3.1", "\nretract [v1.3.0, v1.3.1]\n", "const Number = 1")
	if _, problem := k.ask("unchanged"); problem != "there is a newer release: example.com/plain retracted v1.3.0" {
		t.Errorf("with a retracted module: %q, want it named", problem)
	}
	k.wants("after a module's release was retracted", "newest v2.2.0", newest(), "2026-12-25"+young)

	k.folder = t.TempDir()
	p.number("example.com/user", "v1.2.0", "\nretract [v1.0.0, v1.2.0]\n", "const Number = 1")
	all := newest()
	all["example.com/user"] = "v1.0.0"
	lines := []string{"2026-12-25 " + k.golang + " v2.2.0 example.com/user retracted v1.0.0", "2026-12-25" + young}
	k.wants("after every release of a module was", "newest v2.2.0", all, lines...)
	k.built()
	if _, problem := k.ask("unchanged"); problem != "" {
		t.Errorf("the next night: %q, want no reason to build", problem)
	}
}

func (k *kiosk) read(name string) string { return read(k.t, k.folder, name) }

func read(t *testing.T, folder, name string) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(folder, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// When the newest set does not compile, only the module that is the cause is
// held, at the newest release that works, and the record spares the next
// choice the search: until that module, Go or Caddy changes, or a week has
// passed. Of the versions that the search tried, no source stays.
func TestModulesThatDoNotCompileAreHeldBack(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	k := p.kiosk()
	p.number("example.com/quic", "v0.3.0", "", `func Number() string { return "3" }`)
	p.number("example.com/quic", "v0.4.0", "", `func Number() string { return "4" }`)
	broken := newest()
	broken["example.com/quic"] = "v0.4.0"
	k.wants("the newest set", "newest v2.2.0", broken, "2026-12-25 "+k.golang+" v2.2.0 example.com/young v1.3.0 v1.1.0")
	const module = "fips140@v1.26.0-cd900eea"
	if err := os.MkdirAll(filepath.Join(k.cache, "golang.org", module), 0o755); err != nil {
		t.Fatal(err)
	}

	shown, problem := k.ask("compatible v2.2.0")
	if problem != "" {
		t.Fatal(problem)
	}
	if want := "Does not compile: modules/standard\nTrying example.com/plain v1.0.0\nTrying example.com/quic v0.1.0\n" +
		"Trying example.com/quic v0.4.0\nTrying example.com/quic v0.3.0\nTrying example.com/quic v0.2.0\nTrying example.com/plain v1.1.0\n"; shown != want {
		t.Errorf("the search showed\n%swant\n%s", shown, want)
	}
	if got, want := k.unpacked(), []string{"plain@v1.1.0", "quic@v0.2.0", "untagged@v0.0.0-20260101000000-aaaaaaaaaaaa", "user@v1.1.0", "young@v1.1.0", module}; !slices.Equal(got, want) {
		t.Errorf("after the search the module folder holds %v, want %v", got, want)
	}
	young, quic := " "+k.golang+" v2.2.0 example.com/young v1.3.0 v1.1.0", " "+k.golang+" v2.2.0 example.com/quic v0.4.0 v0.2.0"
	k.wants("after the search", "compatible v2.2.0", newest(), "2026-12-25"+quic, "2026-12-25"+young)
	k.built()
	k.now = k.now.Add(6 * 24 * time.Hour)
	k.wants("six days later", "newest v2.2.0", newest(), "2026-12-25"+quic, "2026-12-25"+young)

	for when, change := range map[string]func(k *kiosk){
		"a week later":   func(k *kiosk) { k.now = k.now.Add(24 * time.Hour) },
		"for another Go": func(k *kiosk) { k.edit(" "+k.golang+" ", " 1.0.0 ") },
		"for a release that another version of Caddy held": func(k *kiosk) { k.edit(" v2.2.0 ", " v2.1.0 ") },
		"after the module's next release":                  func(k *kiosk) { k.edit(" v0.4.0 ", " v0.3.0 ") },
	} {
		again := *k
		again.running, again.folder = t.TempDir(), t.TempDir()
		for name, text := range map[string]string{heldFile: "2026-12-25" + quic + "\n", inputsFile: read(t, k.running, inputsFile), "go.sum": read(t, k.running, "go.sum")} {
			if err := os.WriteFile(filepath.Join(again.running, name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		change(&again)
		again.wants(when, "newest v2.2.0", broken, again.now.Format(time.DateOnly)+young)
	}
}

// edit replaces a text in the running build's record.
func (k *kiosk) edit(old, replacement string) {
	k.t.Helper()
	file := filepath.Join(k.running, heldFile)
	text, err := os.ReadFile(file)
	if err == nil {
		err = os.WriteFile(file, []byte(strings.ReplaceAll(string(text), old, replacement)), 0o644)
	}
	if err != nil {
		k.t.Fatal(err)
	}
}

// Of several modules only the cause is held back. An older release of one can
// take back another that needs the newer one, and is not blamed for it.
func TestOnlyTheCauseIsHeldBack(t *testing.T) {
	t.Parallel()
	const (
		number   = "const Number = 1"
		text     = `const Number = ""`
		returned = `func Number() string { return "" }`
	)
	for name, c := range map[string]struct {
		publish func(p proxy)
		held    []string
		also    map[string]string
	}{
		"the cause needs another module's newest release": {func(p proxy) {
			p.number("example.com/quic", "v0.3.0", "\nrequire example.com/plain v1.1.0\n", returned)
		}, []string{"quic v0.3.0 v0.2.0"}, nil},
		"another module needs the cause's newest release": {func(p proxy) {
			p.number("example.com/user", "v1.2.0", "", text)
			p.number("example.com/quic", "v0.3.0", "\nrequire example.com/user v1.2.0\n", "func Number() int { return 3 }")
		}, []string{"quic v0.3.0 v0.2.0", "user v1.2.0 v1.1.0"}, nil},
		"a module of another one has a prerelease before the release that needs it": {func(p proxy) {
			p.number("example.com/quic", "v0.3.0", "", returned)
			p.number("example.com/aide", "v0.9.0", "", number)
			p.number("example.com/aide", "v1.0.0-rc.1", "", number)
			p.number("example.com/aide", "v1.0.0", "\nrequire example.com/quic v0.3.0\n", number)
			p.number("example.com/plain", "v1.3.0", "\nrequire example.com/aide v0.9.0\n", "import \"example.com/aide\"\n\nconst Number = aide.Number")
		}, []string{"aide v1.0.0 v0.9.0", "quic v0.3.0 v0.2.0"}, map[string]string{"example.com/aide": "v0.9.0", "example.com/plain": "v1.3.0"}},
		"two are the cause together": {func(p proxy) {
			p.number("example.com/quic", "v0.3.0", "", returned+"\n\nfunc Other() int { return 3 }")
			p.number("example.com/user", "v1.2.0", "\nrequire example.com/quic v0.1.0\n", "import \"example.com/quic\"\n\nvar Number = quic.Other()")
		}, []string{"quic v0.3.0 v0.2.0", "user v1.2.0 v1.1.0"}, nil},
		"a module that is held back itself has no release without the cause's newest": {func(p proxy) {
			p.number("example.com/quic", "v0.3.0", "", returned)
			p.number("example.com/aide", "v1.0.0", "\nrequire example.com/quic v0.3.0\n", number)
			p.number("example.com/aide", "v1.1.0", "\ngo 1.99\n", number)
			p.number("example.com/plain", "v1.3.0", "\nrequire example.com/aide v1.0.0\n", "import \"example.com/aide\"\n\nconst Number = aide.Number")
		}, []string{"plain v1.3.0 v1.1.0", "quic v0.3.0 v0.2.0"}, nil},
		"a new package is the cause, and it hides another": {func(p proxy) {
			p.add("example.com/user", "v1.2.0", "", "user.go", "package user\n\nimport \"example.com/user/extra\"\n\nconst Number = extra.Number\n",
				"extra/extra.go", "package extra\n\nconst Number int = \"\"\n")
			p.number("example.com/plain", "v1.3.0", "", text)
		}, []string{"plain v1.3.0 v1.1.0", "user v1.2.0 v1.1.0"}, nil},
	} {
		p := upstream(t)
		c.publish(p)
		k := p.kiosk()
		if _, problem := k.ask("newest v2.2.0"); problem != "" {
			t.Fatal(name, problem)
		}
		lines := []string{}
		for _, held := range append(c.held, "young v1.3.0 v1.1.0") {
			lines = append(lines, "2026-12-25 "+k.golang+" v2.2.0 example.com/"+held)
		}
		versions := newest()
		maps.Copy(versions, c.also)
		k.wants(name, "compatible v2.2.0", versions, lines...)
	}
}

// A package can use what comes from a module that it does not import.
func TestCauseThatIsNotImportedIsHeldBack(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	for version, method := range map[string]string{"v1.0.0": "Size", "v1.1.0": "Length"} {
		p.add("example.com/thing", version, "", "thing.go", "package thing\n\ntype T struct{}\n\nfunc (T) "+method+"() int { return 1 }\n")
	}
	for _, version := range []string{"v1.0.0", "v1.1.0"} {
		p.add("example.com/maker", version, "\nrequire example.com/thing v1.0.0\n", "maker.go", "package maker\n\nimport \"example.com/thing\"\n\nfunc New() (t thing.T) { return t }\n")
	}
	p.add(Module, "v2.4.0", "\ngo 1.26\n\nrequire (\n\texample.com/maker v1.0.0\n\texample.com/thing v1.0.0\n)\n",
		"cmd/caddy/main.go", program, "cmd/cmd.go", "package caddycmd\n\nfunc Main() {}\n",
		"modules/standard/standard.go", "package standard\n\nimport \"example.com/maker\"\n\nvar Size = maker.New().Size()\n")
	k := p.kiosk()
	if _, problem := k.ask("newest v2.4.0"); problem != "" {
		t.Fatal(problem)
	}
	k.wants("a method that another module renamed", "compatible v2.4.0", map[string]string{Module: "v2.4.0", "example.com/maker": "v1.1.0", "example.com/thing": "v1.0.0"},
		"2026-12-25 "+k.golang+" v2.4.0 example.com/thing v1.1.0 v1.0.0")
}

// breaker changes how the go command runs when the search shows a text.
type breaker struct {
	k          *kiosk
	at, change string
}

func (b breaker) Write(line []byte) (int, error) {
	if strings.Contains(string(line), b.at) {
		b.k.env = append(b.k.env, b.change)
	}
	return b.k.shown.Write(line)
}

// A failure that is not the source's ends the search wherever it comes, and
// is not taken for a release that does not work.
func TestSearchEndsWhenTheMachineFails(t *testing.T) {
	t.Parallel()
	const disk, network = "GOCACHE=/dev/null/cache", "GOPROXY=https://127.0.0.1:9"
	for _, c := range []struct{ at, change, reason string }{
		{"Trying example.com/plain v1.0.0", disk, "/dev/null/cache"},
		{"Trying example.com/quic v0.4.0", disk, "/dev/null/cache"},
		// Only that release was not looked at before.
		{"Trying example.com/quic v0.3.0", network, "https://127.0.0.1:9/"},
	} {
		p := upstream(t)
		p.number("example.com/quic", "v0.3.0", "", `func Number() string { return "3" }`)
		p.number("example.com/quic", "v0.4.0", "", `func Number() string { return "4" }`)
		k := p.kiosk()
		if _, problem := k.ask("newest v2.2.0"); problem != "" {
			t.Fatal(problem)
		}
		k.out = breaker{k, c.at, c.change}
		shown, problem := k.ask("compatible v2.2.0")
		if !strings.Contains(problem, c.reason) || strings.Contains(problem, errUnfit.Error()) || !strings.HasSuffix(strings.TrimSpace(shown), c.at) {
			t.Errorf("with %s from %q on: %q after\n%swant the reason and no further trial", c.change, c.at, problem, shown)
		}
	}
}

// A set that no older release makes compile is an error, and so is a failure
// that is not the source's.
func TestSearchForCompatibleModules(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	k := p.kiosk()
	search := func(version string) (shown, problem string) {
		t.Helper()
		if _, problem := k.ask("newest " + version); problem != "" {
			t.Fatal(problem)
		}
		return k.ask("compatible " + version)
	}
	p.add(Module, "v2.4.1", "\nrequire example.com/plain v1.1.0\n", "cmd/caddy/main.go", strings.Replace(program, "/modules/standard", "/broken", 1),
		"cmd/cmd.go", "package caddycmd\n\nfunc Main() {}\n", "broken/broken.go", "package broken\n\nimport \"example.com/plain\"\n\nvar X string = plain.Number\n")
	if _, problem := search("v2.4.1"); problem != "no set of modules compiles: no newer module explains it" {
		t.Errorf("a release that does not compile with its own modules: %q, want that no newer module explains it", problem)
	}
	p.add(Module, "v2.4.2", "\nrequire example.com/plain v1.0.0\n", "cmd/caddy/main.go", strings.Replace(program, "/modules/standard", "/broken", 1),
		"cmd/cmd.go", "package caddycmd\n\nfunc Main() {}\n", "broken/broken.go", "package broken\n\nimport \"example.com/plain\"\n\nvar X string = plain.Number\n")
	if _, problem := search("v2.4.2"); !strings.HasPrefix(problem, "no set of modules compiles: those Caddy names do not help: ") || !strings.Contains(problem, "broken.go:5:16: ") {
		t.Errorf("a release that compiles with no release of its module: %q, want that, and the compiler's message", problem)
	}
	if _, problem := k.ask("newest v2.2.0"); problem != "" {
		t.Fatal(problem)
	}
	env := k.env
	for when, setting := range map[string]string{
		"a compiler that cannot store its results": "GOCACHE=/dev/null/cache",
		"a compiler without a folder to work in":   "GOTMPDIR=/dev/null/tmp",
		// It names the package, as it does when the kernel ends it.
		"a compiler that does not start": "GOFLAGS=-mod=mod -modcacherw -gcflags=all=-unknown",
	} {
		k.env = append(slices.Clone(env), setting)
		if shown, problem := k.ask("compatible v2.2.0"); problem == "" || strings.Contains(problem, "no set of modules") || shown != "" {
			t.Errorf("%s: %q after\n%swant the reason and no search", when, problem, shown)
		}
	}
}

// A proxy that does not answer is an error that names it, without the user
// name and the password in its address.
func TestProxyThatDoesNotAnswer(t *testing.T) {
	t.Parallel()
	p := upstream(t)
	k, running := p.kiosk(), p.kiosk()
	if _, problem := running.ask("newest v2.2.0"); problem != "" {
		t.Fatal(problem)
	}
	running.built()
	for _, k := range []*kiosk{k, running} {
		k.env = append(k.env, "GOPROXY=https://reader:Quillfeather@127.0.0.1:9")
		for _, line := range []string{"release", "newest v2.2.0", "compatible v2.2.0", "own v2.2.0"} {
			if _, problem := k.ask(line); !strings.Contains(problem, "https://127.0.0.1:9/") || strings.Contains(problem, "reader") || strings.Contains(problem, "Quillfeather") {
				t.Errorf("%s without a proxy: %q, want the proxy's address without its account", line, problem)
			}
		}
	}
	if _, problem := running.ask("unchanged"); !strings.Contains(problem, "https://127.0.0.1:9/") {
		t.Errorf("unchanged without a proxy: %q, want the proxy named, not a reason to build", problem)
	}
	for _, line := range []string{"release v3.0.0", "newest v2.2.0-beta.1", "own latest", "release v2.2.0;reboot"} {
		if _, problem := k.ask(line); !strings.Contains(problem, "is not a release of Caddy 2") {
			t.Errorf("%s: %q, want the version refused", line, problem)
		}
	}
}

// The exit code tells the update run whether the same choice can succeed
// another time.
//
// Not parallel: it runs Main, which reads the environment and works in the
// current folder.
func TestExitCode(t *testing.T) {
	p := upstream(t)
	k := p.kiosk()
	p.add(Module, "v2.4.0", "\nrequire example.com/plain v1.0.0\n", "cmd/caddy/main.go", strings.Replace(program, "/modules/standard", "/broken", 1),
		"cmd/cmd.go", "package caddycmd\n\nfunc Main() {}\n", "broken/broken.go", "package broken\n\nimport \"example.com/plain\"\n\nvar X string = plain.Number\n")
	if _, problem := k.ask("newest v2.4.0"); problem != "" {
		t.Fatal(problem)
	}
	t.Chdir(k.folder)
	for _, setting := range k.env {
		name, value, _ := strings.Cut(setting, "=")
		t.Setenv(name, value)
	}
	for _, c := range []struct {
		line string
		code int
	}{{"compatible v2.4.0", 3}, {"own latest", 1}, {"release", 0}} {
		if code := Main(strings.Fields(c.line)); code != c.code {
			t.Errorf("visitor caddy %s ended with %d, want %d", c.line, code, c.code)
		}
	}
}

// The update run writes the record of failed builds and keeps the running one
// where this package reads them, and keeps what it writes beside each build.
func TestUpdateScriptKeepsTheFilesReadHere(t *testing.T) {
	t.Parallel()
	source := read(t, ".", "caddy.go")
	for _, path := range []string{`"/usr/local/lib/caddy/current"`, `"/usr/local/lib/visitor/current"`, `"/var/lib/visitor-update/failed.caddy"`} {
		if !strings.Contains(source, path) {
			t.Errorf("Main does not name %s", path)
		}
	}
	script := read(t, filepath.Join("..", "..", "deploy", "update"), "visitor-update")
	for _, line := range []string{"state=/var/lib/visitor-update\n", "  builds=/usr/local/lib/$program\n", "    record=$state/failed.caddy\n",
		"  mv -Tf \"$builds/current.new\" \"$builds/current\"\n", "\" \"$builds/$name/" + inputsFile + "\"\n", "  take src/" + heldFile + " 0644\n", "  take src/go.sum 0644\n"} {
		if !strings.Contains(script, line) {
			t.Errorf("the update script does not have the line %q", line)
		}
	}
}
