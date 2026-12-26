// Package caddy chooses what the update run builds the web server from: the
// newest stable release of Caddy, with the newest release of every module
// that it compiles with. The update run starts it as the user visitor-build,
// in the folder that it then compiles without network, and it leaves there
// upstream's own main.go, a go.mod and a go.sum. It also lists what the
// modules of both programs have for newest releases.
//
// It only starts the go command, and no shell: what a module proxy answers
// is never read as a command line.
package caddy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Module is Caddy's module. Its path holds the major version, so a release
// with another configuration format is only reported, never taken.
const (
	Module = "github.com/caddyserver/caddy/v2"
	next   = "github.com/caddyserver/caddy/v3"
)

// The time limits of one start. The Updates page takes ten minutes without
// output for a run that stopped, and only the search for compatible modules
// reports its progress.
const (
	fetching  = 9 * time.Minute
	searching = 30 * time.Minute
)

// The files in a build's folder that the next choice reads. inputsFile is
// the update run's: a line for each module that the build is made of has its
// path, version and checksum. heldFile is written here, and names the modules
// that are not at their newest release, so that the next choice need not find
// out again which of those Caddy does not compile with. A line has the day it
// was found, the version of Go, Caddy's, the module, its newest release and
// the one in the set; or retracted for the newest, if there is none above one
// that its author retracted. It is trusted for a week.
const (
	inputsFile = "inputs"
	heldFile   = "held"
	retracted  = "retracted"
	trusted    = 7 * 24 * time.Hour
)

// errUnfit says that a release compiles with none of the modules that could
// be tried. Only another release of something changes that, whereas after any
// other error the same choice can succeed later, so Main returns a code of its
// own for it.
var errUnfit = errors.New("no set of modules compiles")

const unfit = 3

var (
	stable = regexp.MustCompile(`^v2\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	// tooNew finds the modules that the go command refuses because they, or a
	// module they require, need a newer Go than the installed one.
	tooNew = regexp.MustCompile(`(?m)^go: ([^\s@]+)@([^\s:]+)(?:: module \S+)? requires(?: go >= |\n(?:\t.* requires\n)*\t.* requires go >= )`)
	// lacking finds the packages that the newest release of their module does
	// not have any more, though it has others that are needed.
	lacking = regexp.MustCompile(`: cannot find module providing package ([^\s:]+)`)
	// conflict matches the refusal of versions that do not go together.
	conflict = regexp.MustCompile(`(?m)^go: .* requires .*, not `)
	// located matches a compiler message, which names a line of the source.
	located = regexp.MustCompile(`\.go:[0-9]+:[0-9]+: `)
	// capital matches what the go command writes as ! and the small letter in
	// the paths of its module folder.
	capital = regexp.MustCompile(`[A-Z]`)
	// commit matches a version that is named for a commit, as those of a
	// module without releases are.
	commit = regexp.MustCompile(`[-.][0-9]{14}-[0-9a-f]{12}(\+incompatible)?$`)
	// account is the user name and password in a proxy's address.
	account = regexp.MustCompile(`://[^/@\s]*@`)
)

// chooser makes one choice.
type chooser struct {
	folder  string    // the folder that is compiled
	running string    // the running build's folder, with its go.sum and the files above
	service string    // the same of the service's running build
	failed  string    // the update run's record of builds that failed here
	cache   string    // the module folder, which the update run made for this build alone
	env     []string  // added to the environment of the go command
	out     io.Writer // what the update run shows or reads
	now     time.Time
	version string            // Caddy's
	golang  string            // the installed Go's
	own     map[string]string // the version of each module that Caddy's go.mod names
	start   map[string]string // and of each that the choice starts from
	passed  []string          // the prereleases to pass over
}

// Main answers the update run's `visitor caddy` line, whose words after
// "caddy" are given, and returns the exit code.
func Main(words []string) int {
	limit := fetching
	if words[0] == "compatible" {
		limit = searching
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	c := chooser{folder: ".", running: "/usr/local/lib/caddy/current", service: "/usr/local/lib/visitor/current",
		failed: "/var/lib/visitor-update/failed.caddy", cache: os.Getenv("GOMODCACHE"), out: os.Stdout, now: time.Now()}
	err := c.answer(ctx, words)
	if err == nil {
		return 0
	}
	fmt.Fprintln(os.Stderr, "visitor caddy:", err)
	if errors.Is(err, errUnfit) {
		return unfit
	}
	return 1
}

// answer does what the words name:
//
//	release [RUNNING]   prints the release to build, after a line for each newer one that it skips
//	unchanged [visitor] lists the running build's modules (list), and fails if the next build would have a newer one
//	newest VERSION      leaves that release with the newest modules, except those recorded as held back
//	compatible VERSION  finds the modules to hold back, when the set that newest left does not compile
//	own VERSION         leaves that release with the modules that it names itself
func (c *chooser) answer(ctx context.Context, words []string) error {
	golang, err := c.run(ctx, "env", "GOVERSION")
	if err != nil {
		return err
	}
	c.golang = strings.TrimPrefix(strings.TrimSpace(golang), "go")
	if len(words) > 1 && words[0] == "unchanged" {
		if words[1] != "visitor" {
			return fmt.Errorf("%q is not a program that the update run builds", words[1])
		}
		c.running = c.service
	} else if len(words) > 1 {
		if c.version = words[1]; !stable.MatchString(c.version) {
			return fmt.Errorf("%q is not a release of Caddy 2", c.version)
		}
	}
	if words[0] == "compatible" {
		if err := c.compatible(ctx); err != nil {
			return err
		}
		return c.record(ctx)
	}
	sums, err := os.ReadFile(filepath.Join(c.running, "go.sum"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := c.write("go.sum", string(sums)); err != nil {
		return err
	}
	if words[0] == "release" {
		return c.release(ctx)
	}
	if words[0] == "unchanged" {
		return c.list(ctx)
	}
	// A choice starts from the modules of the running build, which are at hand,
	// or if it is to be the release's own, from nothing but the release.
	if words[0] != "own" {
		c.start = c.modules()
	}
	held, err := c.begin(ctx)
	if err != nil {
		return err
	}
	if words[0] == "own" {
		// Loading the program completes go.mod and go.sum. Nothing is known of
		// newer releases, so the next choice tries them.
		if _, err := c.run(ctx, "list", "-deps", "."); err != nil {
			return err
		}
		return c.write(heldFile, "")
	}
	if _, err := c.upgrade(ctx, held); err != nil {
		return err
	}
	return c.record(ctx)
}

// release prints the release to build: the highest that neither failed here
// nor needs a newer Go, and never one below the running one, which c.version
// names if there is one.
func (c *chooser) release(ctx context.Context) error {
	if err := c.write("go.mod", "module caddy\n"); err != nil {
		return err
	}
	versions, err := c.releases(ctx, Module)
	if err != nil {
		return err
	}
	if c.version != "" && !slices.Contains(versions, c.version) {
		fmt.Fprintln(c.out, "Caddy "+c.version+" is no longer offered.")
	}
	failed := c.failures()
	for _, version := range slices.Backward(versions) {
		if !stable.MatchString(version) || c.version != "" && !later(version, c.version) {
			continue
		}
		if why, found := failed[version]; found {
			fmt.Fprintln(c.out, strings.TrimSpace("Caddy "+version+" failed previously and is skipped. "+why))
			continue
		}
		// Of a release that needs a newer Go, the installed one names none.
		needs, err := c.run(ctx, "list", "-m", "-f", "{{.GoVersion}}", Module+"@"+version)
		if err != nil {
			return err
		}
		if strings.TrimSpace(needs) == "" {
			fmt.Fprintln(c.out, "Caddy "+version+" needs a newer Go and is skipped.")
			continue
		}
		c.version = version
		break
	}
	if c.version == "" {
		return errors.New("no release of Caddy can be built here")
	}
	if major, err := c.releases(ctx, next); err == nil && len(major) > 0 {
		fmt.Fprintln(c.out, "Caddy "+major[len(major)-1]+" is another major version: not taken.")
	}
	fmt.Fprintln(c.out, c.version)
	return nil
}

// failures returns why each release failed that failed here with its own
// modules. A line of the update run's record is a release, what it was built
// with and the reason, which `modules` or `source` precedes if newer modules
// than its own may be the cause. An operator writes a release alone.
func (c *chooser) failures() map[string]string {
	failed := map[string]string{}
	text, _ := os.ReadFile(c.failed)
	for line := range strings.Lines(string(text)) {
		words := append(strings.Fields(line), "", "", "")
		if words[2] != "modules" && words[2] != "source" {
			failed[words[0]] = strings.TrimSpace(strings.Join(words[2:], " "))
		}
	}
	return failed
}

// begin writes main.go and a go.mod with what the choice starts from, and
// returns the modules to hold back: those that the running build does, unless
// Go, Caddy or their newest release changed since. main.go is upstream's own,
// from the release's module, which the go command checked against its checksum
// database, or against the go.sum of the running build.
func (c *chooser) begin(ctx context.Context) (map[string]string, error) {
	if err := c.require(); err != nil {
		return nil, err
	}
	behind, err := c.behind(ctx, slices.Collect(maps.Keys(c.start)))
	if err != nil {
		return nil, err
	}
	known, held := c.held(c.running), map[string]string{}
	for _, line := range behind {
		if words := strings.Fields(line); words[3] == retracted {
			// The go command never goes back from a release that was retracted
			// after the running build took it, so the choice does not start
			// from it.
			delete(c.start, words[2])
		} else if known[line] != "" {
			held[words[2]] = words[4]
		}
	}
	source, err := c.source(ctx)
	if err != nil {
		return nil, err
	}
	program, err := os.ReadFile(filepath.Join(source, "cmd", "caddy", "main.go"))
	if err != nil {
		return nil, err
	}
	return held, c.write("main.go", string(program))
}

// source fetches Caddy's release, reads the versions that its go.mod names,
// and returns the folder with its source.
func (c *chooser) source(ctx context.Context) (string, error) {
	out, err := c.run(ctx, "mod", "download", "-json", Module+"@"+c.version)
	if err != nil {
		return "", err
	}
	var got struct{ Dir string }
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		return "", err
	}
	c.own, err = c.requirements(ctx, filepath.Join(got.Dir, "go.mod"))
	return got.Dir, err
}

// modules returns the version of each module that the running build is made
// of, Caddy's included.
func (c *chooser) modules() map[string]string {
	used := map[string]string{}
	text, _ := os.ReadFile(filepath.Join(c.running, inputsFile))
	for line := range strings.Lines(string(text)) {
		if words := strings.Fields(line); len(words) == 3 && strings.HasPrefix(words[2], "h1:") {
			used[words[0]] = words[1]
		}
	}
	return used
}

// require writes a go.mod that requires Caddy's release and the modules that
// the choice starts from.
func (c *chooser) require() error {
	text := "module caddy\n\ngo " + c.golang + "\n\nrequire (\n\t" + Module + " " + c.version + "\n"
	for _, module := range slices.Sorted(maps.Keys(c.start)) {
		if module != Module {
			text += "\t" + module + " " + c.start[module] + "\n"
		}
	}
	text += ")\n"
	for _, version := range c.passed {
		text += "\nexclude " + version + "\n"
	}
	return c.write("go.mod", text)
}

// upgrade brings every module that the program is built from to its newest
// release, except Caddy, whose release is chosen, and the held ones. One that
// needs a newer Go, or lacks a package that is needed, is held at the release
// before it. upgrade returns what it held in the end.
func (c *chooser) upgrade(ctx context.Context, held map[string]string) (map[string]string, error) {
	return c.resolve(ctx, held, "get", "-u", ".")
}

// resolve leaves the set of modules that a go get command line makes of those
// that the choice starts from, with the held ones at their versions.
func (c *chooser) resolve(ctx context.Context, held map[string]string, get ...string) (map[string]string, error) {
	held = maps.Clone(held)
	for range 50 {
		if err := c.require(); err != nil {
			return nil, err
		}
		// What is built is what was chosen, whatever the proxy lists by now.
		words := append(slices.Clone(get), Module+"@"+c.version)
		for _, module := range slices.Sorted(maps.Keys(held)) {
			words = append(words, module+"@"+held[module])
		}
		refusal, err := c.run(ctx, words...)
		if err == nil {
			selected, err := c.selected(ctx)
			if err != nil {
				return nil, err
			}
			prereleases, err := c.prereleases(ctx, selected)
			if err != nil {
				return nil, err
			}
			if len(prereleases) == 0 {
				return held, c.tidy(ctx, selected)
			}
			c.passed = append(c.passed, prereleases...)
			continue
		}
		refused, unread := c.refused(ctx, refusal, held)
		if unread != nil {
			return nil, unread
		}
		if len(refused) == 0 {
			if conflict.MatchString(refusal) {
				err = fmt.Errorf("%w: %w", errUnfit, err)
			}
			return nil, err
		}
		for module, version := range refused {
			if held[module], err = c.before(ctx, module, version); err != nil {
				return nil, err
			}
		}
	}
	return nil, fmt.Errorf("%w: the go command finds none that this Go can compile", errUnfit)
}

// refused returns the releases that the go command cannot use, as its
// refusal names them: those that need a newer Go, and the newest ones of
// modules that lack a package.
func (c *chooser) refused(ctx context.Context, refusal string, held map[string]string) (map[string]string, error) {
	refused := map[string]string{}
	for _, module := range tooNew.FindAllStringSubmatch(refusal, -1) {
		refused[module[1]] = module[2]
	}
	for _, missing := range lacking.FindAllStringSubmatch(refusal, -1) {
		module, versions, err := c.provider(ctx, missing[1])
		if err != nil {
			return nil, err
		}
		if refused[module] = held[module]; refused[module] == "" && len(versions) > 0 {
			refused[module] = versions[len(versions)-1]
		}
	}
	return refused, nil
}

// provider returns the module that a package belongs to, with its releases:
// the longest part of the package's path that Caddy or the running build
// names, which can be a module without releases, or else that has any.
func (c *chooser) provider(ctx context.Context, name string) (string, []string, error) {
	for module := name; module != "."; module = path.Dir(module) {
		if c.own[module] != "" || c.start[module] != "" {
			versions, err := c.releases(ctx, module)
			return module, versions, err
		}
	}
	for module := name; ; module = path.Dir(module) {
		if versions, err := c.releases(ctx, module); len(versions) > 0 || path.Dir(module) == "." {
			return module, versions, err
		}
	}
}

// prerelease reports whether a version is one, and not named for a commit.
func prerelease(version string) bool {
	return strings.Contains(version, "-") && !commit.MatchString(version)
}

// prereleases returns those in a set that no module asks for. The go command
// goes through these too when it takes a module back.
func (c *chooser) prereleases(ctx context.Context, selected map[string]string) ([]string, error) {
	var found []string
	for module, version := range selected {
		if prerelease(version) {
			found = append(found, module+" "+version)
		}
	}
	if len(found) == 0 {
		return nil, nil
	}
	graph, err := c.run(ctx, "mod", "graph")
	return slices.DeleteFunc(found, func(module string) bool {
		// The go.mod in the folder asks for every module, once.
		return strings.Count(graph, " "+strings.Replace(module, " ", "@", 1)+"\n") > 1
	}), err
}

// before returns the release of a module that precedes the given one, but
// none older than the version that Caddy names, which can be a commit
// between two releases.
func (c *chooser) before(ctx context.Context, module, version string) (string, error) {
	versions, err := c.releases(ctx, module)
	if err != nil {
		return "", err
	}
	own := c.own[module]
	if at := slices.Index(versions, version); at > 0 && !later(own, versions[at-1]) {
		return versions[at-1], nil
	}
	if own == "" || own == version {
		return "", fmt.Errorf("%w: %s has no release before %s that Caddy can use", errUnfit, module, version)
	}
	return own, nil
}

// tidy deletes what Go unpacked of the versions that are not selected any
// more: one module alone takes 400 MB of a small kiosk's disk, and a search
// goes through several versions of it.
func (c *chooser) tidy(ctx context.Context, selected map[string]string) error {
	used, err := c.run(ctx, append([]string{"list", "-m", "-f", "{{.Dir}}"}, slices.Sorted(maps.Keys(selected))...)...)
	if err != nil {
		return err
	}
	keep := strings.Fields(used)
	return filepath.WalkDir(c.cache, func(path string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil || !entry.IsDir():
			return err
		case path == filepath.Join(c.cache, "cache"):
			return fs.SkipDir
		case !strings.Contains(entry.Name(), "@"):
			return nil
		// Go's own FIPS module is unpacked here too, read-only.
		case slices.Contains(keep, path) || strings.HasPrefix(entry.Name(), "fips140@"):
			return fs.SkipDir
		}
		return cmp.Or(os.RemoveAll(path), fs.SkipDir)
	})
}

// compatible leaves the newest set of modules that compiles, after the set
// that newest left in the folder did not.
func (c *chooser) compatible(ctx context.Context) error {
	if _, err := c.source(ctx); err != nil {
		return err
	}
	held := map[string]string{}
	for line := range c.held(c.folder) {
		words := strings.Fields(line)
		held[words[2]] = words[4]
	}
	imports, err := c.run(ctx, "list", "-f", `{{join .Imports " "}}`, ".")
	if err != nil {
		return err
	}
	for range 10 {
		failing, err := c.compile(ctx, strings.Fields(imports))
		if err == nil || len(failing) == 0 {
			return err
		}
		fmt.Fprintln(c.out, "Does not compile: "+strings.ReplaceAll(strings.Join(failing, " "), Module+"/", ""))
		if held, err = c.holdBack(ctx, held, failing); err != nil {
			return err
		}
		if held, err = c.upgrade(ctx, held); err != nil {
			return err
		}
	}
	return errUnfit
}

// holdBack adds to the held modules those that must be held so that the
// packages compile, each at the newest release that works.
func (c *chooser) holdBack(ctx context.Context, held map[string]string, packages []string) (map[string]string, error) {
	var err error
	if c.start, err = c.selected(ctx); err != nil {
		return nil, err
	}
	// One more at a time goes back to the release that Caddy names, until the
	// packages compile.
	var suspects []string
	older, found := map[string]string{}, map[string]string{}
	err = fmt.Errorf("%w: no newer module explains it", errUnfit)
	for module, unknown := range c.suspects(ctx, packages) {
		if unknown != nil {
			return nil, unknown
		}
		suspects = append(suspects, module)
		older[module] = c.own[module]
		if found, err = c.fits(ctx, module, older, packages); !errors.Is(err, errUnfit) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	// From there each gets the newest release that works. The last comes first:
	// it takes the others back with it, and they would hide that it is a cause.
	for _, module := range slices.Backward(suspects) {
		for version := c.start[module]; version != c.own[module]; {
			trial := maps.Clone(older)
			trial[module] = version
			set, err := c.fits(ctx, module, trial, packages)
			if err == nil {
				older, found = trial, set
				break
			}
			if errors.Is(err, errUnfit) {
				version, err = c.before(ctx, module, version)
			}
			if err != nil {
				return nil, err
			}
		}
	}
	for module := range held {
		held[module] = found[module]
	}
	maps.Copy(held, older)
	maps.DeleteFunc(held, func(_, version string) bool { return version == "" })
	return held, nil
}

// suspects goes through the modules among which the cause is: those that the
// packages import or belong to, and that are at another release than the one
// Caddy names, then those that these import, and so on, since a package can
// use what comes from a module that it does not import. An older release of
// one can take others back with it, and then that one would be blamed for
// them, so of each group the one that takes back the fewest comes first.
func (c *chooser) suspects(ctx context.Context, packages []string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		listed, err := c.run(ctx, append([]string{"list", "-deps", "-f", `{{.ImportPath}} {{with .Module}}{{.Path}}{{else}}-{{end}} {{join .Imports " "}}`}, packages...)...)
		if err != nil {
			yield("", err)
			return
		}
		module, imports := map[string]string{}, map[string][]string{}
		for line := range strings.Lines(listed) {
			words := strings.Fields(line)
			module[words[0]], imports[words[0]] = words[1], words[2:]
		}
		near := slices.Clone(packages)
		for _, name := range packages {
			near = append(near, imports[name]...)
		}
		suspected := map[string]bool{Module: true}
		for len(near) > 0 {
			var group, further []string
			for _, name := range near {
				if m := module[name]; c.own[m] != "" && c.own[m] != c.start[m] && !suspected[m] {
					suspected[m] = true
					group = append(group, m)
				}
				further = append(further, imports[name]...)
				delete(imports, name)
			}
			taken := map[string]int{}
			for _, m := range group {
				set, err := c.trial(ctx, map[string]string{m: c.own[m]})
				if err != nil {
					yield("", err)
					return
				}
				for other, version := range c.start {
					if set[other] != version {
						taken[m]++
					}
				}
			}
			slices.SortStableFunc(group, func(a, b string) int { return taken[a] - taken[b] })
			for _, m := range group {
				if !yield(m, nil) {
					return
				}
			}
			near = further
		}
	}
}

// trial leaves the set with these modules held, and returns it. The others
// are at their newest releases already, so unlike upgrade it asks for none.
func (c *chooser) trial(ctx context.Context, held map[string]string) (map[string]string, error) {
	if _, err := c.resolve(ctx, held, "get", "."); err != nil {
		return nil, err
	}
	return c.selected(ctx)
}

// fits returns the set that a trial leaves, and errUnfit unless the packages
// compile with it. Any other error says nothing about the set: the proxy did
// not answer, or the compiler had too little memory. The module is the one
// whose release changed since the trial before.
func (c *chooser) fits(ctx context.Context, module string, held map[string]string, packages []string) (map[string]string, error) {
	fmt.Fprintln(c.out, "Trying "+module+" "+held[module])
	set, err := c.trial(ctx, held)
	if err != nil {
		return nil, err
	}
	still, err := c.compile(ctx, packages)
	if len(still) > 0 {
		err = fmt.Errorf("%w: those Caddy names do not help: %w", errUnfit, err)
	}
	return set, err
}

// compile compiles packages without network and without linking them. If
// that fails, it returns the packages with an error in their source: none if
// the cause is another, such as a full disk.
func (c *chooser) compile(ctx context.Context, packages []string) ([]string, error) {
	offline := *c
	offline.env = append(slices.Clone(c.env), "GOPROXY=off")
	// A package that only a module's newer release has cannot fail without it.
	present, err := offline.run(ctx, append([]string{"list", "-e", "-f", "{{if .Dir}}{{.ImportPath}}{{end}}"}, packages...)...)
	if err != nil || strings.TrimSpace(present) == "" {
		return nil, err
	}
	text, err := offline.run(ctx, append([]string{"build", "-trimpath"}, strings.Fields(present)...)...)
	if err == nil {
		return nil, nil
	}
	var failing []string
	name := ""
	for line := range strings.Lines(text) {
		if heading, found := strings.CutPrefix(line, "# "); found {
			name = strings.TrimSpace(heading)
		} else if name != "" && located.MatchString(line) && !slices.Contains(failing, name) {
			failing = append(failing, name)
		}
	}
	return failing, err
}

// record writes heldFile: every module of the set that has a newer release,
// whether it was held back, does not fit another held one, or lacks a package
// that is needed, and every one that only a retracted release satisfies. What
// an earlier choice found keeps its day. A release that was published since
// this choice was made is left out: nobody tried it yet.
func (c *chooser) record(ctx context.Context) error {
	used, err := c.run(ctx, "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}", ".")
	if err != nil {
		return err
	}
	chosen := time.Now()
	behind, err := c.behind(ctx, strings.Fields(used))
	if err != nil {
		return err
	}
	known, text := c.held(c.running), ""
	for _, line := range behind {
		if known[line] == "" && !c.tried(line, chosen) {
			continue
		}
		text += cmp.Or(known[line], c.now.Format(time.DateOnly)) + " " + line + "\n"
	}
	return c.write(heldFile, text)
}

// tried reports whether the go command had read the newest release that a
// line names before that time: a choice reads the go.mod of each that there
// is.
func (c *chooser) tried(line string, before time.Time) bool {
	words := strings.Fields(line)
	if words[3] == retracted {
		return true
	}
	read := capital.ReplaceAllStringFunc(words[2]+"/@v/"+words[3], func(letter string) string { return "!" + strings.ToLower(letter) })
	info, err := os.Stat(filepath.Join(c.cache, "cache", "download", filepath.FromSlash(read)+".mod"))
	return err == nil && info.ModTime().Before(before)
}

// list prints the modules of the running build, a line for each: the path, the
// version, the newest release, what the next build does with that, and the
// address of the module's project with its folder there, as the module proxy
// names them. A dash stands for what there is none of. The next build takes a
// newer release (a dash) unless it is held, as Caddy cannot be built with it
// yet. Caddy's own (program) is chosen for itself. In place of the newest
// release, retracted says that the author withdrew the one in use and left
// none above it.
//
// list fails if the next build would take a newer release, or an older one in
// place of one that is retracted. It asks for no module's source.
func (c *chooser) list(ctx context.Context) error {
	var modules []string
	used := c.modules()
	for _, module := range slices.Sorted(maps.Keys(used)) {
		modules = append(modules, module+"@"+used[module])
	}
	if len(modules) == 0 {
		return errors.New("the running build does not name its modules")
	}
	if err := c.write("go.mod", "module caddy\n"); err != nil {
		return err
	}
	const format = "{{.Path}} {{.Version}} {{with .Update}}{{.Version}}{{else}}{{if .Retracted}}" + retracted + "{{else}}-{{end}}{{end}}" +
		` {{with .Origin}}{{or .URL "-"}} {{or .Subdir "-"}}{{else}}- -{{end}}`
	listed, err := c.run(ctx, append([]string{"list", "-m", "-u", "-f", format}, modules...)...)
	if err != nil {
		return err
	}
	known, text, newer := c.held(c.running), "", ""
	for line := range strings.Lines(listed) {
		words := strings.Fields(line)
		if len(words) != 5 {
			return fmt.Errorf("the go command does not say what is newest of %q", line)
		}
		module, version, newest, state := words[0], words[1], words[2], "-"
		if prerelease(newest) {
			newest = "-"
		}
		switch {
		case module == Module:
			state = "program"
		case known[strings.Join([]string{c.golang, used[Module], module, newest, version}, " ")] != "":
			state = "held"
		case newest != "-":
			newer = cmp.Or(newer, module+" "+newest+" "+version)
		}
		text += strings.Join([]string{module, version, newest, state, words[3], words[4]}, " ") + "\n"
	}
	if _, err := io.WriteString(c.out, text); err != nil {
		return err
	}
	if newer != "" {
		return errors.New("there is a newer release: " + newer)
	}
	return nil
}

// behind returns the lines of heldFile, without the day, for those of the
// modules in the folder's go.mod that are not at their newest release. A
// prerelease is none: one is taken only when another module asks for it.
func (c *chooser) behind(ctx context.Context, modules []string) ([]string, error) {
	modules = slices.DeleteFunc(modules, func(module string) bool { return module == Module })
	if len(modules) == 0 {
		return nil, nil
	}
	slices.Sort(modules)
	const format = "{{with .Update}}{{$.Path}} {{.Version}} {{$.Version}}{{else}}{{if .Retracted}}{{.Path}} " + retracted + " {{.Version}}{{end}}{{end}}"
	newer, err := c.run(ctx, append([]string{"list", "-m", "-u", "-f", format}, slices.Compact(modules)...)...)
	var lines []string
	for line := range strings.Lines(newer) {
		if words := strings.Fields(line); len(words) == 3 && !prerelease(words[1]) {
			lines = append(lines, strings.Join(append([]string{c.golang, c.version}, words...), " "))
		}
	}
	return lines, err
}

// held returns the lines of a folder's heldFile that are whole and still
// trusted, with the day of each. After a week a module is tried again, since
// another one that it did not fit may have changed. So is one whose day is
// that far ahead, which a wrong clock wrote.
func (c *chooser) held(folder string) map[string]string {
	known := map[string]string{}
	text, _ := os.ReadFile(filepath.Join(folder, heldFile))
	for line := range strings.Lines(string(text)) {
		day, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		if found, err := time.Parse(time.DateOnly, day); err == nil && c.now.Sub(found).Abs() < trusted && len(strings.Fields(rest)) == 5 {
			known[rest] = day
		}
	}
	return known
}

// releases returns a module's releases in ascending order, without
// prereleases and without those its author retracted.
func (c *chooser) releases(ctx context.Context, module string) ([]string, error) {
	out, err := c.run(ctx, "list", "-m", "-versions", "-f", `{{join .Versions " "}}`, module)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(strings.Fields(out), func(version string) bool { return strings.Contains(version, "-") }), nil
}

// selected returns the version of every module in the folder's set.
func (c *chooser) selected(ctx context.Context) (map[string]string, error) {
	return c.requirements(ctx, "go.mod")
}

// requirements returns the version of every module that a go.mod names.
func (c *chooser) requirements(ctx context.Context, file string) (map[string]string, error) {
	out, err := c.run(ctx, "mod", "edit", "-json", file)
	if err != nil {
		return nil, err
	}
	var text struct {
		Require []struct{ Path, Version string }
	}
	if err := json.Unmarshal([]byte(out), &text); err != nil {
		return nil, err
	}
	named := map[string]string{}
	for _, module := range text.Require {
		named[module.Path] = module.Version
	}
	return named, nil
}

// later reports whether the first of two versions belongs to a higher release
// than the second: a commit or a prerelease counts as the release that it
// comes before.
func later(a, b string) bool {
	numbers := func(version string) (list []int) {
		version, _, _ = strings.Cut(strings.TrimSuffix(version, "+incompatible"), "-")
		for part := range strings.SplitSeq(strings.TrimPrefix(version, "v"), ".") {
			number, _ := strconv.Atoi(part)
			list = append(list, number)
		}
		return list
	}
	return slices.Compare(numbers(a), numbers(b)) > 0
}

func (c *chooser) write(name, text string) error {
	return os.WriteFile(filepath.Join(c.folder, name), []byte(text), 0o644)
}

// run runs the go command in the folder and returns what it printed: its
// answer, or if it failed, everything, and an error with the last lines.
func (c *chooser) run(ctx context.Context, words ...string) (string, error) {
	command := exec.CommandContext(ctx, "go", words...)
	command.Dir = c.folder
	command.Env = append(os.Environ(), c.env...)
	var out, messages bytes.Buffer
	command.Stdout, command.Stderr = &out, &messages
	if err := command.Run(); err != nil {
		text := out.String() + messages.String()
		return text, fmt.Errorf("go %s: %w\n%s", strings.Join(words[:min(2, len(words))], " "), cmp.Or(ctx.Err(), err), ending(text))
	}
	return out.String(), nil
}

// ending returns the last lines of what the go command said, without its
// downloads, and without the user name and password that a proxy's address can
// contain, which must not reach the log.
func ending(text string) string {
	lines := strings.Split(strings.TrimSpace(account.ReplaceAllString(text, "://")), "\n")
	lines = slices.DeleteFunc(lines, func(line string) bool { return strings.HasPrefix(line, "go: downloading ") })
	lines = lines[max(0, len(lines)-10):]
	for i, line := range lines {
		lines[i] = line[:min(200, len(line))]
	}
	return strings.Join(lines, "\n")
}
