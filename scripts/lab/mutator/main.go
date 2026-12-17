// Command mutator measures how well the tests check the service's code. It
// plants one small fault at a time (a mutation), runs the tests against it,
// and lists the faults that no test notices. `scripts/lab/mutate` runs it in
// the builder. It is not part of the check: a run over every package takes
// about 45 minutes, and its list needs a person to read it.
//
//	mutator [-list] [-max N] [-seed N] [-only REGEXP] [-sites FILE] [-own] [-jobs N] [PACKAGE...]
//
// A fault is one of these changes to a file that is not a test:
//
//   - a comparison at its boundary (< to <=, > to >=, and back) or inverted
//     (== to !=, and back)
//   - && to ||, and back
//   - a ! removed
//   - an integer above 1 in a comparison, raised by one
//   - `return ..., err` to `return ..., nil`
//   - a call whose results are not used, removed
//
// A fault in a statement that no test runs is counted and not tried: the
// check's coverage step already reports such code. Every other fault is tried
// against the tests of each package whose tests run its statement, its own
// package first and then the others from the fastest to the slowest, until
// one of them fails. The mutated file is passed to the compiler with
// -overlay, so the tree itself never changes.
//
// To try again the faults that an earlier run listed, after the tests were
// improved, -sites takes a file with one file:line per line. With -own, a
// fault is tried only against the tests of the named packages, which is
// faster when those are the tests that were improved.
//
// A test that fails only because the builder is busy makes a fault count as
// noticed, so the list of faults that were not noticed can be too short and
// is never too long.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand/v2"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type pkg struct {
	ImportPath   string
	Dir          string
	Name         string
	GoFiles      []string
	TestGoFiles  []string
	XTestGoFiles []string
	Imports      []string
	TestImports  []string
	XTestImports []string
}

func (p *pkg) tested() bool {
	return len(p.TestGoFiles)+len(p.XTestGoFiles) > 0
}

// The outcomes of a fault.
const (
	noticed  = "noticed"
	survived = "not noticed"
	unrun    = "in code that no test runs"
	broken   = "does not compile"
	timedOut = "timed out"
)

type fault struct {
	pkg       *pkg
	tests     []string // the packages whose tests run the statement
	file      string   // absolute path
	rel       string   // path from the module root
	line, col int
	from, to  int // the bytes that are replaced
	with      string
	what      string
	text      string // the source line
	outcome   string
}

var swaps = map[token.Token]string{
	token.EQL:  "!=",
	token.NEQ:  "==",
	token.LSS:  "<=",
	token.LEQ:  "<",
	token.GTR:  ">=",
	token.GEQ:  ">",
	token.LAND: "||",
	token.LOR:  "&&",
}

// Removing one of these calls changes nothing a test can observe (a log
// line), or only makes the tests hang or leak (a lock, a wait group, a
// close).
var kept = map[string]bool{
	"Lock": true, "Unlock": true, "RLock": true, "RUnlock": true,
	"Done": true, "Add": true, "Wait": true, "Close": true, "Stop": true,
	"Debug": true, "Info": true, "Warn": true, "Error": true, "Log": true,
	"Print": true, "Printf": true, "Println": true, "Note": true, "panic": true, "cancel": true,
}

// The folders this run made. A run that fails or is stopped removes them as
// a run that ends does: its build cache would otherwise stay on the
// builder's small disk.
var made []string

func tidy() {
	for _, dir := range made {
		os.RemoveAll(dir)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "mutator: "+format+"\n", args...)
	tidy()
	os.Exit(1)
}

func main() {
	list := flag.Bool("list", false, "count the faults per package and try none")
	limit := flag.Int("max", 0, "try at most this many faults per package, chosen at random (0: all)")
	seed := flag.Uint64("seed", 1, "the seed for the choice that -max makes")
	only := flag.String("only", "", "try only faults whose file:line matches this regular expression")
	sites := flag.String("sites", "", "try only faults at the places this file lists, one file:line per line")
	own := flag.Bool("own", false, "try a fault only against the tests of the named packages")
	jobs := flag.Int("jobs", max(1, runtime.NumCPU()/2), "the number of faults tried at the same time")
	flag.Parse()
	patterns := flag.Args()
	if len(patterns) == 0 {
		patterns = []string{"./cmd/...", "./internal/..."}
	}
	var match *regexp.Regexp
	if *only != "" {
		var err error
		if match, err = regexp.Compile(*only); err != nil {
			fail("-only: %v", err)
		}
	}
	var listed map[string]bool
	if *sites != "" {
		data, err := os.ReadFile(*sites)
		if err != nil {
			fail("-sites: %v", err)
		}
		listed = map[string]bool{}
		for _, line := range strings.Fields(string(data)) {
			listed[line] = true
		}
	}
	root, err := os.Getwd()
	if err != nil {
		fail("%v", err)
	}

	all := packages("./...")
	byPath := map[string]*pkg{}
	for _, p := range all {
		byPath[p.ImportPath] = p
	}
	var targets []*pkg
	for _, p := range packages(patterns...) {
		// Test doubles and the lab's own programs are not the service.
		if strings.HasSuffix(p.Name, "test") || strings.Contains(p.ImportPath, "/scripts/") || len(p.GoFiles) == 0 {
			continue
		}
		targets = append(targets, byPath[p.ImportPath])
	}
	if len(targets) == 0 {
		fail("no package to mutate")
	}

	sources := map[string][]byte{}
	var faults []*fault
	for _, p := range targets {
		for _, name := range p.GoFiles {
			path := filepath.Join(p.Dir, name)
			src, err := os.ReadFile(path)
			if err != nil {
				fail("%v", err)
			}
			sources[path] = src
			rel, _ := filepath.Rel(root, path)
			found := find(p, path, filepath.ToSlash(rel), src)
			for _, f := range found {
				at := fmt.Sprintf("%s:%d", f.rel, f.line)
				if (match == nil || match.MatchString(at)) && (listed == nil || listed[at]) {
					faults = append(faults, f)
				}
			}
		}
	}
	if *list {
		report(targets, faults, true)
		return
	}

	work, err := os.MkdirTemp("", "mutator")
	if err != nil {
		fail("%v", err)
	}
	made = append(made, work)
	defer tidy()
	// A closed connection to the builder arrives as SIGHUP, or as SIGPIPE at
	// the next line of progress.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
	defer stop()
	r := &runner{ctx: ctx, work: work, sources: sources, main: goEnv("GOCACHE")}
	// Beside the builder's cache, so that both are on one file system, and
	// with a name of its own, so that two runs do not share it.
	if r.cache, err = os.MkdirTemp(filepath.Dir(r.main), "go-build-mutator-"); err != nil {
		fail("%v", err)
	}
	made = append(made, r.cache)
	r.reset()

	began := time.Now()
	fmt.Fprintf(os.Stderr, "mutator: running the tests of every package once, to see which statements each runs\n")
	testers := all
	if *own {
		testers = targets
	}
	covered, seconds := r.baseline(testers, targets)
	var tries []*fault
	chosen := map[*pkg]int{}
	random := rand.New(rand.NewPCG(*seed, 0))
	random.Shuffle(len(faults), func(i, j int) { faults[i], faults[j] = faults[j], faults[i] })
	for _, f := range faults {
		for tester, blocks := range covered {
			if blocks.has(f) {
				f.tests = append(f.tests, tester)
			}
		}
		sort.Slice(f.tests, func(i, j int) bool {
			a, b := f.tests[i], f.tests[j]
			if own := f.pkg.ImportPath; (a == own) != (b == own) {
				return a == own
			}
			if seconds[a] != seconds[b] {
				return seconds[a] < seconds[b]
			}
			return a < b
		})
		switch {
		case len(f.tests) == 0:
			f.outcome = unrun
		case *limit > 0 && chosen[f.pkg] >= *limit:
			f.outcome = ""
		default:
			chosen[f.pkg]++
			tries = append(tries, f)
		}
	}

	fmt.Fprintf(os.Stderr, "mutator: trying %d faults, %d at a time\n", len(tries), *jobs)
	r.each(tries, *jobs, func(f *fault) {
		for _, tester := range f.tests {
			if f.outcome = r.try(f, tester, patience(seconds[tester])); f.outcome != survived {
				break
			}
		}
	})
	if ctx.Err() != nil {
		fail("stopped before every fault was tried")
	}

	report(targets, faults, false)
	fmt.Printf("\ntook %s\n", time.Since(began).Round(time.Second))
}

// patience is the time a test run against a fault may take, from the time
// the same tests took without one. A fault can make a loop endless.
func patience(seconds float64) time.Duration {
	return max(60*time.Second, time.Duration(seconds*10)*time.Second)
}

func packages(patterns ...string) []*pkg {
	args := append([]string{"list", "-json=ImportPath,Dir,Name,GoFiles,TestGoFiles,XTestGoFiles,Imports,TestImports,XTestImports"}, patterns...)
	out, err := exec.Command("go", args...).Output()
	if err != nil {
		fail("go list: %v", err)
	}
	var list []*pkg
	for d := json.NewDecoder(bytes.NewReader(out)); d.More(); {
		p := &pkg{}
		if err := d.Decode(p); err != nil {
			fail("go list: %v", err)
		}
		list = append(list, p)
	}
	return list
}

func goEnv(name string) string {
	out, err := exec.Command("go", "env", name).Output()
	if err != nil {
		fail("go env %s: %v", name, err)
	}
	return strings.TrimSpace(string(out))
}

// find lists the faults that can be planted in one file.
func find(p *pkg, path, rel string, src []byte) []*fault {
	fset := token.NewFileSet()
	tree, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		fail("%v", err)
	}
	if ast.IsGenerated(tree) {
		return nil
	}
	lines := bytes.Split(src, []byte("\n"))
	var faults []*fault
	add := func(from, to token.Pos, with, what string) {
		at := fset.Position(from)
		faults = append(faults, &fault{
			pkg: p, file: path, rel: rel, line: at.Line, col: at.Column,
			from: at.Offset, to: fset.Position(to).Offset, with: with, what: what,
			text: strings.TrimSpace(string(lines[at.Line-1])),
		})
	}
	ast.Inspect(tree, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BinaryExpr:
			with, ok := swaps[x.Op]
			if !ok {
				break
			}
			add(x.OpPos, x.OpPos+token.Pos(len(x.Op.String())), with, x.Op.String()+" changed to "+with)
			if x.Op == token.LAND || x.Op == token.LOR {
				break
			}
			for _, side := range []ast.Expr{x.X, x.Y} {
				lit, ok := side.(*ast.BasicLit)
				if !ok || lit.Kind != token.INT {
					continue
				}
				if value, err := strconv.ParseInt(lit.Value, 0, 64); err == nil && value > 1 {
					raised := strconv.FormatInt(value+1, 10)
					add(lit.Pos(), lit.End(), raised, lit.Value+" changed to "+raised)
				}
			}
		case *ast.UnaryExpr:
			if x.Op == token.NOT {
				add(x.OpPos, x.OpPos+1, "", "! removed")
			}
		case *ast.ReturnStmt:
			if len(x.Results) == 0 {
				break
			}
			if last, ok := x.Results[len(x.Results)-1].(*ast.Ident); ok && last.Name == "err" {
				add(last.Pos(), last.End(), "nil", "the returned err changed to nil")
			}
		case *ast.ExprStmt:
			call, ok := x.X.(*ast.CallExpr)
			if !ok {
				break
			}
			name := ""
			switch fun := call.Fun.(type) {
			case *ast.Ident:
				name = fun.Name
			case *ast.SelectorExpr:
				name = fun.Sel.Name
			}
			if !kept[name] {
				add(x.Pos(), x.End(), "{}", "the call removed")
			}
		}
		return true
	})
	return faults
}

// coverage holds the blocks of statements that the tests of one package
// ran, by file.
type coverage map[string][][4]int

func (c coverage) has(f *fault) bool {
	for _, b := range c[f.pkg.ImportPath+"/"+filepath.Base(f.file)] {
		after := f.line > b[0] || f.line == b[0] && f.col >= b[1]
		before := f.line < b[2] || f.line == b[2] && f.col < b[3]
		if after && before {
			return true
		}
	}
	return false
}

type runner struct {
	ctx     context.Context // ends when the run is stopped
	work    string
	sources map[string][]byte
	main    string // the build cache the builder keeps
	cache   string // the build cache of this run
	gate    sync.RWMutex
	count   atomic.Int64
}

// reset replaces this run's build cache with links to the builder's. Every
// fault adds the packages it rebuilt to the cache, which would fill the disk.
func (r *runner) reset() {
	os.RemoveAll(r.cache)
	if err := exec.Command("cp", "-al", r.main, r.cache).Run(); err != nil {
		os.RemoveAll(r.cache)
		if err := os.MkdirAll(r.cache, 0o755); err != nil {
			fail("%v", err)
		}
	}
}

// free returns the free space of the disk that holds the cache, in MB.
func (r *runner) free() int {
	out, err := exec.Command("df", "-Pm", r.cache).Output()
	if err != nil {
		return 1 << 30
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	fields := strings.Fields(lines[len(lines)-1])
	if len(fields) < 4 {
		return 1 << 30
	}
	mb, err := strconv.Atoi(fields[3])
	if err != nil {
		return 1 << 30
	}
	return mb
}

// command returns a go command that uses this run's build cache. When ctx
// ends, go is interrupted, not killed, so that it stops the test program it
// started.
func (r *runner) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Env = append(os.Environ(), "GOCACHE="+r.cache)
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	return cmd
}

// baseline runs the tests of the given packages once without a fault. It returns
// the statements that each package's tests ran, and the seconds they took.
func (r *runner) baseline(testers, targets []*pkg) (map[string]coverage, map[string]float64) {
	var paths []string
	for _, p := range targets {
		paths = append(paths, p.ImportPath)
	}
	block := regexp.MustCompile(`^(.+):(\d+)\.(\d+),(\d+)\.(\d+) \d+ (\d+)$`)
	covered := map[string]coverage{}
	seconds := map[string]float64{}
	for _, p := range testers {
		if !p.tested() {
			continue
		}
		profile := filepath.Join(r.work, "cover")
		began := time.Now()
		cmd := r.command(r.ctx, "test", "-count=1", "-vet=off", "-coverpkg="+strings.Join(paths, ","), "-coverprofile="+profile, p.ImportPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			if r.ctx.Err() != nil {
				fail("stopped")
			}
			os.Stderr.Write(out)
			fail("the tests of %s fail without a fault: %v", p.ImportPath, err)
		}
		seconds[p.ImportPath] = time.Since(began).Seconds()
		data, err := os.ReadFile(profile)
		if err != nil {
			fail("%v", err)
		}
		ran := coverage{}
		for _, line := range strings.Split(string(data), "\n") {
			m := block.FindStringSubmatch(line)
			if m == nil || m[6] == "0" {
				continue
			}
			var b [4]int
			for i := range b {
				b[i], _ = strconv.Atoi(m[i+2])
			}
			ran[m[1]] = append(ran[m[1]], b)
		}
		covered[p.ImportPath] = ran
	}
	return covered, seconds
}

// each tries the faults, several at the same time, and reports progress.
func (r *runner) each(faults []*fault, jobs int, try func(*fault)) {
	var wg sync.WaitGroup
	queue := make(chan *fault)
	var done atomic.Int64
	began := time.Now()
	for range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range queue {
				if r.ctx.Err() != nil {
					continue
				}
				r.gate.RLock()
				try(f)
				r.gate.RUnlock()
				if n := done.Add(1); n%50 == 0 || int(n) == len(faults) {
					fmt.Fprintf(os.Stderr, "mutator: %d of %d after %s\n", n, len(faults), time.Since(began).Round(time.Second))
				}
				if r.count.Add(1)%8 == 0 && r.free() < 800 {
					r.gate.Lock()
					if r.free() < 800 {
						r.reset()
					}
					r.gate.Unlock()
				}
			}
		}()
	}
	for _, f := range faults {
		queue <- f
	}
	close(queue)
	wg.Wait()
}

// try runs the tests of one package against one fault.
func (r *runner) try(f *fault, tester string, patience time.Duration) string {
	src := r.sources[f.file]
	mutated := append(append(append([]byte{}, src[:f.from]...), f.with...), src[f.to:]...)
	name := filepath.Join(r.work, fmt.Sprintf("%s-%d-%d", filepath.Base(f.file), f.from, f.to))
	if err := os.WriteFile(name+".go", mutated, 0o644); err != nil {
		fail("%v", err)
	}
	overlay, _ := json.Marshal(map[string]map[string]string{"Replace": {f.file: name + ".go"}})
	if err := os.WriteFile(name+".json", overlay, 0o644); err != nil {
		fail("%v", err)
	}
	defer os.Remove(name + ".go")
	defer os.Remove(name + ".json")
	// The compiler gets ten minutes more than the tests: go test's own
	// timeout stops the tests, and this one stops a build that hangs.
	ctx, cancel := context.WithTimeout(r.ctx, patience+10*time.Minute)
	defer cancel()
	cmd := r.command(ctx, "test", "-count=1", "-failfast", "-vet=off", "-overlay="+name+".json", "-timeout="+patience.String(), tester)
	out, err := cmd.CombinedOutput()
	switch {
	case r.ctx.Err() != nil:
		return ""
	case err == nil:
		return survived
	case bytes.Contains(out, []byte("[build failed]")) || bytes.Contains(out, []byte("[setup failed]")):
		return broken
	case bytes.Contains(out, []byte("panic: test timed out")) || ctx.Err() != nil:
		return timedOut
	}
	return noticed
}

func report(targets []*pkg, faults []*fault, listOnly bool) {
	sort.Slice(faults, func(i, j int) bool {
		a, b := faults[i], faults[j]
		if a.rel != b.rel {
			return a.rel < b.rel
		}
		if a.line != b.line {
			return a.line < b.line
		}
		return a.col < b.col
	})
	if listOnly {
		total := 0
		for _, p := range targets {
			n := 0
			for _, f := range faults {
				if f.pkg == p {
					n++
				}
			}
			fmt.Printf("%-40s %5d faults\n", p.ImportPath, n)
			total += n
		}
		fmt.Printf("%-40s %5d faults\n", "all", total)
		return
	}
	for _, outcome := range []string{survived, timedOut} {
		fmt.Printf("\n== faults: %s\n", outcome)
		for _, f := range faults {
			if f.outcome == outcome {
				var ran []string
				for _, tester := range f.tests {
					ran = append(ran, tester[strings.LastIndex(tester, "/")+1:])
				}
				fmt.Printf("%s:%d:%d: %s\n    %s\n    run by the tests of: %s\n", f.rel, f.line, f.col, f.what, f.text, strings.Join(ran, ", "))
			}
		}
	}
	fmt.Printf("\n== per package\n%-22s %7s %8s %12s %10s %14s %9s %9s\n", "package", "faults", "noticed", "not noticed", "timed out", "does not build", "not run", "not tried")
	sum := map[string]int{}
	row := func(name string, count map[string]int) {
		score := "-"
		if tried := count[noticed] + count[survived] + count[timedOut]; tried > 0 {
			score = fmt.Sprintf("%d%%", 100*(count[noticed]+count[timedOut])/tried)
		}
		fmt.Printf("%-22s %7d %8d %12d %10d %14d %9d %9d   noticed: %s\n", name, count["all"], count[noticed], count[survived], count[timedOut], count[broken], count[unrun], count[""], score)
	}
	for _, p := range targets {
		count := map[string]int{}
		for _, f := range faults {
			if f.pkg == p {
				count[f.outcome]++
				count["all"]++
				sum[f.outcome]++
				sum["all"]++
			}
		}
		row(p.ImportPath[strings.LastIndex(p.ImportPath, "/")+1:], count)
	}
	row("all", sum)
}
