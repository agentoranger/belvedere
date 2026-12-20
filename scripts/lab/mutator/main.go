// Command mutator measures how well the tests check the service's code: it
// plants one small fault (a mutation) at a time, runs the tests against it,
// and lists the faults no test notices. `scripts/lab/mutate` runs it in the
// builder. It is not part of the check: its list needs a person to read it.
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
// A fault in a statement no test runs is counted, not tried: the check's
// coverage step reports such code. Every other fault is tried against each
// test that runs its statement, its own package's first, then the others
// from the fastest to the slowest, until one fails.
//
// The tests are built once, not per fault: each file is written again with
// all its faults behind numbered switches (see write), and a fault is tried
// by running the test programs with its number in the environment. Which
// tests run a statement is measured first, by running each test alone with
// coverage. A run costs two builds plus a few short tests per fault, a ninth
// of the time of building per fault.
//
// The copy holds each fault as the compiler would read it in a file with only
// that fault. A fault the copy cannot hold (see drop) is tried the slow way,
// with -overlay and a build of each package whose tests run it. The tree
// itself never changes.
//
// -sites takes a file of file:line lines, to retry the faults an earlier run
// listed or only those in changed lines. With -own, a fault is tried only
// against the tests of the named packages.
//
// A test that fails only because the builder is busy counts its fault as
// noticed, so the list of unnoticed faults can be too short, never too long.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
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
	file      string // absolute path
	rel       string // path from the module root
	line, col int
	ran       [2]int // the line and column at which a coverage profile shows that its code ran
	from, to  int    // the bytes that are replaced
	with      string
	what      string
	text      string // the source line
	outcome   string
	refused   bool                // the compiler does not accept the file with this fault
	id        int                 // switches the fault on in the built tests; 0: it is built by itself
	tests     map[string][]string // by package, the tests that run its statement
}

// mutated returns the fault's file with the fault in it.
func (f *fault) mutated(src []byte) []byte {
	return append(append(append([]byte{}, src[:f.from]...), f.with...), src[f.to:]...)
}

// The kinds of site.
const (
	condition = iota // an outermost expression that holds faults
	returned         // a return statement whose err can become nil
	call             // a call statement that can be removed
)

// A site is the piece of a file that is written differently in the copy
// that holds the file's faults: an expression or a statement, with the
// faults that change it.
type site struct {
	kind     int
	from, to int // its bytes in the file
	faults   []*fault
	inside   []*site // the sites within it, in order
	out      [2]int  // its bytes in the copy
	dropped  bool
}

// A file of a package that is mutated.
type file struct {
	pkg   *pkg
	path  string
	src   []byte
	sites []*site
	copy  []byte // the file with its faults behind switches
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
// timer, a close). Each name maps to its function's package, since the name
// alone says too little: http.Error answers a request. A path that starts
// with a slash is a package of the service; "" matches any package.
var kept = map[string]string{
	"Lock": "sync", "Unlock": "sync", "RLock": "sync", "RUnlock": "sync",
	"Done": "sync", "Add": "sync", "Wait": "sync", "Stop": "time",
	"Debug": "log/slog", "Info": "log/slog", "Warn": "log/slog", "Error": "log/slog", "Log": "log/slog",
	"Print": "log", "Printf": "log", "Println": "log", "Note": "/internal/web", "Close": "",
}

// The variable that carries a fault's number to the test programs, and the
// file that reads it, which every mutated package gets.
const (
	variable = "MUTATOR_FAULT"
	switches = `package %s

import (
	"os"
	"strconv"
)

var faultActive, _ = strconv.Atoi(os.Getenv("` + variable + `"))

func faultOn(id int) bool { return faultActive == id }

func faultIn(first, last int) bool { return first <= faultActive && faultActive <= last }
`
)

// The folders this run made, removed also by a run that fails or is stopped:
// the builder's disk is small.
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
	jobs := flag.Int("jobs", runtime.NumCPU(), "the number of faults tried at the same time")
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

	newChecker := checkers("./...")
	first := newChecker()
	var files []*file
	var faults []*fault
	for _, p := range targets {
		uses := map[*ast.Ident]types.Object{}
		if err := first.check(p, "", nil, uses); err != nil {
			fail("the type checker does not accept %s without a fault: %v", p.ImportPath, err)
		}
		for _, name := range p.GoFiles {
			path := filepath.Join(p.Dir, name)
			src, err := os.ReadFile(path)
			if err != nil {
				fail("%v", err)
			}
			rel, _ := filepath.Rel(root, path)
			found, places := first.find(p, path, filepath.ToSlash(rel), src, uses)
			// A fault that is not asked for is not in the file's copy either.
			chosen := map[*fault]bool{}
			for _, f := range found {
				at := fmt.Sprintf("%s:%d", f.rel, f.line)
				if (match == nil || match.MatchString(at)) && (listed == nil || listed[at]) {
					faults = append(faults, f)
					chosen[f] = true
				}
			}
			for _, s := range places {
				s.faults = keep(s.faults, func(f *fault) bool { return chosen[f] })
			}
			files = append(files, &file{pkg: p, path: path, src: src, sites: places})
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
	r := &runner{ctx: ctx, root: root, work: work, jobs: *jobs, files: map[string]*file{}}
	for _, f := range files {
		r.files[f.path] = f
	}
	began := time.Now()

	note("checking which of %d faults the compiler accepts", len(faults))
	r.refuse(newChecker, faults)

	// The tests that can run a fault are those of the packages that are
	// built from the fault's package.
	var testers []*tester
	holds := map[*pkg]bool{}
	for _, f := range faults {
		holds[f.pkg] = true
	}
	candidates := all
	if *own {
		candidates = targets
	}
	for _, p := range candidates {
		if p.tested() && reaches(p, byPath, holds, map[*pkg]bool{}) {
			testers = append(testers, &tester{pkg: p, seconds: map[string]float64{}})
		}
	}
	note("running every test of %d packages by itself, to see which statements it runs", len(testers))
	r.reach(testers, targets, faults)

	var tries []*fault
	chosen := map[*pkg]int{}
	random := rand.New(rand.NewPCG(*seed, 0))
	random.Shuffle(len(faults), func(i, j int) { faults[i], faults[j] = faults[j], faults[i] })
	for _, f := range faults {
		switch {
		case len(f.tests) == 0:
			f.outcome = unrun
		case *limit > 0 && chosen[f.pkg] >= *limit:
			f.outcome = ""
		case f.refused:
			chosen[f.pkg]++
			f.outcome = broken
		default:
			chosen[f.pkg]++
			tries = append(tries, f)
		}
	}

	note("building the tests with %d faults in them", len(tries))
	r.build(testers, files)
	alone := 0
	for _, f := range tries {
		if f.id == 0 {
			alone++
		}
	}
	note("trying %d faults, %d at a time; %d of them are built by themselves", len(tries), *jobs, alone)
	byPackage := map[string]*tester{}
	for _, t := range testers {
		byPackage[t.pkg.ImportPath] = t
	}
	var done atomic.Int64
	trying := time.Now()
	each(r, tries, func(worker int, f *fault) {
		for _, t := range order(f, byPackage) {
			if f.outcome = r.try(worker, f, t); f.outcome != survived {
				break
			}
		}
		if n := done.Add(1); n%500 == 0 || int(n) == len(tries) {
			note("%d of %d after %s", n, len(tries), time.Since(trying).Round(time.Second))
		}
	})

	report(targets, faults, false)
	fmt.Printf("\ntook %s\n", time.Since(began).Round(time.Second))
}

func note(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "mutator: "+format+"\n", args...)
}

func keep[T any](list []T, wanted func(T) bool) []T {
	var some []T
	for _, item := range list {
		if wanted(item) {
			some = append(some, item)
		}
	}
	return some
}

// reaches reports whether a package's tests are built from one of the
// packages that hold faults.
func reaches(p *pkg, byPath map[string]*pkg, holds, seen map[*pkg]bool) bool {
	if holds[p] {
		return true
	}
	seen[p] = true
	for _, list := range [][]string{p.Imports, p.TestImports, p.XTestImports} {
		for _, path := range list {
			if next := byPath[path]; next != nil && !seen[next] && reaches(next, byPath, holds, seen) {
				return true
			}
		}
	}
	return false
}

// order lists the packages whose tests run a fault's statement: its own
// package first, then the others from the fastest to the slowest.
func order(f *fault, byPackage map[string]*tester) []*tester {
	var list []*tester
	cost := map[*tester]float64{}
	for path, names := range f.tests {
		t := byPackage[path]
		for _, name := range names {
			cost[t] += t.seconds[name]
		}
		list = append(list, t)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if (a.pkg == f.pkg) != (b.pkg == f.pkg) {
			return a.pkg == f.pkg
		}
		if cost[a] != cost[b] {
			return cost[a] < cost[b]
		}
		return a.pkg.ImportPath < b.pkg.ImportPath
	})
	return list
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

func goOutput(args ...string) string {
	out, err := exec.Command("go", args...).Output()
	if err != nil {
		fail("go %s: %v", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out))
}

// A checker is the compiler's own type checker for one worker. It needs no
// build: the packages a file imports are read from the export data that go
// list names.
type checker struct {
	fset   *token.FileSet
	config types.Config
	parsed map[string]*ast.File // the files as they are, by path
	module string               // the path of the service's module
}

// checkers returns a function that makes a checker for the named packages.
func checkers(patterns ...string) func() *checker {
	exports := map[string]string{}
	list := append([]string{"list", "-export", "-deps", "-f", "{{if .Export}}{{.ImportPath}}={{.Export}}{{end}}"}, patterns...)
	for _, line := range strings.Split(goOutput(list...), "\n") {
		if path, file, ok := strings.Cut(line, "="); ok {
			exports[path] = file
		}
	}
	version := "go" + goOutput("list", "-m", "-f", "{{.GoVersion}}")
	module := goOutput("list", "-m")
	return func() *checker {
		fset := token.NewFileSet()
		return &checker{fset: fset, parsed: map[string]*ast.File{}, module: module, config: types.Config{
			GoVersion: version,
			Importer: importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
				file, ok := exports[path]
				if !ok {
					return nil, fmt.Errorf("go list names no export data for %s", path)
				}
				return os.Open(file)
			}),
		}}
	}
}

// check returns the first error in a package, with one of its files replaced
// if with is not nil. It records in uses, if that is not nil, what each name
// in the package refers to.
func (c *checker) check(p *pkg, replaced string, with []byte, uses map[*ast.Ident]types.Object) error {
	var files []*ast.File
	for _, name := range p.GoFiles {
		path := filepath.Join(p.Dir, name)
		if path == replaced {
			tree, err := parser.ParseFile(c.fset, path, with, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			files = append(files, tree)
			continue
		}
		if c.parsed[path] == nil {
			tree, err := parser.ParseFile(c.fset, path, nil, parser.SkipObjectResolution|parser.ParseComments)
			if err != nil {
				return err
			}
			c.parsed[path] = tree
		}
		files = append(files, c.parsed[path])
	}
	_, err := c.config.Check(p.ImportPath, c.fset, files, &types.Info{Uses: uses})
	return err
}

// stays reports whether a call statement is never removed: a call that kept
// lists, a panic, or a context's cancel function that is named cancel. One
// with a name of its own, such as restart, is called for what it does, and
// a test can observe that.
func (c *checker) stays(called *ast.CallExpr, uses map[*ast.Ident]types.Object) bool {
	name, _ := called.Fun.(*ast.Ident)
	if selector, ok := called.Fun.(*ast.SelectorExpr); ok {
		name = selector.Sel
	}
	switch object := uses[name].(type) {
	case *types.Builtin:
		return object.Name() == "panic"
	case *types.Var:
		return object.Name() == "cancel" && types.TypeString(object.Type(), nil) == "context.CancelFunc"
	case *types.Func:
		home, ok := kept[object.Name()]
		// Only the method Error of the built-in type error has no package.
		return ok && object.Pkg() != nil && (home == "" || home == strings.TrimPrefix(object.Pkg().Path(), c.module))
	}
	return false
}

// find lists the faults that can be planted in one file of a package that c
// has checked, and the sites that hold them in the file's copy. A fault
// without a site is built by itself.
func (c *checker) find(p *pkg, path, rel string, src []byte, uses map[*ast.Ident]types.Object) ([]*fault, []*site) {
	fset, tree := c.fset, c.parsed[path]
	if ast.IsGenerated(tree) {
		return nil, nil
	}
	lines := bytes.Split(src, []byte("\n"))
	var faults []*fault
	var sites []*site
	offset := func(pos token.Pos) int { return fset.Position(pos).Offset }
	place := func(kind int, n ast.Node) *site {
		s := &site{kind: kind, from: offset(n.Pos()), to: offset(n.End())}
		sites = append(sites, s)
		return s
	}
	// The nodes from the file down to the one being visited, and the
	// outermost expression with a fault among them: every fault within it
	// belongs to its site.
	var stack []ast.Node
	var outer *site
	var outerNode ast.Node
	add := func(s *site, from, to token.Pos, with, what string) {
		at := fset.Position(from)
		f := &fault{
			pkg: p, file: path, rel: rel, line: at.Line, col: at.Column, ran: [2]int{at.Line, at.Column},
			from: at.Offset, to: offset(to), with: with, what: what,
			text: strings.TrimSpace(string(lines[at.Line-1])),
		}
		// A coverage profile has no block for what a case clause tests, so
		// a fault there would count as run by no test: it runs when the
		// switch or select statement does, which the enclosing block holds.
		for i := len(stack) - 1; i >= 2; i-- {
			var colon token.Pos
			switch clause := stack[i].(type) {
			case *ast.CaseClause:
				colon = clause.Colon
			case *ast.CommClause:
				colon = clause.Colon
			default:
				continue
			}
			if from < colon {
				head := fset.Position(stack[i-2].Pos())
				f.ran = [2]int{head.Line, head.Column}
			}
			break
		}
		faults = append(faults, f)
		if s != nil {
			s.faults = append(s.faults, f)
		}
	}
	expression := func(n ast.Node) *site {
		if outer == nil {
			outer, outerNode = place(condition, n), n
		}
		return outer
	}
	// An if statement can take a statement's place only in a list of
	// statements.
	statement := func(kind int, n ast.Node) *site {
		switch stack[len(stack)-2].(type) {
		case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause:
			return place(kind, n)
		}
		return nil
	}
	ast.Inspect(tree, func(n ast.Node) bool {
		if n == nil {
			if stack[len(stack)-1] == outerNode {
				outer, outerNode = nil, nil
			}
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		switch x := n.(type) {
		case *ast.BinaryExpr:
			with, ok := swaps[x.Op]
			if !ok {
				break
			}
			s := expression(x)
			add(s, x.OpPos, x.OpPos+token.Pos(len(x.Op.String())), with, x.Op.String()+" changed to "+with)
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
					add(s, lit.Pos(), lit.End(), raised, lit.Value+" changed to "+raised)
				}
			}
		case *ast.UnaryExpr:
			if x.Op == token.NOT {
				add(expression(x), x.OpPos, x.OpPos+1, "", "! removed")
			}
		case *ast.ReturnStmt:
			if len(x.Results) == 0 {
				break
			}
			if last, ok := x.Results[len(x.Results)-1].(*ast.Ident); ok && last.Name == "err" {
				add(statement(returned, x), last.Pos(), last.End(), "nil", "the returned err changed to nil")
			}
		case *ast.ExprStmt:
			called, ok := x.X.(*ast.CallExpr)
			if !ok {
				break
			}
			if !c.stays(called, uses) {
				add(statement(call, x), x.Pos(), x.End(), "{}", "the call removed")
			}
		}
		return true
	})
	return faults, sites
}

// write sets f.copy to the file with every fault of its sites behind a
// switch, and numbers those faults from next on. It returns the next free
// number.
//
// A fault in an expression is the outermost expression around it written
// again with the fault, beside the original and the other faults of that
// expression, so the compiler reads the same text as in a file that held
// only that fault:
//
//	(faultOn(7) && (a <= b || c) || faultOn(8) && (a < b && c) || !faultIn(7, 8) && (a < b || c))
//
// A return statement and a call statement are preceded or wrapped by an if
// statement:
//
//	if faultOn(9) { return v, nil }; return v, err
//	if !faultOn(10) { record(v) }
//
// Only the original of each form holds the switches of the sites within it.
func (f *file) write(next int) int {
	var live []*site
	for _, s := range f.sites {
		s.inside = nil
		if !s.dropped && len(s.faults) > 0 {
			live = append(live, s)
		}
	}
	sort.Slice(live, func(i, j int) bool {
		if live[i].from != live[j].from {
			return live[i].from < live[j].from
		}
		return live[i].to > live[j].to
	})
	var top, open []*site
	for _, s := range live {
		for _, planted := range s.faults {
			planted.id = next
			next++
		}
		for len(open) > 0 && open[len(open)-1].to <= s.from {
			open = open[:len(open)-1]
		}
		if len(open) == 0 {
			top = append(top, s)
		} else {
			within := open[len(open)-1]
			within.inside = append(within.inside, s)
		}
		open = append(open, s)
	}
	var out bytes.Buffer
	f.render(&out, 0, len(f.src), top)
	f.copy = out.Bytes()
	return next
}

// render writes a piece of the file with the given sites, which are within
// it, in their switched form.
func (f *file) render(out *bytes.Buffer, from, to int, sites []*site) {
	at := from
	for _, s := range sites {
		out.Write(f.src[at:s.from])
		start := out.Len()
		first := s.faults[0]
		switch s.kind {
		case condition:
			out.WriteString("(")
			for _, planted := range s.faults {
				fmt.Fprintf(out, "faultOn(%d) && (", planted.id)
				out.Write(f.src[s.from:planted.from])
				out.WriteString(planted.with)
				out.Write(f.src[planted.to:s.to])
				out.WriteString(") || ")
			}
			fmt.Fprintf(out, "!faultIn(%d, %d) && (", first.id, s.faults[len(s.faults)-1].id)
			f.render(out, s.from, s.to, s.inside)
			out.WriteString("))")
		case returned:
			fmt.Fprintf(out, "if faultOn(%d) { ", first.id)
			out.Write(f.src[s.from:first.from])
			out.WriteString(first.with)
			out.Write(f.src[first.to:s.to])
			out.WriteString(" }; ")
			f.render(out, s.from, s.to, s.inside)
		case call:
			fmt.Fprintf(out, "if !faultOn(%d) { ", first.id)
			f.render(out, s.from, s.to, s.inside)
			out.WriteString(" }")
		}
		s.out = [2]int{start, out.Len()}
		at = s.to
	}
	out.Write(f.src[at:to])
}

// drop takes out of the file's copy the site that a compiler error at a line
// and column of the copy belongs to: the smallest site around that place,
// or else the last one before it (an error such as a missing return is
// reported after the statement that causes it), or else the first one
// after it. The faults of the site are built by themselves. The copy cannot
// hold a fault in an expression that must be a constant or have a named
// type, and a call that never returns cannot be skipped by an if statement.
func (f *file) drop(line, col int) bool {
	at := 0
	for ; line > 1 && at < len(f.copy); at++ {
		if f.copy[at] == '\n' {
			line--
		}
	}
	at += col - 1
	var around, before, after *site
	for _, s := range f.sites {
		switch {
		case s.dropped || len(s.faults) == 0:
		case s.out[0] <= at && at < s.out[1]:
			if around == nil || s.out[1]-s.out[0] < around.out[1]-around.out[0] {
				around = s
			}
		case s.out[1] <= at:
			if before == nil || s.out[1] > before.out[1] {
				before = s
			}
		case after == nil || s.out[0] < after.out[0]:
			after = s
		}
	}
	for _, s := range []*site{around, before, after} {
		if s != nil {
			s.dropped = true
			for _, planted := range s.faults {
				planted.id = 0
			}
			return true
		}
	}
	return false
}

// coverage holds the blocks of statements that a test ran, by file.
type coverage map[string][][4]int

func (c coverage) has(f *fault) bool {
	for _, b := range c[f.pkg.ImportPath+"/"+filepath.Base(f.file)] {
		line, col := f.ran[0], f.ran[1]
		after := line > b[0] || line == b[0] && col >= b[1]
		before := line < b[2] || line == b[2] && col < b[3]
		if after && before {
			return true
		}
	}
	return false
}

// A tester is a package whose tests are run against the faults.
type tester struct {
	pkg     *pkg
	covered string // its tests built with coverage
	planted string // its tests built from the copies that hold the faults
	tests   []string
	seconds map[string]float64 // the time each test takes by itself
}

type runner struct {
	ctx   context.Context // ends when the run is stopped
	root  string
	work  string
	jobs  int
	files map[string]*file // by path

	slow  sync.Once
	main  string // the build cache the builder keeps
	cache string // the build cache of the faults that are built by themselves
	gate  sync.RWMutex
	count atomic.Int64
}

// command returns a command that is interrupted, not killed, when ctx ends,
// so that go stops the test program it started.
func (r *runner) command(ctx context.Context, dir string, env []string, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	return cmd
}

// each calls do for every item, r.jobs at the same time, with the number of
// the worker that runs it. It ends the run if the run was stopped.
func each[T any](r *runner, items []T, do func(worker int, item T)) {
	var wg sync.WaitGroup
	queue := make(chan T)
	for worker := range r.jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range queue {
				if r.ctx.Err() == nil {
					do(worker, item)
				}
			}
		}()
	}
	for _, item := range items {
		queue <- item
	}
	close(queue)
	wg.Wait()
	if r.ctx.Err() != nil {
		fail("stopped")
	}
}

// refuse marks the faults that the compiler does not accept, such as one
// that leaves a variable unused, by asking the type checker.
func (r *runner) refuse(newChecker func() *checker, faults []*fault) {
	workers := make([]*checker, r.jobs)
	for i := range workers {
		workers[i] = newChecker()
	}
	each(r, faults, func(worker int, f *fault) {
		f.refused = workers[worker].check(f.pkg, f.file, f.mutated(r.files[f.file].src), nil) != nil
	})
	for _, held := range r.files {
		for _, s := range held.sites {
			s.faults = keep(s.faults, func(f *fault) bool { return !f.refused })
		}
	}
}

// compile builds the test programs of the testers, and returns where each
// is. One go command builds all whose programs have different names, so
// that every package is compiled once: go test -c names a program after the
// last part of its package's path, and refuses two of one name in one
// command.
func (r *runner) compile(testers []*tester, kind string, flags ...string) (map[*tester]string, []byte, error) {
	where := map[*tester]string{}
	var groups [][]*tester
	for _, t := range testers {
		name := filepath.Base(t.pkg.Dir) + ".test"
		g := 0
		for ; g < len(groups); g++ {
			if !slices.ContainsFunc(groups[g], func(other *tester) bool { return filepath.Base(where[other]) == name }) {
				break
			}
		}
		if g == len(groups) {
			groups = append(groups, nil)
		}
		groups[g] = append(groups[g], t)
		where[t] = filepath.Join(r.work, kind, strconv.Itoa(g), name)
	}
	for g, group := range groups {
		dir := filepath.Join(r.work, kind, strconv.Itoa(g))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fail("%v", err)
		}
		args := append([]string{"test", "-c", "-vet=off", "-o", dir + string(filepath.Separator)}, flags...)
		for _, t := range group {
			args = append(args, t.pkg.ImportPath)
		}
		if out, err := r.command(r.ctx, r.root, nil, "go", args...).CombinedOutput(); err != nil {
			return nil, out, err
		}
	}
	return where, nil, nil
}

// reach runs every test of the testers by itself, with coverage and without
// a fault, and gives each fault the tests that run its statement.
func (r *runner) reach(testers []*tester, targets []*pkg, faults []*fault) {
	var paths []string
	for _, p := range targets {
		paths = append(paths, p.ImportPath)
	}
	where, out, err := r.compile(testers, "covered", "-cover", "-coverpkg="+strings.Join(paths, ","))
	if err != nil {
		os.Stderr.Write(out)
		fail("the tests do not build: %v", err)
	}
	type single struct {
		t    *tester
		name string
	}
	var singles []single
	for _, t := range testers {
		t.covered = where[t]
		out, err := r.command(r.ctx, t.pkg.Dir, nil, t.covered, "-test.list", ".").Output()
		if err != nil {
			fail("listing the tests of %s: %v", t.pkg.ImportPath, err)
		}
		for _, name := range strings.Fields(string(out)) {
			if strings.HasPrefix(name, "Test") || strings.HasPrefix(name, "Example") || strings.HasPrefix(name, "Fuzz") {
				t.tests = append(t.tests, name)
				singles = append(singles, single{t, name})
			}
		}
	}
	block := regexp.MustCompile(`^(.+):(\d+)\.(\d+),(\d+)\.(\d+) \d+ (\d+)$`)
	var mu sync.Mutex
	each(r, singles, func(worker int, s single) {
		scratch := r.scratch(worker)
		profile := filepath.Join(scratch, "cover")
		began := time.Now()
		cmd := r.command(r.ctx, s.t.pkg.Dir, []string{"TMPDIR=" + scratch}, s.t.covered,
			"-test.run=^"+s.name+"$", "-test.count=1", "-test.coverprofile="+profile)
		if out, err := cmd.CombinedOutput(); err != nil {
			if r.ctx.Err() != nil {
				return
			}
			os.Stderr.Write(out)
			fail("%s of %s fails without a fault: %v", s.name, s.t.pkg.ImportPath, err)
		}
		seconds := time.Since(began).Seconds()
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
		var runs []*fault
		for _, f := range faults {
			if ran.has(f) {
				runs = append(runs, f)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		s.t.seconds[s.name] = seconds
		for _, f := range runs {
			if f.tests == nil {
				f.tests = map[string][]string{}
			}
			f.tests[s.t.pkg.ImportPath] = append(f.tests[s.t.pkg.ImportPath], s.name)
		}
	})
	os.RemoveAll(filepath.Join(r.work, "covered"))
}

// scratch returns an empty folder for one worker's next run. A test program
// that is stopped at its first failure leaves the folders of its other
// tests behind.
func (r *runner) scratch(worker int) string {
	dir := filepath.Join(r.work, "scratch", strconv.Itoa(worker))
	os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fail("%v", err)
	}
	return dir
}

// build writes the copy of every file that holds faults and builds the
// testers' programs from the copies. A site that the compiler refuses in a
// copy is dropped from it, and the copies are written and compiled again.
func (r *runner) build(testers []*tester, files []*file) {
	copies := filepath.Join(r.work, "copies")
	if err := os.MkdirAll(copies, 0o755); err != nil {
		fail("%v", err)
	}
	overlay := filepath.Join(r.work, "copies.json")
	module := goOutput("list", "-m")
	// -e makes the compiler report every error of a package, not the first
	// ten, so that fewer rounds are needed.
	flags := []string{"-overlay=" + overlay, "-gcflags=" + module + "/...=-e"}
	place := regexp.MustCompile(`(?m)^(\S+\.go):(\d+):(\d+): `)
	for round := 1; ; round++ {
		replace := map[string]string{}
		byName := map[string]*file{}
		var mutated []string
		next := 1
		for i, f := range files {
			if next = f.write(next); bytes.Equal(f.copy, f.src) {
				continue
			}
			name := filepath.Join(copies, strconv.Itoa(i)+".go")
			if err := os.WriteFile(name, f.copy, 0o644); err != nil {
				fail("%v", err)
			}
			replace[f.path], byName[f.path], byName[name] = name, f, f
			helper := filepath.Join(copies, f.pkg.Name+"-switch.go")
			if _, ok := replace[filepath.Join(f.pkg.Dir, "zz_mutator_switch.go")]; !ok {
				if err := os.WriteFile(helper, fmt.Appendf(nil, switches, f.pkg.Name), 0o644); err != nil {
					fail("%v", err)
				}
				replace[filepath.Join(f.pkg.Dir, "zz_mutator_switch.go")] = helper
				mutated = append(mutated, f.pkg.ImportPath)
			}
		}
		data, _ := json.Marshal(map[string]map[string]string{"Replace": replace})
		if err := os.WriteFile(overlay, data, 0o644); err != nil {
			fail("%v", err)
		}
		if len(mutated) == 0 {
			break
		}
		out, err := r.command(r.ctx, r.root, nil, "go", append(append([]string{"build"}, flags...), mutated...)...).CombinedOutput()
		if err == nil {
			break
		}
		if r.ctx.Err() != nil {
			fail("stopped")
		}
		dropped := 0
		for _, m := range place.FindAllStringSubmatch(string(out), -1) {
			name := m[1]
			if !filepath.IsAbs(name) {
				name = filepath.Join(r.root, name)
			}
			line, _ := strconv.Atoi(m[2])
			col, _ := strconv.Atoi(m[3])
			if f := byName[name]; f != nil && f.drop(line, col) {
				dropped++
			}
		}
		if dropped == 0 || round == 100 {
			os.Stderr.Write(out)
			fail("the copies that hold the faults do not compile: %v", err)
		}
	}
	where, out, err := r.compile(testers, "planted", flags...)
	if err != nil {
		os.Stderr.Write(out)
		fail("the tests do not build from the copies that hold the faults: %v", err)
	}
	for _, t := range testers {
		t.planted = where[t]
	}
}

// try runs the tests of one package that run a fault's statement against
// the fault.
func (r *runner) try(worker int, f *fault, t *tester) string {
	if f.id == 0 {
		return r.alone(f, t)
	}
	// Most faults are noticed by any test that runs them, so the three
	// fastest go first: a fault in code every test runs, or one that makes
	// them hang, then costs the time of three tests.
	names := slices.Clone(f.tests[t.pkg.ImportPath])
	sort.Slice(names, func(i, j int) bool { return t.seconds[names[i]] < t.seconds[names[j]] })
	if len(names) > 3 {
		if outcome := r.run(worker, f, t, names[:3]); outcome != survived {
			return outcome
		}
		names = names[3:]
	}
	return r.run(worker, f, t, names)
}

// run runs some tests of one package with a fault switched on.
func (r *runner) run(worker int, f *fault, t *tester, names []string) string {
	seconds := 0.0
	for _, name := range names {
		seconds += t.seconds[name]
	}
	// A fault can make a loop endless. The tests get three times the time
	// they took one after another without a fault, and they run side by
	// side. The test program's own timeout stops them; the second limit
	// stops a program that does not stop itself.
	patience := max(15*time.Second, time.Duration(seconds*3)*time.Second)
	ctx, cancel := context.WithTimeout(r.ctx, patience+30*time.Second)
	defer cancel()
	scratch := r.scratch(worker)
	cmd := r.command(ctx, t.pkg.Dir, []string{"TMPDIR=" + scratch, variable + "=" + strconv.Itoa(f.id)}, t.planted,
		"-test.run=^("+strings.Join(names, "|")+")$", "-test.count=1", "-test.failfast", "-test.timeout="+patience.String())
	out, err := cmd.CombinedOutput()
	switch {
	case r.ctx.Err() != nil:
		return ""
	case err == nil:
		return survived
	case bytes.Contains(out, []byte("panic: test timed out")) || ctx.Err() != nil:
		return timedOut
	}
	return noticed
}

// alone builds the tests of one package with one fault's file in place of
// the original, and runs them all.
func (r *runner) alone(f *fault, t *tester) string {
	r.slow.Do(func() {
		// The faults that are built by themselves get a build cache of their
		// own, beside the builder's so that both are on one file system:
		// every such fault adds the packages it rebuilt to the cache.
		r.main = goOutput("env", "GOCACHE")
		var err error
		if r.cache, err = os.MkdirTemp(filepath.Dir(r.main), "go-build-mutator-"); err != nil {
			fail("%v", err)
		}
		made = append(made, r.cache)
		r.reset()
	})
	r.gate.RLock()
	defer func() {
		r.gate.RUnlock()
		if r.count.Add(1)%8 == 0 && r.free() < 800 {
			r.gate.Lock()
			if r.free() < 800 {
				r.reset()
			}
			r.gate.Unlock()
		}
	}()
	seconds := 0.0
	for _, s := range t.seconds {
		seconds += s
	}
	patience := max(60*time.Second, time.Duration(seconds*10)*time.Second)
	name := filepath.Join(r.work, fmt.Sprintf("%s-%d-%d", filepath.Base(f.file), f.from, f.to))
	if err := os.WriteFile(name+".go", f.mutated(r.files[f.file].src), 0o644); err != nil {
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
	cmd := r.command(ctx, r.root, []string{"GOCACHE=" + r.cache}, "go", "test", "-count=1", "-failfast", "-vet=off",
		"-overlay="+name+".json", "-timeout="+patience.String(), t.pkg.ImportPath)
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

// reset replaces the build cache of the faults that are built by themselves
// with links to the builder's, when it would fill the disk.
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
				for tester := range f.tests {
					ran = append(ran, tester[strings.LastIndex(tester, "/")+1:])
				}
				sort.Strings(ran)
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
