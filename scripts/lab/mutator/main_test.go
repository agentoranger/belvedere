package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"strings"
	"testing"
)

// A file with every kind of fault: in a condition with a condition inside
// it, in a call statement, in a function inside a call statement, in a
// return statement, and where no switch can stand (the last part of a for
// statement).
const sample = `package p

func limit(n int, ok bool, err error) (int, error) {
	if n > 10 && !ok || n == 3 {
		record(n)
	}
	for i := 0; i < n; step() {
	}
	check(func() error {
		note(n)
		return err
	})
	return n, err
}

func record(int) {}

func step() {}

func check(func() error) {}

func note(int) {}
`

const sampleCopy = `package p

func limit(n int, ok bool, err error) (int, error) {
	if (faultOn(1) && (n > 10 && !ok && n == 3) || faultOn(2) && (n > 10 || !ok || n == 3) || faultOn(3) && (n >= 10 && !ok || n == 3) || faultOn(4) && (n > 11 && !ok || n == 3) || faultOn(5) && (n > 10 && ok || n == 3) || faultOn(6) && (n > 10 && !ok || n != 3) || faultOn(7) && (n > 10 && !ok || n == 4) || !faultIn(1, 7) && (n > 10 && !ok || n == 3)) {
		if !faultOn(8) { record(n) }
	}
	for i := 0; (faultOn(9) && (i <= n) || !faultIn(9, 9) && (i < n)); step() {
	}
	if !faultOn(10) { check(func() error {
		if !faultOn(11) { note(n) }
		if faultOn(12) { return nil }; return err
	}) }
	if faultOn(13) { return n, nil }; return n, err
}

func record(int) {}

func step() {}

func check(func() error) {}

func note(int) {}
`

// Call statements whose names are in the list of calls that are never
// removed, each beside one of the same name that calls something else. The
// service's module is written as example.com/service.
const calls = `package p

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"example.com/service/internal/web"
)

type door struct{}

func (door) Lock() {}

func named(ctx context.Context, w http.ResponseWriter, q url.Values, work *sync.WaitGroup, file *os.File, timer *time.Timer, front door) {
	ctx, cancel := context.WithCancel(ctx)
	ctx, restart := context.WithCancel(ctx)
	work.Add(1)
	q.Add("a", "b")
	slog.Error("lost")
	http.Error(w, "lost", 500)
	work.Wait()
	front.Lock()
	web.Note(ctx)
	timer.Stop()
	file.Close()
	cancel()
	restart()
	func() {}()
	panic("lost")
}
`

// sampleFile returns a file with the given text, which the type checker
// accepts as a package of its own, and the file's faults.
func sampleFile(t *testing.T, text string) (*file, []*fault) {
	t.Helper()
	c := checkers("context", "log/slog", "net/http", "net/url", "os", "sync", "time", "../../../internal/web")()
	src := []byte(strings.ReplaceAll(text, "example.com/service", c.module))
	tree, err := parser.ParseFile(c.fset, "/p/p.go", src, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	c.parsed["/p/p.go"] = tree
	p := &pkg{ImportPath: "example/p", Name: "p", Dir: "/p", GoFiles: []string{"p.go"}}
	uses := map[*ast.Ident]types.Object{}
	if err := c.check(p, "", nil, uses); err != nil {
		t.Fatal(err)
	}
	faults, sites := c.find(p, "/p/p.go", "p/p.go", src, uses)
	return &file{path: "/p/p.go", src: src, sites: sites}, faults
}

// A call statement is kept or removed by what it calls, not by its name: the
// Add of a query, http.Error, a Lock of the package's own and a cancel function
// with a name of its own are removed like
// any other call.
func TestCallIsKeptByWhatItCalls(t *testing.T) {
	t.Parallel()
	_, faults := sampleFile(t, calls)
	var removed []string
	for _, planted := range faults {
		removed = append(removed, planted.text)
	}
	want := []string{`q.Add("a", "b")`, `http.Error(w, "lost", 500)`, `front.Lock()`, `restart()`, `func() {}()`}
	if !slices.Equal(removed, want) {
		t.Errorf("the calls that can be removed are\n%s\nwant\n%s", strings.Join(removed, "\n"), strings.Join(want, "\n"))
	}
}

// The copy of a file holds each fault of a site behind a switch with its
// number, as the whole expression or statement written again with the
// fault, and is a file the parser accepts.
func TestCopyHoldsEveryFaultBehindItsSwitch(t *testing.T) {
	t.Parallel()
	f, faults := sampleFile(t, sample)
	next := f.write(1)
	if got := string(f.copy); got != sampleCopy {
		t.Errorf("the copy is\n%s\nwant\n%s", got, sampleCopy)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "p.go", f.copy, 0); err != nil {
		t.Errorf("the parser refuses the copy: %v", err)
	}
	// The call in the for statement has no switch and no number.
	numbered := 0
	for _, planted := range faults {
		if planted.id != 0 {
			numbered++
		}
	}
	if len(faults) != 14 || numbered != 13 || next != 14 {
		t.Errorf("%d faults, %d with a number, next number %d; want 14, 13 and 14", len(faults), numbered, next)
	}
}

// A site that the compiler refuses is taken out of the copy by the place of
// the compiler's error, its faults lose their numbers, and the faults after
// it are numbered again.
func TestDroppedSiteIsWrittenAsItWas(t *testing.T) {
	t.Parallel()
	f, faults := sampleFile(t, sample)
	f.write(1)
	// Line 4 of the copy is the condition of the if statement.
	if !f.drop(4, 10) {
		t.Fatal("no site was dropped for an error in the condition")
	}
	next := f.write(1)
	if _, err := parser.ParseFile(token.NewFileSet(), "p.go", f.copy, 0); err != nil {
		t.Fatalf("the parser refuses the copy: %v", err)
	}
	lines := string(f.copy)
	if want := "\tif n > 10 && !ok || n == 3 {\n"; lines[len("package p\n\nfunc limit(n int, ok bool, err error) (int, error) {\n"):][:len(want)] != want {
		t.Errorf("the dropped condition is not written as it was:\n%s", lines)
	}
	numbered := 0
	for _, planted := range faults {
		if planted.id != 0 {
			numbered++
		}
	}
	if numbered != 6 || next != 7 {
		t.Errorf("%d faults with a number, next number %d; want 6 and 7", numbered, next)
	}
	// An error after the last statement, such as a missing return, belongs
	// to the site before it.
	if !f.drop(14, 1) {
		t.Fatal("no site was dropped for an error after the last statement")
	}
	if f.write(1) != 6 {
		t.Error("the return statement before the error was not dropped")
	}
}
