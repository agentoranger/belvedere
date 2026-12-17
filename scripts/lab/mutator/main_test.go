package main

import (
	"go/parser"
	"go/token"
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
`

func sampleFile(t *testing.T) (*file, []*fault) {
	t.Helper()
	src := []byte(sample)
	faults, sites := find(&pkg{ImportPath: "example/p", Name: "p"}, "/p/p.go", "p/p.go", src)
	return &file{path: "/p/p.go", src: src, sites: sites}, faults
}

// The copy of a file holds each fault of a site behind a switch with its
// number, as the whole expression or statement written again with the
// fault, and is a file the parser accepts.
func TestCopyHoldsEveryFaultBehindItsSwitch(t *testing.T) {
	t.Parallel()
	f, faults := sampleFile(t)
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
	f, faults := sampleFile(t)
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
