package storetest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Faults makes statements of one test's database fail. OpenFaulty's database
// runs through a wrapper of the SQLite driver that passes every statement on
// unchanged, except the one a test names by a fragment of its text: that one
// fails as a failing disk makes it fail, with an error from the driver. A
// fault is used once.
//
// A fault that no statement reached fails the test: the statement's text
// has changed, and the test no longer shows anything.
type Faults struct {
	name   string
	mu     sync.Mutex
	plans  []*plan
	counts []*count
	watch  func(query string, args []driver.NamedValue)
}

// count is the number of statements that contained a fragment: those that
// ran or, for compiled, those the store had compiled.
type count struct {
	fragment string
	compiled bool
	seen     int
}

// plan is one fault that waits for its statement.
type plan struct {
	fragment string
	// after is the number of statements with the fragment that still run
	// before the one that fails.
	after int
	where int
	err   error
	// then is what an atClose plan calls.
	then func()
}

// The places where a statement can fail.
const (
	atStatement = iota
	atCount
	atRows
	atClose
)

// Fail makes one statement fail with err before it reaches the database:
// the next statement whose text contains fragment or, when after is greater
// than zero, the one that follows that many of them.
func (f *Faults) Fail(fragment string, after int, err error) {
	f.plant(&plan{fragment: fragment, after: after, where: atStatement, err: err})
}

// FailCount lets the next statement whose text contains fragment run, and
// makes the count of the rows it changed fail with err.
func (f *Faults) FailCount(fragment string, err error) {
	f.plant(&plan{fragment: fragment, where: atCount, err: err})
}

// Spoil lets the next query whose text contains fragment run, and returns
// every value of its rows as NULL. Reading such a row into a variable that
// cannot hold NULL fails, as it does for any value of the wrong type.
func (f *Faults) Spoil(fragment string) {
	f.plant(&plan{fragment: fragment, where: atRows})
}

// After lets the next query whose text contains fragment run, and calls then
// once the query's rows are read and closed, before the caller has the
// answer: what another request does between a read and its use.
func (f *Faults) After(fragment string, then func()) {
	f.plant(&plan{fragment: fragment, where: atClose, then: then})
}

// Count returns a function that reports how many statements whose text
// contains fragment have reached the driver since Count was called. It shows
// that an operation leaves out a lookup it does not need, which no result
// shows.
func (f *Faults) Count(fragment string) func() int {
	return f.count(&count{fragment: fragment})
}

// Compiled returns a function that reports how many statements whose text
// contains fragment the store has had compiled since Compiled was called. It
// shows that a loop compiles its statement once, which no result shows.
func (f *Faults) Compiled(fragment string) func() int {
	return f.count(&count{fragment: fragment, compiled: true})
}

func (f *Faults) count(c *count) func() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counts = append(f.counts, c)
	return func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return c.seen
	}
}

// Watch calls see with every statement that reaches the driver from then
// on, and with its arguments: what a test needs to read a statement's query
// plan.
func (f *Faults) Watch(see func(query string, args []driver.NamedValue)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.watch = see
}

func (f *Faults) plant(p *plan) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.plans = append(f.plans, p)
}

// acts reports whether the fault can act on a statement of that kind: only a
// statement that is executed has a count of changed rows, and only a query
// has rows.
func (p *plan) acts(queried bool) bool {
	switch p.where {
	case atCount:
		return !queried
	case atRows, atClose:
		return queried
	}
	return true
}

// take returns the fault that a statement meets, if any. A fault that cannot
// act on the statement stays planted: taken, it would do nothing, and the
// test would not learn that its fault reached no statement.
func (f *Faults) take(query string, args []driver.NamedValue, queried bool) *plan {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.watch != nil {
		f.watch(query, args)
	}
	f.note(query, false)
	for i, p := range f.plans {
		if !strings.Contains(query, p.fragment) || !p.acts(queried) {
			continue
		}
		if p.after > 0 {
			p.after--
			continue
		}
		f.plans = slices.Delete(f.plans, i, i+1)
		return p
	}
	return nil
}

// note counts a statement that ran or was compiled. The caller holds the
// lock, except for a compiled one.
func (f *Faults) note(query string, compiled bool) {
	if compiled {
		f.mu.Lock()
		defer f.mu.Unlock()
	}
	for _, c := range f.counts {
		if c.compiled == compiled && strings.Contains(query, c.fragment) {
			c.seen++
		}
	}
}

// drivers numbers the drivers of a test binary: database/sql keeps every
// registered driver under a name of its own.
var drivers atomic.Int64

// OpenFaulty is Open for a test of what the service does when the database
// fails. open is store.OpenWith. The returned Faults chooses the statements
// that fail. Until a fault is planted, the database works as that of Open
// does.
func OpenFaulty[S io.Closer](t testing.TB, path string, open func(ctx context.Context, path, driver string) (S, error)) (S, *Faults) {
	t.Helper()
	faulty, f := Faulty(t, open)
	return Open(t, path, faulty), f
}

// Faulty is OpenFaulty for a test of code that opens the database itself:
// it returns open bound to a driver of the test's own, which fails the
// statements that the returned Faults chooses. open is store.OpenWith.
func Faulty[S any](t testing.TB, open func(ctx context.Context, path, driver string) (S, error)) (func(ctx context.Context, path string) (S, error), *Faults) {
	t.Helper()
	// The SQLite driver is registered by internal/store, which this package
	// does not import: the driver is taken from a handle that connects to
	// nothing.
	plain, err := sql.Open("sqlite", "")
	if err != nil {
		t.Fatalf("storetest: the SQLite driver is not registered: %v", err)
	}
	f := &Faults{name: fmt.Sprintf("storetest-%d", drivers.Add(1))}
	sql.Register(f.name, wrapper{plain.Driver(), f})
	plain.Close()
	// Registered before the store is opened, so that it runs after the
	// store is closed.
	t.Cleanup(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, p := range f.plans {
			t.Errorf("storetest: no statement reached the fault planted for %q", p.fragment)
		}
	})
	return func(ctx context.Context, path string) (S, error) { return open(ctx, path, f.name) }, f
}

// wrapper is the SQLite driver with one test's faults.
type wrapper struct {
	driver.Driver
	faults *Faults
}

func (w wrapper) Open(name string) (driver.Conn, error) {
	c, err := w.Driver.Open(name)
	if err != nil {
		return nil, err
	}
	whole, ok := c.(conn)
	if !ok {
		c.Close()
		return nil, errors.New("storetest: a connection of the SQLite driver lacks a method that the wrapper passes on")
	}
	return faulty{whole, w.faults}, nil
}

// conn is every optional interface that a connection of the SQLite driver
// implements and database/sql calls. A wrapper that left one out would make
// database/sql take another path than it takes in the service.
type conn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.Pinger
	driver.SessionResetter
	driver.Validator
}

// faulty is a connection that passes everything on, except a statement
// that meets a fault. A statement meets the faults each time it runs,
// whether the store compiled it beforehand or not.
type faulty struct {
	conn
	faults *Faults
}

func (c faulty) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return c.faults.exec(query, args, func() (driver.Result, error) { return c.conn.ExecContext(ctx, query, args) })
}

func (c faulty) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	return c.faults.query(query, args, func() (driver.Rows, error) { return c.conn.QueryContext(ctx, query, args) })
}

func (c faulty) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	s, err := c.conn.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	whole, ok := s.(statement)
	if !ok {
		s.Close()
		return nil, errors.New("storetest: a statement of the SQLite driver lacks a method that the wrapper passes on")
	}
	c.faults.note(query, true)
	return compiled{whole, c.faults, query}, nil
}

// statement is every optional interface that a compiled statement of the
// SQLite driver implements and database/sql calls.
type statement interface {
	driver.Stmt
	driver.StmtExecContext
	driver.StmtQueryContext
}

// compiled is a statement compiled beforehand, with the text it was
// compiled from.
type compiled struct {
	statement
	faults *Faults
	query  string
}

func (s compiled) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.faults.exec(s.query, args, func() (driver.Result, error) { return s.statement.ExecContext(ctx, args) })
}

func (s compiled) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.faults.query(s.query, args, func() (driver.Rows, error) { return s.statement.QueryContext(ctx, args) })
}

func (f *Faults) exec(query string, args []driver.NamedValue, run func() (driver.Result, error)) (driver.Result, error) {
	p := f.take(query, args, false)
	if p != nil && p.where == atStatement {
		return nil, p.err
	}
	result, err := run()
	if p != nil && p.where == atCount && err == nil {
		result = uncounted{result, p.err}
	}
	return result, err
}

func (f *Faults) query(query string, args []driver.NamedValue, run func() (driver.Rows, error)) (driver.Rows, error) {
	p := f.take(query, args, true)
	if p != nil && p.where == atStatement {
		return nil, p.err
	}
	rows, err := run()
	if p != nil && p.where == atRows && err == nil {
		rows = spoiled{rows}
	}
	if p != nil && p.where == atClose && err == nil {
		rows = followed{rows, p.then}
	}
	return rows, err
}

// uncounted is the result of a statement that ran, whose count of changed
// rows cannot be read.
type uncounted struct {
	driver.Result
	err error
}

func (r uncounted) RowsAffected() (int64, error) {
	return 0, r.err
}

// spoiled is the rows of a query with every value replaced by NULL.
type spoiled struct {
	driver.Rows
}

func (r spoiled) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	clear(dest)
	return err
}

// followed is the rows of a query, with what a test does once they are
// closed.
type followed struct {
	driver.Rows
	then func()
}

func (r followed) Close() error {
	err := r.Rows.Close()
	r.then()
	return err
}
