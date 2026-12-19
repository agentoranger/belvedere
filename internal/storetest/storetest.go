// Package storetest gives a test a migrated, empty database without running
// the migrations again.
//
// Opening a new database runs every migration. That takes longer than
// everything else a test's setup does, above all under the race detector,
// and most tests need a database. The first call in a test binary migrates
// one database and keeps the bytes of its file. Every later call writes
// those bytes to the test's own file and opens that, which finds nothing
// left to migrate. A test of the migrations themselves opens its database
// directly.
//
// A test of what the service does when the database fails gets its database
// from OpenFaulty, or the function that opens it from Faulty, and chooses
// the statement that fails with Faults. A test that checks visits in gets
// their IDs from VisitID.
package storetest

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// migrated holds the bytes of the migrated database file. The first call of
// Open in a test binary creates it, and failed is the error if that did not
// work.
var (
	once     sync.Once
	migrated []byte
	failed   error
)

// Open creates the database file at path, returns the store that open
// returns for it, and closes the store when the test ends. open is
// store.Open. It is a parameter so that this package does not import
// internal/store, whose own tests use this package too.
func Open[S io.Closer](t testing.TB, path string, open func(context.Context, string) (S, error)) S {
	t.Helper()
	once.Do(func() {
		dir, err := os.MkdirTemp("", "storetest")
		if err != nil {
			failed = err
			return
		}
		defer os.RemoveAll(dir)
		file := filepath.Join(dir, "visitor.db")
		first, err := open(context.Background(), file)
		if err != nil {
			failed = err
			return
		}
		// Closing the store writes the write-ahead log into the file, so
		// the file alone is the whole database.
		if failed = first.Close(); failed == nil {
			migrated, failed = os.ReadFile(file)
		}
	})
	if failed != nil {
		t.Fatalf("storetest: cannot create the migrated database: %v", failed)
	}
	if err := os.WriteFile(path, migrated, 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// VisitID returns a valid version 4 UUID for a visit, one for each n from 0
// to 999999999999. The IDs differ only in their last group, so a test can
// name a visit by its number.
func VisitID(n int) string {
	return fmt.Sprintf("3f2b8c1e-5d4a-4f6b-9a7c-%012d", n)
}
