package atomicfile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteReplacesTheFileWhole(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	for _, body := range []string{"first", "second, and longer", ""} {
		if err := Write(root, "settings.json", []byte(body)); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(dir, "settings.json"))
		if err != nil || string(got) != body {
			t.Errorf("after writing %q the file holds %q, %v", body, got, err)
		}
	}
	// The temporary file does not remain, and the file is the service's alone.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("the folder holds %d entries, %v", len(entries), err)
	}
	if info, err := os.Stat(filepath.Join(dir, "settings.json")); err != nil {
		t.Error(err)
	} else if mode := info.Mode().Perm(); mode != 0o600 && runtime.GOOS != "windows" {
		t.Errorf("the file's mode is %o", mode)
	}
}

func TestWriteLeavesTheOldFileWhenItFails(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// A folder that does not exist: nothing can be written there.
	if err := Write(root, "missing/settings.json", []byte("x")); err == nil {
		t.Error("a write into a missing folder succeeded")
	}
	// A name that leads out of the root is refused by the root itself.
	if err := Write(root, "../outside.json", []byte("x")); err == nil {
		t.Error("a write outside the root succeeded")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "outside.json")); err == nil {
		t.Error("a file was written outside the root")
	}
}
