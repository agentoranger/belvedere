package atomicfile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteReplacesWholeFile(t *testing.T) {
	t.Parallel()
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
			t.Errorf("after writing %q the file contains %q, read error %v", body, got, err)
		}
	}
	// No temporary file remains, and only the service account can access
	// the file.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("the folder contains %d entries, want 1 (read error %v)", len(entries), err)
	}
	if info, err := os.Stat(filepath.Join(dir, "settings.json")); err != nil {
		t.Error(err)
	} else if mode := info.Mode().Perm(); mode != 0o600 && runtime.GOOS != "windows" {
		t.Errorf("the file's mode is %o, want 600", mode)
	}
}

func TestWriteFailsForMissingFolderAndOutsideRoot(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// A write into a folder that does not exist fails.
	if err := Write(root, "missing/settings.json", []byte("x")); err == nil {
		t.Error("Write into a missing folder returned no error")
	}
	// The os.Root itself rejects a name that leads outside the root.
	if err := Write(root, "../outside.json", []byte("x")); err == nil {
		t.Error("Write to a path outside the root returned no error")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "outside.json")); err == nil {
		t.Error("Write created the file outside.json outside the root")
	}
}
