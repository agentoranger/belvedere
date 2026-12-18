package atomicfile

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

// A value written as JSON is read back whole. A file that does not exist is
// not an error, and reads as nothing found: settings that were never saved.
// A file that cannot be read, or that is not the JSON of the value, is one.
func TestJSONIsReadBackAndMissingFileIsNoError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	type settings struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	saved := settings{Host: "mail.example.com", Port: 587}
	if err := WriteJSON(root, "settings.json", saved); err != nil {
		t.Fatal(err)
	}
	if body, err := os.ReadFile(filepath.Join(dir, "settings.json")); err != nil || string(body) != "{\n  \"host\": \"mail.example.com\",\n  \"port\": 587\n}" {
		t.Errorf("the file after WriteJSON: %q, error %v; want the value as JSON indented by two spaces", body, err)
	}
	var got settings
	if found, err := ReadJSON(root, "settings.json", &got); !found || err != nil || got != saved {
		t.Errorf("ReadJSON of the written file: found %v, error %v, value %+v; want the value that was written", found, err, got)
	}
	untouched := settings{Port: 25}
	if found, err := ReadJSON(root, "never-saved.json", &untouched); found || err != nil || untouched.Port != 25 {
		t.Errorf("ReadJSON of a file that does not exist: found %v, error %v, value %+v; want nothing found, no error and the value as it was", found, err, untouched)
	}
	if err := os.WriteFile(filepath.Join(dir, "damaged.json"), []byte(`{"host":"mail.exa`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "folder.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"damaged.json", "folder.json"} {
		if _, err := ReadJSON(root, name, &settings{}); err == nil {
			t.Errorf("ReadJSON of %s returned no error", name)
		}
	}
	if err := WriteJSON(root, "settings.json", func() {}); err == nil {
		t.Error("WriteJSON of a value that JSON cannot hold returned no error")
	}
}

// A secret is stored as one line. A file that holds none reads as the empty
// text, whether it is missing or cannot be read.
func TestSecretIsOneLineOfAtMost1024Bytes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	longest := strings.Repeat("p", 1024)
	for typed, want := range map[string]bool{
		"": true, "a password": true, "p\u00e4ssword": true, longest: true,
		longest + "p": false, "first\nsecond": false, "pass\x00word": false, "pass\xffword": false,
	} {
		if got := Secret(typed); got != want {
			t.Errorf("Secret(%q) = %v, want %v", typed, got, want)
		}
	}
	if err := Write(root, "password", []byte(longest)); err != nil {
		t.Fatal(err)
	}
	if got := ReadText(root, "password"); got != longest {
		t.Errorf("ReadText of a stored secret: %d bytes, want the %d that were written", len(got), len(longest))
	}
	if err := os.Mkdir(filepath.Join(dir, "folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"missing", "folder"} {
		if got := ReadText(root, name); got != "" {
			t.Errorf("ReadText of %s: %q, want the empty text", name, got)
		}
	}
}
