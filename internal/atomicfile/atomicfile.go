// Package atomicfile reads and replaces the data directory's settings and
// secret files, so that a reader sees the old or the new content, never part.
// Every package that stores such a file writes it through this package.
package atomicfile

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Write replaces the file name inside root with body, mode 0600. The body
// goes to "<name>.new", is synced, then renamed over name: without the sync,
// a power cut just after the rename could leave name empty.
func Write(root *os.Root, name string, body []byte) (err error) {
	fresh := name + ".new"
	file, err := root.OpenFile(fresh, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	// A failed write leaves no copy behind: one of a secret would outlive
	// the file that replaces or removes it.
	defer func() {
		if err != nil {
			_ = root.Remove(fresh)
		}
	}()
	_, err = file.Write(body)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	return root.Rename(fresh, name)
}

// WriteJSON replaces the file with value as indented JSON, for operators to
// read.
func WriteJSON(root *os.Root, name string, value any) error {
	body, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return Write(root, name, body)
}

// ReadJSON decodes the file into a value. A missing file (settings never
// saved) gives found false and no error. After an error, into may hold part
// of the file.
func ReadJSON(root *os.Root, name string, into any) (found bool, err error) {
	body, err := root.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(body, into)
}

// ReadText returns the content of a file that holds one secret, or "" if
// there is none.
func ReadText(root *os.Root, name string) string {
	body, err := root.ReadFile(name)
	if err != nil {
		return ""
	}
	return string(body)
}

// Secret reports whether a typed secret can be stored: a single line of at
// most 1,024 bytes.
func Secret(typed string) bool {
	return len(typed) <= 1024 && utf8.ValidString(typed) && !strings.ContainsFunc(typed, unicode.IsControl)
}
