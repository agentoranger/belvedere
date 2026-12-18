// Package atomicfile reads and replaces the files in the data directory
// that hold settings or a secret. A file is replaced so that a reader sees
// either the old content or the new content, never part of a file.
//
// Every package that stores settings or a secret as a file in the data
// directory writes it through this package.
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

// Write replaces the file name inside root with body. The file is readable
// and writable by the service account only (mode 0600).
//
// The content is written to "<name>.new", flushed to disk, and then renamed
// over name. A crash or a power cut before the rename leaves the old file
// as it was. The flush matters: without it, a power cut shortly after the
// rename could leave a file with the new name and no content, which would
// be read at the next start.
func Write(root *os.Root, name string, body []byte) error {
	fresh := name + ".new"
	file, err := root.OpenFile(fresh, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(body)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	return root.Rename(fresh, name)
}

// WriteJSON replaces the file with a value as indented JSON, which an
// operator can read.
func WriteJSON(root *os.Root, name string, value any) error {
	body, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return Write(root, name, body)
}

// ReadJSON decodes the file into a value. found is false, with no error,
// for a file that does not exist, which is how settings that were never
// saved look. After an error the value may hold a part of the file.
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
