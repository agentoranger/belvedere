// Package atomicfile replaces a file so that a reader sees either the old
// content or the new content, never part of a file.
//
// Every package that stores settings or a secret as a file in the data
// directory writes it through this package.
package atomicfile

import (
	"errors"
	"os"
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
