// Package logfile reads a log that is rotated by day: the file being
// written, and beside it the earlier ones, which the rotation renames after
// the day and compresses a day later. To a reader they are one sequence of
// lines, in which it can keep its place over a rotation and a restart.
package logfile

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Log is a log, named by the path of the file being written.
type Log string

// longest is the most bytes read as one line. A longer line is read in
// parts, so that a damaged file neither fills the memory nor stops a reader.
const longest = 64 << 10

// Place is a position in a log: after one of its lines, which it describes,
// so that it is found again in a file that was renamed or compressed and not
// mistaken in one that lost its end. A Place with only a time is before the
// first line later than that.
type Place struct {
	// File identifies the file by its first line, and Line the line, which
	// starts at Offset in the uncompressed file.
	File   string `json:"file,omitempty"`
	Offset int64  `json:"offset,omitempty"`
	Line   string `json:"line,omitempty"`
	// At is the time of the line.
	At time.Time `json:"at"`
}

// Line is one line of a log.
type Line struct {
	// Text is the line as written, valid until the next line is read.
	Text []byte
	// At and Level are what the service's logger puts first in every line. A
	// line without them, as in the Go runtime's report of a crash, is an
	// error at the time of the line before it or, at the start of a file, of
	// the first one with a time.
	At    time.Time
	Level slog.Level
	// Lost is true for the first line read after a place that the log no
	// longer holds: lines between the two may be missing.
	Lost bool

	file   string
	offset int64
}

// Place returns the place after the line.
func (l Line) Place() Place {
	return Place{File: l.file, Offset: l.offset, Line: digest(l.Text), At: l.At}
}

func digest(text []byte) string {
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:8])
}

// begun reads the time and the level from the start of a line.
func begun(text []byte) (at time.Time, level slog.Level, ok bool) {
	rest, begins := bytes.CutPrefix(text, []byte(`{"time":"`))
	stamp, rest, timed := bytes.Cut(rest, []byte(`","level":"`))
	word, _, leveled := bytes.Cut(rest, []byte(`"`))
	if !begins || !timed || !leveled {
		return time.Time{}, 0, false
	}
	at, err := time.Parse(time.RFC3339Nano, string(stamp))
	if err == nil {
		err = level.UnmarshalText(word)
	}
	return at, level, err == nil
}

// dated returns the day the rotation put a file away, from its name, and what
// the name has after that.
func (l Log) dated(name string) (day time.Time, rest string, ok bool) {
	text, ours := strings.CutPrefix(name, filepath.Base(string(l))+"-")
	n := min(len(text), len("20060102"))
	day, err := time.ParseInLocation("20060102", text[:n], time.Local)
	return day, text[n:], ours && err == nil
}

// files returns the names of the files that can hold a line of a period, the
// oldest first. A file ends on the day it was put away, and the next begins
// on that day. While the rotation compresses a file, the copy is incomplete
// and the original is still there, so of the two the original counts.
func (l Log) files(period Period) ([]string, error) {
	entries, err := os.ReadDir(filepath.Dir(string(l)))
	if err != nil {
		return nil, err
	}
	var names, current []string
	for _, entry := range entries { // by name, so by day
		name := entry.Name()
		day, rest, put := l.dated(name)
		switch {
		case name == filepath.Base(string(l)):
			current = []string{name}
		case !put, rest != "" && rest != ".gz", !day.AddDate(0, 0, 1).After(period.From),
			len(names) > 0 && name == names[len(names)-1]+".gz":
		default:
			if names = append(names, name); period.over(day) {
				return names, nil
			}
		}
	}
	return append(names, current...), nil
}

// Expire deletes the files that the rotation put away before a day, and what
// it left of a copy that was interrupted, which it renames. It goes on after a
// failure and returns the first.
func (l Log) Expire(before time.Time) error {
	entries, err := os.ReadDir(filepath.Dir(string(l)))
	for _, entry := range entries {
		if day, _, ok := l.dated(entry.Name()); ok && day.Before(before) {
			err = cmp.Or(err, os.Remove(filepath.Join(filepath.Dir(string(l)), entry.Name())))
		}
	}
	return err
}

// Read calls each with every line after a place, the oldest first, until the
// end of the log or until each returns an error, which Read returns.
func (l Log) Read(after Place, each func(Line) error) error {
	return l.read(Period{}, after, each)
}

// read is Read for the files of a period.
func (l Log) read(period Period, after Place, each func(Line) error) error {
	r, lost, err := l.find(period, after)
	for r != nil && err == nil {
		var line Line
		if line, err = r.next(); errors.Is(err, io.EOF) {
			r, err = l.following(period, r)
			continue
		}
		if err == nil {
			line.Lost, lost = lost, false
			err = each(line)
		}
		if err != nil {
			r.close()
		}
	}
	return err
}

// Period is the time from From until just before Until. A zero time is no
// limit.
type Period struct{ From, Until time.Time }

func (p Period) over(at time.Time) bool {
	return !p.Until.IsZero() && !at.Before(p.Until)
}

func (p Period) holds(at time.Time) bool {
	return !at.Before(p.From) && !p.over(at)
}

// During calls each with every line of a period, the oldest first, until each
// returns an error or ctx ends, which During returns.
func (l Log) During(ctx context.Context, period Period, each func(Line) error) error {
	return l.read(period, Place{}, func(line Line) error {
		if err := ctx.Err(); err != nil || !period.holds(line.At) {
			return err
		}
		return each(line)
	})
}

// Newest returns the lines of a period that match accepts, the newest first
// and at most most of them. If a file cannot be read, or once ctx ends, it
// returns the lines of the newer files with the error.
func (l Log) Newest(ctx context.Context, period Period, most int, match func(Line) bool) ([]Line, error) {
	names, err := l.files(period)
	var found []Line
	for i := len(names) - 1; err == nil && i >= 0 && len(found) < most; i-- {
		var r *reader
		if r, err = l.open(names[i]); err != nil {
			break
		}
		// The file is read forward and its last matches are kept, in a ring
		// that reuses their memory.
		ring, n := make([]Line, 0, most-len(found)), 0
		for err == nil {
			var line Line
			if line, err = r.next(); err == nil {
				err = ctx.Err()
			}
			if err != nil || !period.holds(line.At) || !match(line) {
				continue
			}
			if len(ring) < cap(ring) {
				ring = append(ring, Line{})
			}
			slot := &ring[n%cap(ring)]
			line.Text = append(slot.Text[:0], line.Text...)
			*slot = line
			n++
		}
		if r.close(); !errors.Is(err, io.EOF) {
			// The lines read are not the last of this file, and a list that
			// went on with them would have a gap.
			break
		}
		err = nil
		for k := range ring {
			found = append(found, ring[(n-1-k+len(ring))%len(ring)])
		}
	}
	return found, err
}

// stable returns what open makes of the names of a period's files. A file
// renamed or compressed meanwhile was missed or taken for another, so the
// answer counts only if every name is still the same.
func (l Log) stable(period Period, open func(names []string) (*reader, error)) (*reader, error) {
	for range 3 {
		names, err := l.files(period)
		if err != nil {
			return nil, err
		}
		r, err := open(names)
		if now, changed := l.files(period); changed == nil && slices.Equal(names, now) {
			return r, err
		}
		if r != nil {
			r.close()
		}
	}
	return nil, errors.New("the log's files changed at every attempt to read them")
}

// find opens the file that holds a place and positions it after that, or
// returns nil if the log has no file. A place that the log no longer holds is
// lost, and is found by its time.
func (l Log) find(period Period, after Place) (r *reader, lost bool, err error) {
	r, err = l.stable(period, func(names []string) (*reader, error) {
		r, err := l.holding(names, after)
		if lost = r == nil && err == nil; lost {
			r, err = l.holding(names, Place{At: after.At})
		}
		return r, err
	})
	return r, lost, err
}

// holding is find for a list of files. The result is nil if none holds the
// place.
func (l Log) holding(names []string, after Place) (*reader, error) {
	if after == (Place{}) {
		names = names[:min(1, len(names))]
	}
	for i, name := range slices.Backward(names) {
		r, err := l.open(name)
		if err != nil && after.File != "" {
			// The place may be in another. If not, the search by its time
			// reports this file only where it would go on in it.
			continue
		}
		if err != nil {
			return nil, err
		}
		// A time is in the last file that begins no later, or else before
		// the first.
		if after.File == "" && (i == 0 || !r.first.IsZero() && !r.first.After(after.At)) {
			r.after = after.At
			return r, nil
		}
		if after.File != "" && r.id == after.File && r.seek(after) {
			return r, nil
		}
		r.close()
	}
	return nil, nil
}

// following closes a file that was read to its end and opens the one after
// it, or returns nil after the last.
func (l Log) following(period Period, done *reader) (*reader, error) {
	done.close()
	if done.growing {
		return nil, nil
	}
	return l.stable(period, func(names []string) (*reader, error) {
		// By name, since the one that was read may be compressed or deleted
		// by now.
		for _, name := range names {
			if name != filepath.Base(string(l)) && strings.TrimSuffix(name, ".gz") <= strings.TrimSuffix(done.name, ".gz") {
				continue
			}
			r, err := l.open(name)
			if err == nil {
				r.after = done.after
				if r.at.IsZero() {
					r.at = done.at
				}
			}
			return r, err
		}
		return nil, nil
	})
}

// reader reads one file of a log.
type reader struct {
	name  string
	file  *os.File
	lines *bufio.Reader
	// growing is true for the file being written, whose last line may not be
	// complete yet.
	growing bool
	// id identifies the file, empty while its first line is not complete.
	// first is the first time in it, zero if it begins with longest bytes
	// that have none.
	id    string
	first time.Time
	// offset is where the next line starts, and at the time of one that has
	// none of its own.
	offset int64
	at     time.Time
	// after, until a later line was read, skips the lines up to a time.
	after time.Time
}

func (l Log) open(name string) (*reader, error) {
	file, err := os.Open(filepath.Join(filepath.Dir(string(l)), name))
	if err != nil {
		return nil, err
	}
	r := &reader{name: name, file: file, growing: name == filepath.Base(string(l))}
	content := io.Reader(file)
	if r.compressed() {
		if content, err = gzip.NewReader(file); err != nil {
			r.close()
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	r.lines = bufio.NewReaderSize(content, longest)
	// A failure to read comes again with the first line.
	head, _ := r.lines.Peek(longest)
	line, _, complete := bytes.Cut(head, []byte("\n"))
	if complete || !r.growing || len(head) == longest {
		r.id = digest(line)
	}
	for line := range bytes.Lines(head) {
		if at, _, ok := begun(line); ok {
			r.first, r.at = at, at
			break
		}
	}
	return r, nil
}

func (r *reader) compressed() bool {
	return strings.HasSuffix(r.name, ".gz")
}

func (r *reader) close() {
	r.file.Close()
}

// seek positions a file after a place's line, and reports whether the line is
// there.
func (r *reader) seek(after Place) bool {
	var err error
	if r.compressed() {
		_, err = r.lines.Discard(int(after.Offset))
	} else {
		_, err = r.file.Seek(after.Offset, io.SeekStart)
		r.lines.Reset(r.file)
	}
	if err != nil {
		return false
	}
	r.offset = after.Offset
	line, err := r.next()
	r.at = after.At
	return err == nil && digest(line.Text) == after.Line
}

// next returns the next line that is not empty, or io.EOF.
func (r *reader) next() (Line, error) {
	for {
		text, err := r.lines.ReadSlice('\n')
		ended := errors.Is(err, io.EOF)
		switch {
		case err != nil && !ended && !errors.Is(err, bufio.ErrBufferFull):
			return Line{}, fmt.Errorf("%s: %w", r.name, err)
		case ended && (len(text) == 0 || r.growing), r.id == "":
			// A first line completed after the file was opened waits for the
			// next opening, since its place would not name the file.
			return Line{}, io.EOF
		}
		line := Line{Text: bytes.TrimRight(text, "\r\n"), At: r.at, Level: slog.LevelError, file: r.id, offset: r.offset}
		r.offset += int64(len(text))
		if len(line.Text) == 0 {
			continue
		}
		if at, level, ok := begun(line.Text); ok {
			line.At, line.Level, r.at = at, level, at
		}
		if !r.after.IsZero() {
			if !line.At.After(r.after) {
				continue
			}
			r.after = time.Time{}
		}
		return line, nil
	}
}
