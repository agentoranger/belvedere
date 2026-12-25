package logfile

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var began = time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)

// kept is a log in a folder of the test's, changed as the supervisor's logger
// and the rotation change it.
type kept struct {
	t   *testing.T
	log Log
}

func keep(t *testing.T) kept {
	t.Helper()
	k := kept{t, Log(filepath.Join(t.TempDir(), "visitor.log"))}
	// However a reading ends, it closes the files it opened.
	t.Cleanup(func() {
		links, err := filepath.Glob("/proc/self/fd/*")
		k.check(err)
		for _, link := range links {
			if name, err := os.Readlink(link); err == nil && strings.HasPrefix(name, k.path("")) {
				t.Errorf("%s is still open after the last reading", name)
			}
		}
	})
	return k
}

func (k kept) path(name string) string {
	return filepath.Join(filepath.Dir(string(k.log)), name)
}

func (k kept) check(err error) {
	k.t.Helper()
	if err != nil {
		k.t.Fatal(err)
	}
}

// raw appends text as it is, and line one line of the service's logger.
func (k kept) raw(text string) {
	k.t.Helper()
	file, err := os.OpenFile(string(k.log), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	k.check(err)
	_, err = file.WriteString(text)
	k.check(errors.Join(err, file.Close()))
}

func (k kept) line(at time.Time, level, text string) {
	k.t.Helper()
	k.raw(fmt.Sprintf(`{"time":%q,"level":%q,"msg":%q}`+"\n", at.Format(time.RFC3339Nano), level, text))
}

// rotate puts the file away under a day, and compress does so to an earlier
// one, as logrotate does with delaycompress.
func (k kept) rotate(day string) {
	k.t.Helper()
	k.check(os.Rename(string(k.log), k.path("visitor.log-"+day)))
}

func (k kept) compress(day string) {
	k.t.Helper()
	text, err := os.ReadFile(k.path("visitor.log-" + day))
	k.check(err)
	var small bytes.Buffer
	out := gzip.NewWriter(&small)
	_, err = out.Write(text)
	k.check(errors.Join(err, out.Close(), os.WriteFile(k.path("visitor.log-"+day+".gz"), small.Bytes(), 0o600), os.Remove(k.path("visitor.log-"+day))))
}

func every(Line) bool { return true }

// got is what a reading brought: each line's message, or its text if the
// service's logger did not write it.
type got struct {
	lines []string
	last  Place
	lost  []string
}

func (k kept) read(after Place) got {
	k.t.Helper()
	g := got{last: after}
	k.check(k.log.Read(after, func(line Line) error {
		text := message(line)
		if line.Lost {
			g.lost = append(g.lost, text)
		}
		g.lines, g.last = append(g.lines, text), line.Place()
		return nil
	}))
	return g
}

func message(line Line) string {
	var parsed struct{ Msg string }
	if json.Unmarshal(line.Text, &parsed) == nil {
		return parsed.Msg
	}
	return string(line.Text)
}

func (k kept) want(g got, what string, lines ...string) {
	k.t.Helper()
	if !slices.Equal(g.lines, lines) {
		k.t.Errorf("%s: read %q, want %q", what, g.lines, lines)
	}
}

// A place stays right while its file is renamed, compressed, and followed by
// newer ones, and after it was stored.
func TestPlaceOutlivesRotationAndStorage(t *testing.T) {
	t.Parallel()
	k := keep(t)
	if g := k.read(Place{}); len(g.lines) != 0 {
		t.Errorf("reading a log without a file returned %q, want nothing", g.lines)
	}
	k.line(began, "INFO", "one")
	k.line(began.Add(time.Second), "INFO", "two")
	first := k.read(Place{})
	k.want(first, "from the start", "one", "two")
	k.want(k.read(first.last), "after the last line")

	k.line(began.Add(2*time.Second), "INFO", "three")
	k.want(k.read(first.last), "after a line was added", "three")
	k.rotate("20261212")
	k.want(k.read(first.last), "after the file was renamed, with no new file", "three")
	k.line(began.Add(24*time.Hour), "INFO", "four")
	k.want(k.read(first.last), "from the renamed file into the new one", "three", "four")
	k.rotate("20261213")
	k.compress("20261212")
	k.line(began.Add(48*time.Hour), "INFO", "five")
	k.rotate("20261214")
	k.compress("20261213")
	k.line(began.Add(72*time.Hour), "INFO", "six")

	text, err := json.Marshal(first.last)
	k.check(err)
	var stored Place
	k.check(json.Unmarshal(text, &stored))
	g := k.read(stored)
	k.want(g, "from a stored place in a compressed file", "three", "four", "five", "six")
	if len(g.lost) != 0 {
		t.Errorf("lines read after a lost place: %q, want none: the log holds the place", g.lost)
	}
	k.want(k.read(g.last), "after the last line")
}

// While a file is compressed, the original and part of the copy exist.
func TestUnfinishedCopyIsIgnored(t *testing.T) {
	t.Parallel()
	k := keep(t)
	k.line(began, "INFO", "one")
	k.rotate("20261212")
	k.check(os.WriteFile(k.path("visitor.log-20261212.gz"), []byte("\x1f\x8bnot complete"), 0o600))
	k.check(os.WriteFile(k.path("visitor.log-20261211.gz-2026121202.backup"), []byte("\x1f\x8bwhat the rotation leaves of one"), 0o600))
	k.check(os.WriteFile(k.path("visitor.log-notes"), []byte("not a file of the log\n"), 0o600))
	k.line(began.Add(24*time.Hour), "INFO", "two")
	k.want(k.read(Place{}), "with an unfinished copy and a file of another name", "one", "two")
}

// A place with a time alone is before the first line later than it.
func TestPlaceByTime(t *testing.T) {
	t.Parallel()
	k := keep(t)
	for i := range 6 {
		k.line(began.Add(time.Duration(i)*time.Hour), "INFO", fmt.Sprint(i))
		if i == 1 || i == 3 {
			k.rotate(fmt.Sprintf("2026121%d", i))
		}
	}
	for after, want := range map[time.Duration][]string{
		-time.Hour:                      {"0", "1", "2", "3", "4", "5"},
		0:                               {"1", "2", "3", "4", "5"},
		time.Hour:                       {"2", "3", "4", "5"},
		3*time.Hour - time.Nanosecond:   {"3", "4", "5"},
		4*time.Hour + 30*time.Minute:    {"5"},
		5 * time.Hour:                   nil,
		24 * time.Hour:                  nil,
		2*time.Hour + 1*time.Nanosecond: {"3", "4", "5"},
	} {
		g := k.read(Place{At: began.Add(after)})
		k.want(g, fmt.Sprintf("after %v", after), want...)
		if len(g.lost) != 0 {
			t.Errorf("after %v: the lines %q are marked as following a lost place, want none", after, g.lost)
		}
	}
}

// A crash report can be the first lines of a file. A reading by time finds
// what comes after it, and the file before. A report longer than what is read
// ahead for a time is left out, since its time is not known.
func TestCrashReportAtTheStartOfAFile(t *testing.T) {
	t.Parallel()
	for crash, want := range map[string]string{
		"panic: a fault": "three|two|panic: a fault|one",
		"fatal error: " + strings.Repeat("x", longest): "three|two|one",
	} {
		k := keep(t)
		k.line(began, "INFO", "one")
		k.rotate("20261212")
		k.raw(crash + "\n")
		k.line(began.Add(time.Hour), "INFO", "two")
		k.line(began.Add(2*time.Hour), "INFO", "three")
		k.want(k.read(Place{At: began.Add(time.Hour)}), "after the first time in the file", "three")
		lines, err := k.log.Newest(t.Context(), Period{From: began}, 100, every)
		var words []string
		for _, line := range lines {
			words = append(words, message(line))
		}
		if got := strings.Join(words, "|"); err != nil || got != want {
			t.Errorf("the newest lines with a report of %d bytes: %s, error %v; want %s", len(crash), got, err, want)
		}
	}
}

// A file that was deleted, cut short or replaced no longer holds the place:
// the reading goes on by time and says so with its first line, in whichever
// file that is.
func TestLostPlaceIsReplacedByItsTime(t *testing.T) {
	t.Parallel()
	for name, lose := range map[string]func(kept){
		"deleted": func(k kept) { k.check(os.Remove(string(k.log))) },
		"emptied": func(k kept) { k.check(os.Truncate(string(k.log), 0)) },
		// As a power cut can leave it, with the end not yet written out.
		"cut short": func(k kept) {
			info, err := os.Stat(string(k.log))
			k.check(err)
			k.check(os.Truncate(string(k.log), info.Size()/2))
		},
	} {
		for _, rotated := range []bool{false, true} {
			k := keep(t)
			k.line(began, "INFO", "one")
			k.line(began.Add(time.Second), "INFO", "two")
			place := k.read(Place{}).last
			lose(k)
			if g := k.read(place); len(g.lines) != 0 {
				t.Errorf("%s: read %q before a new line was written, want nothing", name, g.lines)
			}
			if rotated {
				k.raw("") // so that there is a file
				k.rotate("20261212")
			}
			// Longer than what was lost, so that the place's offset is inside.
			k.line(began.Add(time.Minute), "INFO", strings.Repeat("three ", 40))
			k.line(began.Add(time.Hour), "INFO", "four")
			g := k.read(place)
			k.want(g, name, strings.Repeat("three ", 40), "four")
			if len(g.lost) != 1 || g.lost[0] != g.lines[0] {
				t.Errorf("%s, rotated after that %v: lines marked as following a lost place: %q, want the first of those read", name, rotated, g.lost)
			}
		}
	}
}

// A file may be deleted while it is read, by the retention or by hand. The
// reading goes on with the file after it.
func TestFileDeletedDuringAReading(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ deleted, want string }{
		{"visitor.log-20261211", "one two three four"},
		{"visitor.log-20261212", "one two four"},
		{"visitor.log", "one two three"},
	} {
		k := keep(t)
		for i, word := range []string{"one", "two", "three", "four"} {
			k.line(began.AddDate(0, 0, i), "INFO", word)
			if i == 1 || i == 2 {
				k.rotate(fmt.Sprint(20261210 + i))
			}
		}
		var words []string
		k.check(k.log.Read(Place{}, func(line Line) error {
			if words = append(words, message(line)); len(words) == 1 {
				k.check(os.Remove(k.path(tt.deleted)))
			}
			if line.Lost {
				t.Errorf("%s was deleted during the reading: the line %s is marked as following a lost place", tt.deleted, message(line))
			}
			return nil
		}))
		if got := strings.Join(words, " "); got != tt.want {
			t.Errorf("%s was deleted during the reading: read the lines %s, want %s", tt.deleted, got, tt.want)
		}
	}
}

// Only complete lines are read from the file being written. A file put away
// gets no more, so its last line counts as it is.
func TestIncompleteLastLineWaits(t *testing.T) {
	t.Parallel()
	k := keep(t)
	k.raw(`{"time":"2026-12-11T15:00:00Z","le`)
	k.want(k.read(Place{}), "with the first line incomplete")
	k.raw(`vel":"INFO","msg":"one"}` + "\n\n\r\n" + `{"time":"2026-12-11T15:00:01Z","level":"INFO","msg":"tw`)
	g := k.read(Place{})
	k.want(g, "with the second line incomplete", "one")
	k.raw(`o"}`)
	k.want(k.read(g.last), "with the line break missing")
	k.rotate("20261212")
	k.want(k.read(g.last), "after the file was put away", "two")

	// The only line of a file, without its line break, still identifies the
	// file: what follows is read although it is not later.
	k = keep(t)
	k.raw(`{"time":"2026-12-11T15:00:00Z","level":"INFO","msg":"one"}`)
	k.rotate("20261212")
	g = k.read(Place{})
	k.want(g, "a file with one line that has no line break", "one")
	k.line(began, "INFO", "two")
	k.want(k.read(g.last), "after a file with one line that has no line break", "two")

	// A first line that is completed once the file is open waits, too: its
	// place would not name the file.
	k = keep(t)
	k.raw(`{"time":"2026-12-11T15:00:00Z","le`)
	r, err := k.log.open("visitor.log")
	k.check(err)
	k.raw(`vel":"INFO","msg":"one"}` + "\n")
	line, err := r.next()
	if r.close(); !errors.Is(err, io.EOF) {
		t.Errorf("a first line completed after the file was opened: %q at %+v, error %v; want the end of the file", line.Text, line.Place(), err)
	}
	k.want(k.read(Place{}), "opened again", "one")
}

// The Go runtime writes a crash report without a time, over several lines.
func TestLineOfAnotherWriter(t *testing.T) {
	t.Parallel()
	k := keep(t)
	k.line(began, "WARN", "before the crash")
	k.rotate("20261212")
	k.raw("panic: a fault\n\ngoroutine 1 [running]:\n")
	k.line(began.Add(time.Minute), "INFO", "after the crash")
	k.line(began.Add(time.Hour), "INFO", "before the next")
	k.raw("panic: another\n")
	var levels []slog.Level
	var times []string
	k.check(k.log.Read(Place{}, func(line Line) error {
		levels, times = append(levels, line.Level), append(times, line.At.Sub(began).String())
		return nil
	}))
	if want := []slog.Level{slog.LevelWarn, slog.LevelError, slog.LevelError, slog.LevelInfo, slog.LevelInfo, slog.LevelError}; !slices.Equal(levels, want) {
		t.Errorf("levels of the lines: %v, want %v", levels, want)
	}
	if want := []string{"0s", "1m0s", "1m0s", "1m0s", "1h0m0s", "1h0m0s"}; !slices.Equal(times, want) {
		t.Errorf("times of the lines after the first one's: %v, want %v: a crash report has the time of the line before it, or at the start of a file that of the one after it", times, want)
	}
	for text, ok := range map[string]bool{
		`{"time":"2026-12-11T10:00:00.123456789-05:00","level":"INFO","msg":"x"}`: true,
		`{"time":"yesterday","level":"INFO","msg":"x"}`:                           false,
		`2026-12-11T15:00:00Z","level":"INFO","msg":"x"}`:                         false,
		`{"time":"2026-12-11T15:00:00Z","msg":"x"}`:                               false,
		`{"level":"INFO","time":"2026-12-11T15:00:00Z","msg":"x"}`:                false,
		`{"time":"2026-12-11T15:00:00Z","level":"INFO`:                            false,
		`{"time":"2026-12-11T15:00:00Z","level":"INFO+1","msg":"x"}`:              true,
		`{"time":"2026-12-11T15:00:00Z","level":"urgent","msg":"x"}`:              false,
	} {
		if _, _, got := begun([]byte(text)); got != ok {
			t.Errorf("the line %s counts as one of the service's logger: %v, want %v", text, got, ok)
		}
	}
}

// A line longer than the buffer is read in parts, each with its own place.
func TestLongLineIsReadInParts(t *testing.T) {
	t.Parallel()
	k := keep(t)
	long := strings.Repeat("0123456789", longest/4)
	k.raw(long + "\n")
	k.line(began, "INFO", "after it")
	for _, state := range []struct {
		name  string
		bring func(day string)
	}{{"being written", func(string) {}}, {"put away", k.rotate}, {"compressed", k.compress}} {
		state.bring("20261212")
		g := k.read(Place{})
		if len(g.lines) != 4 || strings.Join(g.lines[:3], "") != long || g.lines[3] != "after it" {
			t.Fatalf("a line of %d bytes was read as %d lines, want three parts that make up the line, and the line after it", len(long), len(g.lines))
		}
		var places []Place
		k.check(k.log.Read(Place{}, func(line Line) error {
			places = append(places, line.Place())
			return nil
		}))
		for i, place := range places {
			if rest := k.read(place); !slices.Equal(rest.lines, g.lines[i+1:]) || len(rest.lost) != 0 {
				t.Errorf("after part %d of a file %s: read %d lines, %d after a lost place; want the %d that follow", i, state.name, len(rest.lines), len(rest.lost), len(g.lines)-i-1)
			}
		}
	}
}

// The rotation may run at any time: a reader misses no line and gets none
// twice, wherever it stops, and whatever happens while it reads.
func TestEveryLineIsReadOnceOverRotations(t *testing.T) {
	t.Parallel()
	for seed := range uint64(40) {
		k, random := keep(t), rand.New(rand.NewPCG(seed, 0))
		var wrote, read []string
		place, day, away := Place{}, 0, ""
		write := func() {
			k.line(began.Add(time.Duration(len(wrote))*time.Minute), "INFO", fmt.Sprint(len(wrote)))
			wrote = append(wrote, fmt.Sprint(len(wrote)))
		}
		rotate := func() {
			if _, err := os.Stat(string(k.log)); err != nil {
				return
			}
			day++
			name := began.AddDate(0, 0, day).Format("20060102")
			k.rotate(name)
			if away != "" {
				k.compress(away)
			}
			away = name
		}
		stop := errors.New("the reader stops here")
		for range 60 {
			switch random.IntN(4) {
			case 0, 1:
				write()
			case 2:
				rotate()
			case 3:
				err := k.log.Read(place, func(line Line) error {
					if line.Lost {
						t.Errorf("seed %d: the place before line %s counts as lost", seed, message(line))
					}
					read, place = append(read, message(line)), line.Place()
					switch random.IntN(12) {
					case 0:
						return stop
					case 1:
						rotate()
					case 2:
						write()
					}
					return nil
				})
				if err != nil && !errors.Is(err, stop) {
					t.Fatalf("seed %d: %v", seed, err)
				}
			}
		}
		read = append(read, k.read(place).lines...)
		if !slices.Equal(read, wrote) {
			t.Fatalf("seed %d: read %q, want every line written, once and in order: %q", seed, read, wrote)
		}
	}
}

// The rotation is another process. A reading beside it misses nothing, too,
// and one that finds other files at every attempt says so.
func TestRotationBesideAReading(t *testing.T) {
	t.Parallel()
	k := keep(t)
	const changed = "the log's files changed at every attempt to read them"
	var want, got []string
	wrote, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		var place Place
		for last := false; !last; {
			select {
			case <-wrote:
				last = true
			default:
			}
			err := k.log.Read(place, func(line Line) error {
				if line.Lost {
					t.Errorf("the place before line %s counts as lost", message(line))
				}
				got, place = append(got, message(line)), line.Place()
				return nil
			})
			if err != nil && (last || err.Error() != changed) {
				t.Errorf("reading beside the rotation: %v", err)
				return
			}
		}
	}()
	for i := range 1000 {
		want = append(want, fmt.Sprint(i))
		k.line(began.Add(time.Duration(i)*time.Second), "INFO", want[i])
		if i%4 == 3 {
			day := began.AddDate(0, 0, i).Format("20060102")
			k.rotate(day)
			k.compress(day)
		}
	}
	close(wrote)
	if <-done; !slices.Equal(got, want) {
		t.Errorf("read %d lines beside the rotation, want the %d written, once and in order: %q", len(got), len(want), got)
	}

	attempts := 0
	r, err := k.log.stable(Period{}, func([]string) (*reader, error) {
		attempts++
		k.line(began, "INFO", "one")
		k.rotate(fmt.Sprint(20250100 + attempts))
		return k.log.open(fmt.Sprint("visitor.log-", 20250100+attempts))
	})
	if r != nil || err == nil || err.Error() != changed || attempts != 3 {
		t.Errorf("with other files at each of %d attempts: reader %v, error %v; want 3 attempts and the error %q", attempts, r, err, changed)
	}
}

// The lines of a period are read forward as they are, or backward as far as a
// page shows them.
func TestLinesOfAPeriod(t *testing.T) {
	t.Parallel()
	k := keep(t)
	// Three lines a day, and a rotation after every third.
	at := func(i int) time.Time { return time.Date(2026, 12, 11, 8*i, 0, 0, 0, time.Local) }
	for i := range 9 {
		level := "INFO"
		if i%2 == 1 {
			level = "WARN"
		}
		if i == 3 || i == 6 {
			k.rotate(at(i).Format("20060102"))
		}
		k.line(at(i), level, fmt.Sprint(i))
	}
	k.compress("20261212")
	warnings := func(line Line) bool { return line.Level == slog.LevelWarn }
	for _, tt := range []struct {
		what   string
		period Period
		most   int
		match  func(Line) bool
		want   string
	}{
		{"everything", Period{}, 100, every, "8 7 6 5 4 3 2 1 0"},
		{"the newest two", Period{}, 2, every, "8 7"},
		{"the newest four", Period{}, 4, every, "8 7 6 5"},
		{"warnings", Period{}, 100, warnings, "7 5 3 1"},
		{"the newest three warnings", Period{}, 3, warnings, "7 5 3"},
		{"from a time, which counts", Period{From: at(4)}, 100, every, "8 7 6 5 4"},
		{"until a time, which does not", Period{Until: at(4)}, 100, every, "3 2 1 0"},
		{"until the start of a day", Period{Until: at(3)}, 100, every, "2 1 0"},
		{"between two times in one file", Period{at(3), at(5)}, 100, every, "4 3"},
		{"between two times in two files", Period{at(2), at(4)}, 100, every, "3 2"},
		{"the newest one between two times", Period{at(1), at(5)}, 1, every, "4"},
		{"after the last line", Period{From: at(9)}, 100, every, ""},
	} {
		lines, err := k.log.Newest(t.Context(), tt.period, tt.most, tt.match)
		var words []string
		for _, line := range lines {
			words = append(words, message(line))
		}
		if got := strings.Join(words, " "); err != nil || got != tt.want {
			t.Errorf("the newest of %s: the lines %q, error %v; want %q", tt.what, got, err, tt.want)
		}
		var forward []string
		err = k.log.During(t.Context(), tt.period, func(line Line) error {
			if tt.match(line) {
				forward = append(forward, message(line))
			}
			return nil
		})
		slices.Reverse(forward)
		if tt.most == 100 && !slices.Equal(forward, words) || err != nil {
			t.Errorf("%s, read forward: the lines %q in reverse, error %v; want %q", tt.what, forward, err, tt.want)
		}
	}
	stop := errors.New("enough")
	n := 0
	if err := k.log.During(t.Context(), Period{From: at(2)}, func(Line) error { n++; return stop }); err != stop || n != 1 {
		t.Errorf("a reading that is ended with an error: %d lines, error %v; want 1 line and that error", n, err)
	}
	// Whoever asked may have left.
	ctx, leave := context.WithCancel(t.Context())
	n = 0
	if err := k.log.During(ctx, Period{}, func(Line) error { n++; leave(); return nil }); !errors.Is(err, context.Canceled) || n != 1 {
		t.Errorf("a reading whose context ends at the first line: %d lines, error %v; want 1 line and the context's error", n, err)
	}
	if lines, err := k.log.Newest(ctx, Period{}, 100, every); !errors.Is(err, context.Canceled) || len(lines) != 0 {
		t.Errorf("the newest lines under a context that has ended: %d lines, error %v; want none and the context's error", len(lines), err)
	}
}

// By the day in its name, a file outside a period is not opened, so its damage
// hides nothing of the period, and an old day takes no longer than a new one.
func TestFilesOutsideAPeriodAreNotOpened(t *testing.T) {
	t.Parallel()
	k := keep(t)
	at := func(day, hour int) time.Time { return time.Date(2026, 12, day, hour, 0, 0, 0, time.Local) }
	// Each file holds the lines from two in the night to two in the next.
	for day := 10; day <= 13; day++ {
		k.line(at(day, 12), "INFO", fmt.Sprint(day, " noon"))
		k.line(at(day+1, 1), "INFO", fmt.Sprint(day+1, " night"))
		k.rotate(fmt.Sprintf("202612%d", day+1))
	}
	k.line(at(14, 12), "INFO", "14 noon")
	for _, tt := range []struct {
		damaged string
		period  Period
		want    string
	}{
		{"20261211", Period{From: at(12, 0)}, "12 night|12 noon|13 night|13 noon|14 night|14 noon"},
		{"20261212", Period{From: at(13, 0), Until: at(14, 0)}, "13 night|13 noon"},
		{"20261214", Period{From: at(12, 0), Until: at(13, 0)}, "12 night|12 noon"},
		{"20261213", Period{Until: at(12, 0)}, "10 noon|11 night|11 noon"},
	} {
		path := k.path("visitor.log-" + tt.damaged)
		was, err := os.ReadFile(path)
		k.check(err)
		// Its name comes after that of the damaged file, which it stands in for.
		k.check(errors.Join(os.Remove(path), os.WriteFile(path+".gz", []byte("no gzip file"), 0o600)))
		var forward, back []string
		k.check(k.log.During(t.Context(), tt.period, func(line Line) error {
			forward = append(forward, message(line))
			return nil
		}))
		lines, err := k.log.Newest(t.Context(), tt.period, 100, every)
		k.check(err)
		for _, line := range slices.Backward(lines) {
			back = append(back, message(line))
		}
		if strings.Join(forward, "|") != tt.want || !slices.Equal(forward, back) {
			t.Errorf("with the file of %s damaged, the period %v has the lines %q read forward and %q backward, want %s", tt.damaged, tt.period, forward, back, tt.want)
		}
		if _, err := k.log.Newest(t.Context(), Period{}, 100, every); err == nil {
			t.Errorf("reading all files, the damage of that of %s is not found", tt.damaged)
		}
		k.check(errors.Join(os.Remove(path+".gz"), os.WriteFile(path, was, 0o600)))
	}
}

// A line's text is valid only until the next is read, and the list keeps the
// text of each, also of a file longer than what is read of it at once.
func TestNewestLinesOfALongFile(t *testing.T) {
	t.Parallel()
	k := keep(t)
	const lines = 1000
	for i := range lines {
		k.line(began.Add(time.Duration(i)*time.Second), "INFO", fmt.Sprint(i, strings.Repeat(" long", 40)))
	}
	found, err := k.log.Newest(t.Context(), Period{}, lines, every)
	if k.check(err); len(found) != lines {
		t.Fatalf("the newest lines: %d, want %d", len(found), lines)
	}
	for i, line := range found {
		if want := fmt.Sprint(lines-1-i, " long"); !strings.HasPrefix(message(line), want) {
			t.Fatalf("line %d from the end is listed as %s, want the one that begins with %q", i, line.Text, want)
		}
	}
}

// A place that no file holds is looked for in every file, and then by its
// time. An older file that cannot be read has no part in that.
func TestLostPlaceBesideADamagedOlderFile(t *testing.T) {
	t.Parallel()
	k := keep(t)
	k.check(os.WriteFile(k.path("visitor.log-20261211.gz"), []byte("no gzip file"), 0o600))
	k.line(began, "INFO", "sent")
	k.line(began.Add(time.Hour), "INFO", "not sent")
	g := k.read(Place{File: "lost", Line: "lost", At: began.Add(time.Minute)})
	if k.want(g, "after a lost place", "not sent"); len(g.lost) != 1 {
		t.Errorf("the lines %q are marked as following a lost place, want the first one", g.lost)
	}
}

// A file that cannot be read ends a reading with an error that names it. The
// newest lines are returned with it, and without it if they reach far enough.
func TestDamagedFileIsNamed(t *testing.T) {
	t.Parallel()
	k := keep(t)
	k.line(began, "INFO", "the oldest")
	k.rotate("20261211")
	for i := range 2000 {
		k.line(began.Add(time.Duration(i)*time.Second), "INFO", fmt.Sprint(rand.Uint64()))
	}
	k.rotate("20261212")
	k.compress("20261212")
	last := k.read(Place{}).last
	path := k.path("visitor.log-20261212.gz")
	info, err := os.Stat(path)
	k.check(err)
	k.check(os.Truncate(path, info.Size()/2))
	k.line(began.Add(24*time.Hour), "INFO", "the newest")

	for _, after := range []Place{{}, last} {
		if err := k.log.Read(after, func(Line) error { return nil }); err == nil || !strings.Contains(err.Error(), "visitor.log-20261212.gz: ") {
			t.Errorf("reading a damaged file after %+v: error %v, want one that names the file", after, err)
		}
	}
	lines, err := k.log.Newest(t.Context(), Period{}, 5000, every)
	if err == nil || !strings.Contains(err.Error(), "visitor.log-20261212.gz: ") || len(lines) != 1 || message(lines[0]) != "the newest" {
		t.Errorf("the newest lines with a damaged older file: %d lines, error %v; want the line of the newer file alone, and an error that names the damaged one", len(lines), err)
	}
	k.line(began.Add(25*time.Hour), "INFO", "an hour later")
	k.want(k.read(Place{At: began.Add(24 * time.Hour)}), "after a time in the newer file", "an hour later")
	// Damaged at its start, the file is found out when it is opened: as the
	// next one of a reading, and in the search for a time.
	k.check(os.WriteFile(path, []byte("no gzip file"), 0o600))
	for after, want := range map[Place]int{{}: 1, {At: began}: 0} {
		n := 0
		if err := k.log.Read(after, func(Line) error { n++; return nil }); err == nil || !strings.Contains(err.Error(), "visitor.log-20261212.gz: ") || n != want {
			t.Errorf("reading after %+v with a file that is not compressed: %d lines, error %v; want %d and an error that names the file", after, n, err, want)
		}
	}
	if _, err := k.log.Newest(t.Context(), Period{}, 5000, every); err == nil || !strings.Contains(err.Error(), "visitor.log-20261212.gz: ") {
		t.Errorf("the newest lines with an older file that is not compressed: error %v, want one that names the file", err)
	}
	// A file being written that cannot be read is no empty one.
	k.check(errors.Join(os.Remove(path), os.Remove(k.path("visitor.log")), os.Mkdir(k.path("visitor.log"), 0o700)))
	if _, err := k.log.Newest(t.Context(), Period{}, 5000, every); err == nil || !strings.Contains(err.Error(), "visitor.log: ") {
		t.Errorf("the newest lines with a folder in place of the file being written: error %v, want one that names it", err)
	}
	if err := k.log.Read(Place{At: began.Add(48 * time.Hour)}, func(Line) error { return nil }); err == nil || !strings.Contains(err.Error(), "visitor.log: ") {
		t.Errorf("reading what is new with a folder in place of the file being written: error %v, want one that names it", err)
	}
	missing := Log(filepath.Join(t.TempDir(), "none", "visitor.log"))
	if err := missing.Read(Place{}, func(Line) error { return nil }); err == nil {
		t.Error("reading a log whose folder is missing: no error")
	}
	if _, err := missing.Newest(t.Context(), Period{}, 1, every); err == nil {
		t.Error("the newest lines of a log whose folder is missing: no error")
	}
	if err := missing.Expire(began); err == nil {
		t.Error("deleting old files in a folder that is missing: no error")
	}
}

// Only the log's own files, and only those put away before the day, with what
// the rotation leaves of an interrupted copy.
func TestExpire(t *testing.T) {
	t.Parallel()
	k := keep(t)
	names := []string{"visitor.log", "visitor.log-20261210.gz", "visitor.log-20261210.gz-2026121202.backup", "visitor.log-20261211", "visitor.log-20261212",
		"visitor.log-old.gz", "other.log-20261201.gz", "visitor.log.1", "visitor.log-2026121"}
	for _, name := range names {
		k.check(os.WriteFile(k.path(name), []byte("a line\n"), 0o600))
	}
	k.check(k.log.Expire(time.Date(2026, 12, 12, 0, 0, 0, 0, time.Local)))
	entries, err := os.ReadDir(filepath.Dir(string(k.log)))
	k.check(err)
	var left []string
	for _, entry := range entries {
		left = append(left, entry.Name())
	}
	if want := []string{"other.log-20261201.gz", "visitor.log", "visitor.log-2026121", "visitor.log-20261212", "visitor.log-old.gz", "visitor.log.1"}; !slices.Equal(left, want) {
		t.Errorf("files left: %v, want %v", left, want)
	}
}
