package admin

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/logfile"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// The Service Log page, which reads the log and cannot change it.

// lately is how many days the page shows, today's included, until other dates
// are chosen.
const lately = 14

// logSearch is the search form as submitted, which the page shows again and
// the download link passes on.
type logSearch struct{ From, To, Level, Query string }

// logLevels are the choices of what is listed, each a part of the one before.
// The page opens with the one without a value: a Dashboard in view writes two
// lines a minute, which could leave no room for any other.
var logLevels = []system.Option{{Value: "DEBUG", Label: "All"}, {Label: "All except page refreshes"}, {Value: "WARN", Label: "Warnings and errors"}, {Value: "ERROR", Label: "Errors"}}

// refreshed is in the line of a page's own refresh (Handler.show). Within a
// field's text, each quotation mark has a backslash before it, so no text is
// taken for it.
var refreshed = []byte(`"refresh":true`)

// lineFilter selects lines of the log.
type lineFilter struct {
	during logfile.Period
	least  slog.Level
	text   []byte
	// all lets the lines of page refreshes pass, too.
	all bool
}

func (f lineFilter) match(line logfile.Line) bool {
	return line.Level >= f.least && (f.all || !bytes.Contains(line.Text, refreshed)) && (len(f.text) == 0 || bytes.Contains(plain(line.Text), f.text))
}

// plain is a text as the search compares it: in lower case, and a field of a
// line as the page shows it, key=value and without quotation marks. Only a
// duration differs, which the log holds in nanoseconds.
func plain(text []byte) []byte {
	lower := bytes.ToLower(text)
	kept, quoted := lower[:0], false
	for _, c := range lower {
		// A quotation mark within a field has a backslash before it.
		if c == '"' || c == '\\' {
			quoted = c == '"'
			continue
		}
		if c == ':' && quoted {
			c = '='
		}
		kept, quoted = append(kept, c), false
	}
	return kept
}

// logFilter converts the search form into a filter, and returns the page that
// shows the form again. Its dates are on the reader's calendar, as the page's
// times are, both included.
func (h *Handler) logFilter(r *http.Request) (logPage, lineFilter, error) {
	q, zone := r.URL.Query(), h.viewer(r)
	s := logSearch{From: strings.TrimSpace(q.Get("from")), To: strings.TrimSpace(q.Get("to")), Level: q.Get("level"), Query: strings.TrimSpace(q.Get("q"))}
	if !q.Has("from") {
		s.From = h.now().In(zone).AddDate(0, 0, 1-lately).Format(time.DateOnly)
	}
	page, f := logPage{Search: s, Levels: choices(logLevels, []string{s.Level})}, lineFilter{least: slog.LevelDebug, text: plain([]byte(s.Query)), all: s.Level != ""}
	if days := h.system.Look().LogDays(); days > 0 {
		page.Kept = counted(days, "day")
	}
	if s.Level != "" && f.least.UnmarshalText([]byte(s.Level)) != nil {
		return page, f, errors.New("unknown level")
	}
	var err error
	f.during.From, f.during.Until, err = period(s.From, s.To, zone)
	return page, f, err
}

type logPage struct {
	Search logSearch
	Levels []choice
	Kept   string // the retention period, or empty while it is not known
	Rows   []logRow
	More   bool   // more lines match than the page lists
	Export string // set only when the search is valid
	// Unread is why a file of the log could not be read. The lines of the
	// newer files are listed.
	Unread string
}

// logRow is a line of the log. Class is the style of its level.
type logRow struct {
	When, Level, Class, Message string
	Details                     []string
}

func (h *Handler) logPage(w http.ResponseWriter, r *http.Request, user store.User) {
	// A search may read years of the log.
	bePatient(w, r)
	page, f, err := h.logFilter(r)
	if err != nil {
		h.reject(w, r, user, page, "Invalid search: "+err.Error()+".")
		return
	}
	lines, err := h.log.Newest(r.Context(), f.during, shown+1, f.match)
	if err != nil {
		web.Note(r.Context(), slog.String("log_error", err.Error()))
		page.Unread = unloaded(err)
	}
	if len(lines) > shown {
		lines, page.More = lines[:shown], true
	}
	page.Rows = make([]logRow, 0, len(lines))
	zone := h.viewer(r)
	for _, line := range lines {
		page.Rows = append(page.Rows, newLogRow(zone, line))
	}
	s := page.Search
	page.Export = "/admin/log/download?" + url.Values{"from": {s.From}, "to": {s.To}, "level": {s.Level}, "q": {s.Query}}.Encode()
	h.render(w, r, user, page)
}

// detail is the most characters of a message or a field that the page shows:
// a panic's stack is for the download.
const detail = 300

// newLogRow takes a line's message and fields apart, the fields in the order
// written. A line that the service's logger did not write, or not to its end,
// is all message.
func newLogRow(zone *time.Location, line logfile.Line) logRow {
	row := logRow{When: timeIn(zone, line.At), Level: "Info"}
	switch {
	case line.Level >= slog.LevelError:
		row.Level, row.Class = "Error", "fail"
	case line.Level >= slog.LevelWarn:
		row.Level, row.Class = "Warning", "due"
	}
	if line.Text[0] != '{' || !json.Valid(line.Text) {
		row.Message = brief(string(line.Text))
		return row
	}
	// What is valid is read without an error.
	fields := json.NewDecoder(bytes.NewReader(line.Text))
	_, _ = fields.Token()
	for fields.More() {
		key, _ := fields.Token()
		var raw json.RawMessage
		_ = fields.Decode(&raw)
		value := string(raw)
		var text string
		var took time.Duration
		switch {
		case key == "duration" && json.Unmarshal(raw, &took) == nil:
			value = took.Round(10 * time.Microsecond).String()
		case json.Unmarshal(raw, &text) == nil:
			value = text
		}
		switch key {
		case slog.TimeKey, slog.LevelKey:
		case slog.MessageKey:
			row.Message = brief(value)
		default:
			row.Details = append(row.Details, brief(key.(string)+"="+value))
		}
	}
	return row
}

func brief(text string) string {
	if runes := []rune(text); len(runes) > detail {
		return string(runes[:detail]) + "..."
	}
	return text
}

// downloadLog sends the lines of a search as they are in the log, the oldest
// first. Years of them would not fit in memory, so they are sent as they are
// read. If the log cannot be read to the end, a panic closes the connection,
// so that half a download does not pass for all of it; before anything was
// sent, an error page says so.
func (h *Handler) downloadLog(w http.ResponseWriter, r *http.Request, user store.User) {
	if h.elsewhere(w, r, user) {
		return
	}
	bePatient(w, r)
	page, f, err := h.logFilter(r)
	if err != nil {
		h.reject(w, r, user, page, "Invalid search: "+err.Error()+".")
		return
	}
	attach(w, "text/plain; charset=utf-8", fileName("service", page.Search.From, page.Search.To)+".log")
	out, lines, size := bufio.NewWriterSize(w, sheetBlock), 0, 0
	err = h.log.During(r.Context(), f.during, func(line logfile.Line) error {
		if !f.match(line) {
			return nil
		}
		lines++
		size += len(line.Text) + 1
		// A failed write is returned again by every later one.
		_, _ = out.Write(line.Text)
		return out.WriteByte('\n')
	})
	web.Note(r.Context(), slog.Int("downloaded", lines))
	if err != nil && r.Context().Err() == nil && size == out.Buffered() {
		w.Header().Del("Content-Disposition")
		h.fail(w, r, user, err)
		return
	}
	switch flushed := out.Flush(); {
	case flushed != nil, r.Context().Err() != nil:
		stopped(r)
	case err != nil:
		panic(err)
	}
}
