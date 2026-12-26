package admin

import (
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// shown is the most visits, or lines of the log, that a search page lists;
// a download has no limit.
const shown = 500

// search is the search form as submitted, which the page shows again and
// the export link passes on.
type search struct {
	From  string
	To    string
	Site  string
	Query string
}

// filter converts the search form into a store filter. Its dates are on the
// selected site's calendar (else the first site's), both included.
func (h *Handler) filter(r *http.Request, user store.User, now *settings.Current) (search, store.Filter, error) {
	q := r.URL.Query()
	s := search{
		From:  strings.TrimSpace(q.Get("from")),
		To:    strings.TrimSpace(q.Get("to")),
		Site:  q.Get("site"),
		Query: strings.TrimSpace(q.Get("q")),
	}
	// A Host's search is limited to the Host's sites, whatever the form says.
	f := store.Filter{Query: s.Query, Sites: reach(user)}
	zone := now.Zone()
	if s.Site != "" {
		site, ok := now.Site(s.Site)
		if !ok || !user.Allows(s.Site) {
			return s, f, errors.New("unknown site")
		}
		f.Site, zone = site.Code, site.Zone
	}
	var err error
	f.From, f.To, err = period(s.From, s.To, zone)
	return s, f, err
}

// period converts the dates of a search, both included, on a zone's calendar
// into the times from which and before which it applies. An empty date is no
// limit, which is the zero time.
func period(first, last string, zone *time.Location) (from, to time.Time, err error) {
	// Noon names the day wherever its first hour does not exist.
	const noon = time.DateOnly + " 15"
	if first != "" {
		day, err := time.ParseInLocation(noon, first+" 12", zone)
		if err != nil {
			return from, to, errors.New("the start date is invalid")
		}
		from = Site{Zone: zone}.Midnight(day)
	}
	if last != "" {
		day, err := time.ParseInLocation(noon, last+" 12", zone)
		if err != nil {
			return from, to, errors.New("the end date is invalid")
		}
		to = Site{Zone: zone}.Midnight(day.AddDate(0, 0, 1))
	}
	return from, to, nil
}

type visitRow struct {
	ID       string
	When     string
	Site     string
	Name     string
	Company  string
	USPerson string
	Host     string
	State    string
	Ended    string
	Purged   bool
	// Here marks a guest who is on site now.
	Here bool
}

func newVisitRow(zone *time.Location, v store.Visit) visitRow {
	return visitRow{
		ID: v.ID, When: timeIn(zone, v.CheckedIn), Site: v.Site,
		Name: v.Detail.Name, Company: v.Detail.Company, USPerson: yesNo(v.Detail.USPerson), Host: v.Detail.Host,
		State: v.State.Words(), Ended: timeIn(zone, v.Ended), Purged: v.Purged, Here: v.State == store.StateOpen,
	}
}

type visitsPage struct {
	Search search
	Sites  []Site
	Rows   []visitRow
	More   bool   // more visits match than the page lists
	Export string // set only when the search is valid
	// Unassigned is true for a Host no site is assigned to, whose empty
	// list would read as an empty log.
	Unassigned bool
}

func (h *Handler) visits(w http.ResponseWriter, r *http.Request, user store.User) {
	s, f, err := h.filter(r, user, h.settings.Get())
	page := visitsPage{Search: s, Sites: h.sitesOf(user)}
	page.Unassigned = !user.Administrator() && len(page.Sites) == 0
	if err != nil {
		h.reject(w, r, user, page, "Invalid search: "+err.Error()+".")
		return
	}
	f.Limit = shown + 1
	list, err := h.store.Visits(r.Context(), f)
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	if len(list) > shown {
		list, page.More = list[:shown], true
	}
	page.Rows = make([]visitRow, 0, len(list))
	zone := h.viewer(r)
	for _, v := range list {
		page.Rows = append(page.Rows, newVisitRow(zone, v))
	}
	page.Export = "/admin/export.csv?" + url.Values{
		"from": {s.From}, "to": {s.To}, "site": {s.Site}, "q": {s.Query},
	}.Encode()
	h.render(w, r, user, page)
}

type eventRow struct {
	Seq   int64
	What  string
	When  string
	Kiosk string
	Hash  string
}

type recordPage struct {
	ID string
	// Statement states in plain words what the record proves.
	Statement string
	Purged    bool
	Detail    visit.Detail
	USPerson  string
	Site      string
	Kiosk     string
	When      string
	State     string
	// Open offers a manual check-out, for a guest who left without one.
	Open      bool
	Ended     string
	NDA       store.NDA
	Published string
	Text      []string // the NDA text's paragraphs, exactly as agreed to
	Digest    string
	Events    []eventRow
	Generated string
}

var eventWords = map[visit.EventType]string{
	visit.CheckIn:        "Checked in; accepted the Agreement",
	visit.CheckOut:       "Checked out",
	visit.CheckOutUndone: "Check-out undone",
	visit.StaffCheckOut:  "Closed by staff (guest left without checking out)",
	visit.AutoClose:      "Closed by system",
	visit.Purge:          "Guest details purged (retention period ended)",
}

// record serves the visit record view, styled for print: printing it to PDF
// produces the file copy.
func (h *Handler) record(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showRecord(w, r, user, http.StatusOK, "")
}

func (h *Handler) showRecord(w http.ResponseWriter, r *http.Request, user store.User, code int, said string) {
	id := r.PathValue("id")
	rec, err := store.Record{}, store.ErrNotFound
	if visit.ValidID(id) {
		web.Note(r.Context(), slog.String("visit", id))
		rec, err = h.store.Record(r.Context(), id)
	}
	// For a Host, a visit at a site not assigned to them is not found.
	if err == nil && !user.Allows(rec.Visit.Site) {
		err = store.ErrNotFound
	}
	if errors.Is(err, store.ErrNotFound) {
		h.say(w, r, user, http.StatusNotFound, "Visit Not Found", message{Text: "No visit with this ID was found.", Link: "/admin/visits", LinkText: "Back to Visits"})
		return
	}
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	v, zone := rec.Visit, h.viewer(r)
	page := recordPage{
		ID: v.ID, Purged: v.Purged, Detail: v.Detail, Site: v.Site,
		Kiosk: kioskLabel(rec.Kiosk, v.KioskID), When: timeIn(zone, v.CheckedIn),
		State: v.State.Words(), Open: v.State == store.StateOpen, Ended: timeIn(zone, v.Ended),
		NDA: rec.NDA, Published: timeIn(zone, rec.NDA.PublishedAt), Text: visit.Paragraphs(rec.NDA.Body),
		Generated: timeIn(zone, h.now()),
	}
	page.USPerson = yesNo(v.Detail.USPerson)
	who := v.Detail.Name
	if v.Detail.Company != "" {
		who += " of " + v.Detail.Company
	}
	if v.Purged {
		who = "A guest (details purged)"
	}
	page.Statement = fmt.Sprintf("%s accepted Agreement version %d at %s on %s.", who, v.NDAVersion, v.Site, page.When)
	for _, ev := range rec.Events {
		if ev.Type == visit.CheckIn {
			page.Digest = ev.DetailDigest
		}
		// After a rollback, an event of a type that only the newer release
		// knows is shown by the type's name.
		row := eventRow{Seq: ev.Seq, What: cmp.Or(eventWords[ev.Type], string(ev.Type)), When: timeIn(zone, ev.At), Hash: ev.RowHash}
		if ev.KioskID != 0 {
			row.Kiosk = kioskLabel("", ev.KioskID)
		}
		page.Events = append(page.Events, row)
	}
	h.respond(w, r, user, code, page, said)
}

// checkOut closes an open visit for a guest who left without checking out.
// The event records that staff closed it, and the request log records who.
func (h *Handler) checkOut(w http.ResponseWriter, r *http.Request, user store.User) {
	id := r.PathValue("id")
	err := store.ErrNotFound
	if visit.ValidID(id) {
		err = h.store.StaffCheckOut(r.Context(), id, user, h.now())
	}
	code, said := http.StatusOK, "Successfully checked out the guest. The visit is recorded as closed by staff."
	switch {
	case errors.Is(err, store.ErrNotFound):
		// showRecord reports the missing visit itself.
	case errors.Is(err, store.ErrNotOpen):
		code, said = http.StatusConflict, "Failed to check out the guest: the visit is already closed."
	case err != nil:
		h.fail(w, r, user, err)
		return
	}
	h.showRecord(w, r, user, code, said)
}

func yesNo(yes bool) string {
	if yes {
		return "Yes"
	}
	return "No"
}

func kioskLabel(label string, id int64) string {
	if label == "" {
		return "Kiosk " + strconv.FormatInt(id, 10)
	}
	return fmt.Sprintf("%s (Kiosk %d)", label, id)
}

// cell prefixes an apostrophe to a value that starts with =, +, -, @, a tab
// or a carriage return, so that nothing typed in the lobby runs as a
// spreadsheet formula on a staff computer.
func cell(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}
	return value
}

// export sends the visits of a search as CSV, for assessors, each time in
// its site's zone with the UTC offset. The whole file is built in memory
// first: a read that waited for a slow client would hold up the purge's
// checkpoint and every check-in behind it. A failed read is then still an
// error page, and Content-Length lets a client tell a cut-off file.
func (h *Handler) export(w http.ResponseWriter, r *http.Request, user store.User) {
	if h.elsewhere(w, r, user) {
		return
	}
	// Sending years of visits takes longer than a page's deadline allows.
	bePatient(w, r)
	// One copy of the settings gives every row the same list of sites.
	now := h.settings.Get()
	s, f, err := h.filter(r, user, now)
	if err != nil {
		declined(r, "Invalid search: "+err.Error()+".")
		h.say(w, r, user, http.StatusBadRequest, "Export Failed", message{Text: "Invalid search: " + err.Error() + ".", Link: "/admin/visits", LinkText: "Back to Visits"})
		return
	}
	file, err := writeExport(r.Context(), h.store, f, now)
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	// exported counts the visits selected, written below those the
	// connection accepted in full; neither proves the client received them.
	web.Note(r.Context(), slog.Int("exported", file.rows))

	attach(w, "text/csv; charset=utf-8", fileName("visits", s.Site, s.From, s.To)+".csv")
	w.Header().Set("Content-Length", strconv.Itoa(file.size))
	written, err := file.send(r.Context(), w)
	web.Note(r.Context(), slog.Int("written", written))
	if err != nil {
		stopped(r)
	}
}

// fileName names a download after its search: the parts that are set, joined
// with hyphens.
func fileName(parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(part string) bool { return part == "" }), "-")
}

// stopped logs why a download did not reach its end.
func stopped(r *http.Request) {
	reason := "the connection failed"
	if r.Context().Err() != nil {
		reason = "the request was canceled"
	}
	web.Note(r.Context(), slog.String("stopped", reason))
}

var exportHeader = []string{"visit id", "site", "checked in", "name", "company", "email", "host", "purpose",
	"US person", "NDA version", "state", "ended", "kiosk", "details purged"}

// writeExport writes the visits a filter selects as CSV, each time in its
// site's zone as the given settings name it.
func writeExport(ctx context.Context, st Store, f store.Filter, now *settings.Current) (*sheet, error) {
	file := &sheet{}
	out := csv.NewWriter(file)
	if err := out.Write(exportHeader); err != nil {
		return nil, err
	}
	// The zone, not its offset, is cached: each time's offset depends on its
	// own date.
	zones := map[string]*time.Location{}
	var record [14]string
	err := st.EachVisit(ctx, f, func(v store.Visit) error {
		zone, ok := zones[v.Site]
		if !ok {
			zone = siteZone(now, v.Site)
			zones[v.Site] = zone
		}
		us, purged := "no", "no"
		if v.Detail.USPerson {
			us = "yes"
		}
		if v.Purged {
			us, purged = "", "yes"
		}
		record = [14]string{
			v.ID, v.Site, stamp(v.CheckedIn, zone),
			cell(v.Detail.Name), cell(v.Detail.Company), cell(v.Detail.Email), cell(v.Detail.Host), cell(v.Detail.Purpose),
			us, strconv.FormatInt(v.NDAVersion, 10), v.State.Words(), stamp(v.Ended, zone),
			strconv.FormatInt(v.KioskID, 10), purged,
		}
		if err := out.Write(record[:]); err != nil {
			return err
		}
		// Flush each row, so the sheet knows which rows a block completes.
		out.Flush()
		file.endRow()
		return out.Error()
	})
	if err != nil {
		return nil, err
	}
	out.Flush()
	return file, out.Error()
}

func stamp(t time.Time, zone *time.Location) string {
	if t.IsZero() {
		return ""
	}
	return t.In(zone).Format(time.RFC3339)
}

// sheetBlock is the size of a sheet's block and of each write of a download.
const sheetBlock = 64 << 10

// sheet holds an export in blocks, so that it grows without copying what it
// holds, and counts its rows.
type sheet struct {
	blocks [][]byte
	// ended counts, for each block, the rows that end in it or before it.
	ended []int
	size  int
	rows  int
}

func (s *sheet) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		last := len(s.blocks) - 1
		if last < 0 || len(s.blocks[last]) == sheetBlock {
			// The first block starts small and doubles, so that a short
			// export does not take a whole block.
			size := sheetBlock
			if last < 0 {
				size = 4 << 10
			}
			s.blocks = append(s.blocks, make([]byte, 0, size))
			s.ended = append(s.ended, s.rows)
			last++
		}
		block := s.blocks[last]
		if len(block) == cap(block) {
			grown := make([]byte, len(block), min(2*cap(block), sheetBlock))
			copy(grown, block)
			block = grown
		}
		k := min(len(p), cap(block)-len(block))
		s.blocks[last] = append(block, p[:k]...)
		p = p[k:]
	}
	s.size += n
	return n, nil
}

func (s *sheet) endRow() {
	s.rows++
	s.ended[len(s.ended)-1] = s.rows
}

// send writes the sheet a block at a time and returns the number of rows
// the connection accepted in full.
func (s *sheet) send(ctx context.Context, w http.ResponseWriter) (int, error) {
	c := http.NewResponseController(w)
	sent := 0
	for i, block := range s.blocks {
		if err := ctx.Err(); err != nil {
			return sent, err
		}
		if _, err := w.Write(block); err != nil {
			return sent, err
		}
		if err := c.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return sent, err
		}
		sent = s.ended[i]
	}
	return sent, nil
}

// reach returns the sites a list is limited to: nil (every site) for an
// Administrator, else the Host's sites, empty but never nil.
func reach(user store.User) []string {
	if user.Administrator() {
		return nil
	}
	return append([]string{}, user.Sites...)
}
