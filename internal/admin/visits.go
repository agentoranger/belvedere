package admin

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// shown is the maximum number of visits the search page lists. The export
// has no limit.
const shown = 500

// search holds the search form as submitted: the page shows it again, and
// the export link passes it on.
type search struct {
	From  string
	To    string
	Site  string
	Query string
}

// filter converts the search form into a store filter. Its dates are on
// the selected site's calendar, or the first site's when no site is
// selected, and the range includes both dates.
func (h *Handler) filter(r *http.Request, user store.User, now *settings.Current) (search, store.Filter, error) {
	q := r.URL.Query()
	s := search{
		From:  strings.TrimSpace(q.Get("from")),
		To:    strings.TrimSpace(q.Get("to")),
		Site:  q.Get("site"),
		Query: strings.TrimSpace(q.Get("q")),
	}
	// A Host's search is limited to the Host's sites, whatever the form
	// contains.
	f := store.Filter{Query: s.Query, Sites: reach(user)}
	zone := now.Zone()
	if s.Site != "" {
		site, ok := now.Site(s.Site)
		if !ok || !user.Allows(s.Site) {
			return s, f, errors.New("unknown site")
		}
		f.Site, zone = site.Code, site.Zone
	}
	if s.From != "" {
		from, err := time.ParseInLocation(time.DateOnly, s.From, zone)
		if err != nil {
			return s, f, errors.New("the start date is invalid")
		}
		f.From = from
	}
	if s.To != "" {
		to, err := time.ParseInLocation(time.DateOnly, s.To, zone)
		if err != nil {
			return s, f, errors.New("the end date is invalid")
		}
		f.To = to.AddDate(0, 0, 1)
	}
	return s, f, nil
}

// visitRow is one row of the search page.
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

func (h *Handler) visitRow(v store.Visit) visitRow {
	return visitRow{
		ID: v.ID, When: h.when(v.Site, v.CheckedIn), Site: v.Site,
		Name: v.Detail.Name, Company: v.Detail.Company, USPerson: yesNo(v.Detail.USPerson), Host: v.Detail.Host,
		State: stateWords(v), Ended: h.when(v.Site, v.Ended), Purged: v.Purged, Here: v.State == store.StateOpen,
	}
}

type visitsPage struct {
	Search search
	Sites  []Site
	Rows   []visitRow
	More   bool   // more visits match than the page lists
	Export string // the export URL for the same search, when the search is valid
}

// stateWords returns a visit's state as the pages and the export show it.
// A visit that the service closed (at midnight or when its site was
// removed), or that staff closed manually, is never shown as the guest's
// own check-out.
func stateWords(v store.Visit) string {
	switch v.State {
	case store.StateCheckedOut:
		return "Checked out"
	case store.StateClosedByStaff:
		return "Closed by staff"
	case store.StateClosedBySystem:
		return "Closed by system"
	default:
		return "On site"
	}
}

func (h *Handler) visits(w http.ResponseWriter, r *http.Request, user store.User) {
	s, f, err := h.filter(r, user, h.settings.Get())
	page := visitsPage{Search: s, Sites: h.sitesOf(user)}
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
	for _, v := range list {
		page.Rows = append(page.Rows, h.visitRow(v))
	}
	page.Export = "/admin/export.csv?" + url.Values{
		"from": {s.From}, "to": {s.To}, "site": {s.Site}, "q": {s.Query},
	}.Encode()
	h.render(w, r, user, page)
}

// eventRow is one event of a visit, with its hash in the hash chain.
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
	// Open offers a manual check-out, for a guest who left without
	// checking out at the tablet.
	Open      bool
	Ended     string
	NDA       store.NDA
	Published string
	Text      []string // the NDA text's paragraphs, exactly as agreed to
	Digest    string
	Events    []eventRow
	Printed   string
}

// eventWords holds the display text for each event type.
var eventWords = map[visit.EventType]string{
	visit.CheckIn:        "Checked in; agreed to the NDA",
	visit.CheckOut:       "Checked out",
	visit.CheckOutUndone: "Check-out undone",
	visit.StaffCheckOut:  "Closed by staff (guest left without checking out)",
	visit.AutoClose:      "Closed by system",
	visit.Purge:          "Guest details purged (retention period ended)",
}

// record serves the visit record view, styled for print. Printing it to
// PDF from the browser produces the file copy.
func (h *Handler) record(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showRecord(w, r, user, http.StatusOK, "")
}

// showRecord responds with the current record and, after an action, the
// action's result.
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
	v := rec.Visit
	page := recordPage{
		ID: v.ID, Purged: v.Purged, Detail: v.Detail, Site: v.Site,
		Kiosk: kioskLabel(rec.Kiosk, v.KioskID), When: h.when(v.Site, v.CheckedIn),
		State: stateWords(v), Open: v.State == store.StateOpen, Ended: h.when(v.Site, v.Ended),
		NDA: rec.NDA, Published: h.when(v.Site, rec.NDA.PublishedAt), Text: visit.Paragraphs(rec.NDA.Body),
		Printed: h.when(v.Site, h.now()),
	}
	page.USPerson = yesNo(v.Detail.USPerson)
	who := v.Detail.Name
	if v.Detail.Company != "" {
		who += " of " + v.Detail.Company
	}
	if v.Purged {
		who = "A guest (details purged)"
	}
	page.Statement = fmt.Sprintf("%s agreed to NDA version %d at %s on %s.", who, v.NDAVersion, v.Site, page.When)
	for _, ev := range rec.Events {
		if ev.Type == visit.CheckIn {
			page.Digest = ev.DetailDigest
		}
		row := eventRow{Seq: ev.Seq, What: eventWords[ev.Type], When: h.when(v.Site, ev.At), Hash: ev.RowHash}
		if ev.KioskID != 0 {
			row.Kiosk = kioskLabel("", ev.KioskID)
		}
		page.Events = append(page.Events, row)
	}
	h.respond(w, r, user, code, page, said)
}

// checkOut closes an open visit for a guest who left without checking out
// at the tablet. The event records that staff closed it, and this
// request's log line records who. For a Host, a visit at a site that is not
// assigned to them is not found.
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
		code, said = http.StatusConflict, "The visit is already closed."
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

// kioskLabel names a kiosk by its label and number, or by its number alone
// where no label is known.
func kioskLabel(label string, id int64) string {
	if label == "" {
		return "Kiosk " + strconv.FormatInt(id, 10)
	}
	return fmt.Sprintf("%s (Kiosk %d)", label, id)
}

// cell makes a value safe to open in a spreadsheet. A cell that starts
// with =, +, -, @, a tab or a carriage return gets a leading apostrophe, so
// that nothing typed in the lobby runs as a formula on a staff computer.
func cell(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}
	return value
}

// export sends the visits of a search as CSV, for assessors. Times are in
// the time zone of each visit's site, with the UTC offset, so each line is
// unambiguous on its own.
//
// The whole file is written to memory before the first byte is sent. The
// rows come from one read of the record, and a read that waited for a slow
// client would hold up the purge's checkpoint, and every check-in behind
// it, for as long as the client takes. Until the file is complete nothing
// is sent, so a failed read is still an error page; the file then declares
// its length, so that a client can tell a file that was cut off from a
// whole one.
func (h *Handler) export(w http.ResponseWriter, r *http.Request, user store.User) {
	if h.elsewhere(w, r, user) {
		return
	}
	// Sending years of visits takes longer than a page's deadline allows.
	bePatient(w, r)
	// One copy of the settings serves the whole request, so that every row
	// takes its time zone from the same list of sites.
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
	// exported is the number of visits the search selected; written, below,
	// the number whose rows the connection accepted in full. Neither says
	// that the client received them.
	web.Note(r.Context(), slog.Int("exported", file.rows))

	name := "visits"
	for _, part := range []string{s.Site, s.From, s.To} {
		if part != "" {
			name += "-" + part
		}
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
	w.Header().Set("Content-Length", strconv.Itoa(file.size))
	written, err := file.send(r.Context(), w)
	web.Note(r.Context(), slog.Int("written", written))
	if err != nil {
		reason := "the connection failed"
		if r.Context().Err() != nil {
			reason = "the request was canceled"
		}
		web.Note(r.Context(), slog.String("stopped", reason))
	}
}

// exportHeader names the export's columns.
var exportHeader = []string{"visit id", "site", "checked in", "name", "company", "email", "host", "purpose",
	"US person", "NDA version", "state", "ended", "kiosk", "details purged"}

// writeExport writes the visits that a filter selects as CSV, with each
// time in its site's zone as the given settings name it.
func writeExport(ctx context.Context, st Store, f store.Filter, now *settings.Current) (*sheet, error) {
	file := &sheet{}
	out := csv.NewWriter(file)
	if err := out.Write(exportHeader); err != nil {
		return nil, err
	}
	// Most exports hold a few sites, so each site's zone is looked up once.
	// The zone, not its offset, is kept: the offset of each time depends on
	// its own date.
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
			us, strconv.FormatInt(v.NDAVersion, 10), stateWords(v), stamp(v.Ended, zone),
			strconv.FormatInt(v.KioskID, 10), purged,
		}
		if err := out.Write(record[:]); err != nil {
			return err
		}
		// Each row reaches the sheet as it ends, so that the sheet knows
		// which rows a block completes.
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

// stamp formats a time of the export in a zone, or nothing for no time.
func stamp(t time.Time, zone *time.Location) string {
	if t.IsZero() {
		return ""
	}
	return t.In(zone).Format(time.RFC3339)
}

// sheetBlock is the size of a block of a sheet, and of each write of it to
// the connection.
const sheetBlock = 64 << 10

// sheet holds an export in memory in blocks, so that it grows without
// copying what it already holds, and counts its rows.
type sheet struct {
	blocks [][]byte
	// ended holds, for each block, the number of rows that end in it or in
	// a block before it.
	ended []int
	size  int
	rows  int
}

func (s *sheet) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		last := len(s.blocks) - 1
		if last < 0 || len(s.blocks[last]) == sheetBlock {
			// The first block starts small and doubles until it is whole, so
			// that a short export does not take a whole block.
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

// endRow counts a row whose last byte has been written.
func (s *sheet) endRow() {
	s.rows++
	s.ended[len(s.ended)-1] = s.rows
}

// send writes the sheet to the client a block at a time and returns the
// number of rows the connection accepted in full. It stops at the first
// write or flush that fails, and when the request is canceled.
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

// reach returns the sites a list is limited to: nil for an Administrator,
// who can access every site, and otherwise the Host's own sites. A Host
// with no sites gets an empty list, not nil.
func reach(user store.User) []string {
	if user.Administrator() {
		return nil
	}
	return append([]string{}, user.Sites...)
}
