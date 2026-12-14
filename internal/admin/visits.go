package admin

import (
	"encoding/csv"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// shown is how many visits the search page lists. The export has no limit.
const shown = 500

// search is the search form as it was sent: the page shows it again, and
// the export link carries it on.
type search struct {
	From  string
	To    string
	Site  string
	Query string
}

// filter reads the search form into a store filter. Its dates are days on
// the chosen site's calendar, or the first site's when none is chosen, and
// the range includes both.
func (h *Handler) filter(r *http.Request, user store.User) (search, store.Filter, error) {
	q := r.URL.Query()
	s := search{
		From:  strings.TrimSpace(q.Get("from")),
		To:    strings.TrimSpace(q.Get("to")),
		Site:  q.Get("site"),
		Query: strings.TrimSpace(q.Get("q")),
	}
	// A Host's search stays within the Host's sites, whatever the form says.
	f := store.Filter{Query: s.Query, Sites: reach(user)}
	zone := h.settings.Get().Zone()
	if s.Site != "" {
		site, ok := h.site(s.Site)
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

// visitRow is one line of the search page.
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
}

// visitRow is a visit as a table shows it.
func (h *Handler) visitRow(v store.Visit) visitRow {
	return visitRow{
		ID: v.ID, When: h.when(v.Site, v.CheckedIn), Site: v.Site,
		Name: v.Detail.Name, Company: v.Detail.Company, USPerson: yesNo(v.Detail.USPerson), Host: v.Detail.Host,
		State: stateWords(v), Ended: h.when(v.Site, v.Ended), Purged: v.Purged,
	}
}

type visitsPage struct {
	Search search
	Sites  []Site
	Rows   []visitRow
	More   bool   // there are more visits than the page lists
	Export string // the export of the same search, where the search is valid
}

// stateWords are the states as the pages and the export show them. A visit
// the service closed, at midnight or with its site, or staff closed by hand,
// is never shown as a guest's own check-out.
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
	s, f, err := h.filter(r, user)
	page := visitsPage{Search: s, Sites: h.sitesOf(user)}
	if err != nil {
		h.reply(w, r, http.StatusBadRequest, "visits", user, page, "Invalid search: "+err.Error()+".")
		return
	}
	f.Limit = shown + 1
	list, err := h.store.Visits(r.Context(), f)
	if err != nil {
		h.fail(w, r, err)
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
	h.render(w, r, "visits", user, page)
}

// eventRow is one event of a visit, with the hash that chains it.
type eventRow struct {
	Seq   int64
	What  string
	When  string
	Kiosk string
	Hash  string
}

type recordPage struct {
	ID string
	// Statement says in plain words what the record proves.
	Statement string
	Purged    bool
	Detail    visit.Detail
	USPerson  string
	Site      string
	Kiosk     string
	When      string
	State     string
	// Open offers the check-out by hand, for a guest who left without the
	// tablet.
	Open      bool
	Ended     string
	NDA       store.NDA
	Published string
	Text      []string // the NDA text's paragraphs, exactly as agreed to
	Digest    string
	Events    []eventRow
	Printed   string
}

// The events in an admin's words.
var eventWords = map[visit.EventType]string{
	visit.CheckIn:        "Checked in and agreed to the NDA",
	visit.CheckOut:       "Checked out",
	visit.CheckOutUndone: "Check-out undone",
	visit.StaffCheckOut:  "Closed by staff, for a guest who left without checking out",
	visit.AutoClose:      "Closed by system",
	visit.Purge:          "Details purged at the end of the retention period",
}

// record is the visit record view, styled for print: printing it to PDF
// from the browser is the file copy.
func (h *Handler) record(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showRecord(w, r, user, http.StatusOK, "")
}

// showRecord answers with the record as it is now and, after an action,
// what the action came to.
func (h *Handler) showRecord(w http.ResponseWriter, r *http.Request, user store.User, code int, said string) {
	id := r.PathValue("id")
	rec, err := store.Record{}, store.ErrNotFound
	if visit.ValidID(id) {
		web.Note(r.Context(), slog.String("visit", id))
		rec, err = h.store.Record(r.Context(), id)
	}
	// A visit of a site that is not the Host's is, to the Host, no visit.
	if err == nil && !user.Allows(rec.Visit.Site) {
		err = store.ErrNotFound
	}
	if errors.Is(err, store.ErrNotFound) {
		h.say(w, r, http.StatusNotFound, user, "Visit Not Found", message{Text: "No visit has that ID.", Link: "/admin/visits", LinkText: "Back to the visits"})
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	v := rec.Visit
	page := recordPage{
		ID: v.ID, Purged: v.Purged, Detail: v.Detail, Site: v.Site,
		Kiosk: cmpLabel(rec.Kiosk, v.KioskID), When: h.when(v.Site, v.CheckedIn),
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
		who = "A guest whose details were since purged"
	}
	page.Statement = fmt.Sprintf("%s agreed to NDA version %d at %s on %s.", who, v.NDAVersion, v.Site, page.When)
	for _, ev := range rec.Events {
		if ev.Type == visit.CheckIn {
			page.Digest = ev.DetailDigest
		}
		row := eventRow{Seq: ev.Seq, What: eventWords[ev.Type], When: h.when(v.Site, ev.At), Hash: ev.RowHash}
		if ev.KioskID != 0 {
			row.Kiosk = "Kiosk " + strconv.FormatInt(ev.KioskID, 10)
		}
		page.Events = append(page.Events, row)
	}
	h.reply(w, r, code, "record", user, page, said)
}

// checkOut closes an open visit for a guest who left without the tablet.
// The event says that staff closed it, and this request's line in the log
// says who. A visit of a site that is not the Host's is, to the Host, no
// visit.
func (h *Handler) checkOut(w http.ResponseWriter, r *http.Request, user store.User) {
	id := r.PathValue("id")
	err := store.ErrNotFound
	if visit.ValidID(id) {
		err = h.store.StaffCheckOut(r.Context(), id, user, h.now())
	}
	code, said := http.StatusOK, "Visit closed. The record shows that staff closed it."
	switch {
	case errors.Is(err, store.ErrNotFound):
		// The record says itself that there is no such visit.
	case errors.Is(err, store.ErrNotOpen):
		code, said = http.StatusConflict, "That visit is already closed."
	case err != nil:
		h.fail(w, r, err)
		return
	}
	h.showRecord(w, r, user, code, said)
}

// yesNo is a yes or a no as a page says it.
func yesNo(yes bool) string {
	if yes {
		return "Yes"
	}
	return "No"
}

// cmpLabel names a kiosk by its label and number.
func cmpLabel(label string, id int64) string {
	if label == "" {
		return "Kiosk " + strconv.FormatInt(id, 10)
	}
	return fmt.Sprintf("%s (kiosk %d)", label, id)
}

// cell makes a value safe in a spreadsheet. Everything a guest typed is
// treated as hostile to one: a cell that starts with =, +, -, @, a tab or a
// carriage return gets a leading apostrophe, so that nothing typed in the
// lobby runs as a formula on an admin's computer.
func cell(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}
	return value
}

// export sends the visits of a search as CSV, for assessors. Times are in
// each visit's own site's zone, with the offset, so a line stands by itself.
func (h *Handler) export(w http.ResponseWriter, r *http.Request, user store.User) {
	if h.elsewhere(w, r, user) {
		return
	}
	// Years of visits take longer to send than a page gets.
	bePatient(w)
	s, f, err := h.filter(r, user)
	if err != nil {
		h.say(w, r, http.StatusBadRequest, user, "Export Failed", message{Text: "Invalid search: " + err.Error() + ".", Link: "/admin/visits", LinkText: "Back to the visits"})
		return
	}
	list, err := h.store.Visits(r.Context(), f)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	web.Note(r.Context(), slog.Int("exported", len(list)))

	name := "visits"
	for _, part := range []string{s.Site, s.From, s.To} {
		if part != "" {
			name += "-" + part
		}
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
	out := csv.NewWriter(w)
	stamp := func(site string, t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.In(h.zone(site)).Format(time.RFC3339)
	}
	// A failed write is the client's connection, which is gone; the csv
	// writer keeps the first error and Flush is then a no-op.
	_ = out.Write([]string{"visit id", "site", "checked in", "name", "company", "email", "host", "purpose",
		"US person", "NDA version", "state", "ended", "kiosk", "details purged"})
	for _, v := range list {
		us, purged := "no", "no"
		if v.Detail.USPerson {
			us = "yes"
		}
		if v.Purged {
			us, purged = "", "yes"
		}
		_ = out.Write([]string{
			v.ID, v.Site, stamp(v.Site, v.CheckedIn),
			cell(v.Detail.Name), cell(v.Detail.Company), cell(v.Detail.Email), cell(v.Detail.Host), cell(v.Detail.Purpose),
			us, strconv.FormatInt(v.NDAVersion, 10), stateWords(v), stamp(v.Site, v.Ended),
			strconv.FormatInt(v.KioskID, 10), purged,
		})
	}
	out.Flush()
}

// reach is the sites a list is held to: nil for an Administrator, who
// reaches every site, and otherwise the Host's own, which may be none and is
// then still a list, not nil.
func reach(user store.User) []string {
	if user.Administrator() {
		return nil
	}
	return append([]string{}, user.Sites...)
}
