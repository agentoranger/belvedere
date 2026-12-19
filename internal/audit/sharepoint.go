package audit

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// The visitor log in SharePoint is a list with one item per visit and the
// same columns as the visit export. It has no queue. The record holds every
// change to a visit in order, so the list follows the record: it stores the
// sequence number of the last event it copied and continues from there.
// Each write is the visit's current state, so writing a visit twice changes
// nothing. SharePoint retains what it receives: this package never removes
// an item, and a purge of a visit's details here marks the item as purged
// and leaves its text.

// SharePoint is the list the visits are written to.
type SharePoint struct {
	On bool `json:"on"`
	// Site is the URL of the list's site, as shown in a browser, and List
	// is the list's name.
	Site string `json:"site"`
	List string `json:"list"`
	// Found holds the list's Microsoft Graph IDs, as looked up by the last
	// save.
	Found m365.List `json:"found"`
}

// The list's columns, by their SharePoint internal names (not the display
// names). An item's title is the visit ID.
const (
	colTitle   = "Title"
	colSite    = "VisitSite"
	colIn      = "CheckedIn"
	colName    = "VisitorName"
	colCompany = "VisitorCompany"
	colEmail   = "VisitorEmail"
	colHost    = "VisitHost"
	colPurpose = "VisitPurpose"
	colUS      = "USPerson"
	colNDA     = "NDAVersion"
	colState   = "VisitState"
	colEnded   = "VisitEnded"
	colKiosk   = "KioskID"
	colPurged  = "DetailsPurged"
)

var columns = []m365.Column{
	{Name: colTitle, Kind: m365.Text},
	{Name: colSite, Kind: m365.Text},
	{Name: colIn, Kind: m365.Moment},
	{Name: colName, Kind: m365.Text},
	{Name: colCompany, Kind: m365.Text},
	{Name: colEmail, Kind: m365.Text},
	{Name: colHost, Kind: m365.Text},
	{Name: colPurpose, Kind: m365.Text},
	{Name: colUS, Kind: m365.Boolean},
	{Name: colNDA, Kind: m365.Number},
	{Name: colState, Kind: m365.Text},
	{Name: colEnded, Kind: m365.Moment},
	{Name: colKiosk, Kind: m365.Number},
	{Name: colPurged, Kind: m365.Boolean},
}

// Columns returns the columns the list must have, in export order.
func Columns() []m365.Column {
	return slices.Clone(columns)
}

// kinds maps each column type to the name SharePoint shows for it when a
// column is created.
var kinds = map[string]string{m365.Text: "Single line of text", m365.Moment: "Date and time", m365.Number: "Number", m365.Boolean: "Yes/No"}

// KindWords returns SharePoint's name for a column type.
func KindWords(kind string) string {
	return kinds[kind]
}

// holds describes, in the page's wording, what each column contains.
var holds = map[string]string{
	colTitle: "Visit ID", colSite: "Site", colIn: "Check-in time", colName: "Guest name", colCompany: "Company", colEmail: "Email address",
	colHost: "Host", colPurpose: "Purpose", colUS: "U.S. person", colNDA: "NDA version", colState: "State", colEnded: "End time",
	colKiosk: "Kiosk ID", colPurged: "Details purged",
}

// Holds returns a description of what a list column contains.
func Holds(column string) string {
	return holds[column]
}

// placeKey is the settings key under which the list's position in the
// record is stored, and beside it since when the list has failed.
const placeKey = "audit_sharepoint"

// batch is the number of changes read from the record at a time, round is
// the maximum number one run copies, and span is how long after its start a
// run may begin another visit. The rest waits for the next minute, so that
// neither a purge of a year of visits nor a slow SharePoint delays the
// other work of the per-minute job.
const (
	batch = 50
	round = 200
	span  = 20 * time.Second
)

// check validates the list as entered. While the visitor log is off, the
// fields may be incomplete.
func (to SharePoint) check() error {
	switch {
	case len(to.Site) > 400:
		return web.Problem("SharePoint: Site URL is too long.")
	case len(to.List) > 255:
		return web.Problem("SharePoint: List name is too long.")
	case !to.On:
		return nil
	case !strings.HasPrefix(to.Site, "https://"):
		return web.Problem("SharePoint: Site URL is required and must start with https://.")
	case to.List == "":
		return web.Problem("SharePoint: List name is required.")
	}
	return nil
}

// unfound returns why the list was not found, worded for the page.
func unfound(err error) error {
	refused, is := errors.AsType[*m365.Refused](err)
	switch {
	case errors.Is(err, m365.ErrNotSetUp):
		return web.Problem("SharePoint: The " + m365.Unregistered)
	case !is:
		return web.Problem("SharePoint: Microsoft did not respond.")
	case refused.Code == "not_a_site" || refused.Code == "not_a_list":
		return web.Problem("SharePoint: " + refused.Detail + ".")
	case refused.Status == http.StatusNotFound:
		return web.Problem("SharePoint: Site or list not found. Enter the site URL as displayed in the browser and the list name as displayed on the site.")
	case refused.Status == http.StatusUnauthorized || refused.Status == http.StatusForbidden:
		return web.Problem("SharePoint: Access denied (" + strconv.Itoa(refused.Status) + " " + refused.Code + "). The app registration requires the " + m365.SitesSelected + " permission with admin consent, and a write grant on this site.")
	}
	return web.Problem("SharePoint: Microsoft Graph returned " + strconv.Itoa(refused.Status) + " " + refused.Code + ".")
}

// lacking returns the required columns that a list is missing or has with
// the wrong type.
func lacking(has []m365.Column) []string {
	var lacks []string
	for _, need := range columns {
		at := slices.IndexFunc(has, func(c m365.Column) bool { return c.Name == need.Name })
		switch {
		case at < 0:
			lacks = append(lacks, need.Name+" ("+kinds[need.Kind]+")")
		case has[at].Kind != need.Kind:
			lacks = append(lacks, need.Name+" (wrong type, must be "+kinds[need.Kind]+")")
		}
	}
	return lacks
}

// find looks up the list in Microsoft 365. The list must exist and have
// every column. Otherwise find returns a Problem worded for the page.
func (s *Service) find(ctx context.Context, to SharePoint) (m365.List, error) {
	list, has, err := s.m365.FindList(ctx, to.Site, to.List)
	if err != nil {
		// The page shows its own message, and the log records Microsoft's
		// response.
		s.logger.WarnContext(ctx, "the visitor log's list in SharePoint was not found", slog.String("sharepoint_error", said(err)))
		return m365.List{}, unfound(err)
	}
	if lacks := lacking(has); len(lacks) > 0 {
		return m365.List{}, web.Problem("SharePoint: Missing or invalid columns (internal names): " + strings.Join(lacks, ", ") + ". Add or correct them in the list.")
	}
	return list, nil
}

// Find looks up the stored list again, for an Administrator who added a
// missing column, recreated the list under the same name, or saw SharePoint
// reject a visit. It returns nil if the list exists with every column.
func (s *Service) Find(ctx context.Context) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	settings := s.Settings()
	if !settings.SharePoint.On {
		return web.Problem("SharePoint: The visitor log is disabled.")
	}
	found, err := s.find(ctx, settings.SharePoint)
	if err != nil || found == settings.SharePoint.Found {
		return err
	}
	// A recreated list has the same name and a different ID.
	s.following.Lock()
	defer s.following.Unlock()
	settings.SharePoint.Found = found
	return s.put(settings)
}

// started updates the follower's state after a save of the visitor log
// settings. The caller holds the follower's lock.
func (s *Service) started(ctx context.Context, was, to SharePoint) error {
	if was == to {
		return nil
	}
	// An earlier failure of the old list does not apply to the new one, nor
	// does a request to wait.
	s.mu.Lock()
	s.since, s.why = time.Time{}, ""
	s.mu.Unlock()
	s.gate.Reset()
	s.raised = false
	s.alert(false)
	// The record may hold a failure of the old list that no run has read
	// yet. It is read here and not resumed, so that it is cleared too.
	if _, err := s.listed.Resume(ctx); err != nil {
		return err
	}
	if err := s.listed.Fail(ctx, false, time.Time{}); err != nil {
		return err
	}
	// When the visitor log is turned on, the list starts at the end of the
	// record as it is now, not as it is at the follower's next run.
	if !to.On || was.On {
		return nil
	}
	head, err := s.store.Head(ctx)
	if err != nil {
		return err
	}
	place, err := s.listed.Place(ctx, head.Seq)
	if err != nil {
		return err
	}
	return place.Keep(ctx, head.Seq)
}

// Listing is the status of the visitor log.
type Listing struct {
	On bool
	// Since is when writing items started to fail, and Fault is the reason.
	// Since is zero while the list accepts items.
	Since time.Time
	Fault string
}

// Listing returns the status of the visitor log.
func (s *Service) Listing() Listing {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Listing{On: s.settings.SharePoint.On, Since: s.since, Fault: s.why}
}

// Skip clears the stored state of the list and of log forwarding. The list
// starts again at the current end of the record, so visits added by a
// restore or a reset are not written, and a failure that the database
// brought with it is not taken for a current one.
func (s *Service) Skip(ctx context.Context) error {
	s.following.Lock()
	defer s.following.Unlock()
	// The visit that the list did not accept is skipped with the rest, so
	// the follower's next run has no recovery to report.
	s.raised = false
	return errors.Join(s.listed.Forget(ctx), s.sent.Forget(ctx))
}

// Follow brings the list up to date with the record: every visit created,
// ended, reopened or purged since the last change it copied. The scheduler
// runs it, and it is safe to run twice. A visit that SharePoint does not
// accept blocks itself and every later change, and is retried at the next
// run.
func (s *Service) Follow(ctx context.Context, now time.Time) error {
	s.following.Lock()
	defer s.following.Unlock()
	to := s.Settings().SharePoint
	// While the visitor log is off, nothing is owed, then or later, and no
	// state is stored: when turned on, it starts at the end. Its alert
	// stands only for stored settings that had it on and did not load.
	if !to.On {
		_, unlisted := s.unread()
		s.raised = false
		s.alert(unlisted)
		return s.listed.Forget(ctx)
	}
	// A list that had the alert raised when the service stopped has it
	// raised again until a run shows that it accepts visits, so that a
	// restart neither clears the alert nor reports the failure again.
	since, err := s.listed.Resume(ctx)
	if err != nil {
		return err
	}
	if !since.IsZero() {
		s.mu.Lock()
		s.since = since
		s.mu.Unlock()
		s.raised = true
		s.alert(true)
	}
	// While SharePoint has asked the list to wait, the run writes nothing
	// and changes nothing: the next run that writes decides whether the
	// failure lasts.
	if !s.gate.Open() {
		return nil
	}
	head, err := s.store.Head(ctx)
	if err != nil {
		return err
	}
	place, err := s.listed.Place(ctx, head.Seq)
	if err != nil {
		return err
	}
	seq, started := place.Seq, s.now()
rounds:
	for left := round; left > 0; {
		changes, err := s.store.Changes(ctx, seq, min(batch, left))
		if err != nil {
			return errors.Join(err, place.Keep(ctx, seq))
		}
		// A visit is written in its current state, which already includes
		// every change in this batch, so one write covers all of them.
		written := map[string]bool{}
		for _, c := range changes {
			if s.now().Sub(started) > span {
				break rounds
			}
			if !written[c.VisitID] {
				v, err := s.store.Visit(ctx, c.VisitID)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return errors.Join(err, place.Keep(ctx, seq))
				}
				if err == nil {
					write := func(ctx context.Context) error { return s.list(ctx, to.Found, v) }
					if err := s.gate.Deliver(ctx, write); err != nil {
						// A cancelled run says nothing about SharePoint.
						var kept error
						if ctx.Err() == nil {
							kept = s.failed(ctx, now, v, err)
						}
						return errors.Join(kept, place.Keep(ctx, seq))
					}
				}
				written[c.VisitID] = true
			}
			seq = c.Seq
		}
		if err := place.Keep(ctx, seq); err != nil {
			return err
		}
		if left -= len(changes); len(changes) < batch {
			break
		}
	}
	return errors.Join(s.works(ctx), place.Keep(ctx, seq))
}

// list creates a visit's item, or updates it to the visit's current state.
func (s *Service) list(ctx context.Context, to m365.List, v store.Visit) error {
	item, err := s.m365.ListItem(ctx, to, v.ID)
	if err != nil {
		return err
	}
	stands := map[string]any{colState: string(v.State), colEnded: nil, colPurged: v.Purged}
	if !v.Ended.IsZero() {
		stands[colEnded] = stamp(v.Ended)
	}
	if item != "" {
		// The item keeps the details it was created with.
		return s.m365.SetListItem(ctx, to, item, stands)
	}
	// A visit purged before it had an item has nothing to write.
	if v.Purged {
		return nil
	}
	stands[colTitle] = v.ID
	stands[colSite] = v.Site
	stands[colIn] = stamp(v.CheckedIn)
	stands[colName] = v.Detail.Name
	stands[colCompany] = v.Detail.Company
	stands[colEmail] = v.Detail.Email
	stands[colHost] = v.Detail.Host
	stands[colPurpose] = oneLine(v.Detail.Purpose)
	stands[colUS] = v.Detail.USPerson
	stands[colNDA] = v.NDAVersion
	stands[colKiosk] = v.KioskID
	// A new item omits a column it has no value for.
	if stands[colEnded] == nil {
		delete(stands, colEnded)
	}
	return s.m365.AddListItem(ctx, to, stands)
}

// stamp formats a time as SharePoint expects it.
func stamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// said returns the reason SharePoint did not accept a visit, for the log
// and the page. For a *m365.Refused, only that error's text is used.
func said(err error) string {
	if refused, is := errors.AsType[*m365.Refused](err); is {
		err = refused
	}
	return strings.TrimSuffix(err.Error(), ".")
}

// failed records that the list did not accept a visit. A rejection by
// Microsoft raises the alert at once. Any other failure raises it when the
// run before this one failed too: one timeout or throttling answer is not
// an outage. The log records the failure once, when the alert is raised,
// and the alert stays raised until the list accepts the visit.
func (s *Service) failed(ctx context.Context, now time.Time, v store.Visit, err error) error {
	fault := said(err)
	_, rejected := errors.AsType[*m365.Refused](err)
	s.mu.Lock()
	again := !s.since.IsZero()
	if !again {
		s.since = now
	}
	since := s.since
	s.why = fault
	s.mu.Unlock()
	if !s.raised && (rejected || again) {
		s.raised = true
		s.alert(true)
		what := "a visit could not be written to the SharePoint visitor log, and every later visit waits behind it"
		if rejected {
			what = "SharePoint rejected a visit for the visitor log, and every later visit waits behind it"
		}
		s.logger.ErrorContext(ctx, what, slog.String("visit", v.ID), slog.String("site", v.Site), slog.String("sharepoint_error", fault))
	}
	// The record holds the failure while its alert is raised, because a
	// restart reads the alert from there.
	return s.listed.Fail(ctx, s.raised, since)
}

// works records that the list is up to date with the record, or catching
// up without errors.
func (s *Service) works(ctx context.Context) error {
	s.mu.Lock()
	s.since, s.why = time.Time{}, ""
	s.mu.Unlock()
	s.alert(false)
	if s.raised {
		s.raised = false
		s.logger.InfoContext(ctx, "SharePoint is accepting visits for the visitor log again")
	}
	return s.listed.Fail(ctx, false, time.Time{})
}

// oneLine truncates text to fit a single-line text column. SharePoint
// rejects an item with more than 255 UTF-16 code units in one column, and a
// rejected visit blocks every later one. Only a purpose written in
// characters outside the Basic Multilingual Plane can be that long. The
// record keeps it in full.
func oneLine(text string) string {
	units := 0
	for i, r := range text {
		if units += utf16.RuneLen(r); units > 255 {
			return text[:i]
		}
	}
	return text
}
