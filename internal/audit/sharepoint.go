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
)

// The visitor log in SharePoint: a list that has an item for every visit,
// with the columns the export of the visits has. Nothing is queued for it.
// The record holds every change of a visit in order, so the list follows
// the record: it remembers the last event it brought over and walks on from
// there, and what it writes for a visit is the visit as it stands, so that
// writing it twice changes nothing. SharePoint keeps what it was given: no
// item is ever removed from here, and a purge of a visit's details here
// marks the item and leaves its text.

// SharePoint is the list the visits are written to.
type SharePoint struct {
	On bool `json:"on"`
	// Site is the address of the list's site, as a browser shows it, and
	// List the list's name.
	Site string `json:"site"`
	List string `json:"list"`
	// Found is the list as Microsoft Graph names it, as the last save found
	// it.
	Found m365.List `json:"found"`
}

// The columns of the list, by the names SharePoint keeps for them, which
// are not the headings a person reads. The title of an item is the visit's
// ID.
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

// Columns returns the columns the list has to have, in the order of the
// export.
func Columns() []m365.Column {
	return slices.Clone(columns)
}

// kinds are the kinds of column in the words SharePoint has for them where
// a column is made.
var kinds = map[string]string{m365.Text: "Single line of text", m365.Moment: "Date and time", m365.Number: "Number", m365.Boolean: "Yes/No"}

// KindWords returns what SharePoint calls a kind of column.
func KindWords(kind string) string {
	return kinds[kind]
}

// holds is what each column keeps of a visit, in the page's words.
var holds = map[string]string{
	colTitle: "Visit ID", colSite: "Site", colIn: "Check-in time", colName: "Guest name", colCompany: "Company", colEmail: "Email address",
	colHost: "Host", colPurpose: "Purpose", colUS: "U.S. person", colNDA: "NDA version", colState: "State", colEnded: "End time",
	colKiosk: "Kiosk ID", colPurged: "Details purged",
}

// Holds returns what a column of the list keeps of a visit.
func Holds(column string) string {
	return holds[column]
}

// The key the list's place in the record is kept under, among the settings.
const placeKey = "audit_sharepoint"

// batch is how many changes one read of the record brings, round how many
// one run brings over at most, and span for how long one run starts on
// another visit: what is left waits for the next minute, so that neither a
// purge of a year of visits nor a SharePoint that is slow holds up
// everything else the minute does.
const (
	batch = 50
	round = 200
	span  = 20 * time.Second
)

// check says what is wrong with the list as it was entered. While the
// visitor log is off it may be half filled in.
func (to SharePoint) check() error {
	switch {
	case len(to.Site) > 400:
		return Problem("SharePoint: Site URL is too long.")
	case len(to.List) > 255:
		return Problem("SharePoint: List name is too long.")
	case !to.On:
		return nil
	case !strings.HasPrefix(to.Site, "https://"):
		return Problem("SharePoint: Site URL is required and must start with https://.")
	case to.List == "":
		return Problem("SharePoint: List name is required.")
	}
	return nil
}

// unfound says, in words for the page, why the list was not found.
func unfound(err error) error {
	refused, is := errors.AsType[*m365.Refused](err)
	switch {
	case errors.Is(err, m365.ErrNotSetUp):
		return Problem("SharePoint: The Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page.")
	case !is:
		return Problem("SharePoint: Microsoft 365 did not respond.")
	case refused.Code == "not_a_site" || refused.Code == "not_a_list":
		return Problem("SharePoint: " + refused.Detail + ".")
	case refused.Status == http.StatusNotFound:
		return Problem("SharePoint: Site or list not found. Enter the site URL as shown in the browser and the list name as shown on the site.")
	case refused.Status == http.StatusUnauthorized || refused.Status == http.StatusForbidden:
		return Problem("SharePoint: Access denied (" + strconv.Itoa(refused.Status) + " " + refused.Code + "). The app registration requires the " + m365.SitesSelected + " permission with admin consent, and a write grant on this site.")
	}
	return Problem("SharePoint: Microsoft Graph returned " + strconv.Itoa(refused.Status) + " " + refused.Code + ".")
}

// lacking names the columns a list does not have as the visitor log needs
// them.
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

// find asks Microsoft 365 for the list, which has to be there with every
// column. Why it is not comes back in words for the page.
func (s *Service) find(ctx context.Context, to SharePoint) (m365.List, error) {
	list, has, err := s.m365.FindList(ctx, to.Site, to.List)
	if err != nil {
		// The page gets words of its own, and the log what was answered.
		s.logger.WarnContext(ctx, "the visitor log's list in SharePoint was not found", slog.String("sharepoint_error", said(err)))
		return m365.List{}, unfound(err)
	}
	if lacks := lacking(has); len(lacks) > 0 {
		return m365.List{}, Problem("SharePoint: Missing or invalid columns (internal names): " + strings.Join(lacks, ", ") + ". Add or correct them in the list.")
	}
	return list, nil
}

// Find asks for the list that is stored once more: after it was given a
// column it lacked, was made again under its name, or SharePoint refused a
// visit, this says how it stands now. Nil is a list that is there with
// every column.
func (s *Service) Find(ctx context.Context) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	settings := s.Settings()
	if !settings.SharePoint.On {
		return Problem("SharePoint: The visitor log is disabled.")
	}
	found, err := s.find(ctx, settings.SharePoint)
	if err != nil || found == settings.SharePoint.Found {
		return err
	}
	// A list that was made again has the name it had and another ID.
	s.following.Lock()
	defer s.following.Unlock()
	settings.SharePoint.Found = found
	return s.put(settings)
}

// started keeps what a save of the visitor log leaves for the follower. The
// caller holds the follower's lock.
func (s *Service) started(ctx context.Context, was, to SharePoint) error {
	if was == to {
		return nil
	}
	// What stood in the way of the list before says nothing of this one.
	s.mu.Lock()
	s.since, s.why = time.Time{}, ""
	s.mu.Unlock()
	// Turned on, the list starts at the end of the record as it is at this
	// moment, and not at the follower's next run.
	if !to.On || was.On {
		return nil
	}
	head, err := s.store.Head(ctx)
	if err != nil {
		return err
	}
	return s.store.Keep(ctx, placeKey, strconv.FormatInt(head.Seq, 10))
}

// Listing is how the visitor log stands.
type Listing struct {
	On bool
	// Since is since when no item could be written, and Fault why. Since is
	// zero while the list takes what it is given.
	Since time.Time
	Fault string
}

// Listing returns how the visitor log stands.
func (s *Service) Listing() Listing {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Listing{On: s.settings.SharePoint.On, Since: s.since, Fault: s.why}
}

// Skip forgets how far the list came, so that it starts anew at the end of
// the record as it is: the visits a restore or a reset brought are not
// written.
func (s *Service) Skip(ctx context.Context) error {
	s.following.Lock()
	defer s.following.Unlock()
	return s.forget(ctx)
}

func (s *Service) forget(ctx context.Context) error {
	kept, err := s.store.Kept(ctx, placeKey)
	if err != nil || kept == "" {
		return err
	}
	return s.store.Keep(ctx, placeKey, "")
}

// Follow brings the list up to the record: every visit that was made, that
// ended or opened again, or whose details were purged since the last one it
// brought over. It is the scheduler's job and safe to run twice. A visit
// SharePoint does not take holds the line and everything behind it, raises
// the alert, and is tried again at the next run.
func (s *Service) Follow(ctx context.Context, now time.Time) error {
	s.following.Lock()
	defer s.following.Unlock()
	to := s.Settings().SharePoint
	// While the visitor log is off nothing is owed, then or later, and
	// nothing is kept: turned on, it starts at the end.
	if !to.On {
		s.alert(false)
		return s.forget(ctx)
	}
	head, err := s.store.Head(ctx)
	if err != nil {
		return err
	}
	kept, err := s.store.Kept(ctx, placeKey)
	if err != nil {
		return err
	}
	// Without a place, and with one beyond the end of the record, which a
	// reset leaves, the list starts at the end.
	place, err := strconv.ParseInt(kept, 10, 64)
	if err != nil || place > head.Seq {
		place = head.Seq
	}
	// at keeps the place where it is not the one kept already.
	at := func() error {
		now := strconv.FormatInt(place, 10)
		if now == kept {
			return nil
		}
		kept = now
		return s.store.Keep(ctx, placeKey, now)
	}
	started := time.Now()
rounds:
	for left := round; left > 0; {
		changes, err := s.store.Changes(ctx, place, min(batch, left))
		if err != nil {
			return errors.Join(err, at())
		}
		// A visit is written as it stands, which is how it stands after every
		// change this read brought: once is enough for all of them.
		written := map[string]bool{}
		for _, c := range changes {
			if time.Since(started) > span {
				break rounds
			}
			if !written[c.VisitID] {
				v, err := s.store.Visit(ctx, c.VisitID)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return errors.Join(err, at())
				}
				if err == nil {
					if err := s.list(ctx, to.Found, v); err != nil {
						// A run that is ending says nothing of SharePoint.
						if ctx.Err() == nil {
							s.failed(ctx, now, v, err)
						}
						return at()
					}
				}
				written[c.VisitID] = true
			}
			place = c.Seq
		}
		if err := at(); err != nil {
			return err
		}
		if left -= len(changes); len(changes) < batch {
			break
		}
	}
	s.works(ctx)
	return at()
}

// list makes a visit's item or brings it up to how the visit stands.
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
		// The item has the details it was made with, and they stay in it.
		return s.m365.SetListItem(ctx, to, item, stands)
	}
	// A visit whose details are gone before it ever had an item has nothing
	// for the list.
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
	// A column a new item has nothing for is left out, not emptied.
	if stands[colEnded] == nil {
		delete(stands, colEnded)
	}
	return s.m365.AddListItem(ctx, to, stands)
}

// stamp is a moment as SharePoint takes it.
func stamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// said is what the log and the page get of why SharePoint did not take a
// visit: of a refusal, the refusal alone.
func said(err error) string {
	if refused, is := errors.AsType[*m365.Refused](err); is {
		err = refused
	}
	return strings.TrimSuffix(err.Error(), ".")
}

// failed notes that the list did not take a visit. The log says so once,
// and the alert stands until the list takes it.
func (s *Service) failed(ctx context.Context, now time.Time, v store.Visit, err error) {
	fault := said(err)
	s.mu.Lock()
	first := s.since.IsZero()
	if first {
		s.since = now
	}
	s.why = fault
	s.mu.Unlock()
	if first {
		s.logger.ErrorContext(ctx, "the visitor log in SharePoint did not take a visit, and holds every visit after it",
			slog.String("visit", v.ID), slog.String("site", v.Site), slog.String("sharepoint_error", fault))
	}
	s.alert(true)
}

// works notes that the list is up to the record, or on its way there.
func (s *Service) works(ctx context.Context) {
	s.mu.Lock()
	was := !s.since.IsZero()
	s.since, s.why = time.Time{}, ""
	s.mu.Unlock()
	if was {
		s.logger.InfoContext(ctx, "the visitor log in SharePoint takes visits again")
	}
	s.alert(false)
}

// oneLine is a text as a column of one line takes it. SharePoint counts 255
// UTF-16 units and refuses an item that has more in one, and a visit it
// refuses holds every later one back. Only a purpose written in characters
// beyond the basic plane can be that long, and is cut for the list: the
// record has it whole.
func oneLine(text string) string {
	units := 0
	for i, r := range text {
		if units += utf16.RuneLen(r); units > 255 {
			return text[:i]
		}
	}
	return text
}
