// Package kiosk serves the lobby tablet: the kiosk page, enrollment, and the
// check-in and check-out API.
//
// The tablet is untrusted. Its routes can add a visit and close one of
// today's open visits at its own site, and return only the fields of its two
// lists, an expected guest's four host-typed fields and whether the US person
// question was answered (never the answer), and staff display names. Store is
// all of the record they can reach.
package kiosk

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// Store is the part of the record the kiosk routes may use.
type Store interface {
	Enroll(ctx context.Context, code string, key []byte, now time.Time) (string, error)
	KioskByToken(ctx context.Context, token string) (store.Kiosk, error)
	KioskByKey(ctx context.Context, key []byte) (store.Kiosk, error)
	Reenroll(ctx context.Context, id int64) (string, error)
	CurrentNDA(ctx context.Context) (store.NDA, error)
	CheckIn(ctx context.Context, k store.Kiosk, d visit.Detail, shown, expected string, answered bool, now time.Time) (repeat bool, err error)
	OpenVisits(ctx context.Context, site string, since time.Time) ([]store.OpenVisit, error)
	CheckOut(ctx context.Context, k store.Kiosk, id string, since, now time.Time) error
	UndoCheckOut(ctx context.Context, k store.Kiosk, id string, now time.Time) error
	ExpectedOn(ctx context.Context, site, day string) ([]store.Expected, error)
	ExpectedGuest(ctx context.Context, id string) (store.Expected, error)
	Suggestions(ctx context.Context, site string) ([]string, error)
}

// Chrome caps a cookie's lifetime at 400 days, so the kiosk page sets the
// cookie again on every load. A browser that loses it gets a new one by
// signing a challenge with its key (key.go).
const (
	cookieName = "kiosk"
	cookieLife = 400 * 24 * time.Hour
)

// Rate limits from the interface specification in the guide.
const (
	checkInsPerMinute    = 10
	enrollmentsPerWindow = 5
	enrollmentWindow     = 10 * time.Minute
)

// API error codes. The kiosk page acts on them: they are interface.
const (
	errUnenrolled  = "unenrolled"
	errInvalid     = "invalid"
	errTooLarge    = "too_large"
	errStaleNDA    = "stale_nda"
	errRateLimited = "rate_limited"
	errNotOpen     = "not_open"
	errUndoExpired = "undo_expired"
	errNotExpected = "not_expected"
	errNoSite      = "no_site"
	errInternal    = "internal"
)

// Options holds the dependencies of the kiosk routes.
type Options struct {
	Store Store
	// Arrived is called after a check-in is committed. It must not block: a
	// notification problem never delays the guest.
	Arrived func()
	// Settings holds the sites and the look.
	Settings *settings.Live
	// Now is the clock: the server's, never the tablet's.
	Now func() time.Time
	// Version is the build's version. The static files are served under it,
	// and the kiosk page reloads itself when it changes.
	Version string
	// Templates holds kiosk.html, attention.html and enroll.html.
	Templates fs.FS
	// Icon renders an icon from the icon library.
	Icon func(name string) (template.HTML, error)
}

// Handler holds the kiosk routes.
type Handler struct {
	store       Store
	arrived     func()
	settings    *settings.Live
	now         func() time.Time
	version     string
	static      string
	templates   *template.Template
	pages       web.Pages
	checkIns    *web.Limiter
	enrollments *web.Limiter
	// secret is the HMAC key that marks a challenge as issued by this
	// process (key.go).
	secret []byte
}

// New returns the kiosk routes.
func New(o Options) (*Handler, error) {
	templates, err := template.New("").Funcs(template.FuncMap{"icon": o.Icon, "application": func() string { return brand.Name }}).ParseFS(o.Templates, "brand.html", "kiosk.html", "attention.html", "enroll.html")
	if err != nil {
		return nil, fmt.Errorf("kiosk templates: %w", err)
	}
	return &Handler{
		store:       o.Store,
		arrived:     o.Arrived,
		settings:    o.Settings,
		now:         o.Now,
		version:     o.Version,
		static:      web.StaticPath(o.Version),
		templates:   templates,
		checkIns:    web.NewLimiter(checkInsPerMinute, time.Minute),
		enrollments: web.NewLimiter(enrollmentsPerWindow, enrollmentWindow),
		secret:      []byte(rand.Text()),
	}, nil
}

// Register adds the kiosk routes to the mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", h.page)
	mux.HandleFunc("POST /enroll", h.enroll)
	mux.HandleFunc("POST /enroll/key", h.reenroll)
	mux.HandleFunc("PUT /api/visits/{id}", h.api(h.checkIn))
	mux.HandleFunc("GET /api/visits/open", h.api(h.open))
	mux.HandleFunc("POST /api/visits/{id}/checkout", h.api(h.checkOut))
	mux.HandleFunc("POST /api/visits/{id}/checkout/undo", h.api(h.undo))
	mux.HandleFunc("GET /api/expected", h.api(h.expected))
	mux.HandleFunc("GET /api/expected/{id}", h.api(h.expectedGuest))
}

// device is an enrolled tablet and the site where it is installed. Site,
// from the kiosk's row, is the site's code, and place its settings.
type device struct {
	store.Kiosk
	place settings.Site
}

// device returns the enrolled kiosk that sent a request. It returns
// store.ErrNotFound for a request without the cookie, with an unknown token,
// from a revoked kiosk, or from a kiosk whose site is no longer configured.
// The request log tells these apart: an unknown cookie means the server ended
// the enrollment (revoke, reset, restore), a missing one that the browser
// lost it, a missing site usually a restore from before the site was added.
func (h *Handler) device(r *http.Request) (device, error) {
	token := web.Cookie(r, cookieName)
	k, err := h.store.KioskByToken(r.Context(), token)
	if err != nil {
		if token != "" && errors.Is(err, store.ErrNotFound) {
			web.Note(r.Context(), slog.String("cookie", "unknown"))
		}
		return device{}, err
	}
	site, ok := h.settings.Get().Site(k.Site)
	if !ok {
		noSite(r, k)
		return device{}, store.ErrNotFound
	}
	web.Note(r.Context(), slog.Int64("kiosk", k.ID))
	return device{Kiosk: k, place: site}, nil
}

// noSite records on the request's log line that the request came from an
// enrolled kiosk whose site is not configured.
func noSite(r *http.Request, k store.Kiosk) {
	web.Note(r.Context(), slog.Int64("kiosk", k.ID), slog.String("site", "missing"))
}

// failure is the body of every error response of the API.
type failure struct {
	Error string `json:"error"`
	// Field and Message are set when a form field is rejected. Message is
	// text the kiosk can show beside the field.
	Field   string `json:"field,omitempty"`
	Message string `json:"message,omitempty"`
}

func fail(w http.ResponseWriter, code int, reason string) {
	web.JSON(w, code, failure{Error: reason})
}

// internal responds with 500 and logs the error, which comes from the
// database and holds no visitor data.
func internal(w http.ResponseWriter, r *http.Request, err error) {
	web.Note(r.Context(), slog.String("error", err.Error()))
	fail(w, http.StatusInternalServerError, errInternal)
}

// broken is the page version of internal. Refresh retries every minute, as
// the plain-text page runs no script, and loads / because a failed form
// post's URL does not accept GET.
func broken(w http.ResponseWriter, r *http.Request, err error) {
	web.Note(r.Context(), slog.String("error", err.Error()))
	w.Header().Set("Refresh", "60; url=/")
	http.Error(w, "This kiosk is temporarily unavailable. Please ask your host or the front desk for help.", http.StatusInternalServerError)
}

// api wraps an API route so that only an enrolled kiosk can call it.
func (h *Handler) api(route func(http.ResponseWriter, *http.Request, device)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d, err := h.device(r)
		switch {
		case errors.Is(err, store.ErrNotFound):
			fail(w, http.StatusUnauthorized, errUnenrolled)
		case err != nil:
			internal(w, r, err)
		default:
			route(w, r, d)
		}
	}
}

// visitID reads the visit id from the path. If the id is invalid, it writes
// the error response itself and returns false.
func visitID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if !visit.ValidID(id) {
		web.JSON(w, http.StatusBadRequest, failure{Error: errInvalid, Field: "id", Message: "is not a visit id"})
		return "", false
	}
	web.Note(r.Context(), slog.String("visit", id))
	return id, true
}

// enroll exchanges a one-time code for the kiosk's cookie. Every invalid
// code gets the same response, whatever the reason.
func (h *Handler) enroll(w http.ResponseWriter, r *http.Request) {
	now := h.now()
	if !h.enrollments.Allow(web.ClientAddr(r), now) {
		http.Redirect(w, r, "/?enroll=wait", http.StatusSeeOther)
		return
	}
	// A tablet without a key is still enrolled.
	key, err := base64.StdEncoding.DecodeString(r.PostFormValue("key"))
	if err != nil || len(key) != ed25519.PublicKeySize {
		key = nil
	}
	token, err := h.store.Enroll(r.Context(), r.PostFormValue("code"), key, now)
	switch {
	case errors.Is(err, store.ErrNotFound):
		http.Redirect(w, r, "/?enroll=failed", http.StatusSeeOther)
		return
	case err != nil:
		// The request is a form post, so the response is a page.
		broken(w, r, err)
		return
	}
	web.SetCookie(w, cookieName, token, cookieLife)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// checkInRequest is the body of a check-in. NDA is the SHA-256 of the text
// the Agreement screen showed; Expected the expected guest's id, if the form
// came from one. A page that an earlier release served sends a number as NDA.
// No text has that digest, so the answer makes the page load itself again.
type checkInRequest struct {
	NDA      any    `json:"nda"`
	Name     string `json:"name"`
	Company  string `json:"company"`
	Email    string `json:"email"`
	Host     string `json:"host"`
	Purpose  string `json:"purpose"`
	USPerson *bool  `json:"us_person"`
	Expected string `json:"expected"`
}

// checkedIn is the response to a check-in. The Done screen shows the host.
type checkedIn struct {
	Host string `json:"host"`
}

// checkIn stores a visit under the id the kiosk chose. A retry gets the
// same response body as the first request, with 200 instead of 201.
func (h *Handler) checkIn(w http.ResponseWriter, r *http.Request, d device) {
	now := h.now()
	if !h.checkIns.Allow(strconv.FormatInt(d.ID, 10), now) {
		fail(w, http.StatusTooManyRequests, errRateLimited)
		return
	}
	id, ok := visitID(w, r)
	if !ok {
		return
	}
	var body checkInRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			fail(w, http.StatusRequestEntityTooLarge, errTooLarge)
			return
		}
		fail(w, http.StatusBadRequest, errInvalid)
		return
	}
	form := visit.Form{
		Name: body.Name, Company: body.Company, Email: body.Email,
		Host: body.Host, Purpose: body.Purpose, USPerson: body.USPerson,
	}
	// An expected guest whose host answered the US person question sends no
	// answer; the store reads it from the entry. The placeholder lets
	// Normalize validate the other fields.
	answered := body.USPerson != nil
	if !answered && body.Expected != "" {
		form.USPerson = new(bool)
	}
	detail, err := form.Normalize()
	if err != nil {
		refusal := failure{Error: errInvalid}
		if field, ok := errors.AsType[*visit.FieldError](err); ok {
			refusal.Field, refusal.Message = field.Field, field.Problem
		}
		web.JSON(w, http.StatusUnprocessableEntity, refusal)
		return
	}
	if body.Expected != "" && !store.ValidExpectedID(body.Expected) {
		web.JSON(w, http.StatusBadRequest, failure{Error: errInvalid, Field: "expected", Message: "is not an expected guest's id"})
		return
	}
	detail.VisitID = id

	shown, _ := body.NDA.(string)
	repeat, err := h.store.CheckIn(r.Context(), d.Kiosk, detail, shown, body.Expected, answered, now)
	switch {
	case errors.Is(err, store.ErrUnanswered):
		// The entry has no answer or is gone: the kiosk asks the guest.
		web.JSON(w, http.StatusUnprocessableEntity, failure{Error: errInvalid, Field: "us_person", Message: "is required"})
		return
	case errors.Is(err, store.ErrStaleNDA):
		// The kiosk loads the current NDA text into the page.
		fail(w, http.StatusConflict, errStaleNDA)
		return
	case err != nil:
		internal(w, r, err)
		return
	}
	// The response contains only data from this request, so a request that
	// reuses another visit's id learns nothing about that visit.
	answer := checkedIn{Host: detail.Host}
	if repeat {
		web.JSON(w, http.StatusOK, answer)
		return
	}
	if body.Expected != "" {
		web.Note(r.Context(), slog.String("expected", body.Expected))
	}
	h.arrived()
	web.JSON(w, http.StatusCreated, answer)
}

// line is one guest in a list on the tablet, which anyone in the lobby can
// see: the first name and the last initial. Where two of a list's lines read
// alike, each also has what tells them apart, an open visit its check-in time
// and an expected guest the company.
type line struct {
	ID      string `json:"id"`
	First   string `json:"first"`
	Initial string `json:"initial"`
	// At is in the site's time zone, formatted for display: the tablet's
	// clock and time zone are never trusted.
	At      string `json:"at,omitempty"`
	Company string `json:"company,omitempty"`
}

// apart removes what tells two lines apart from every line that reads like no
// other. Names that differ only in capitals read alike.
func apart(lines []line) []line {
	name := func(l line) string { return strings.ToLower(l.First + " " + l.Initial) }
	alike := map[string]int{}
	for _, l := range lines {
		alike[name(l)]++
	}
	for i, l := range lines {
		if alike[name(l)] == 1 {
			lines[i].At, lines[i].Company = "", ""
		}
	}
	return lines
}

// open lists today's open visits at the kiosk's site, the newest first.
func (h *Handler) open(w http.ResponseWriter, r *http.Request, d device) {
	list, err := h.store.OpenVisits(r.Context(), d.Site, d.place.Midnight(h.now()))
	if err != nil {
		internal(w, r, err)
		return
	}
	visits := make([]line, 0, len(list))
	for _, v := range list {
		visits = append(visits, line{ID: v.ID, First: v.First, Initial: v.Initial, At: v.At.In(d.place.Zone).Format("3:04 PM")})
	}
	web.JSON(w, http.StatusOK, map[string][]line{"visits": apart(visits)})
}

// checkOut closes one of today's open visits at the kiosk's site. The
// response never says why a visit cannot be closed, so the kiosk learns
// nothing about a visit it is not allowed to see.
func (h *Handler) checkOut(w http.ResponseWriter, r *http.Request, d device) {
	if id, ok := visitID(w, r); ok {
		now := h.now()
		err := h.store.CheckOut(r.Context(), d.Kiosk, id, d.place.Midnight(now), now)
		closed(w, r, err, store.ErrNotOpen, errNotOpen)
	}
}

// undo reopens a visit this kiosk checked out a moment ago.
func (h *Handler) undo(w http.ResponseWriter, r *http.Request, d device) {
	if id, ok := visitID(w, r); ok {
		err := h.store.UndoCheckOut(r.Context(), d.Kiosk, id, h.now())
		closed(w, r, err, store.ErrUndo, errUndoExpired)
	}
}

// closed answers a check-out or its undo: 204, or 409 with the reason when
// the store refused the visit with the error refused.
func closed(w http.ResponseWriter, r *http.Request, err, refused error, reason string) {
	switch {
	case errors.Is(err, refused):
		fail(w, http.StatusConflict, reason)
	case err != nil:
		internal(w, r, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// expected lists the names of the guests expected at the kiosk's site
// today.
func (h *Handler) expected(w http.ResponseWriter, r *http.Request, d device) {
	list, err := h.store.ExpectedOn(r.Context(), d.Site, d.place.Day(h.now()))
	if err != nil {
		internal(w, r, err)
		return
	}
	guests := make([]line, 0, len(list))
	for _, e := range list {
		first, initial := visit.Label(e.Name)
		guests = append(guests, line{ID: e.ID, First: first, Initial: initial, Company: e.Company})
	}
	web.JSON(w, http.StatusOK, map[string][]line{"guests": apart(guests)})
}

// expectedDetail fills in the About you screen. Answered says whether the
// host answered the US person question; the tablet never gets the answer.
type expectedDetail struct {
	Name     string `json:"name"`
	Company  string `json:"company"`
	Host     string `json:"host"`
	Purpose  string `json:"purpose"`
	Answered bool   `json:"answered"`
}

// expectedGuest returns one of today's expected guests at the kiosk's site.
// An expected guest for another day or site is reported to the kiosk as not
// found.
func (h *Handler) expectedGuest(w http.ResponseWriter, r *http.Request, d device) {
	id := r.PathValue("id")
	e, err := store.Expected{}, store.ErrNotFound
	if store.ValidExpectedID(id) {
		web.Note(r.Context(), slog.String("expected", id))
		e, err = h.store.ExpectedGuest(r.Context(), id)
	}
	if err == nil && (e.Site != d.Site || e.Day != d.place.Day(h.now())) {
		err = store.ErrNotFound
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, errNotExpected)
	case err != nil:
		internal(w, r, err)
	default:
		web.JSON(w, http.StatusOK, expectedDetail{Name: e.Name, Company: e.Company, Host: e.Host, Purpose: e.Purpose, Answered: e.USPerson != nil})
	}
}
