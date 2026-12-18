// Package kiosk serves the lobby tablet: the kiosk page, enrollment, and the
// check-in and check-out API.
//
// The tablet is an untrusted device in a public lobby. Its routes can add a
// visit and close one of today's open visits at its own site. The data they
// return is limited to the four fields of the check-out list for a visit;
// for a guest expected today, the four fields the guest's host typed and
// whether the host answered the US person question (never the answer); and
// for staff, the display names the page suggests. The Store interface below
// is all of the record that the routes can reach.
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
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/notify"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// Store is the part of the record the kiosk routes may use.
type Store interface {
	Enroll(ctx context.Context, code string, now time.Time) (string, error)
	KioskByToken(ctx context.Context, token string) (store.Kiosk, error)
	SetKioskKey(ctx context.Context, id int64, key []byte) error
	KioskByKey(ctx context.Context, key []byte) (store.Kiosk, error)
	Reenroll(ctx context.Context, id int64) (string, error)
	CurrentNDA(ctx context.Context) (store.NDA, error)
	CheckIn(ctx context.Context, k store.Kiosk, d visit.Detail, ndaVersion int64, expected string, answered bool, now time.Time) (repeat bool, err error)
	OpenVisits(ctx context.Context, site string, since time.Time) ([]store.OpenVisit, error)
	CheckOut(ctx context.Context, k store.Kiosk, id string, since, now time.Time) error
	UndoCheckOut(ctx context.Context, k store.Kiosk, id string, now time.Time) error
	ExpectedOn(ctx context.Context, site, day string) ([]store.Expected, error)
	ExpectedGuest(ctx context.Context, id string) (store.Expected, error)
	Suggestions(ctx context.Context, site string) ([]string, error)
}

// The kiosk's cookie. Chrome caps a cookie's lifetime at 400 days, so the
// kiosk page sets the cookie again on every load, and a tablet in use never
// loses its enrollment. A browser that loses the cookie anyway can get a new
// one by signing a challenge with its key (key.go).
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

// Error codes the API returns when it rejects a request. The kiosk page acts
// on them, so they are part of the interface.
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
	Store    Store
	Notifier notify.Notifier
	// Settings holds the sites and the look, as saved by an Administrator.
	Settings *settings.Live
	// Now is the clock: the server's, never the tablet's.
	Now func() time.Time
	// Version is the build's version. The static files are served under it,
	// and the kiosk page reloads itself when it changes.
	Version string
	// Templates holds kiosk.html, attention.html and enroll.html.
	Templates fs.FS
	// Icon renders an icon from the icon library into a page.
	Icon func(name string) (template.HTML, error)
}

// Handler holds the kiosk routes.
type Handler struct {
	store       Store
	notifier    notify.Notifier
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
		notifier:    o.Notifier,
		settings:    o.Settings,
		now:         o.Now,
		version:     o.Version,
		static:      "/static/" + o.Version,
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

// device is an enrolled tablet and the site where it is installed.
type device struct {
	store.Kiosk
	site settings.Site
}

// midnight returns the start of the site's current day. The check-out list
// and check-out itself cover only visits since then.
func (d device) midnight(now time.Time) time.Time {
	return d.site.Midnight(now)
}

// day returns the site's current day, in the format of an expected guest's
// row.
func (d device) day(now time.Time) string {
	return d.site.Day(now)
}

// device returns the enrolled kiosk that sent a request. It returns
// store.ErrNotFound for a request without the cookie, with an unknown token,
// from a revoked kiosk, or from a kiosk whose site is no longer configured.
//
// The request log distinguishes an unknown cookie from a missing one, which
// shows how a tablet lost its enrollment. An unknown cookie means the server
// ended the enrollment (by a revoke, a reset or a restore). A missing cookie
// means the browser lost it, or the request was sent without it. A kiosk
// whose site is not configured is neither: its line names the kiosk and
// says that the site is missing, because a restore of a snapshot from
// before the site was added leaves the site's tablets in that state.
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
	return device{Kiosk: k, site: site}, nil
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

// internal responds with 500 and adds the error to the request's log line.
// The errors that reach it come from the database and contain no visitor
// data.
func internal(w http.ResponseWriter, r *http.Request, err error) {
	web.Note(r.Context(), slog.String("error", err.Error()))
	fail(w, http.StatusInternalServerError, errInternal)
}

// broken is the page version of internal: the same log line, and a message
// for the person at the tablet. The Refresh header makes the tablet retry
// every minute, because the plain-text page runs no script that could do
// it. The retry loads the kiosk page at /, because the URL of a failed form
// post does not accept a GET request.
func broken(w http.ResponseWriter, r *http.Request, err error) {
	web.Note(r.Context(), slog.String("error", err.Error()))
	w.Header().Set("Refresh", "60; url=/")
	http.Error(w, "This kiosk is temporarily unavailable. Please ask your host or the front desk to sign you in.", http.StatusInternalServerError)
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
	token, err := h.store.Enroll(r.Context(), r.PostFormValue("code"), now)
	switch {
	case errors.Is(err, store.ErrNotFound):
		http.Redirect(w, r, "/?enroll=failed", http.StatusSeeOther)
		return
	case err != nil:
		// The request is a form post, so the response is a page.
		broken(w, r, err)
		return
	}
	// If the page generated a key for this browser, store the public key on
	// the kiosk's row. A tablet without a key is still enrolled.
	if key, err := base64.StdEncoding.DecodeString(r.PostFormValue("key")); err == nil && len(key) == ed25519.PublicKeySize {
		k, err := h.store.KioskByToken(r.Context(), token)
		if err == nil {
			err = h.store.SetKioskKey(r.Context(), k.ID, key)
		}
		if err != nil {
			web.Note(r.Context(), slog.String("error", err.Error()))
		}
	}
	web.SetCookie(w, cookieName, token, cookieLife)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// checkInRequest is the body of a check-in: the About you screen's fields,
// the NDA version the Agreement screen showed, and, if the form was filled
// in from an expected guest, that expected guest's id.
type checkInRequest struct {
	NDA      int64  `json:"nda"`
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
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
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
	// An expected guest whose host answered the US person question is not
	// asked it, so the request carries no answer. The store reads the answer
	// from the expected guest's entry during the check-in. A placeholder
	// answer here lets Normalize validate the other fields.
	answered := body.USPerson != nil
	if !answered && body.Expected != "" {
		form.USPerson = new(bool)
	}
	detail, err := form.Normalize()
	if err != nil {
		refusal := failure{Error: errInvalid}
		var field *visit.FieldError
		if errors.As(err, &field) {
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

	repeat, err := h.store.CheckIn(r.Context(), d.Kiosk, detail, body.NDA, body.Expected, answered, now)
	switch {
	case errors.Is(err, store.ErrUnanswered):
		// The entry has no answer, or no longer exists: the kiosk asks the
		// guest.
		web.JSON(w, http.StatusUnprocessableEntity, failure{Error: errInvalid, Field: "us_person", Message: "an answer is needed"})
		return
	case errors.Is(err, store.ErrStaleNDA):
		// The kiosk loads the current NDA text into the page.
		fail(w, http.StatusConflict, errStaleNDA)
		return
	case err != nil:
		internal(w, r, err)
		return
	}
	// The response contains only data from this request, nothing from a
	// stored visit. A retry gets the same response as the first attempt, and
	// a request that reuses another visit's id learns nothing about that
	// visit.
	answer := checkedIn{Host: detail.Host}
	if repeat {
		web.JSON(w, http.StatusOK, answer)
		return
	}
	if body.Expected != "" {
		web.Note(r.Context(), slog.String("expected", body.Expected))
	}
	h.notifier.CheckedIn(r.Context(), id, d.Site)
	web.JSON(w, http.StatusCreated, answer)
}

// openVisit is one line of the check-out list. These four fields are the
// only visit data that any kiosk route returns.
type openVisit struct {
	ID      string `json:"id"`
	First   string `json:"first"`
	Initial string `json:"initial"`
	// At is the check-in time in the site's time zone, formatted for
	// display: the tablet's clock and time zone are never trusted.
	At string `json:"at"`
}

type openVisits struct {
	Visits []openVisit `json:"visits"`
}

// open lists today's open visits at the kiosk's site, the newest first.
func (h *Handler) open(w http.ResponseWriter, r *http.Request, d device) {
	list, err := h.store.OpenVisits(r.Context(), d.Site, d.midnight(h.now()))
	if err != nil {
		internal(w, r, err)
		return
	}
	body := openVisits{Visits: make([]openVisit, 0, len(list))}
	for _, v := range list {
		body.Visits = append(body.Visits, openVisit{
			ID: v.ID, First: v.First, Initial: v.Initial, At: v.At.In(d.site.Zone).Format("3:04 PM"),
		})
	}
	web.JSON(w, http.StatusOK, body)
}

// checkOut closes one of today's open visits at the kiosk's site. The
// response never says why a visit cannot be closed, so the kiosk learns
// nothing about a visit it is not allowed to see.
func (h *Handler) checkOut(w http.ResponseWriter, r *http.Request, d device) {
	id, ok := visitID(w, r)
	if !ok {
		return
	}
	now := h.now()
	err := h.store.CheckOut(r.Context(), d.Kiosk, id, d.midnight(now), now)
	switch {
	case errors.Is(err, store.ErrNotOpen):
		fail(w, http.StatusConflict, errNotOpen)
	case err != nil:
		internal(w, r, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// undo reopens a visit this kiosk checked out a moment ago.
func (h *Handler) undo(w http.ResponseWriter, r *http.Request, d device) {
	id, ok := visitID(w, r)
	if !ok {
		return
	}
	err := h.store.UndoCheckOut(r.Context(), d.Kiosk, id, h.now())
	switch {
	case errors.Is(err, store.ErrUndo):
		fail(w, http.StatusConflict, errUndoExpired)
	case err != nil:
		internal(w, r, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// expectedLabel is one line of the I am expected list. It shows the same
// guest data as the check-out list, and no more.
type expectedLabel struct {
	ID      string `json:"id"`
	First   string `json:"first"`
	Initial string `json:"initial"`
}

type expectedList struct {
	Guests []expectedLabel `json:"guests"`
}

// expected lists the names of the guests expected at the kiosk's site
// today.
func (h *Handler) expected(w http.ResponseWriter, r *http.Request, d device) {
	list, err := h.store.ExpectedOn(r.Context(), d.Site, d.day(h.now()))
	if err != nil {
		internal(w, r, err)
		return
	}
	body := expectedList{Guests: make([]expectedLabel, 0, len(list))}
	for _, e := range list {
		first, initial := visit.Label(e.Name)
		body.Guests = append(body.Guests, expectedLabel{ID: e.ID, First: first, Initial: initial})
	}
	web.JSON(w, http.StatusOK, body)
}

// expectedDetail is the data that fills in the About you screen: the four
// fields the guest's host typed. Answered reports whether the host also
// answered the US person question, so that the guest is not asked. The
// tablet never receives the answer itself.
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
	if err == nil && (e.Site != d.Site || e.Day != d.day(h.now())) {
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
