// Package kiosk serves the lobby tablet: the kiosk page, enrollment, and the
// check-in and check-out API.
//
// The tablet is an untrusted device in a public lobby. Its routes can add a
// visit and close one of today's open visits at its own site. Of a visit
// they return nothing but the check-out list's four fields, of a guest
// who is expected today the four fields that guest's host typed and
// whether the host answered the US person question, never the answer, and
// of staff the display names the page suggests. The Store interface below is
// everything they can reach of the record.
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

// The kiosk's cookie. Chrome keeps no cookie longer than 400 days, so the
// kiosk page sets it again on every load, and a tablet in use never
// un-enrolls itself. A browser that loses the cookie all the same gets a
// new one for a signature of its key (key.go).
const (
	cookieName = "kiosk"
	cookieLife = 400 * 24 * time.Hour
)

// The limits of the guide's interface specification.
const (
	checkInsPerMinute    = 10
	enrollmentsPerWindow = 5
	enrollmentWindow     = 10 * time.Minute
)

// The reasons the API refuses a request with. The kiosk page acts on them,
// so they are part of the interface.
const (
	errUnenrolled  = "unenrolled"
	errInvalid     = "invalid"
	errTooLarge    = "too_large"
	errStaleNDA    = "stale_nda"
	errRateLimited = "rate_limited"
	errNotOpen     = "not_open"
	errUndoExpired = "undo_expired"
	errNotExpected = "not_expected"
	errInternal    = "internal"
)

// Options is what the kiosk routes are made of.
type Options struct {
	Store    Store
	Notifier notify.Notifier
	// Settings are the sites and the look, as an Administrator set them.
	Settings *settings.Live
	// Now is the clock: the server's, never the tablet's.
	Now func() time.Time
	// Version is the build's version. The static files are served under it,
	// and the kiosk page loads itself anew when it changes.
	Version string
	// Templates holds kiosk.html, attention.html and enroll.html.
	Templates fs.FS
	// Icon draws an icon of the library into a page.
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
	// secret marks the challenges a tablet's key signs as this process's.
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

// device is an enrolled tablet and the site it stands at.
type device struct {
	store.Kiosk
	site settings.Site
}

// midnight returns the start of the site's day. The check-out list and
// check-out itself reach back no further.
func (d device) midnight(now time.Time) time.Time {
	return d.site.Midnight(now)
}

// day is the site's day, as an expected guest's row names it.
func (d device) day(now time.Time) string {
	return d.site.Day(now)
}

// device returns the enrolled kiosk a request comes from. A request without
// the cookie, with an unknown token, from a revoked kiosk, or from a kiosk
// whose site is no longer configured is store.ErrNotFound.
//
// The log tells a cookie that is nobody's from no cookie at all, which is
// what says where a tablet's enrollment went: a cookie the service does not
// know was ended here, by a revoke, a reset or a restore, and a request
// without one lost it in the browser, or was sent without it.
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
		return device{}, store.ErrNotFound
	}
	web.Note(r.Context(), slog.Int64("kiosk", k.ID))
	return device{Kiosk: k, site: site}, nil
}

// failure is the body of every refusal of the API.
type failure struct {
	Error string `json:"error"`
	// Field and Message are set for a refused field of the form, in words
	// the kiosk can show beside it.
	Field   string `json:"field,omitempty"`
	Message string `json:"message,omitempty"`
}

func fail(w http.ResponseWriter, code int, reason string) {
	web.JSON(w, code, failure{Error: reason})
}

// internal answers 500 and puts the error on the request's log line. The
// errors that reach it come from the database and hold no visitor data.
func internal(w http.ResponseWriter, r *http.Request, err error) {
	web.Note(r.Context(), slog.String("error", err.Error()))
	fail(w, http.StatusInternalServerError, errInternal)
}

// broken is internal for a page: the same log line, and words for whoever
// stands at the tablet. The tablet asks again by itself each minute, since
// a page of plain words runs no script that would, and asks for the tablet's
// own page: the address of a form that failed takes no plain request.
func broken(w http.ResponseWriter, r *http.Request, err error) {
	web.Note(r.Context(), slog.String("error", err.Error()))
	w.Header().Set("Refresh", "60; url=/")
	http.Error(w, "The kiosk has a problem. Please ask your host or the front desk to sign you in.", http.StatusInternalServerError)
}

// api wraps an API route: only an enrolled kiosk gets past it.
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

// visitID reads the id of the path, and answers the refusal itself.
func visitID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if !visit.ValidID(id) {
		web.JSON(w, http.StatusBadRequest, failure{Error: errInvalid, Field: "id", Message: "is not a visit id"})
		return "", false
	}
	web.Note(r.Context(), slog.String("visit", id))
	return id, true
}

// enroll trades a one-time code for the kiosk's cookie. Whatever is wrong
// with a code, the answer is the same.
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
		// A form was posted, so the answer is a page.
		broken(w, r, err)
		return
	}
	// The key the page made for this browser, where it could make one, goes
	// on the kiosk's row. A tablet without one is enrolled all the same.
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
// the NDA version the Agreement screen showed, and the id of the expected
// guest the form was filled in from, when it was.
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

// checkedIn is the answer to a check-in. The Done screen names the host.
type checkedIn struct {
	Host string `json:"host"`
}

// checkIn stores a visit under the id the kiosk chose. A retry gets the
// first request's answer with 200 in place of 201.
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
	// asked it and sends no answer. The answer is the entry's, which the
	// store reads with the check-in, so the form is held to the rest here.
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
		// The entry holds no answer, or is gone: the kiosk asks the guest.
		web.JSON(w, http.StatusUnprocessableEntity, failure{Error: errInvalid, Field: "us_person", Message: "an answer is needed"})
		return
	case errors.Is(err, store.ErrStaleNDA):
		// The kiosk brings the current text into the page.
		fail(w, http.StatusConflict, errStaleNDA)
		return
	case err != nil:
		internal(w, r, err)
		return
	}
	// The answer holds what this request sent and nothing of a stored visit:
	// a retry gets what its first try got, and an id that is another visit's
	// tells whoever sends it nothing of that visit.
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

// openVisit is one line of the check-out list. These four fields are all a
// kiosk route ever returns of a visit.
type openVisit struct {
	ID      string `json:"id"`
	First   string `json:"first"`
	Initial string `json:"initial"`
	// At is the check-in time on the site's own clock, ready to show: the
	// tablet's clock and zone are never trusted.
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

// checkOut closes one of today's open visits at the kiosk's site. Why a
// visit cannot be closed is never said: the kiosk learns nothing about a
// visit it may not see.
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

// expectedLabel is one line of the I am expected list: as much as the
// check-out list shows of a guest, and no more.
type expectedLabel struct {
	ID      string `json:"id"`
	First   string `json:"first"`
	Initial string `json:"initial"`
}

type expectedList struct {
	Guests []expectedLabel `json:"guests"`
}

// expected lists the guests who are expected at the kiosk's site today, by
// name.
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

// expectedDetail is what the About you screen is filled in with: the four
// fields the guest's host typed. Answered says that the host answered the
// US person question as well, so that the guest is not asked. The answer
// itself is not the tablet's to know.
type expectedDetail struct {
	Name     string `json:"name"`
	Company  string `json:"company"`
	Host     string `json:"host"`
	Purpose  string `json:"purpose"`
	Answered bool   `json:"answered"`
}

// expectedGuest returns one of today's expected guests at the kiosk's site.
// One of another day or site is, to the kiosk, not expected at all.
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
