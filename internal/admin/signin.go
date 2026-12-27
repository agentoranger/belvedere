package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// Rate limits for password sign-ins within ten minutes: per name, against
// guessing one account's password, and per client address, which may be a
// whole office behind one gateway. A directory user's two names share one
// count.
const (
	signInsPerName    = 5
	signInsPerAddress = 20
	signInWindow      = 10 * time.Minute
	// maxName is the longest name a sign-in is attempted with; no account
	// name is longer, here or in the directory.
	maxName = 254
)

var tooManyAttempts = "Too many attempts. Try again in " + counted(int(signInWindow/time.Minute), "minute") + "."

type loginPage struct {
	// Name returns the name to the form after a rejected sign-in.
	Name      string
	Microsoft bool
}

func (h *Handler) loginPage(w http.ResponseWriter, r *http.Request) {
	h.render(w, r, store.User{}, loginPage{Microsoft: h.microsoft()})
}

func (h *Handler) tooMany(w http.ResponseWriter, r *http.Request, page loginPage) {
	web.Note(r.Context(), slog.String("refused", "too many sign-in attempts"))
	h.reply(w, r, store.User{}, http.StatusTooManyRequests, page, tooManyAttempts)
}

// signIn checks a name, a password and any second factor's code. The
// response is the same whatever is wrong, so that the page does not reveal
// which names are accounts.
func (h *Handler) signIn(w http.ResponseWriter, r *http.Request) {
	ctx, now := r.Context(), h.now()
	name := strings.ToLower(formValue(r, "name"))
	// A longer name cannot match, so all such attempts share the empty
	// name's rate-limit count and none of these names is stored.
	if len(name) > maxName {
		name = ""
	}
	password := r.PostFormValue("password")
	page := loginPage{Name: name, Microsoft: h.microsoft()}

	// The name is checked only for an address within its limit, so a
	// rate-limited client uses up no account's attempts and cannot add
	// names to the limiter.
	if !h.byAddress.Allow(web.ClientAddr(r), now) || !h.byName.Allow(name, now) {
		h.tooMany(w, r, page)
		return
	}

	user, err := h.store.UserBySubject(ctx, store.SourceLocal, name)
	user.Via = store.SourceLocal
	why := ""
	switch {
	case errors.Is(err, store.ErrNotFound):
		// Still do one password check's work, so that the response time
		// does not reveal which names are local accounts.
		h.passwords.Waste(password)
		user, why, err = h.directory(r, name, password)
		switch {
		case errors.Is(err, auth.ErrLimited):
			h.tooMany(w, r, page)
			return
		case errors.Is(err, auth.ErrUnavailable):
			web.Note(ctx, slog.String("error", err.Error()))
			h.reply(w, r, store.User{}, http.StatusServiceUnavailable, page, "Active Directory is unavailable. Try again later or sign in with a local account.")
			return
		case err != nil:
			h.fail(w, r, store.User{}, err)
			return
		}
	case err != nil:
		h.fail(w, r, store.User{}, err)
		return
	case !h.passwords.Check(user.Password, password):
		why = "wrong password"
	case user.Disabled:
		why = "the account is disabled"
	}
	// The log names the account of every attempt. A name that matches no
	// account is not logged: it is often a password typed in the wrong field.
	if user.ID != 0 {
		web.Note(ctx, slog.String("admin", user.Name), slog.Int64("user", user.ID))
	}
	if why == "" {
		if ok, err := h.secondFactor(r, user); err != nil {
			h.fail(w, r, store.User{}, err)
			return
		} else if !ok {
			why = "wrong code"
		}
	}
	if why != "" {
		h.wrong(w, r, why, page)
		return
	}
	h.begin(w, r, user)
}

// wrong answers a password sign-in that failed. Only the log says why.
func (h *Handler) wrong(w http.ResponseWriter, r *http.Request, why string, page loginPage) {
	web.Note(r.Context(), slog.String("refused", why))
	h.reply(w, r, store.User{}, http.StatusUnauthorized, page, "Incorrect username, password, or verification code.")
}

// directory checks a name and a password against Active Directory and
// records the user who signed in. It returns the user, or why there is none.
func (h *Handler) directory(r *http.Request, name, password string) (store.User, string, error) {
	ctx := r.Context()
	// The leading space keeps this key apart from any typed name, which is
	// trimmed.
	id, err := h.sources.Directory(ctx, name, password, func(subject string) bool {
		return h.byName.Allow(" "+subject, h.now())
	})
	// A refused sign-in names the person the directory found, as for a
	// local account; a name that matched nobody is not logged.
	if err != nil && id.Name != "" {
		web.Note(ctx, slog.String("admin", id.Name))
	}
	switch {
	case errors.Is(err, auth.ErrOff):
		return store.User{}, "no such account", nil
	case errors.Is(err, auth.ErrRefused):
		return store.User{}, "the directory refused the name or the password", nil
	case errors.Is(err, auth.ErrNoRole):
		return store.User{}, "in neither group of the directory", nil
	case err != nil:
		return store.User{}, "", err
	}
	user, moved, err := h.store.SeeSourceUser(ctx, store.SourceLDAP, id.Subject, known(id.Person, roleOf(id)), h.now())
	user.Via = store.SourceLDAP
	noteMoved(ctx, moved)
	if err == nil && user.Disabled {
		return user, "the account is disabled", nil
	}
	return user, "", err
}

// secondFactor checks the verification code of an account that has a
// second factor; one without passes. Each code's time step is stored, so a
// code works once.
func (h *Handler) secondFactor(r *http.Request, user store.User) (bool, error) {
	if len(user.TOTPKey) == 0 {
		return true, nil
	}
	step, ok := auth.Verify(user.TOTPKey, r.PostFormValue("code"), h.now(), user.TOTPStep)
	if !ok {
		return false, nil
	}
	return h.store.UseTOTPStep(r.Context(), user.ID, step)
}

// begin creates the session for a successful sign-in through user.Via.
func (h *Handler) begin(w http.ResponseWriter, r *http.Request, user store.User) {
	session, err := h.store.CreateSession(r.Context(), user, h.now())
	if errors.Is(err, store.ErrNotFound) {
		h.wrong(w, r, "the password was changed during the sign-in", loginPage{Name: user.Subject, Microsoft: h.microsoft()})
		return
	}
	if err != nil {
		h.fail(w, r, store.User{}, err)
		return
	}
	web.Note(r.Context(), slog.String("signed_in", user.Via))
	web.SetCookie(w, sessionCookie, session, store.SessionAbsolute)
	http.Redirect(w, r, "/admin/", http.StatusSeeOther)
}
