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

// How many sign-ins with a password are tried in ten minutes: for one
// name, which is what guessing at one account's password takes, and from
// one address, which may be a whole office behind one gateway. A person of
// the directory answers to two names and has the one count all the same.
const (
	signInsPerName    = 5
	signInsPerAddress = 20
	signInWindow      = 10 * time.Minute
	// maxName is the longest name a sign-in is tried with: no account's is
	// longer, in the service or in the directory.
	maxName = 254
)

type loginPage struct {
	// Name brings the name back after a sign-in that was refused.
	Name string
	// Microsoft offers the sign-in through Entra ID.
	Microsoft bool
}

func (h *Handler) loginPage(w http.ResponseWriter, r *http.Request) {
	h.render(w, r, "login", store.User{}, loginPage{Microsoft: h.microsoft()})
}

// signIn checks a name, a password and, for an account that has a second
// factor, its code. Whatever is wrong, the answer is the same, so that the
// page tells nobody which names are accounts.
func (h *Handler) signIn(w http.ResponseWriter, r *http.Request) {
	ctx, now := r.Context(), h.now()
	name := strings.ToLower(strings.TrimSpace(r.PostFormValue("name")))
	// A name longer than any account's is no name: every such try counts as
	// one, and none of them is kept.
	if len(name) > maxName {
		name = ""
	}
	password := r.PostFormValue("password")
	page := loginPage{Name: name, Microsoft: h.microsoft()}

	// The address is counted first, and the name only for an address that may
	// still try: a stranger who is refused already uses up nobody's tries, and
	// cannot make the count of names grow.
	tooMany := func() {
		web.Note(ctx, slog.String("refused", "too many sign-ins"))
		h.reply(w, r, http.StatusTooManyRequests, "login", store.User{}, page, "Too many attempts. Try again in 10 minutes.")
	}
	if !h.byAddress.Allow(web.ClientAddr(r), now) || !h.byName.Allow(name, now) {
		tooMany()
		return
	}

	user, err := h.store.UserBySubject(ctx, store.SourceLocal, name)
	user.Via = store.SourceLocal
	why := ""
	switch {
	case errors.Is(err, store.ErrNotFound):
		// No local account of that name. It costs the work of one password
		// check all the same, so that the time tells nobody which names are
		// local accounts. A directory that is asked takes its own time on top.
		h.passwords.Waste(password)
		user, why, err = h.directory(r, name, password)
		switch {
		case errors.Is(err, auth.ErrLimited):
			tooMany()
			return
		case errors.Is(err, auth.ErrUnavailable):
			web.Note(ctx, slog.String("error", err.Error()))
			h.reply(w, r, http.StatusServiceUnavailable, "login", store.User{}, page, "Active Directory is unavailable. Try again later or sign in with a local account.")
			return
		case err != nil:
			h.fail(w, r, err)
			return
		}
	case err != nil:
		h.fail(w, r, err)
		return
	case !h.passwords.Check(user.Password, password):
		why = "wrong password"
	case user.Disabled:
		why = "the account is disabled"
	}
	// The log names the account a try was for, refused or not. A name that
	// is nobody's is not written down: it is as often a password typed into
	// the wrong field.
	if user.ID != 0 {
		web.Note(ctx, slog.String("admin", user.Name), slog.Int64("user", user.ID))
	}
	if why == "" {
		if ok, err := h.secondFactor(r, user); err != nil {
			h.fail(w, r, err)
			return
		} else if !ok {
			why = "wrong code"
		}
	}
	if why != "" {
		web.Note(ctx, slog.String("refused", why))
		h.reply(w, r, http.StatusUnauthorized, "login", store.User{}, page, "Incorrect username, password, or verification code.")
		return
	}
	h.begin(w, r, user)
}

// directory checks a name and a password against Active Directory, and
// records who it signed in. It returns the user, or why there is none.
func (h *Handler) directory(r *http.Request, name, password string) (store.User, string, error) {
	ctx := r.Context()
	// The person's tries are counted under a key no typed name is: a name is
	// trimmed, and this one begins with a space.
	id, err := h.sources.Directory(ctx, name, password, func(subject string) bool {
		return h.byName.Allow(" "+subject, h.now())
	})
	switch {
	case errors.Is(err, auth.ErrOff):
		return store.User{}, "no such account", nil
	case errors.Is(err, auth.ErrRefused):
		return store.User{}, "the directory refused the name or the password", nil
	case errors.Is(err, auth.ErrNoRole):
		web.Note(ctx, slog.String("admin", id.Name))
		return store.User{}, "in neither group of the directory", nil
	case err != nil:
		return store.User{}, "", err
	}
	user, joined, err := h.store.SeeSourceUser(ctx, store.SourceLDAP, id.Subject, known(id.Person, roleOf(id)), h.now())
	user.Via = store.SourceLDAP
	noteJoined(ctx, joined)
	if err == nil && user.Disabled {
		return user, "the account is disabled", nil
	}
	return user, "", err
}

// secondFactor checks the code of an account that has a second factor. An
// account without one passes. A code counts once: the step it belongs to is
// stored, and a second request with the same code finds it used.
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

// begin makes the session of a sign-in that checked out. The user's Via
// names the source it came through.
func (h *Handler) begin(w http.ResponseWriter, r *http.Request, user store.User) {
	session, err := h.store.CreateSession(r.Context(), user, h.now())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	web.Note(r.Context(), slog.String("signed_in", user.Via))
	web.SetCookie(w, sessionCookie, session, store.SessionAbsolute)
	http.Redirect(w, r, "/admin/", http.StatusSeeOther)
}
