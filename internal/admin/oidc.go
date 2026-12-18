package admin

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// The two cookies of the staff pages.
const (
	sessionCookie = "admin"
	loginCookie   = "login"
	loginLife     = 10 * time.Minute
)

// notSignedIn responds to an Entra ID sign-in that did not produce a
// session. It shows the sign-in page with the reason, in the same way as a
// rejected password sign-in.
func (h *Handler) notSignedIn(w http.ResponseWriter, r *http.Request, code int, why string) {
	h.reply(w, r, store.User{}, code, loginPage{Microsoft: h.microsoft()}, why)
}

func (h *Handler) providerDown(w http.ResponseWriter, r *http.Request, err error) {
	web.Note(r.Context(), slog.String("error", err.Error()))
	h.notSignedIn(w, r, http.StatusServiceUnavailable, "Microsoft sign-in is unavailable. Try again later or sign in with a local account.")
}

// sourceOff responds to an Entra ID sign-in while that source is disabled.
func (h *Handler) sourceOff(w http.ResponseWriter, r *http.Request) {
	web.Note(r.Context(), slog.String("refused", "sign-in through Entra ID is off"))
	h.notSignedIn(w, r, http.StatusNotFound, "Microsoft sign-in is disabled.")
}

// login starts an Entra ID sign-in. The state, the nonce and the PKCE
// verifier of this sign-in are stored in a short-lived cookie that only
// this browser has.
func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	l := auth.NewLogin()
	target, err := h.sources.AuthCodeURL(r.Context(), l)
	switch {
	case errors.Is(err, auth.ErrOff):
		h.sourceOff(w, r)
		return
	case err != nil:
		h.providerDown(w, r, err)
		return
	}
	web.SetCookie(w, loginCookie, l.State+"."+l.Nonce+"."+l.Verifier, loginLife)
	http.Redirect(w, r, target, http.StatusFound)
}

// refuse ends a sign-in that failed validation. The page gives little
// detail; the log line records which check failed.
func (h *Handler) refuse(w http.ResponseWriter, r *http.Request, why string) {
	web.Note(r.Context(), slog.String("refused", why))
	h.notSignedIn(w, r, http.StatusBadRequest, "The sign-in was interrupted or timed out. Sign in again.")
}

// callback completes an Entra ID sign-in: it validates the state, redeems
// the code for an identity with a role, and only then creates a session.
func (h *Handler) callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	parts := strings.Split(web.Cookie(r, loginCookie), ".")
	web.ClearCookie(w, loginCookie)
	query := r.URL.Query()
	// A sign-in that this service started has a state, a nonce and a
	// verifier. A cookie with an empty part is refused, so that a request
	// without a state cannot match an empty one.
	if len(parts) != 3 || slices.Contains(parts, "") {
		h.refuse(w, r, "no sign-in was started in this browser")
		return
	}
	l := auth.Login{State: parts[0], Nonce: parts[1], Verifier: parts[2]}
	if subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(l.State)) != 1 {
		h.refuse(w, r, "the state is not this sign-in's")
		return
	}
	if code := query.Get("error"); code != "" {
		h.refuse(w, r, "the provider answered "+code)
		return
	}
	// The state lives only in the browser's cookie, so any client can make
	// up a callback that reaches this point, and redeeming its code signs
	// an assertion and calls Microsoft. These requests count against the
	// same limit per address as a password sign-in.
	if !h.byAddress.Allow(web.ClientAddr(r), h.now()) {
		h.tooMany(w, r, loginPage{Microsoft: h.microsoft()})
		return
	}

	id, err := h.sources.Redeem(ctx, l, query.Get("code"))
	refusal, refused := errors.AsType[auth.Refusal](err)
	switch {
	case refused:
		h.refuse(w, r, string(refusal))
		return
	case errors.Is(err, auth.ErrOff):
		h.sourceOff(w, r)
		return
	case errors.Is(err, auth.ErrNoRole):
		web.Note(ctx, slog.String("admin", id.Name), slog.String("refused", "in neither group"))
		h.say(w, r, store.User{}, http.StatusForbidden, "Access Denied",
			message{Text: "Your account is not assigned a role in " + brand.Name + ".", Link: "/admin/login", LinkText: "Sign in"})
		return
	case err != nil:
		h.providerDown(w, r, err)
		return
	}
	user, moved, err := h.store.SeeSourceUser(ctx, store.SourceOIDC, id.Subject, known(id.Person, roleOf(id)), h.now())
	if err != nil {
		h.fail(w, r, store.User{}, err)
		return
	}
	user.Via = store.SourceOIDC
	web.Note(ctx, slog.String("admin", user.Name), slog.Int64("user", user.ID))
	noteMoved(ctx, moved)
	if user.Disabled {
		web.Note(ctx, slog.String("refused", "the account is disabled"))
		h.say(w, r, store.User{}, http.StatusForbidden, "Access Denied",
			message{Text: "Your account is disabled in " + brand.Name + ".", Link: "/admin/login", LinkText: "Sign in"})
		return
	}
	h.begin(w, r, user)
}

// noteMoved logs the user rows that a sign-in changed: the ID of a row
// that was removed because it and another row are one person's, and the ID
// of a row that the account left because its two accounts are not one
// person's.
func noteMoved(ctx context.Context, moved store.Moved) {
	if moved.Joined != 0 {
		web.Note(ctx, slog.Int64("joined_user", moved.Joined))
	}
	if moved.Unlinked != 0 {
		web.Note(ctx, slog.Int64("unlinked_user", moved.Unlinked))
	}
}

// roleOf returns the role that a sign-in source assigned.
func roleOf(id auth.Identity) string {
	if id.Administrator {
		return store.RoleAdministrator
	}
	return store.RoleHost
}

// logout ends the local session and redirects to the sign-in page. It does
// not sign the admin out of the identity provider, which other
// applications share.
func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	if id := web.Cookie(r, sessionCookie); id != "" {
		// Look up the session's user for the log, without counting the
		// lookup as session activity. A session that cannot be deleted is
		// still that user's, so the error page keeps the staff layout.
		user, err := h.store.Watching(r.Context(), id, h.now())
		if err == nil {
			web.Note(r.Context(), slog.String("admin", user.Name), slog.Int64("user", user.ID))
		}
		if err := h.store.DeleteSession(r.Context(), id); err != nil {
			h.fail(w, r, user, err)
			return
		}
	}
	web.ClearCookie(w, sessionCookie)
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}
