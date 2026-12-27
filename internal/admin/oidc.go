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

const (
	sessionCookie = "admin"
	loginCookie   = "login"
	loginLife     = 10 * time.Minute
	// This cookie marks a browser in which a user signed out or an account
	// from Microsoft was refused, until an Entra ID sign-in completes there:
	// no other sign-in changes anything at Microsoft. It lasts as long as
	// Chrome keeps any cookie, because a session at Microsoft can last for
	// months.
	signedOutCookie = "signed-out"
	signedOutLife   = 400 * 24 * time.Hour
)

// notSignedIn shows the sign-in page with the reason an Entra ID sign-in
// failed, as for a rejected password sign-in.
func (h *Handler) notSignedIn(w http.ResponseWriter, r *http.Request, code int, why string) {
	h.reply(w, r, store.User{}, code, loginPage{Microsoft: h.microsoft()}, why)
}

func (h *Handler) providerDown(w http.ResponseWriter, r *http.Request, err error) {
	web.Note(r.Context(), slog.String("error", err.Error()))
	h.notSignedIn(w, r, http.StatusServiceUnavailable, "Microsoft sign-in is unavailable. Try again later or sign in with a local account.")
}

func (h *Handler) sourceOff(w http.ResponseWriter, r *http.Request) {
	web.Note(r.Context(), slog.String("refused", "sign-in through Entra ID is off"))
	h.notSignedIn(w, r, http.StatusNotFound, "Microsoft sign-in is disabled.")
}

// login starts an Entra ID sign-in, keeping its state, nonce and PKCE
// verifier in a short-lived cookie that only this browser has.
func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	l := auth.NewLogin()
	l.Choose = web.Cookie(r, signedOutCookie) != ""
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
// detail; the log records which check failed.
func (h *Handler) refuse(w http.ResponseWriter, r *http.Request, why string) {
	web.Note(r.Context(), slog.String("refused", why))
	h.notSignedIn(w, r, http.StatusBadRequest, "The sign-in was interrupted or timed out. Sign in again.")
}

// deny ends a sign-in whose account may not use the service. Microsoft would
// send the same account again without a question, so the browser is marked to
// have it ask.
func (h *Handler) deny(w http.ResponseWriter, r *http.Request, why, said string) {
	web.Note(r.Context(), slog.String("refused", why))
	web.SetCookie(w, signedOutCookie, "1", signedOutLife)
	h.say(w, r, store.User{}, http.StatusForbidden, "Access Denied",
		message{Text: "Your account is " + said + " in " + brand.Name + ".", Link: "/admin/login", LinkText: "Sign in"})
}

// callback completes an Entra ID sign-in: it validates the state, redeems
// the code for an identity with a role, and only then creates a session.
func (h *Handler) callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	parts := strings.Split(web.Cookie(r, loginCookie), ".")
	web.ClearCookie(w, loginCookie)
	query := r.URL.Query()
	// A cookie with an empty part is refused, so that a request without a
	// state cannot match an empty one.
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
	// The state lives only in the browser's cookie, so any client can reach
	// this point, and redeeming a code signs an assertion and calls
	// Microsoft: these count against the per-address sign-in limit.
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
		web.Note(ctx, slog.String("admin", id.Name))
		h.deny(w, r, "in neither group", "not assigned a role")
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
		h.deny(w, r, "the account is disabled", "disabled")
		return
	}
	web.ClearCookie(w, signedOutCookie)
	h.begin(w, r, user)
}

// noteMoved logs the user rows a sign-in changed: one removed as the same
// person as another row, and one the account left because its two accounts
// are not one person's.
func noteMoved(ctx context.Context, moved store.Moved) {
	if moved.Joined != 0 {
		web.Note(ctx, slog.Int64("joined_user", moved.Joined))
	}
	if moved.Unlinked != 0 {
		web.Note(ctx, slog.Int64("unlinked_user", moved.Unlinked))
	}
}

func roleOf(id auth.Identity) string {
	if id.Administrator {
		return store.RoleAdministrator
	}
	return store.RoleHost
}

// logout ends the local session only, not the identity provider's, which
// other applications share. The provider would therefore sign the same account
// in again without a question, so the browser is marked to have it ask.
func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	if id := web.Cookie(r, sessionCookie); id != "" {
		// Watching does not count as session activity. A session that cannot
		// be deleted is still the user's, so the error keeps the staff layout.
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
	web.SetCookie(w, signedOutCookie, "1", signedOutLife)
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}
