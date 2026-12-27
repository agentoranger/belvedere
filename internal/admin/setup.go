package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// setupPage is the public page that exchanges a setup code, which root issued
// at the console, for the password of the first account.
type setupPage struct {
	// Code returns the code to the form: a rejected password does not use it
	// up, and a code typed by hand may be one character off.
	Code string
	// Minutes is how long a code works, MinPass the shortest password.
	Minutes, MinPass int
}

func newSetupPage(code string) setupPage {
	return setupPage{Code: code, Minutes: int(system.SetupLife / time.Minute), MinPass: auth.MinPassword}
}

func (h *Handler) setupPage(w http.ResponseWriter, r *http.Request) {
	h.render(w, r, store.User{}, newSetupPage(""))
}

// setUp sets the first account's password and signs its user in. Attempts are
// not limited: nobody guesses 80 bits in ten minutes, and a limit would let
// anyone on the network keep the Administrator out.
func (h *Handler) setUp(w http.ResponseWriter, r *http.Request) {
	ctx, code := r.Context(), r.PostFormValue("code")
	password, problem := newPassword(r)
	if problem != "" {
		h.reject(w, r, store.User{}, newSetupPage(code), problem)
		return
	}
	var stored string
	err := error(store.ErrNotFound)
	// Hashing is slow by design, so only a code that works pays for it.
	if digest, works := h.system.Setup(code, h.now()); works {
		if stored, err = h.passwords.Hash(password); err == nil {
			err = h.store.SetUpFirstUser(ctx, auth.DefaultUser, stored, digest, func() bool {
				_, still := h.system.Setup(code, h.now())
				return still
			}, h.now())
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		h.respond(w, r, store.User{}, http.StatusUnauthorized, newSetupPage(code),
			"The setup code is incorrect, expired, or already used. Check the code, or run the command again for a new one.")
		return
	}
	var user store.User
	if err == nil {
		user, err = h.store.UserBySubject(ctx, store.SourceLocal, auth.DefaultUser)
	}
	if err != nil {
		h.fail(w, r, store.User{}, err)
		return
	}
	web.Note(ctx, slog.String("admin", user.Name), slog.Int64("user", user.ID), slog.String("account", "setup code used"))
	h.raiseDefaultPassword(r)
	// With the password set here: if a newer code has replaced it since, there
	// is no session.
	user.Via, user.Password = store.SourceLocal, stored
	h.begin(w, r, user)
}
