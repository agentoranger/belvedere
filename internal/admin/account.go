package admin

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"rsc.io/qr"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// issuer is the name under which an authenticator app lists the second
// factor.
const issuer = brand.Name

// accountPage is the user's own Account page: a local account's password,
// and the second factor of any account that signs in with a password.
type accountPage struct {
	// Subject is the sign-in name, under which a password manager saves a
	// new password.
	Subject string
	// Held marks a local account that must set its password before any
	// other page opens.
	Local bool
	Held  bool
	// Password means the account can set up a second factor here.
	Password bool
	// Required means a second factor is required and not yet set up; no
	// other page opens until it is.
	Required bool
	// While Factor is off, the page offers a new key as text and as a QR
	// code of QRSize modules per side, drawn by the SVG path QR.
	Factor bool
	Key    string
	QRSize int
	QR     string

	MinPass int
}

// qrPath encodes text as an SVG path with one square per dark module,
// inside a quiet zone of four modules.
func qrPath(text string) (size int, path string, err error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return 0, "", err
	}
	const quiet = 4
	var b strings.Builder
	for y := range code.Size {
		for x := range code.Size {
			if code.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	return code.Size + 2*quiet, b.String(), nil
}

// accountData builds the Account page. While the second factor is off it
// offers key, which the form sent back, or a new one.
func (h *Handler) accountData(user store.User, key []byte) (accountPage, error) {
	page := accountPage{
		Subject: user.Subject, Local: user.Source == store.SourceLocal, Held: user.MustChange,
		Password: user.SignsInWithAPassword(), Factor: len(user.TOTPKey) != 0, Required: h.factorOwed(user), MinPass: auth.MinPassword,
	}
	if page.Password && !page.Factor {
		if key == nil {
			key = auth.NewKey()
		}
		page.Key = auth.KeyText(key)
		var err error
		if page.QRSize, page.QR, err = qrPath(auth.KeyURI(issuer, cmp.Or(user.SignIn, user.Subject), key)); err != nil {
			return page, err
		}
	}
	return page, nil
}

func (h *Handler) account(w http.ResponseWriter, r *http.Request, user store.User) {
	page, err := h.accountData(user, nil)
	reloaded(h, w, r, user, http.StatusOK, page, err, "", nil)
}

// directoryAway is the problem of a directory that did not answer, which is
// no fault of the form.
const directoryAway = "Active Directory is unavailable. Try again later."

// confirm checks that the person submitting a form is the account's owner,
// not someone at a session left open: a local account's password, or a
// directory account's name and password, which must be this account's. It
// returns the problem, if any, for the page.
func (h *Handler) confirm(r *http.Request, user store.User) (string, error) {
	password := r.PostFormValue("current")
	if user.Source == store.SourceLocal {
		if !h.passwords.Check(user.Password, password) {
			return "The current password is incorrect.", nil
		}
		return "", nil
	}
	// The caller already rate-limits attempts per signed-in account.
	name := strings.ToLower(formValue(r, "name"))
	id, err := h.sources.Directory(r.Context(), name, password, func(string) bool { return true })
	switch {
	case errors.Is(err, auth.ErrUnavailable):
		web.Note(r.Context(), slog.String("error", err.Error()))
		return directoryAway, nil
	case errors.Is(err, auth.ErrOff), errors.Is(err, auth.ErrRefused), errors.Is(err, auth.ErrNoRole):
		return "Incorrect username or password.", nil
	case err != nil:
		return "", err
	case !user.Is(store.SourceLDAP, id.Subject):
		return "Incorrect username or password.", nil
	}
	return "", nil
}

// newPassword returns the password that a form asks for twice, and what is
// wrong with it, if anything.
func newPassword(r *http.Request) (password, problem string) {
	password = r.PostFormValue("new")
	if password != r.PostFormValue("again") {
		return password, "The new passwords do not match."
	}
	return password, auth.Acceptable(password)
}

// changeAccount handles the Account page's three forms: the password, and
// enabling or disabling the second factor.
func (h *Handler) changeAccount(w http.ResponseWriter, r *http.Request, user store.User) {
	ctx := r.Context()
	action := r.PostFormValue("action")
	web.Note(ctx, slog.String("account", action))
	var (
		key           []byte // the offered key, kept on the page after a wrong code
		problem, done string
		err           error
	)
	// Each password or code check counts against the account's rate limit,
	// the same as for sign-in, so a session left open does not give
	// unlimited guesses. A request rejected before any check does not count.
	allowed := func() bool { return h.byAccount.Allow(strconv.FormatInt(user.ID, 10), h.now()) }
	switch {
	case action == "password" && user.Source == store.SourceLocal:
		var password string
		// Validate first, so that a mistake does not use up an attempt.
		switch password, problem = newPassword(r); {
		case problem != "":
		case password == r.PostFormValue("current"):
			problem = "The new password must differ from the current one."
		case !allowed():
			problem = tooManyAttempts
		default:
			if problem, err = h.confirm(r, user); problem != "" || err != nil {
				break
			}
			var stored string
			if stored, err = h.passwords.Hash(password); err == nil {
				err = h.store.SetUserPassword(ctx, user.ID, stored, false, web.Cookie(r, sessionCookie))
			}
			done = "Successfully changed the password. All other sessions were signed out."
		}
	// An account that owes a password change cannot enable a second
	// factor. Enabling one requires the password, or anyone at a session
	// left open could enroll their own phone and lock the owner out.
	case action == "factor-on" && !user.MustChange && user.SignsInWithAPassword() && len(user.TOTPKey) == 0:
		var step int64
		var ok bool
		if key, err = auth.ParseKey(r.PostFormValue("key")); err != nil {
			key, err, problem = nil, nil, "The form has expired. Use the key displayed on this page."
		} else if !allowed() {
			problem = tooManyAttempts
		} else if problem, err = h.confirm(r, user); problem != "" || err != nil {
			// Report the problem as returned, and keep the key on the page.
		} else if step, ok = auth.Verify(key, r.PostFormValue("code"), h.now(), 0); !ok {
			problem = "Incorrect verification code. Enter the code currently displayed in the app."
		} else {
			err = h.store.SetUserTOTP(ctx, user.ID, key, step, web.Cookie(r, sessionCookie))
			done = "Successfully enabled two-factor authentication. A verification code is required at each sign-in."
		}
	case action == "factor-off" && len(user.TOTPKey) != 0 && !allowed():
		problem = tooManyAttempts
	case action == "factor-off" && len(user.TOTPKey) != 0:
		ok, failed := h.secondFactor(r, user)
		switch {
		case failed != nil:
			err = failed
		case !ok:
			problem = "Incorrect verification code."
		default:
			err = h.store.SetUserTOTP(ctx, user.ID, nil, 0, web.Cookie(r, sessionCookie))
			done = "Successfully disabled two-factor authentication."
		}
	default:
		problem = "This action is not available for this account."
	}
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	if problem == "" {
		h.raiseDefaultPassword(r)
	}
	// Show the account as changed, with the session's sign-in method and
	// role: the row holds the role a directory gave last, which another
	// directory's session of the same person may have set.
	account, err := h.store.User(ctx, user.ID)
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	account.Via, account.Role = user.Via, user.Role
	code, said := http.StatusOK, done
	switch problem {
	case "":
	case tooManyAttempts:
		code, said = http.StatusTooManyRequests, problem
	case directoryAway:
		code, said = http.StatusServiceUnavailable, problem
	default:
		code, said = http.StatusBadRequest, problem
	}
	page, err := h.accountData(account, key)
	reloaded(h, w, r, account, code, page, err, said, nil)
}

// raiseDefaultPassword updates the default_password alert now, so the
// banner is right on the next page rather than at the scheduler's minute.
func (h *Handler) raiseDefaultPassword(r *http.Request) {
	given, err := h.store.GivenPasswords(r.Context())
	if err != nil {
		web.Note(r.Context(), slog.String("error", err.Error()))
		return
	}
	h.alerts.Set(web.DefaultPassword, given)
}
