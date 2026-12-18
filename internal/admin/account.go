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

// accountPage is the user's own Account page: the password of a local
// account, and the second factor of any account that signs in with a
// password.
type accountPage struct {
	// Subject is the account's sign-in name, under which a password
	// manager saves a new password.
	Subject string
	// Local accounts set their password here. Held marks an account that
	// must set it before any other page opens.
	Local bool
	Held  bool
	// Password is true when the account signs in with a password, and so
	// can set up a second factor here.
	Password bool
	// Required is true when an Administrator requires a second factor and
	// this account has not set one up yet. No other page opens until it
	// does.
	Required bool
	// Factor reports whether the second factor is enabled. While it is
	// disabled, the page offers a new key, as text and as a QR code of
	// QRSize modules per side whose dark modules are the SVG path QR.
	Factor bool
	Key    string
	QRSize int
	QR     string

	MinPass int
}

// qrPath encodes text as a QR code: an SVG path with one square per dark
// module, surrounded by a quiet zone of four modules.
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

// accountData builds the Account page for a user. When the second factor
// is disabled, the page includes a key to enable it with: key if the form
// sent one back, otherwise a new key.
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
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.render(w, r, "account", user, page)
}

// confirm checks that the person submitting a form is the account's owner,
// and not someone at a desk where a session was left open. A local account
// submits its password. A directory account submits its sign-in name and
// password, which must belong to the same account. confirm returns the
// problem, if any, as text for the page.
func (h *Handler) confirm(r *http.Request, user store.User) (string, error) {
	password := r.PostFormValue("current")
	if user.Source == store.SourceLocal {
		if !h.passwords.Check(user.Password, password) {
			return "The current password is incorrect.", nil
		}
		return "", nil
	}
	// The caller already rate-limits attempts per signed-in account.
	name := strings.ToLower(strings.TrimSpace(r.PostFormValue("name")))
	id, err := h.sources.Directory(r.Context(), name, password, func(string) bool { return true })
	switch {
	case errors.Is(err, auth.ErrUnavailable):
		web.Note(r.Context(), slog.String("error", err.Error()))
		return "Active Directory is unavailable. Try again later.", nil
	case errors.Is(err, auth.ErrOff), errors.Is(err, auth.ErrRefused), errors.Is(err, auth.ErrNoRole):
		return "Incorrect username or password.", nil
	case err != nil:
		return "", err
	case !user.Is(store.SourceLDAP, id.Subject):
		return "Incorrect username or password.", nil
	}
	return "", nil
}

// changeAccount handles the Account page's three forms: change the
// password, enable the second factor, disable the second factor.
func (h *Handler) changeAccount(w http.ResponseWriter, r *http.Request, user store.User) {
	ctx := r.Context()
	action := r.PostFormValue("action")
	web.Note(ctx, slog.String("account", action))
	var (
		key           []byte // the offered key, kept on the page after a wrong code
		problem, done string
		err           error
	)
	// Each check of the current password or of a verification code counts
	// against the account's rate limit, which is the same as for sign-in,
	// so someone using a session that was left open does not get unlimited
	// guesses. A request rejected before any check does not count.
	const tooMany = "Too many attempts. Try again in 10 minutes."
	allowed := func() bool { return h.byAccount.Allow(strconv.FormatInt(user.ID, 10), h.now()) }
	switch {
	case action == "password" && user.Source == store.SourceLocal:
		password := r.PostFormValue("new")
		// The new password is validated first, so that a mistake in it does
		// not use up an attempt.
		switch {
		case password != r.PostFormValue("again"):
			problem = "The new passwords do not match."
		case auth.Acceptable(password) != "":
			problem = auth.Acceptable(password)
		case password == r.PostFormValue("current"):
			problem = "The new password must differ from the current one."
		case !allowed():
			problem = tooMany
		default:
			if problem, _ = h.confirm(r, user); problem != "" {
				break
			}
			var stored string
			if stored, err = h.passwords.Hash(password); err == nil {
				err = h.store.SetUserPassword(ctx, user.ID, stored, false, web.Cookie(r, sessionCookie))
			}
			done = "Successfully changed the password. All other sessions were signed out."
		}
	// An account that must still change its password is not offered a
	// second factor, so it cannot enable one either. Enabling one requires
	// the account's password. Otherwise anyone at a session that was left
	// open could enroll their own phone and lock the owner out.
	case action == "factor-on" && !user.MustChange && user.SignsInWithAPassword() && len(user.TOTPKey) == 0:
		var step int64
		var ok bool
		if key, err = auth.ParseKey(r.PostFormValue("key")); err != nil {
			key, err, problem = nil, nil, "The form has expired. Use the key displayed on this page."
		} else if !allowed() {
			problem = tooMany
		} else if problem, err = h.confirm(r, user); problem != "" || err != nil {
			// Report the problem as returned, and keep the key on the page.
		} else if step, ok = auth.Verify(key, r.PostFormValue("code"), h.now(), 0); !ok {
			problem = "Incorrect verification code. Enter the code currently displayed in the app."
		} else {
			err = h.store.SetUserTOTP(ctx, user.ID, key, step)
			done = "Successfully enabled two-factor authentication. A verification code is required at each sign-in."
		}
	case action == "factor-off" && len(user.TOTPKey) != 0 && !allowed():
		problem = tooMany
	case action == "factor-off" && len(user.TOTPKey) != 0:
		ok, failed := h.secondFactor(r, user)
		switch {
		case failed != nil:
			err = failed
		case !ok:
			problem = "Incorrect verification code."
		default:
			err = h.store.SetUserTOTP(ctx, user.ID, nil, 0)
			done = "Successfully disabled two-factor authentication."
		}
	default:
		problem = "This action is not available for this account."
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if problem != "" {
		web.Note(ctx, slog.String("refused", problem))
	} else {
		h.raiseDefaultPassword(r)
	}
	// The page shows the account as it is after the change, with the same
	// sign-in method as before.
	via := user.Via
	if user, err = h.store.User(ctx, user.ID); err != nil {
		h.fail(w, r, err)
		return
	}
	user.Via = via
	page, err := h.accountData(user, key)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	code, said := http.StatusOK, done
	if problem != "" {
		code, said = http.StatusBadRequest, problem
	}
	h.reply(w, r, code, "account", user, page, said)
}

// raiseDefaultPassword updates the default_password alert to match the
// current users. The scheduler does the same every minute; this call makes
// the banner correct on the very next page.
func (h *Handler) raiseDefaultPassword(r *http.Request) {
	given, err := h.store.GivenPasswords(r.Context())
	if err != nil {
		web.Note(r.Context(), slog.String("error", err.Error()))
		return
	}
	h.alerts.Set(web.DefaultPassword, given)
}
