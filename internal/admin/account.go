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

// issuer is the name an authenticator app files the second factor under.
const issuer = brand.Name

// accountPage is the page of one's own account: a local account's
// password, and the second factor of any account that signs in with one.
type accountPage struct {
	// Subject is the name the account signs in with, which a password
	// manager files a new password under.
	Subject string
	// Local accounts choose their password here. Held is one that has to,
	// before any other page opens.
	Local bool
	Held  bool
	// Password is true where the account signs in with a password at all,
	// and so can have a second factor here.
	Password bool
	// Required is a second factor that an Administrator requires and this
	// account has yet to set up: no other page opens until it has.
	Required bool
	// Factor says whether the second factor is on. While it is off the page
	// offers a new key: as text, and as a QR code of QRSize modules a side
	// whose dark modules are the path QR.
	Factor bool
	Key    string
	QRSize int
	QR     string

	MinPass int
}

// qrPath draws a text as a QR code: an SVG path of one square per dark
// module, with the quiet zone of four modules around it.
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

// accountData is the page for a user. A second factor that is off comes
// with a key to turn it on with: key when the form brought one back, else a
// new one.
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

// confirm checks that whoever sends a form is the account's owner, and not
// someone at a desk that was left signed in. A local account sends its
// password. An account of the directory sends the name and the password it
// signs in with, which have to be that same person's. It returns what is
// wrong with them, in the page's words.
func (h *Handler) confirm(r *http.Request, user store.User) (string, error) {
	password := r.PostFormValue("current")
	if user.Source == store.SourceLocal {
		if !h.passwords.Check(user.Password, password) {
			return "The current password is incorrect.", nil
		}
		return "", nil
	}
	// The tries are counted by the account already, signed in as it is.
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

// changeAccount is the account page's three forms: a new password, the
// second factor turned on, the second factor turned off.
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
	// against the account, with the same limit as a sign-in: someone using a
	// session that was left open does not get unlimited guesses. A request
	// that is refused before anything is checked does not count.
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
			done = "Password changed. All other sessions were signed out."
		}
	// An account still held to choose its password is not offered a second
	// factor, so it cannot turn one on either. Turning one on takes the
	// account's password: whoever sits down at a session that was left open
	// could otherwise enroll a phone of their own and lock the owner out.
	case action == "factor-on" && !user.MustChange && user.SignsInWithAPassword() && len(user.TOTPKey) == 0:
		var step int64
		var ok bool
		if key, err = auth.ParseKey(r.PostFormValue("key")); err != nil {
			key, err, problem = nil, nil, "The form has expired. Use the key shown on this page."
		} else if !allowed() {
			problem = tooMany
		} else if problem, err = h.confirm(r, user); problem != "" || err != nil {
			// Said as it is, with the key kept on the page.
		} else if step, ok = auth.Verify(key, r.PostFormValue("code"), h.now(), 0); !ok {
			problem = "Incorrect verification code. Enter the code currently shown in the app."
		} else {
			err = h.store.SetUserTOTP(ctx, user.ID, key, step)
			done = "Two-factor authentication enabled. A verification code is required at each sign-in."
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
			done = "Two-factor authentication disabled."
		}
	default:
		problem = "That action is not available for this account."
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
	// The page shows the account as it is after the change, signed in the
	// way it was.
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

// raiseDefaultPassword brings the default_password alert up to what the
// users are now. The scheduler does the same every minute; this is so that
// the banner is right on the very next page.
func (h *Handler) raiseDefaultPassword(r *http.Request) {
	given, err := h.store.GivenPasswords(r.Context())
	if err != nil {
		web.Note(r.Context(), slog.String("error", err.Error()))
		return
	}
	h.alerts.Set(web.DefaultPassword, given)
}
