package admin

import (
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"rsc.io/qr"

	"github.com/agentoranger/visitor-kiosk/internal/auth"
	"github.com/agentoranger/visitor-kiosk/internal/store"
	"github.com/agentoranger/visitor-kiosk/internal/web"
)

// issuer is the name an authenticator app files the second factor under.
const issuer = "Visitor kiosk"

// accountPage is the page of one's own account: a local account's
// password, and the second factor of any account that signs in with one.
type accountPage struct {
	Name string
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

	notice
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
		Name: user.Name, Subject: user.Subject, Local: user.Source == store.SourceLocal, Held: user.MustChange,
		Password: user.SignsInWithAPassword(), Factor: len(user.TOTPKey) != 0, Required: h.factorOwed(user), MinPass: auth.MinPassword,
	}
	if page.Password && !page.Factor {
		if key == nil {
			key = auth.NewKey()
		}
		page.Key = auth.KeyText(key)
		var err error
		if page.QRSize, page.QR, err = qrPath(auth.KeyURI(issuer, user.Subject, key)); err != nil {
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
	h.render(w, r, http.StatusOK, "account", user, page)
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
	switch {
	// What needs the current password or a code is counted, as a sign-in is:
	// a session someone borrowed does not get to guess either.
	case (action == "password" || action == "factor-off") && !h.byAccount.Allow(strconv.FormatInt(user.ID, 10), h.now()):
		problem = "Too many tries. Wait ten minutes, then try again."
	case action == "password" && user.Source == store.SourceLocal:
		password := r.PostFormValue("new")
		switch {
		case !h.passwords.Check(user.Password, r.PostFormValue("current")):
			problem = "The current password is not right."
		case password != r.PostFormValue("again"):
			problem = "The new password and its repeat are not the same."
		case auth.Acceptable(password) != "":
			problem = auth.Acceptable(password)
		case password == r.PostFormValue("current"):
			problem = "That is the password the account has. Choose another."
		default:
			var stored string
			if stored, err = h.passwords.Hash(password); err == nil {
				err = h.store.SetUserPassword(ctx, user.ID, stored, false, web.Cookie(r, sessionCookie))
			}
			done = "The password is changed. Every other session of this account is signed out."
		}
	// An account still held to choose its password is not offered a second
	// factor, so it cannot turn one on either.
	case action == "factor-on" && !user.MustChange && user.SignsInWithAPassword() && len(user.TOTPKey) == 0:
		var step int64
		var ok bool
		if key, err = auth.ParseKey(r.PostFormValue("key")); err != nil {
			key, err, problem = nil, nil, "The form is out of date. Use the key shown now."
		} else if step, ok = auth.Verify(key, r.PostFormValue("code"), h.now(), 0); !ok {
			problem = "That code does not belong to this key. Enter the code the app shows now."
		} else {
			err = h.store.SetUserTOTP(ctx, user.ID, key, step)
			done = "The second factor is on. The sign-in asks for its code from now on."
		}
	case action == "factor-off" && len(user.TOTPKey) != 0:
		ok, failed := h.secondFactor(r, user)
		switch {
		case failed != nil:
			err = failed
		case !ok:
			problem = "That code is not right."
		default:
			err = h.store.SetUserTOTP(ctx, user.ID, nil, 0)
			done = "The second factor is off."
		}
	default:
		problem = "That cannot be done for this account."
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
	// The page shows the account as it is after the change.
	if user, err = h.store.User(ctx, user.ID); err != nil {
		h.fail(w, r, err)
		return
	}
	page, err := h.accountData(user, key)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	page.Problem, page.Done = problem, done
	code := http.StatusOK
	if problem != "" {
		code = http.StatusBadRequest
	}
	h.render(w, r, code, "account", user, page)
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
