package kiosk

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// The tablet's key. A tablet's enrollment rides in a cookie, and a browser
// can lose a cookie alone: its clock jumps past the cookie's end, its cookie
// file is damaged, something clears cookies and nothing else. So the browser
// also holds an Ed25519 key pair whose private half no script can read out
// (web/static/device.js). Its public half comes with the enrollment code
// and stays on the kiosk's row, and a signature of a challenge gets the
// tablet a new cookie. Revoking the kiosk ends the key with the token.

// challengeLife is how long a challenge can be answered. The page answers
// the one it came with at once.
const challengeLife = time.Minute

// challenge returns what a tablet's key signs to get its cookie back: the
// moment it is good until, and a mark of that moment which only this
// process makes. A signature is therefore worth nothing a minute later, and
// a script that got to use the key once cannot have signatures made for
// later.
func (h *Handler) challenge(now time.Time) string {
	until := strconv.FormatInt(now.Add(challengeLife).Unix(), 10)
	return until + "." + h.mark(until)
}

func (h *Handler) mark(until string) string {
	mac := hmac.New(sha256.New, h.secret)
	mac.Write([]byte(until))
	return hex.EncodeToString(mac.Sum(nil))
}

// fresh reports whether a challenge is this process's own and still good.
func (h *Handler) fresh(challenge string, now time.Time) bool {
	until, mark, _ := strings.Cut(challenge, ".")
	at, err := strconv.ParseInt(until, 10, 64)
	return err == nil && now.Unix() < at && hmac.Equal([]byte(mark), []byte(h.mark(until)))
}

// reenroll trades a signature of a tablet's key for a new cookie: the way
// back for a browser that lost the cookie and kept the key. The body is the
// key, the signature, and the challenge the page came with. A key that is
// no enrolled kiosk's is answered as one, and the browser then makes
// another for its next enrollment. Nothing here can be guessed, so nothing
// is counted: the mark and the signature are checked before the database is
// asked anything.
func (h *Handler) reenroll(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) <= ed25519.PublicKeySize+ed25519.SignatureSize {
		fail(w, http.StatusBadRequest, errInvalid)
		return
	}
	key, rest := body[:ed25519.PublicKeySize], body[ed25519.PublicKeySize:]
	signature, challenge := rest[:ed25519.SignatureSize], rest[ed25519.SignatureSize:]
	if !h.fresh(string(challenge), h.now()) || !ed25519.Verify(key, challenge, signature) {
		fail(w, http.StatusBadRequest, errInvalid)
		return
	}
	k, err := h.store.KioskByKey(r.Context(), key)
	if _, ok := h.settings.Get().Site(k.Site); err == nil && !ok {
		err = store.ErrNotFound
	}
	var token string
	if err == nil {
		token, err = h.store.Reenroll(r.Context(), k.ID)
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, errUnenrolled)
	case err != nil:
		internal(w, r, err)
	default:
		web.Note(r.Context(), slog.Int64("kiosk", k.ID))
		web.SetCookie(w, cookieName, token, cookieLife)
		w.WriteHeader(http.StatusNoContent)
	}
}
