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

// The tablet's key. A tablet's enrollment is stored in a cookie, and a
// browser can lose a cookie while keeping everything else: its clock jumps
// past the cookie's expiry, its cookie file is damaged, or something clears
// only cookies. So the browser also holds an Ed25519 key pair whose private
// key no script can export (web/static/device.js). The public key is sent
// with the enrollment code and stored on the kiosk's row. Signing a
// challenge with the private key gets the tablet a new cookie. Revoking the
// kiosk invalidates the key together with the token.

// challengeLife is how long a challenge stays valid. The page signs the
// challenge it was served with immediately.
const challengeLife = time.Minute

// challenge returns the challenge a tablet's key signs to get its cookie
// back: its expiry time, and an HMAC of that time that only this process
// can compute. A signature is therefore useless a minute later, and a
// script that gained use of the key once cannot obtain signatures for later
// use.
func (h *Handler) challenge(now time.Time) string {
	until := strconv.FormatInt(now.Add(challengeLife).Unix(), 10)
	return until + "." + h.mark(until)
}

func (h *Handler) mark(until string) string {
	mac := hmac.New(sha256.New, h.secret)
	mac.Write([]byte(until))
	return hex.EncodeToString(mac.Sum(nil))
}

// fresh reports whether a challenge was issued by this process and has not
// expired.
func (h *Handler) fresh(challenge string, now time.Time) bool {
	until, mark, _ := strings.Cut(challenge, ".")
	at, err := strconv.ParseInt(until, 10, 64)
	return err == nil && now.Unix() < at && hmac.Equal([]byte(mark), []byte(h.mark(until)))
}

// reenroll exchanges a signature made with a tablet's key for a new cookie.
// It is the recovery path for a browser that lost the cookie but kept the
// key. The body is the public key, the signature, and the challenge the
// page was served with. A key that belongs to no enrolled kiosk gets the
// unenrolled error, and the browser then generates a new key for its next
// enrollment. Nothing here can be guessed, so the route has no rate limit:
// the HMAC and the signature are checked before any database query.
//
// The key of a kiosk whose site is not configured gets no cookie, since the
// cookie would open no route, and it does not get the unenrolled error
// either: the kiosk is enrolled, and its key is the one its row holds. The
// answer is 409, which the page treats as any failure that is not 404: it
// keeps the key and asks again every minute. The tablet then gets its
// cookie as soon as the site is configured again.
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
		noSite(r, k)
		fail(w, http.StatusConflict, errNoSite)
		return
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
