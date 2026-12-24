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

// A browser can lose its enrollment cookie and keep everything else (a clock
// jump past expiry, a damaged cookie file, a cookies-only clear). So it also
// holds an Ed25519 key pair whose private key no script can export
// (web/static/device.js); the public key is stored on the kiosk's row at
// enrollment, and signing a challenge gets a new cookie. Revoking the kiosk
// invalidates the key with the token.

// challengeLife is how long a challenge stays valid; the page signs at once.
const challengeLife = time.Minute

// challenge returns what a tablet's key signs: an expiry time and an HMAC of
// it only this process can compute, so a signature is useless a minute later
// and a script that once used the key cannot stockpile signatures.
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
// The body is the public key, the signature and the challenge. Both are
// checked before any database query, and a key that no kiosk enrolled then
// costs one read by a unique index, as an unknown cookie does, so the route
// has no rate limit.
//
// An unknown key gets 404, and the browser makes a new key for its next
// enrollment. A kiosk whose site is not configured gets 409 and no cookie
// (it would open no route); the page keeps the key and asks every minute.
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
