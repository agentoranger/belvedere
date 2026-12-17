package kiosk

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// challenged loads the page as a browser without the cookie would, and
// returns the challenge embedded in the page.
func (f *fixture) challenged() string {
	f.t.Helper()
	_, page, _ := f.get("/", "")
	found := regexp.MustCompile(`<body class="door" data-challenge="([0-9]+\.[0-9a-f]{64})">`).FindStringSubmatch(page)
	if found == nil {
		f.t.Fatalf("the page of a device that is not enrolled holds no challenge: %s", page)
	}
	return found[1]
}

// A tablet's browser holds a key pair. The public key is sent with the
// enrollment code, and a signature gets the tablet a new cookie when it has
// lost the old one.
func TestATabletsKeyBringsItsCookieBack(t *testing.T) {
	t.Parallel()
	f := setup(t)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, otherPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(label, key string) (string, []byte) {
		t.Helper()
		_, code, err := f.store.CreateKiosk(t.Context(), "NYC", label, f.now)
		if err != nil {
			t.Fatal(err)
		}
		w := f.post("/enroll", "", url.Values{"code": {code}, "key": {key}})
		cookies := w.Result().Cookies()
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" || len(cookies) != 1 {
			t.Fatalf("enrolling %s: %d to %q, %d cookies", label, w.Code, w.Header().Get("Location"), len(cookies))
		}
		k, err := f.store.KioskByToken(t.Context(), cookies[0].Value)
		if err != nil {
			t.Fatal(err)
		}
		return cookies[0].Value, k.Key
	}
	// An invalid key is ignored, and the tablet is still enrolled.
	if _, kept := enroll("No key", "not a key"); kept != nil {
		t.Errorf("a key that is none was kept: %x", kept)
	}
	first, kept := enroll("Side door", base64.StdEncoding.EncodeToString(public))
	if !bytes.Equal(kept, public) {
		t.Fatalf("the kiosk holds the key %x", kept)
	}

	answer := func(key ed25519.PublicKey, signer ed25519.PrivateKey, challenge string) *httptest.ResponseRecorder {
		return f.request("POST", "/enroll/key", "", "", string(key)+string(ed25519.Sign(signer, []byte(challenge)))+challenge)
	}
	refused := func(what string, w *httptest.ResponseRecorder, code int) {
		t.Helper()
		if w.Code != code || len(w.Result().Cookies()) != 0 {
			t.Errorf("%s: %d %s, %d cookies", what, w.Code, w.Body, len(w.Result().Cookies()))
		}
	}
	challenge := f.challenged()
	made := "9999999999." + strings.Repeat("0", 64)
	refused("another key's signature", answer(public, otherPrivate, challenge), http.StatusBadRequest)
	refused("a key that is no kiosk's", answer(other, otherPrivate, challenge), http.StatusNotFound)
	refused("a challenge the service did not make", answer(public, private, made), http.StatusBadRequest)
	refused("a body that is cut short", f.request("POST", "/enroll/key", "", "", string(public)), http.StatusBadRequest)
	if k, err := f.store.KioskByToken(t.Context(), first); err != nil || k.Label != "Side door" {
		t.Fatalf("a refused answer ended the tablet's token: %+v, %v", k, err)
	}

	// A valid signature with the kiosk's key: a new cookie for the same
	// kiosk, and the old cookie stops working.
	w := answer(public, private, challenge)
	cookies := w.Result().Cookies()
	if w.Code != http.StatusNoContent || len(cookies) != 1 {
		t.Fatalf("the key's answer: %d %s, %d cookies", w.Code, w.Body, len(cookies))
	}
	c := cookies[0]
	if c.Name != "__Host-kiosk" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 400*24*60*60 || len(c.Value) != 52 || c.Value == first {
		t.Errorf("the new cookie: %+v", c)
	}
	if code, page, _ := f.get("/", c.Value); code != http.StatusOK || !strings.Contains(page, `<section id="welcome"`) {
		t.Errorf("the page with the new cookie: %d", code)
	}
	if k, err := f.store.KioskByToken(t.Context(), c.Value); err != nil || k.Label != "Side door" {
		t.Errorf("the kiosk of the new cookie: %+v, %v", k, err)
	}
	if w := f.send("GET", "/api/visits/open", first, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("the cookie the tablet had before: %d", w.Code)
	}
	if !regexp.MustCompile(`"route":"POST /enroll/key","status":204,"duration":[0-9]+,"kiosk":3`).MatchString(f.logs.String()) {
		t.Errorf("the log does not name the kiosk that got its cookie back: %s", f.logs)
	}

	// A minute later the challenge has expired.
	f.now = f.now.Add(challengeLife)
	refused("a challenge of a minute ago", answer(public, private, challenge), http.StatusBadRequest)

	// A revoked kiosk's key no longer belongs to any kiosk.
	if err := f.store.RevokeKiosk(t.Context(), 3, f.now); err != nil {
		t.Fatal(err)
	}
	refused("a revoked kiosk's key", answer(public, private, f.challenged()), http.StatusNotFound)
}
