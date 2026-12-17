package kiosk

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/store"
)

// challenged loads the page as a browser without the cookie would, and
// returns the challenge embedded in the page.
func (f *fixture) challenged() string {
	f.t.Helper()
	_, page, _ := f.get("/", "")
	found := regexp.MustCompile(`<body class="door" data-challenge="([0-9]+\.[0-9a-f]{64})">`).FindStringSubmatch(page)
	if found == nil {
		f.t.Fatalf("the enrollment page contains no challenge: %s", page)
	}
	return found[1]
}

// A tablet's browser holds a key pair. The public key is sent with the
// enrollment code, and a signature gets the tablet a new cookie when it has
// lost the old one.
func TestKioskKeyRestoresLostCookie(t *testing.T) {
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
			t.Fatalf("enrolling the kiosk %s: status %d, redirect to %q, %d cookies, want 303 to \"/\" and 1 cookie", label, w.Code, w.Header().Get("Location"), len(cookies))
		}
		k, err := f.store.KioskByToken(t.Context(), cookies[0].Value)
		if err != nil {
			t.Fatal(err)
		}
		return cookies[0].Value, k.Key
	}
	// An invalid key is ignored, and the tablet is still enrolled.
	if _, kept := enroll("No key", "not a key"); kept != nil {
		t.Errorf("an invalid key was stored: %x", kept)
	}
	first, kept := enroll("Side door", base64.StdEncoding.EncodeToString(public))
	if !bytes.Equal(kept, public) {
		t.Fatalf("the kiosk's stored key is %x, want the public key sent at enrollment", kept)
	}

	answer := func(key ed25519.PublicKey, signer ed25519.PrivateKey, challenge string) *httptest.ResponseRecorder {
		return f.request("POST", "/enroll/key", "", "", string(key)+string(ed25519.Sign(signer, []byte(challenge)))+challenge)
	}
	refused := func(what string, w *httptest.ResponseRecorder, code int) {
		t.Helper()
		if w.Code != code || len(w.Result().Cookies()) != 0 {
			t.Errorf("POST /enroll/key with %s: status %d, body %s, %d cookies, want status %d and no cookie", what, w.Code, w.Body, len(w.Result().Cookies()), code)
		}
	}
	challenge := f.challenged()
	made := "9999999999." + strings.Repeat("0", 64)
	refused("a signature made with another key", answer(public, otherPrivate, challenge), http.StatusBadRequest)
	refused("a key that belongs to no kiosk", answer(other, otherPrivate, challenge), http.StatusNotFound)
	refused("a challenge that the service did not issue", answer(public, private, made), http.StatusBadRequest)
	// The mark belongs to one expiry time, so the mark of a real challenge
	// does not make a later time the service's own.
	_, mark, _ := strings.Cut(challenge, ".")
	refused("the mark of a real challenge under a later expiry time", answer(public, private, "9999999999."+mark), http.StatusBadRequest)
	refused("a truncated body", f.request("POST", "/enroll/key", "", "", string(public)), http.StatusBadRequest)
	if k, err := f.store.KioskByToken(t.Context(), first); err != nil || k.Label != "Side door" {
		t.Fatalf("after the rejected requests the tablet's token no longer finds its kiosk: %+v, error %v", k, err)
	}

	// A valid signature with the kiosk's key: a new cookie for the same
	// kiosk, and the old cookie stops working.
	w := answer(public, private, challenge)
	cookies := w.Result().Cookies()
	if w.Code != http.StatusNoContent || len(cookies) != 1 {
		t.Fatalf("POST /enroll/key with a valid signature made with the kiosk's key: status %d, body %s, %d cookies, want 204 and 1 cookie", w.Code, w.Body, len(cookies))
	}
	c := cookies[0]
	if c.Name != "__Host-kiosk" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 400*24*60*60 || len(c.Value) != 52 || c.Value == first {
		t.Errorf("the new cookie is %+v, want __Host-kiosk with Secure, HttpOnly, SameSite=Lax, a Max-Age of 400 days and a new token of 52 characters", c)
	}
	if code, page, _ := f.get("/", c.Value); code != http.StatusOK || !strings.Contains(page, `<section id="welcome"`) {
		t.Errorf("GET / with the new cookie: status %d, want 200 and the kiosk page", code)
	}
	if k, err := f.store.KioskByToken(t.Context(), c.Value); err != nil || k.Label != "Side door" {
		t.Errorf("the kiosk found by the new cookie: %+v, error %v, want the kiosk with the label Side door", k, err)
	}
	if w := f.send("GET", "/api/visits/open", first, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("GET /api/visits/open with the tablet's previous cookie: status %d, want 401", w.Code)
	}
	if !regexp.MustCompile(`"route":"POST /enroll/key","status":204,"duration":[0-9]+,"kiosk":3`).MatchString(f.logs.String()) {
		t.Errorf("the log has no line for POST /enroll/key with status 204 and \"kiosk\":3: %s", f.logs)
	}

	// A minute later the challenge has expired.
	f.now = f.now.Add(challengeLife)
	refused("an expired challenge", answer(public, private, challenge), http.StatusBadRequest)

	// A revoked kiosk's key no longer belongs to any kiosk.
	if err := f.store.RevokeKiosk(t.Context(), 3, f.now); err != nil {
		t.Fatal(err)
	}
	refused("a revoked kiosk's key", answer(public, private, f.challenged()), http.StatusNotFound)

	// Only a whole key is stored: one that is a byte short is ignored, and
	// so is one followed by text that is not base64. Each tablet is still
	// enrolled. The requests come from another address, which keeps them
	// clear of the enrollment rate limit.
	for _, partial := range [][2]string{
		{"a key of 31 bytes", base64.StdEncoding.EncodeToString(other[:ed25519.PublicKeySize-1])},
		{"a key followed by text that is not base64", base64.StdEncoding.EncodeToString(other) + "!"},
	} {
		what, key := partial[0], partial[1]
		_, code, err := f.store.CreateKiosk(t.Context(), "NYC", "Back door", f.now)
		if err != nil {
			t.Fatal(err)
		}
		w := f.request("POST", "/enroll", "", "application/x-www-form-urlencoded", url.Values{"code": {code}, "key": {key}}.Encode(),
			func(r *http.Request) { r.Header.Set("X-Forwarded-For", "10.0.0.8") })
		cookies := w.Result().Cookies()
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" || len(cookies) != 1 {
			t.Fatalf("enrolling a kiosk with %s: status %d, redirect to %q, %d cookies, want 303 to \"/\" and 1 cookie", what, w.Code, w.Header().Get("Location"), len(cookies))
		}
		if k, err := f.store.KioskByToken(t.Context(), cookies[0].Value); err != nil || k.Key != nil {
			t.Errorf("the kiosk enrolled with %s: stored key %x, error %v; want no stored key and no error", what, k.Key, err)
		}
	}
}

// The key of a kiosk whose site the settings do not have gets no cookie,
// just as the kiosk's own cookie opens no route then. The tablet is not told
// that its key belongs to no kiosk either: its browser would replace a key
// that the kiosk's row still holds, and the tablet would have to be enrolled
// again. It keeps the key, and the key gets it a cookie once the site is
// configured again. A restore of a snapshot from before the site was added
// leaves a site's tablets in this state.
func TestKioskKeyOfMissingSiteIsKeptWithoutCookie(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	// The site is stored without the settings learning of it, which leaves
	// its kiosk as one whose site is missing from the settings.
	if err := f.store.PutSite(ctx, store.Site{Code: "LAX", Name: "LAX", Zone: "America/Los_Angeles"}); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, code, err := f.store.CreateKiosk(ctx, "LAX", "Lobby", f.now)
	if err != nil {
		t.Fatal(err)
	}
	enrolled := f.post("/enroll", "", url.Values{"code": {code}, "key": {base64.StdEncoding.EncodeToString(public)}}).Result().Cookies()
	if len(enrolled) != 1 {
		t.Fatalf("enrolling the kiosk set %d cookies, want 1", len(enrolled))
	}
	k, err := f.store.KioskByKey(ctx, public)
	if err != nil || k.Site != "LAX" {
		t.Fatalf("the kiosk found by the key sent at enrollment: %+v, error %v, want the kiosk of the site LAX", k, err)
	}
	sign := func() *httptest.ResponseRecorder {
		challenge := f.challenged()
		f.logs.Reset()
		return f.request("POST", "/enroll/key", "", "", string(public)+string(ed25519.Sign(private, []byte(challenge)))+challenge)
	}
	// noted is what the log line of a request from this kiosk holds.
	noted := `"kiosk":` + strconv.FormatInt(k.ID, 10) + `,"site":"missing"`

	w := sign()
	if w.Code != http.StatusConflict || reason(t, w).Error != "no_site" || len(w.Result().Cookies()) != 0 {
		t.Errorf("POST /enroll/key with the key of a kiosk whose site is not in the settings: status %d, body %s, %d cookies; want 409 with the error \"no_site\" and no cookie. The page replaces its key after a 404, and keeps it after any other failure",
			w.Code, w.Body, len(w.Result().Cookies()))
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"status":409`) || !strings.Contains(logs, noted) {
		t.Errorf("the log line of that request is %s, want the status 409 and %s", logs, noted)
	}
	// The kiosk's token was not replaced, and a request with it is logged
	// as this kiosk's, not as one from a device without a cookie.
	if _, err := f.store.KioskByToken(ctx, enrolled[0].Value); err != nil {
		t.Errorf("after the rejected request the tablet's token no longer finds its kiosk: %v", err)
	}
	f.logs.Reset()
	if status, page, _ := f.get("/", enrolled[0].Value); status != http.StatusOK || !strings.Contains(page, "data-challenge=") {
		t.Errorf("GET / with the cookie of a kiosk whose site is not in the settings: status %d, want 200 and the page that holds a challenge", status)
	}
	if logs := f.logs.String(); !strings.Contains(logs, noted) || strings.Contains(logs, `"cookie"`) {
		t.Errorf("the log line of that request is %s, want %s and no note about the cookie", logs, noted)
	}

	// The site is configured again, and the key the browser kept gets the
	// tablet its cookie.
	if err := f.settings.SaveSite(ctx, "LAX", "", "America/Los_Angeles", ""); err != nil {
		t.Fatal(err)
	}
	w = sign()
	cookies := w.Result().Cookies()
	if w.Code != http.StatusNoContent || len(cookies) != 1 {
		t.Fatalf("POST /enroll/key with the same key after the site was configured again: status %d, body %s, %d cookies; want 204 and 1 cookie", w.Code, w.Body, len(cookies))
	}
	if again, err := f.store.KioskByToken(ctx, cookies[0].Value); err != nil || again.ID != k.ID {
		t.Errorf("the new cookie finds the kiosk %+v, error %v; want the kiosk %d", again, err, k.ID)
	}
}
