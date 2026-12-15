// Package oidctest is a stand-in for Entra ID: an OpenID Connect provider
// that signs in whoever asks, as the user and with the roles it was told to,
// and the tenant of Microsoft 365 behind it, with its token endpoint for a
// registration and the groups Microsoft Graph lists. The tests use it, and
// so does the lab's end-to-end run. It is never part of the kiosk's binary,
// and it imports nothing else of this module.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Provider is the stand-in. Its exported fields are read at each sign-in, so
// a test changes them between sign-ins to play another user or a provider
// that misbehaves.
type Provider struct {
	// Issuer is the URL the provider is reached at, set once it is known.
	Issuer       string
	ClientID     string
	ClientSecret string
	// RedirectURL is the one redirect the client registered.
	RedirectURL string

	// User and Roles are who the next sign-in is, and Name their display
	// name, which a token carries only where one is set.
	User  string
	Name  string
	Roles []string
	// SID is the security identifier of the account in Active Directory that
	// the next sign-in's account was synchronized from. A token carries the
	// claim only where one is set, as a registration has to ask for it.
	SID string

	// The ways the next ID token can be wrong, for the tests of each check.
	Audience  string // in place of the client's id
	Nonce     string // in place of the sign-in's own
	IssuerNow string // in place of Issuer, in the token only
	Expired   bool
	Forged    bool // signed with a key the provider does not publish

	// Tenant is the ID of the stand-in's tenant, which the registration is in.
	Tenant string
	// Certificate returns, as PEM, the certificates that were uploaded to
	// the registration. A key among them is passed over. Nil is none.
	Certificate func() []byte
	// Permissions are the application permissions the registration was
	// granted, which a token for Graph names.
	Permissions []string
	// Groups are the tenant's groups by their object IDs, each with its
	// people, those of the groups inside it included.
	Groups map[string][]Member
	// PageSize is the most people one page of a list holds, where it is less
	// than was asked for. NextLink takes the place of the address a list's
	// first page gives for its second.
	PageSize int
	NextLink string
	// Now is the clock the registration's proof and its tokens are held to;
	// the computer's when nil.
	Now func() time.Time

	key    *rsa.PrivateKey
	forged *rsa.PrivateKey

	mu    sync.Mutex
	codes map[string]pending
	// seen are the IDs of the proofs that were taken, tokens the tokens for
	// Graph that were given, each with the permissions it names, and asked
	// the counts Asked returns.
	seen   map[string]bool
	tokens map[string][]string
	asked  map[string]int
}

// pending is a sign-in between the redirect and the exchange of its code.
type pending struct {
	nonce     string
	challenge string
}

// keys makes the two key pairs once for the whole process: a test run makes
// many providers, and a key pair takes a moment.
var keys = sync.OnceValues(func() ([2]*rsa.PrivateKey, error) {
	var pair [2]*rsa.PrivateKey
	for i := range pair {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return pair, err
		}
		pair[i] = key
	}
	return pair, nil
})

// New returns a provider.
func New(clientID, clientSecret, redirectURL string) (*Provider, error) {
	pair, err := keys()
	if err != nil {
		return nil, err
	}
	return &Provider{
		ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURL,
		key: pair[0], forged: pair[1], codes: map[string]pending{},
		seen: map[string]bool{}, tokens: map[string][]string{}, asked: map[string]int{},
	}, nil
}

// Handler returns the provider's routes.
func (p *Provider) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.configuration)
	mux.HandleFunc("GET /keys", p.keys)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("POST /{tenant}/oauth2/v2.0/token", p.appToken)
	mux.HandleFunc("GET /graph/v1.0/groups/{group}/transitiveMembers/microsoft.graph.user", p.members)
	mux.HandleFunc("POST /graph/v1.0/users/{person}/checkMemberGroups", p.membership)
	return mux
}

func answer(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func (p *Provider) configuration(w http.ResponseWriter, _ *http.Request) {
	answer(w, http.StatusOK, map[string]any{
		"issuer":                                p.Issuer,
		"authorization_endpoint":                p.Issuer + "/authorize",
		"token_endpoint":                        p.Issuer + "/token",
		"jwks_uri":                              p.Issuer + "/keys",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"pairwise"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post", "client_secret_basic"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func encode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func (p *Provider) keys(w http.ResponseWriter, _ *http.Request) {
	public := p.key.PublicKey
	answer(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "stand-in",
		"n": encode(public.N.Bytes()),
		"e": encode(big.NewInt(int64(public.E)).Bytes()),
	}}})
}

// authorize signs the browser in at once and sends it back with a code. It
// insists on what a careful client sends: the registered redirect, a state,
// a nonce and a PKCE challenge.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != p.ClientID || q.Get("redirect_uri") != p.RedirectURL ||
		q.Get("response_type") != "code" || q.Get("state") == "" || q.Get("nonce") == "" ||
		q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		http.Error(w, "the stand-in provider refuses this request: "+r.URL.RawQuery, http.StatusBadRequest)
		return
	}
	code := rand.Text()
	p.mu.Lock()
	p.codes[code] = pending{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	p.mu.Unlock()
	back := p.RedirectURL + "?" + url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
	http.Redirect(w, r, back, http.StatusFound)
}

// token trades a code for an ID token, once, for the client that knows the
// secret and the PKCE verifier.
func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	id, secret, basic := r.BasicAuth()
	if basic {
		// A client form-encodes both before it puts them in the header (RFC
		// 6749, section 2.3.1), which shows as soon as a secret holds more
		// than letters and digits.
		if plain, err := url.QueryUnescape(id); err == nil {
			id = plain
		}
		if plain, err := url.QueryUnescape(secret); err == nil {
			secret = plain
		}
	} else {
		id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	code := r.PostFormValue("code")
	p.mu.Lock()
	sign, known := p.codes[code]
	delete(p.codes, code)
	p.mu.Unlock()

	challenge := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	switch {
	case id != p.ClientID || subtle.ConstantTimeCompare([]byte(secret), []byte(p.ClientSecret)) != 1:
		answer(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	case !known || r.PostFormValue("grant_type") != "authorization_code" ||
		r.PostFormValue("redirect_uri") != p.RedirectURL || encode(challenge[:]) != sign.challenge:
		answer(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}

	now := time.Now()
	claims := map[string]any{
		"iss": p.Issuer, "aud": p.ClientID, "sub": "stand-in-" + p.User, "nonce": sign.nonce,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"preferred_username": p.User, "roles": p.Roles,
	}
	if p.Name != "" {
		claims["name"] = p.Name
	}
	if p.SID != "" {
		claims["onprem_sid"] = p.SID
	}
	if p.Audience != "" {
		claims["aud"] = p.Audience
	}
	if p.Nonce != "" {
		claims["nonce"] = p.Nonce
	}
	if p.IssuerNow != "" {
		claims["iss"] = p.IssuerNow
	}
	if p.Expired {
		claims["iat"], claims["exp"] = now.Add(-2*time.Hour).Unix(), now.Add(-time.Hour).Unix()
	}
	key := p.key
	if p.Forged {
		key = p.forged
	}
	idToken, err := sign256(key, claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	answer(w, http.StatusOK, map[string]any{
		"access_token": rand.Text(), "token_type": "Bearer", "expires_in": 300, "id_token": idToken,
	})
}

// sign256 makes a compact JWT signed with RS256.
func sign256(key *rsa.PrivateKey, claims map[string]any) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "stand-in"})
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signed := encode(header) + "." + encode(body)
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signed + "." + encode(signature), nil
}
