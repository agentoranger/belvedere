// Package oidctest is a stand-in for Entra ID and the tenant of Microsoft
// 365 behind it, at the addresses Microsoft has them at: an OpenID Connect
// provider that signs in whoever asks as the account it was told to, a token
// endpoint that takes a registration's certificate in place of a secret,
// and the parts of Microsoft Graph the kiosk asks. The tests use it, and
// so does the lab's end-to-end run. It is never part of the kiosk's binary,
// and it imports nothing else of this module.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Provider is the stand-in. Its exported fields are read at each request, so
// a test changes them between sign-ins to play another account, another
// tenant or a provider that misbehaves.
type Provider struct {
	// Base is the address the stand-in is reached at, set once it is known.
	// Login and Graph are the two addresses of its cloud.
	Base string
	// Tenant is the ID of the stand-in's tenant, and ClientID that of the one
	// registration in it.
	Tenant   string
	ClientID string
	// RedirectURL is the one redirect the registration has.
	RedirectURL string
	// Certificate returns, as PEM, the certificates that were uploaded to
	// the registration. A key among them is passed over. Nil is none.
	Certificate func() []byte
	// Permissions are the application permissions the registration was
	// granted, which a token for Graph names.
	Permissions []string

	// User is the user principal name of the account the next sign-in is,
	// and Name its display name, which a token carries only where one is set.
	// Its object ID is ObjectID's for the name, which is how it is found in
	// a group.
	User string
	Name string
	// SID is the security identifier of the account in Active Directory that
	// the next sign-in's account was synchronized from. A token carries the
	// claim only where one is set, as a registration has to ask for it.
	SID string

	// Groups are the tenant's groups by their object IDs, each with its
	// people, those of the groups inside it included.
	Groups map[string][]Member
	// PageSize is the most people one page of a list holds, where it is less
	// than was asked for. NextLink takes the place of the address a list's
	// first page gives for its second.
	PageSize int
	NextLink string
	// Now is the clock the registration's proof and its tokens for Graph are
	// held to; the computer's when nil.
	Now func() time.Time
	// Mailboxes are the tenant's mailboxes by their addresses, in small
	// letters: true for one the registration was given Exchange Online's
	// role to send as. Undeliverable is an address Exchange Online takes no
	// message for.
	Mailboxes     map[string]bool
	Undeliverable string
	// Installed are the people the registration's Teams app is installed
	// for, by their user principal names in small letters.
	Installed map[string]bool
	// Busy is true while Teams answers that it is asked too often.
	Busy bool
	// Sites are the tenant's SharePoint sites, and Down is true while
	// SharePoint answers that it is not there.
	Sites []*Site
	Down  bool

	// The ways the next ID token can be wrong, for the tests of each check.
	Audience  string // in place of the client's id
	Nonce     string // in place of the sign-in's own
	IssuerNow string // in place of the tenant's issuer, in the token only
	Expired   bool
	Forged    bool // signed with a key the provider does not publish
	Nameless  bool // without the account's object ID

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
	// sent are the messages Exchange Online was handed and took, told the
	// notifications Teams took, and written what SharePoint's lists took.
	sent    []Sent
	told    []Activity
	written []Written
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

// New returns the provider of a tenant with one registration in it.
func New(tenant, clientID, redirectURL string) (*Provider, error) {
	pair, err := keys()
	if err != nil {
		return nil, err
	}
	return &Provider{
		Tenant: tenant, ClientID: clientID, RedirectURL: redirectURL,
		key: pair[0], forged: pair[1], codes: map[string]pending{},
		seen: map[string]bool{}, tokens: map[string][]string{}, asked: map[string]int{},
	}, nil
}

// Login is where the stand-in signs in, and Graph where its Microsoft Graph
// is: the two addresses of a cloud.
func (p *Provider) Login() string { return p.Base }
func (p *Provider) Graph() string { return p.Base + "/graph" }

// Teams is where the stand-in's Teams is: what a link into it starts with.
func (p *Provider) Teams() string { return p.Base + "/teams" }

// Issuer is who the tenant's ID tokens are from.
func (p *Provider) Issuer() string {
	return p.Base + "/" + p.Tenant + "/v2.0"
}

// tokenURL is where the tenant's tokens are given.
func (p *Provider) tokenURL() string {
	return p.Base + "/" + p.Tenant + "/oauth2/v2.0/token"
}

// Handler returns the stand-in's routes.
func (p *Provider) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{tenant}/v2.0/.well-known/openid-configuration", p.configuration)
	mux.HandleFunc("GET /{tenant}/discovery/v2.0/keys", p.keys)
	mux.HandleFunc("GET /{tenant}/oauth2/v2.0/authorize", p.authorize)
	mux.HandleFunc("POST /{tenant}/oauth2/v2.0/token", p.token)
	mux.HandleFunc("GET /graph/v1.0/groups/{group}/transitiveMembers/microsoft.graph.user", p.members)
	mux.HandleFunc("POST /graph/v1.0/users/{person}/checkMemberGroups", p.membership)
	mux.HandleFunc("POST /graph/v1.0/users/{mailbox}/sendMail", p.sendMail)
	mux.HandleFunc("POST /graph/v1.0/users/{person}/teamwork/sendActivityNotification", p.notify)
	mux.HandleFunc("/graph/v1.0/sites/{rest...}", p.sharepoint)
	return mux
}

func answer(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func (p *Provider) configuration(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("tenant") != p.Tenant {
		http.NotFound(w, r)
		return
	}
	answer(w, http.StatusOK, map[string]any{
		"issuer":                                p.Issuer(),
		"authorization_endpoint":                p.Base + "/" + p.Tenant + "/oauth2/v2.0/authorize",
		"token_endpoint":                        p.tokenURL(),
		"jwks_uri":                              p.Base + "/" + p.Tenant + "/discovery/v2.0/keys",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"pairwise"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post", "private_key_jwt", "client_secret_basic"},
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
	if r.PathValue("tenant") != p.Tenant || q.Get("client_id") != p.ClientID || q.Get("redirect_uri") != p.RedirectURL ||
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

// token gives the tenant's tokens to the registration that proves itself
// with its certificate: an ID token for a sign-in's code, once, where the
// PKCE verifier is the sign-in's, and a token for Graph in the
// registration's own name.
func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("tenant") != p.Tenant {
		p.refuseToken(w, http.StatusBadRequest, "invalid_request", "the tenant was not found")
		return
	}
	// A secret is what this registration does not have.
	if _, _, basic := r.BasicAuth(); basic || r.PostFormValue("client_secret") != "" {
		p.refuseToken(w, http.StatusUnauthorized, "invalid_client", "the registration has no secret")
		return
	}
	if err := p.proved(r); err != nil {
		p.refuseToken(w, http.StatusUnauthorized, "invalid_client", err.Error())
		return
	}
	switch r.PostFormValue("grant_type") {
	case "client_credentials":
		p.appToken(w, r)
	case "authorization_code":
		p.idToken(w, r)
	default:
		p.refuseToken(w, http.StatusBadRequest, "unsupported_grant_type", "the stand-in gives tokens for a code and for client credentials")
	}
}

// idToken trades a sign-in's code for its ID token.
func (p *Provider) idToken(w http.ResponseWriter, r *http.Request) {
	code := r.PostFormValue("code")
	p.mu.Lock()
	sign, known := p.codes[code]
	delete(p.codes, code)
	p.mu.Unlock()

	challenge := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if !known || r.PostFormValue("redirect_uri") != p.RedirectURL || encode(challenge[:]) != sign.challenge {
		p.refuseToken(w, http.StatusBadRequest, "invalid_grant", "the code is not one to redeem")
		return
	}

	now := time.Now()
	claims := map[string]any{
		"iss": p.Issuer(), "aud": p.ClientID, "sub": "stand-in-" + p.User, "nonce": sign.nonce,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"tid": p.Tenant, "oid": ObjectID(p.User), "preferred_username": p.User,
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
	if p.Nameless {
		delete(claims, "oid")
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
