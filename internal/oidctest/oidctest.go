// Package oidctest is a stand-in for Entra ID and the Microsoft 365 tenant
// behind it, at Microsoft's paths: an OpenID Connect provider that signs in
// every request as a configured account, a token endpoint that authenticates
// an app registration by its certificate, and the parts of Microsoft Graph
// the kiosk calls. The tests and the lab's end-to-end run use it; it imports
// no other package of this module.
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
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Provider is the stand-in. Its exported fields are read on each request, so
// a test can change them between sign-ins to simulate another account,
// another tenant or a misbehaving provider.
type Provider struct {
	// Base is the stand-in's base URL, set once it is known.
	Base string
	// Tenant is the ID of the stand-in's tenant, and ClientID is the ID of
	// the single app registration in it.
	Tenant   string
	ClientID string
	// RedirectURL is the registration's only redirect URI.
	RedirectURL string
	// Certificate returns, as PEM, the certificates uploaded to the
	// registration. Any private key in the PEM is ignored. A nil function
	// means no certificates.
	Certificate func() []byte
	// Permissions are the application permissions granted to the
	// registration. A Graph token lists them in its roles claim.
	Permissions []string

	// User is the user principal name of the account for the next sign-in.
	// Name is its display name; the token includes it only when it is set.
	// Its object ID, ObjectID(User), matches it to group members.
	User string
	Name string
	// SID is the security identifier of the Active Directory account that the
	// next sign-in's account was synchronized from. The token includes the
	// claim only when it is set, because a registration must request it.
	SID string

	// Groups maps a group's object ID to its members, including the members
	// of nested groups.
	Groups map[string][]Member
	// PageSize is the maximum number of members on one page of a list, when
	// it is smaller than the page size requested. NextLink, when set,
	// replaces the next-page link of a list's first page.
	PageSize int
	NextLink string
	// GroupDown is the object ID of a group whose member list Graph answers
	// with 503 Service Unavailable.
	GroupDown string
	// Now is the clock used to validate the registration's client assertions
	// and to issue Graph tokens. If nil, the system clock is used.
	Now func() time.Time
	// Mailboxes maps lower-case mailbox addresses in the tenant to true for a
	// mailbox the registration may send as through an Exchange Online role.
	// Undeliverable is an address for which Exchange Online rejects every
	// message.
	Mailboxes     map[string]bool
	Undeliverable string
	// Late makes Microsoft Graph return 504 Gateway Timeout, while it is
	// true, for each message that Exchange Online or Teams takes.
	Late bool
	// Installed lists the users, by lower-case user principal name, for whom
	// the registration's Teams app is installed.
	Installed map[string]bool
	// Busy makes Teams return 429 Too Many Requests while it is true.
	Busy bool
	// Sites are the tenant's SharePoint sites. Down makes SharePoint return
	// 503 Service Unavailable while it is true, and DownFor to each request
	// whose query holds that text, such as the search for one visit's item.
	Sites   []*Site
	Down    bool
	DownFor string
	// RetryAfter, if set, is the Retry-After header of the answers of Busy,
	// Down and Late. Stalled makes Exchange Online, Teams and SharePoint
	// accept each call and never answer it, until the caller gives up; a
	// handler still waiting reads it while a test sets it, so it is atomic.
	RetryAfter string
	Stalled    atomic.Bool

	// Faults for the next ID token, one for each check the client makes.
	Audience  string // replaces the client ID in aud
	Nonce     string // replaces the sign-in's own nonce
	IssuerNow string // replaces the tenant's issuer, in the token only
	Expired   bool
	Forged    bool // signed with a key the provider does not publish
	Nameless  bool // omits the account's object ID

	key    *rsa.PrivateKey
	forged *rsa.PrivateKey

	mu    sync.Mutex
	codes map[string]pending
	// seen holds the IDs (jti) of the client assertions already accepted.
	// tokens maps each Graph token issued to the permissions it carries.
	// asked holds the counters that Asked returns.
	seen   map[string]bool
	tokens map[string][]string
	asked  map[string]int
	// sent holds the messages Exchange Online accepted, told the
	// notifications Teams accepted, and written the writes SharePoint lists
	// accepted.
	sent    []Sent
	told    []Activity
	written []Written
}

// pending is a sign-in between the authorization redirect and the
// redemption of its code.
type pending struct {
	nonce     string
	challenge string
}

// keys generates the two key pairs once per process, because a test run
// creates many providers and RSA key generation is slow.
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

// New returns a provider for a tenant with one app registration.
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

// Login returns the sign-in endpoint and Graph the Microsoft Graph endpoint:
// the two endpoints that define a cloud.
func (p *Provider) Login() string { return p.Base }
func (p *Provider) Graph() string { return p.Base + "/graph" }

// Teams returns the base URL of the stand-in's Teams, which every link into
// Teams starts with.
func (p *Provider) Teams() string { return p.Base + "/teams" }

// Issuer returns the issuer of the tenant's ID tokens.
func (p *Provider) Issuer() string {
	return p.Base + "/" + p.Tenant + "/v2.0"
}

func (p *Provider) tokenURL() string {
	return p.Base + "/" + p.Tenant + "/oauth2/v2.0/token"
}

// Handler returns an HTTP handler for the stand-in's routes.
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

// page returns one page of a list as Graph answers it: the items from the
// request's skip token on, at most size of them, and the link to the next
// page while there is one. self is the address of the list.
func page[T any](all []T, r *http.Request, size int, self string) map[string]any {
	q := r.URL.Query()
	from, _ := strconv.Atoi(q.Get("$skiptoken"))
	from = min(max(from, 0), len(all))
	to := min(from+size, len(all))
	one := map[string]any{"value": all[from:to]}
	if to < len(all) {
		q.Set("$skiptoken", strconv.Itoa(to))
		one["@odata.nextLink"] = self + "?" + q.Encode()
	}
	return one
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

// authorize signs the browser in immediately and redirects it back with an
// authorization code. It requires everything a well-behaved client sends:
// the registered redirect URI, a state, a nonce and a PKCE challenge.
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

// token issues tokens to the registration after it authenticates with its
// certificate. It issues an ID token for a sign-in's code (once per code,
// and only with the sign-in's PKCE verifier), and an app-only Graph token
// for the client credentials grant.
func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("tenant") != p.Tenant {
		p.refuseToken(w, http.StatusBadRequest, "invalid_request", "the tenant was not found")
		return
	}
	// This registration has no client secret, so a request with one fails.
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

// idToken redeems a sign-in's authorization code for its ID token.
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

// sign256 returns a compact JWT signed with RS256.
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
