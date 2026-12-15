package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// What the stand-in is of Microsoft 365 beside the sign-in: the token
// endpoint a registration proves itself to with its certificate, and the
// part of Microsoft Graph that says who is in a group. It refuses what
// Microsoft refuses, so that what works here is asked as Microsoft wants it
// asked.

// Member is a person in a group of the stand-in's tenant.
type Member struct {
	ID, Name, UPN string
}

// ObjectID is the object ID the stand-in's tenant gives the account of a
// user principal name: always the same one for a name.
func ObjectID(upn string) string {
	sum := sha256.Sum256([]byte(upn))
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// Person is the member that the account of a user principal name is.
func Person(upn, name string) Member {
	return Member{ID: ObjectID(upn), Name: name, UPN: upn}
}

// The two application permissions the reads of a group take, as Microsoft
// Graph names them.
const (
	GroupMemberReadAll = "GroupMember.Read.All"
	UserReadBasicAll   = "User.ReadBasic.All"
)

// credential makes one key and its certificate for the whole process, as
// the key pairs of the provider are made once.
var credential = sync.OnceValues(func() ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "a registration's credential"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...), nil
})

// Credential returns a key and the certificate that names it, as PEM, the
// key first: what a registration keeps as its credential. A test that has
// no use for making one writes this in its place, since a key takes a
// moment to make. Given to Certificate, it is also what the stand-in's
// registration holds.
func Credential() ([]byte, error) {
	return credential()
}

// registered reads the certificates that were uploaded to the registration.
func (p *Provider) registered() []*x509.Certificate {
	if p.Certificate == nil {
		return nil
	}
	var list []*x509.Certificate
	for text := p.Certificate(); ; {
		var block *pem.Block
		if block, text = pem.Decode(text); block == nil {
			return list
		}
		if cert, err := x509.ParseCertificate(block.Bytes); block.Type == "CERTIFICATE" && err == nil {
			list = append(list, cert)
		}
	}
}

// Login is where the stand-in signs in, and Graph where its Microsoft Graph
// is: the two addresses of a cloud.
func (p *Provider) Login() string { return p.Issuer }
func (p *Provider) Graph() string { return p.Issuer + "/graph" }

func (p *Provider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// tokenURL is where the tenant's tokens are given.
func (p *Provider) tokenURL() string {
	return p.Issuer + "/" + p.Tenant + "/oauth2/v2.0/token"
}

// Asked returns how often something was asked of the stand-in: "token" for
// a token that was given, "refused" for one that was not, "members" and
// "membership" for the two reads of Graph.
func (p *Provider) Asked(what string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked[what]
}

func (p *Provider) count(what string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked[what]++
}

const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// proved checks the proof a request for a token carries in place of a
// secret, as Entra ID does: signed PS256 by the key of a certificate that
// was uploaded, named by its SHA-256 thumbprint, for this token endpoint,
// by this client, good now, and not seen before.
func (p *Provider) proved(r *http.Request) error {
	if r.PostFormValue("client_id") != p.ClientID {
		return errors.New("the client is not the registration")
	}
	if r.PostFormValue("client_assertion_type") != assertionType {
		return errors.New("the request carries no client assertion")
	}
	parts := strings.Split(r.PostFormValue("client_assertion"), ".")
	if len(parts) != 3 {
		return errors.New("the client assertion is no JWT")
	}
	var raw [3][]byte
	for i, part := range parts {
		var err error
		if raw[i], err = base64.RawURLEncoding.DecodeString(part); err != nil {
			return errors.New("the client assertion is not base64url")
		}
	}
	var header struct {
		Algorithm  string `json:"alg"`
		Type       string `json:"typ"`
		Thumbprint string `json:"x5t#S256"`
	}
	if json.Unmarshal(raw[0], &header) != nil || header.Algorithm != "PS256" || header.Type != "JWT" {
		return errors.New("the client assertion is not a JWT signed PS256")
	}
	var cert *x509.Certificate
	for _, uploaded := range p.registered() {
		if sum := sha256.Sum256(uploaded.Raw); encode(sum[:]) == header.Thumbprint {
			cert = uploaded
		}
	}
	if cert == nil {
		return errors.New("the key was not found: no uploaded certificate has the assertion's thumbprint")
	}
	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return errors.New("the certificate's key is not RSA")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPSS(public, crypto.SHA256, digest[:], raw[2], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
		return errors.New("the client assertion's signature is not the certificate's")
	}
	var claims struct {
		Audience  string `json:"aud"`
		Issuer    string `json:"iss"`
		Subject   string `json:"sub"`
		ID        string `json:"jti"`
		NotBefore int64  `json:"nbf"`
		Expires   int64  `json:"exp"`
	}
	now := p.now().Unix()
	switch {
	case json.Unmarshal(raw[1], &claims) != nil:
		return errors.New("the client assertion's claims cannot be read")
	case claims.Audience != p.tokenURL():
		return errors.New("the client assertion is for " + claims.Audience)
	case claims.Issuer != p.ClientID || claims.Subject != p.ClientID:
		return errors.New("the client assertion is not the registration's own")
	case claims.NotBefore > now || claims.Expires <= now || claims.Expires-claims.NotBefore > 10*60:
		return errors.New("the client assertion is not good now, or for too long")
	case claims.ID == "":
		return errors.New("the client assertion has no ID")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen[claims.ID] {
		return errors.New("the client assertion was used before")
	}
	p.seen[claims.ID] = true
	return nil
}

// refuseToken answers a request for a token as Entra ID words a refusal.
func (p *Provider) refuseToken(w http.ResponseWriter, code int, word, why string) {
	p.count("refused")
	answer(w, code, map[string]string{"error": word, "error_description": "AADSTS0: " + why + "\r\nTrace ID: stand-in"})
}

// appToken gives the registration a token for Graph in its own name.
func (p *Provider) appToken(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("tenant") != p.Tenant {
		p.refuseToken(w, http.StatusBadRequest, "invalid_request", "the tenant was not found")
		return
	}
	if err := p.proved(r); err != nil {
		p.refuseToken(w, http.StatusUnauthorized, "invalid_client", err.Error())
		return
	}
	resource, err := url.Parse(p.Graph())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	switch {
	case r.PostFormValue("grant_type") != "client_credentials":
		p.refuseToken(w, http.StatusBadRequest, "unsupported_grant_type", "the stand-in gives this endpoint's tokens for client credentials")
		return
	case r.PostFormValue("scope") != resource.Scheme+"://"+resource.Host+"/.default":
		p.refuseToken(w, http.StatusBadRequest, "invalid_scope", "the scope is not Graph's default")
		return
	}
	now := p.now()
	token, err := sign256(p.key, map[string]any{
		"aud": resource.Scheme + "://" + resource.Host, "iss": p.Issuer + "/" + p.Tenant + "/", "appid": p.ClientID, "tid": p.Tenant,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "roles": p.Permissions, "uti": rand.Text(),
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	p.mu.Lock()
	p.tokens[token] = slices.Clone(p.Permissions)
	p.asked["token"]++
	p.mu.Unlock()
	answer(w, http.StatusOK, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": 3599})
}

// refuseGraph answers a call as Microsoft Graph words a refusal.
func refuseGraph(w http.ResponseWriter, code int, word, why string) {
	answer(w, code, map[string]any{"error": map[string]string{"code": word, "message": why}})
}

// allowed answers whether a call to Graph carries a token the stand-in
// gave, with the permissions the call takes, and refuses it otherwise.
func (p *Provider) allowed(w http.ResponseWriter, r *http.Request, needs ...string) bool {
	token, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	p.mu.Lock()
	held, known := p.tokens[token]
	p.mu.Unlock()
	if !bearer || !known {
		refuseGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "The access token is not one this tenant gave.")
		return false
	}
	for _, need := range needs {
		if !slices.Contains(held, need) {
			refuseGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
			return false
		}
	}
	return true
}

// members lists the people of a group, a page at a time.
func (p *Provider) members(w http.ResponseWriter, r *http.Request) {
	p.count("members")
	if !p.allowed(w, r, GroupMemberReadAll, UserReadBasicAll) {
		return
	}
	q := r.URL.Query()
	// The cast to people in the path is an advanced query: Graph takes it
	// with the count and the header, and not without.
	if q.Get("$count") != "true" || r.Header.Get("ConsistencyLevel") != "eventual" {
		refuseGraph(w, http.StatusBadRequest, "Request_UnsupportedQuery", "The specified filter to the reference property query is currently not supported.")
		return
	}
	people, known := p.Groups[r.PathValue("group")]
	if !known {
		refuseGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "Resource '"+r.PathValue("group")+"' does not exist.")
		return
	}
	size, err := strconv.Atoi(q.Get("$top"))
	if err != nil || size < 1 || size > 999 {
		size = 100
	}
	if p.PageSize > 0 {
		size = min(size, p.PageSize)
	}
	from, _ := strconv.Atoi(q.Get("$skiptoken"))
	from = min(max(from, 0), len(people))
	to := min(from+size, len(people))
	list := make([]map[string]string, 0, to-from)
	for _, person := range people[from:to] {
		list = append(list, map[string]string{"id": person.ID, "displayName": person.Name, "userPrincipalName": person.UPN})
	}
	page := map[string]any{"value": list}
	switch {
	case p.NextLink != "" && from == 0:
		page["@odata.nextLink"] = p.NextLink
	case to < len(people):
		q.Set("$skiptoken", strconv.Itoa(to))
		page["@odata.nextLink"] = p.Graph() + r.URL.Path[len("/graph"):] + "?" + q.Encode()
	}
	answer(w, http.StatusOK, page)
}

// membership answers which of the groups asked about hold a person.
func (p *Provider) membership(w http.ResponseWriter, r *http.Request) {
	p.count("membership")
	if !p.allowed(w, r, GroupMemberReadAll, UserReadBasicAll) {
		return
	}
	var asked struct {
		Groups []string `json:"groupIds"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&asked) != nil || len(asked.Groups) == 0 || len(asked.Groups) > 20 {
		refuseGraph(w, http.StatusBadRequest, "Request_BadRequest", "Between one and twenty group IDs are asked about.")
		return
	}
	in := []string{}
	for _, group := range asked.Groups {
		if slices.ContainsFunc(p.Groups[group], func(m Member) bool { return m.ID == r.PathValue("person") }) {
			in = append(in, group)
		}
	}
	answer(w, http.StatusOK, map[string]any{"value": in})
}
