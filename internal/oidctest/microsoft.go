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
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The Microsoft 365 stand-in apart from sign-in: the client assertion, the
// app-only Graph token, and the Graph endpoints for group membership, mail
// and Teams (SharePoint is in sharepoint.go). It rejects what Microsoft
// rejects, so a request that works here is formed as Microsoft requires.

// Member is a user in a group of the stand-in's tenant.
type Member struct {
	ID, Name, UPN string
	// Mail is the user's email address. Microsoft Graph returns null for a
	// user without a mailbox.
	Mail string
}

// ObjectID returns the object ID of the account with a user principal name
// in the stand-in's tenant, derived from the name.
func ObjectID(upn string) string {
	sum := sha256.Sum256([]byte(upn))
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// Person returns the group member for the account with a user principal
// name.
func Person(upn, name string) Member {
	return Member{ID: ObjectID(upn), Name: name, UPN: upn, Mail: upn}
}

// The two Microsoft Graph application permissions that the group
// membership reads require.
const (
	GroupMemberReadAll = "GroupMember.Read.All"
	UserReadBasicAll   = "User.ReadBasic.All"
)

// credential generates one key and its certificate once per process, for
// the same reason as keys.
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

// Credential returns a private key and its certificate as PEM, key first: an
// app registration's credential, shared because key generation is slow.
// Returned from Certificate, it is also the certificate uploaded to the
// stand-in's registration.
func Credential() ([]byte, error) {
	return credential()
}

// registered parses the certificates uploaded to the registration.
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

func (p *Provider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Asked returns the number of requests of one kind the stand-in received:
// "token" for Graph tokens issued, "refused" for token requests rejected,
// "members" and "membership" for the two Graph group reads, "mail" for
// messages and "teams" for notifications submitted, accepted or not,
// "sharepoint" for requests to SharePoint, and "stalled" for the calls that
// Stalled left without an answer.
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

// proved validates the client assertion that a token request carries
// instead of a secret, as Entra ID does. The assertion must be signed with
// PS256 by the key of an uploaded certificate, identified by its SHA-256
// thumbprint. It must be addressed to this token endpoint, issued by this
// client, currently valid, and not used before.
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

// refuseToken rejects a token request with an error response in Entra ID's
// format.
func (p *Provider) refuseToken(w http.ResponseWriter, code int, word, why string) {
	p.count("refused")
	answer(w, code, map[string]string{"error": word, "error_description": "AADSTS0: " + why + "\r\nTrace ID: stand-in"})
}

// appToken issues the registration an app-only token for Graph.
func (p *Provider) appToken(w http.ResponseWriter, r *http.Request) {
	resource, err := url.Parse(p.Graph())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if r.PostFormValue("scope") != resource.Scheme+"://"+resource.Host+"/.default" {
		p.refuseToken(w, http.StatusBadRequest, "invalid_scope", "the scope is not Graph's default")
		return
	}
	now := p.now()
	token, err := sign256(p.key, map[string]any{
		"aud": resource.Scheme + "://" + resource.Host, "iss": p.Base + "/" + p.Tenant + "/", "appid": p.ClientID, "tid": p.Tenant,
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

// refuseGraph rejects a call with an error response in Microsoft Graph's
// format.
func refuseGraph(w http.ResponseWriter, code int, word, why string) {
	answer(w, code, map[string]any{"error": map[string]string{"code": word, "message": why}})
}

// unwell answers a call to one of the services as a service in trouble
// does, and reports whether it did: while Stalled it never answers, and
// while out it refuses the call with the status and code given, with
// RetryAfter if it is set.
func (p *Provider) unwell(w http.ResponseWriter, r *http.Request, out bool, code int, word string) bool {
	switch {
	case p.Stalled.Load():
		p.count("stalled")
		// The server notices a caller that gave up only once the request's
		// body has been read, so the body is read before the wait. A handler
		// that returned would answer 200, which a caller that is just giving
		// up may still take.
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
		panic(http.ErrAbortHandler)
	case out:
		if p.RetryAfter != "" {
			w.Header().Set("Retry-After", p.RetryAfter)
		}
		refuseGraph(w, code, word, "The service is temporarily unavailable.")
	default:
		return false
	}
	return true
}

// allowed reports whether a Graph call carries a token that the stand-in
// issued, with the permissions the call requires. Otherwise it writes the
// error response and returns false.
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

// members lists the user members of a group, one page at a time.
func (p *Provider) members(w http.ResponseWriter, r *http.Request) {
	p.count("members")
	if !p.allowed(w, r, GroupMemberReadAll, UserReadBasicAll) {
		return
	}
	q := r.URL.Query()
	// The type cast to users in the path makes this an advanced query. Graph
	// accepts it only with $count=true and the ConsistencyLevel: eventual
	// header.
	if q.Get("$count") != "true" || r.Header.Get("ConsistencyLevel") != "eventual" {
		refuseGraph(w, http.StatusBadRequest, "Request_UnsupportedQuery", "The specified filter to the reference property query is currently not supported.")
		return
	}
	if p.GroupDown != "" && r.PathValue("group") == p.GroupDown {
		refuseGraph(w, http.StatusServiceUnavailable, "serviceNotAvailable", "The service is temporarily unavailable.")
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
	list := make([]map[string]any, 0, len(people))
	for _, person := range people {
		one := map[string]any{"id": person.ID, "displayName": person.Name, "userPrincipalName": person.UPN, "mail": nil}
		if person.Mail != "" {
			one["mail"] = person.Mail
		}
		list = append(list, one)
	}
	found := page(list, r, size, p.Graph()+r.URL.Path[len("/graph"):])
	if from, _ := strconv.Atoi(q.Get("$skiptoken")); p.NextLink != "" && (from <= 0 || len(people) == 0) {
		found["@odata.nextLink"] = p.NextLink
	}
	answer(w, http.StatusOK, found)
}

// membership returns which of the requested groups contain a user.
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

// MailSend is the Microsoft Graph permission to send as any mailbox in a
// tenant. A registration set up as the guide describes has instead an
// Exchange Online role for one mailbox, which appears in no token.
const MailSend = "Mail.Send"

// TeamsActivitySend is the Microsoft Graph permission to send Teams
// notifications to every user in the tenant. A registration set up as the
// guide describes has instead a Teams app that may notify the users it is
// installed for.
const TeamsActivitySend = "TeamsActivity.Send"

// Sent is a message that Exchange Online accepted for sending as a mailbox.
type Sent struct {
	Mailbox string
	// To is the address in the message's To header, and Message is the
	// message as submitted.
	To      string
	Message []byte
}

// Mail returns the messages Exchange Online accepted, in order.
func (p *Provider) Mail() []Sent {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.sent)
}

// sendMail accepts a complete MIME message, base64-encoded, to send as a
// mailbox: the MIME form of Graph's sendMail. Exchange Online allows the
// registration to send as a mailbox it has the role for, or as any mailbox
// if it has the Graph permission Mail.Send.
func (p *Provider) sendMail(w http.ResponseWriter, r *http.Request) {
	p.count("mail")
	// Read before any refusal: a message's connection is closed after the
	// answer, and a caller still writing to it would not see the answer.
	body, unread := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if !p.allowed(w, r) {
		return
	}
	mailbox := strings.ToLower(r.PathValue("mailbox"))
	may, known := p.Mailboxes[mailbox]
	switch {
	case !known:
		refuseGraph(w, http.StatusNotFound, "ErrorInvalidUser", "The requested user '"+mailbox+"' is invalid.")
		return
	case !may && !slices.Contains(p.Permissions, MailSend):
		refuseGraph(w, http.StatusForbidden, "ErrorAccessDenied", "Access is denied. Check credentials and try again.")
		return
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "text/plain" {
		refuseGraph(w, http.StatusBadRequest, "BadRequest", "A message in MIME format is sent as text/plain.")
		return
	}
	if unread != nil {
		refuseGraph(w, http.StatusRequestEntityTooLarge, "ErrorMessageSizeExceeded", "The message exceeds the maximum supported size.")
		return
	}
	message, err := base64.StdEncoding.DecodeString(string(body))
	if err != nil {
		refuseGraph(w, http.StatusBadRequest, "ErrorMimeContentInvalidBase64String", "Invalid base64 string for MIME content.")
		return
	}
	read, err := mail.ReadMessage(strings.NewReader(string(message)))
	if err != nil {
		refuseGraph(w, http.StatusBadRequest, "ErrorMimeContentInvalid", "Invalid MIME content.")
		return
	}
	to, err := mail.ParseAddress(read.Header.Get("To"))
	if err != nil || strings.EqualFold(to.Address, p.Undeliverable) {
		refuseGraph(w, http.StatusBadRequest, "ErrorInvalidRecipients", "At least one recipient is not valid.")
		return
	}
	p.mu.Lock()
	p.sent = append(p.sent, Sent{Mailbox: mailbox, To: to.Address, Message: message})
	p.mu.Unlock()
	if !p.unwell(w, r, p.Late, http.StatusGatewayTimeout, "UnknownError") {
		w.WriteHeader(http.StatusAccepted)
	}
}

// Activity is a notification that Teams accepted for a user.
type Activity struct {
	// Person is the user principal name of the recipient.
	Person string
	// Kind is the activity type. Values holds the template parameters.
	// Topic is the topic text, and Link the topic's URL into Teams. Preview
	// is the preview text.
	Kind    string
	Values  map[string]string
	Topic   string
	Link    string
	Preview string
}

// Activities returns the notifications Teams accepted, in order.
func (p *Provider) Activities() []Activity {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.told)
}

// notify accepts a notification for the activity feed of a user named by
// object ID or user principal name. The app may notify the users it is
// installed for, which no token shows; TeamsActivity.Send allows every user.
func (p *Provider) notify(w http.ResponseWriter, r *http.Request) {
	p.count("teams")
	if !p.allowed(w, r) {
		return
	}
	if p.Busy && p.unwell(w, r, true, http.StatusTooManyRequests, "TooManyRequests") {
		return
	}
	named := r.PathValue("person")
	var person *Member
	for _, group := range p.Groups {
		for _, member := range group {
			if strings.EqualFold(member.ID, named) || strings.EqualFold(member.UPN, named) {
				person = &member
			}
		}
	}
	if person == nil {
		refuseGraph(w, http.StatusNotFound, "NotFound", "The recipient was not found.")
		return
	}
	var asked struct {
		Topic struct {
			Source string `json:"source"`
			Value  string `json:"value"`
			Link   string `json:"webUrl"`
		} `json:"topic"`
		Kind    string `json:"activityType"`
		Preview struct {
			Content string `json:"content"`
		} `json:"previewText"`
		Values []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"templateParameters"`
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" ||
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&asked) != nil {
		refuseGraph(w, http.StatusBadRequest, "BadRequest", "The request body is not JSON.")
		return
	}
	switch {
	case asked.Topic.Source != "text" || asked.Topic.Value == "":
		refuseGraph(w, http.StatusBadRequest, "BadRequest", "A topic in words has the source text and a value.")
		return
	case !strings.HasPrefix(asked.Topic.Link, p.Teams()+"/l/"):
		refuseGraph(w, http.StatusBadRequest, "BadRequest", "The webUrl of a topic in words must start with the Microsoft Teams domain.")
		return
	case asked.Kind == "" || asked.Preview.Content == "":
		refuseGraph(w, http.StatusBadRequest, "BadRequest", "A notification has an activity type and a preview.")
		return
	case !p.Installed[strings.ToLower(person.UPN)] && !slices.Contains(p.Permissions, TeamsActivitySend):
		refuseGraph(w, http.StatusForbidden, "Forbidden", "Application with AAD App Id '"+p.ClientID+"' is not authorized to generate notifications about '"+asked.Topic.Value+"' to the recipient.")
		return
	}
	told := Activity{Person: person.UPN, Kind: asked.Kind, Values: map[string]string{}, Topic: asked.Topic.Value, Link: asked.Topic.Link, Preview: asked.Preview.Content}
	for _, value := range asked.Values {
		told.Values[value.Name] = value.Value
	}
	p.mu.Lock()
	p.told = append(p.told, told)
	p.mu.Unlock()
	if !p.unwell(w, r, p.Late, http.StatusGatewayTimeout, "UnknownError") {
		w.WriteHeader(http.StatusNoContent)
	}
}
