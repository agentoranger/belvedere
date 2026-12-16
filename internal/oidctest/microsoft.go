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

// What the stand-in is of Microsoft 365 beside the sign-in: the check of
// the proof a registration sends in place of a secret, the token for Graph
// in the registration's own name, and the part of Microsoft Graph that says
// who is in a group, the part that sends a message as a mailbox, the part
// that notifies a person in Teams, and, in a file of its own, the part that
// keeps the lists of SharePoint. It refuses what Microsoft refuses,
// so that what works here is asked as Microsoft wants it asked.

// Member is a person in a group of the stand-in's tenant.
type Member struct {
	ID, Name, UPN string
	// Mail is the person's address, which Microsoft Graph gives as null for
	// someone without a mailbox.
	Mail string
}

// ObjectID is the object ID the stand-in's tenant gives the account of a
// user principal name: always the same one for a name.
func ObjectID(upn string) string {
	sum := sha256.Sum256([]byte(upn))
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// Person is the member that the account of a user principal name is.
func Person(upn, name string) Member {
	return Member{ID: ObjectID(upn), Name: name, UPN: upn, Mail: upn}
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

func (p *Provider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Asked returns how often something was asked of the stand-in: "token" for
// a token that was given, "refused" for one that was not, "members" and
// "membership" for the two reads of Graph, and "mail" for a message handed
// over, taken or not.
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
	list := make([]map[string]any, 0, to-from)
	for _, person := range people[from:to] {
		one := map[string]any{"id": person.ID, "displayName": person.Name, "userPrincipalName": person.UPN, "mail": nil}
		if person.Mail != "" {
			one["mail"] = person.Mail
		}
		list = append(list, one)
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

// MailSend is the permission of Microsoft Graph to send as every mailbox
// of a tenant. A registration that follows the guide does not hold it: it
// is given Exchange Online's role for one mailbox, which no token names.
const MailSend = "Mail.Send"

// TeamsActivitySend is the permission of Microsoft Graph to notify
// everyone in the tenant's Teams. A registration that follows the guide
// does not hold it: its Teams app has the right for whoever it is
// installed for.
const TeamsActivitySend = "TeamsActivity.Send"

// Sent is a message Exchange Online took, to send as a mailbox.
type Sent struct {
	Mailbox string
	// To is the address of the message's To header, and Message the message
	// as it was handed over.
	To      string
	Message []byte
}

// Mail returns the messages Exchange Online took, in order.
func (p *Provider) Mail() []Sent {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.sent)
}

// sendMail takes a whole message, as MIME in base64, to send as a mailbox:
// Graph's sendMail in the form that takes a message as it is. Exchange
// Online lets the registration send as a mailbox it was given the role for,
// and as any where it holds Graph's own permission for all of them.
func (p *Provider) sendMail(w http.ResponseWriter, r *http.Request) {
	p.count("mail")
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
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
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
	w.WriteHeader(http.StatusAccepted)
}

// Activity is a notification Teams took for a person.
type Activity struct {
	// Person is the user principal name of whoever it is for.
	Person string
	// Kind is the activity type, Values what stands in its words, Topic
	// what it is about with the link into Teams beside it, and Preview its
	// line of text.
	Kind    string
	Values  map[string]string
	Topic   string
	Link    string
	Preview string
}

// Activities returns the notifications Teams took, in order.
func (p *Provider) Activities() []Activity {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.told)
}

// notify takes a notification for the activity feed of a person, who is
// named by their object ID or their user principal name. The right to send
// it is the app's own, of the people it is installed for: the token names
// no permission for it, and one that names Graph's permission for everyone
// reaches everyone.
func (p *Provider) notify(w http.ResponseWriter, r *http.Request) {
	p.count("teams")
	if !p.allowed(w, r) {
		return
	}
	if p.Busy {
		refuseGraph(w, http.StatusTooManyRequests, "TooManyRequests", "Too many requests.")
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
	w.WriteHeader(http.StatusNoContent)
}
