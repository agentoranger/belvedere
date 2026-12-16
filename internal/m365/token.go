package m365

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// AssertionType is what a token request calls the proof Assertion signs.
const AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// The most that is read of one answer.
const maxAnswer = 4 << 20

// How long before its end a token is no longer used: a call that starts
// with it should end with it.
const tokenMargin = 5 * time.Minute

func encode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// Assertion signs the proof that takes the place of a client secret: a
// statement, good for five minutes and for the one token endpoint named,
// that whoever sends it holds the key of a certificate the registration was
// given. A sign-in redeems its code with one.
func (s *Service) Assertion(audience string) (string, error) {
	s.mu.Lock()
	settings, current := s.settings, s.current
	s.mu.Unlock()
	if !settings.entered() || current == nil {
		return "", ErrNotSetUp
	}
	return assert(current, settings.ClientID, audience, s.now())
}

// assert writes the statement as a JWT signed PS256, with the certificate
// named by its SHA-256 thumbprint, which is how Entra ID asks for it.
func assert(c *credential, client, audience string, now time.Time) (string, error) {
	thumbprint := sha256.Sum256(c.cert.Raw)
	header, err := json.Marshal(map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": encode(thumbprint[:])})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(map[string]any{
		"aud": audience, "iss": client, "sub": client, "jti": rand.Text(),
		// A minute back, against a clock that runs ahead of Microsoft's.
		"nbf": now.Add(-time.Minute).Unix(), "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		return "", err
	}
	signed := encode(header) + "." + encode(claims)
	digest := sha256.Sum256([]byte(signed))
	signature, err := c.key.Sign(rand.Reader, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil {
		return "", err
	}
	return signed + "." + encode(signature), nil
}

// Grant is what Microsoft's last token said of the registration.
type Grant struct {
	// At is when the token was given; zero while none was since the start or
	// since the registration changed.
	At time.Time
	// Permissions are the application permissions the token names, in order.
	// Named is false where the token could not be read for them.
	Permissions []string
	Named       bool
}

// Grant returns what Microsoft's last token said of the registration.
func (s *Service) Grant() Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.grant
}

// permissions reads the application permissions out of a token for Graph.
// The token is Graph's to check, and nothing here trusts what it says: it
// is read to tell an Administrator what the registration was granted,
// which no call the registration is allowed to make would answer.
func permissions(token string) ([]string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, false
	}
	var claims struct {
		Roles []string `json:"roles"`
	}
	if json.Unmarshal(body, &claims) != nil {
		return nil, false
	}
	slices.Sort(claims.Roles)
	return claims.Roles, true
}

// Token returns a token for Microsoft Graph in the registration's own name,
// asking for one where the last has ended. A certificate that waits to take
// over is tried first, and takes over as soon as Microsoft gives a token
// for it; until it is uploaded Microsoft refuses it, and the one in use
// answers.
func (s *Service) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	settings, current, next, token := s.settings, s.current, s.next, s.token
	fresh := token != "" && s.now().Before(s.until)
	s.mu.Unlock()
	if fresh {
		return token, nil
	}
	if !settings.entered() || current == nil {
		return "", ErrNotSetUp
	}
	if next != nil {
		token, life, err := s.ask(ctx, settings, next)
		if err == nil {
			if err := s.promote(next); err != nil {
				return "", err
			}
			return s.keep(settings, token, life), nil
		}
		if _, refused := errors.AsType[*Refused](err); !refused {
			return "", err
		}
	}
	token, life, err := s.ask(ctx, settings, current)
	if err != nil {
		return "", err
	}
	return s.keep(settings, token, life), nil
}

// Check asks Microsoft for a token now, whatever the last one's age, so
// that an Administrator who changed the registration sees what came of it.
func (s *Service) Check(ctx context.Context) error {
	s.forget()
	_, err := s.Token(ctx)
	return err
}

func (s *Service) forget() {
	s.mu.Lock()
	s.token = ""
	s.mu.Unlock()
}

// keep holds a token for the calls that follow, unless the registration
// changed while it was asked for.
func (s *Service) keep(asked Settings, token string, life time.Duration) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settings == asked {
		now := s.now()
		s.token, s.until = token, now.Add(life-tokenMargin)
		s.grant = Grant{At: now}
		s.grant.Permissions, s.grant.Named = permissions(token)
	}
	return token
}

// ask trades a proof signed with one credential for a token.
func (s *Service) ask(ctx context.Context, settings Settings, c *credential) (string, time.Duration, error) {
	endpoint := settings.tokenURL()
	assertion, err := assert(c, settings.ClientID, endpoint, s.now())
	if err != nil {
		return "", 0, err
	}
	// The permissions are the registration's own, granted in the tenant: the
	// request names Graph and nothing narrower.
	_, graph := settings.addresses()
	resource, err := url.Parse(graph)
	if err != nil {
		return "", 0, err
	}
	form := url.Values{
		"grant_type": {"client_credentials"}, "client_id": {settings.ClientID},
		"scope":                 {resource.Scheme + "://" + resource.Host + "/.default"},
		"client_assertion_type": {AssertionType}, "client_assertion": {assertion},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var answer struct {
		Token       string `json:"access_token"`
		Seconds     int64  `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	status, err := s.send(request, &answer)
	switch {
	case err != nil:
		return "", 0, err
	case status != http.StatusOK:
		return "", 0, refusal(status, answer.Error, answer.Description)
	case answer.Token == "" || answer.Seconds <= 0:
		return "", 0, unavailable(errors.New("the token endpoint answered without a token"))
	}
	return answer.Token, time.Duration(answer.Seconds) * time.Second, nil
}

// refusal sorts an answer that is not what was asked for: a 4xx is
// Microsoft's refusal, with its reason, and anything else is Microsoft not
// being there for now.
func refusal(status int, code, detail string) error {
	detail, _, _ = strings.Cut(strings.TrimSpace(detail), "\n")
	detail = strings.TrimSpace(detail)
	if len(detail) > 300 {
		detail = detail[:300]
	}
	refused := &Refused{Status: status, Code: code, Detail: detail}
	if status < 400 || status >= 500 || status == http.StatusTooManyRequests {
		// In words alone: whoever asks whether Microsoft refused is not to
		// find a refusal inside an outage.
		return unavailable(errors.New(refused.Error()))
	}
	return refused
}

// send makes one request and reads its answer, which is JSON or nothing.
func (s *Service) send(request *http.Request, into any) (int, error) {
	response, err := s.client.Do(request)
	if err != nil {
		// The error names the address asked, which can hold a person's name
		// in the directory: what went wrong is kept, and the address is not.
		if asked, is := errors.AsType[*url.Error](err); is {
			err = fmt.Errorf("%s: %w", asked.Op, asked.Err)
		}
		return 0, unavailable(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer+1))
	if err != nil {
		return 0, unavailable(err)
	}
	if len(body) > maxAnswer {
		return 0, unavailable(fmt.Errorf("an answer of more than %d bytes", maxAnswer))
	}
	if body = bytes.TrimSpace(body); len(body) > 0 {
		if err := json.Unmarshal(body, into); err != nil {
			// A refusal says why in its status where its body says nothing.
			if response.StatusCode >= 400 {
				return response.StatusCode, nil
			}
			return 0, unavailable(fmt.Errorf("an answer that is not JSON: %w", err))
		}
	}
	return response.StatusCode, nil
}
