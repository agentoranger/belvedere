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

	"github.com/agentoranger/belvedere/internal/pace"
)

// AssertionType is the client_assertion_type value of a token request that
// carries an assertion from Assertion.
const AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// maxAnswer is the maximum number of bytes read from one response.
const maxAnswer = 4 << 20

// tokenMargin is how long before its expiry a token stops being used, so
// that a call started with a token can finish before the token expires.
const tokenMargin = 5 * time.Minute

func encode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// Assertion signs a client assertion, used in place of a client secret,
// valid for five minutes and only at the token endpoint audience. A sign-in
// uses one to redeem its authorization code.
func (s *Service) Assertion(audience string) (string, error) {
	s.mu.Lock()
	settings, current := s.settings, s.current
	s.mu.Unlock()
	if !settings.entered() || current == nil {
		return "", ErrNotSetUp
	}
	return assert(current, settings.ClientID, audience, s.now())
}

// assert writes the assertion as a JWT signed with PS256 and identifies the
// certificate by its SHA-256 thumbprint, as Entra ID requires.
func assert(c *credential, client, audience string, now time.Time) (string, error) {
	thumbprint := sha256.Sum256(c.cert.Raw)
	header, err := json.Marshal(map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": encode(thumbprint[:])})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(map[string]any{
		"aud": audience, "iss": client, "sub": client, "jti": rand.Text(),
		// One minute in the past, in case the local clock runs ahead of
		// Microsoft's.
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

// Grant describes the registration as seen in the last token from Microsoft.
type Grant struct {
	// At is when the token was issued. It is zero if no token has been
	// issued since startup or since the registration changed.
	At time.Time
	// Permissions are the application permissions in the token, sorted.
	// Named is false if the token could not be parsed for them.
	Permissions []string
	Named       bool
}

// Grant returns the registration's grant from the last token.
func (s *Service) Grant() Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.grant
}

// permissions reads the roles claim of a Graph token, unverified, only to
// show an Administrator what was granted: no permitted call returns that.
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

// Token returns an app-only Graph access token, requesting a new one when
// the cached one has expired. A pending certificate is tried first and
// promoted once Microsoft accepts it; until then the current one is used.
func (s *Service) Token(ctx context.Context) (string, error) {
	// Read first, so a failure counted from here on is one this caller
	// waited for.
	failed := s.failed.Load()
	if token, fresh := s.cached(); fresh {
		return token, nil
	}
	// Concurrent callers share one request: the others wait and take its
	// token, or its error, since Microsoft would answer each the same.
	if err := s.queue(ctx); err != nil {
		return "", err
	}
	defer s.leave()
	if token, fresh := s.cached(); fresh {
		return token, nil
	}
	if s.failed.Load() != failed {
		return "", s.failure
	}
	return s.request(ctx)
}

// cached returns the token of an earlier request, and whether it can still
// be used.
func (s *Service) cached() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.token, s.token != "" && s.now().Before(s.until)
}

// queue waits until no other caller is requesting a token, or until ctx
// ends. A caller that it lets through calls leave when done.
func (s *Service) queue(ctx context.Context) error {
	select {
	case s.asking <- struct{}{}:
		return nil
	case <-ctx.Done():
		return unavailable(ctx.Err())
	}
}

func (s *Service) leave() {
	<-s.asking
}

// tokenPatience is how long one token request may take, whichever
// certificates it tries. The caller's own deadline may end it sooner.
const tokenPatience = 15 * time.Second

// request asks Microsoft for a token and caches it. The caller holds
// asking.
func (s *Service) request(ctx context.Context) (_ string, err error) {
	defer func() {
		// A request cut off by its caller says nothing about Microsoft, so
		// no other caller takes its error; one that timed out does.
		if err != nil && ctx.Err() == nil {
			s.failure = err
			s.failed.Add(1)
		}
	}()
	s.mu.Lock()
	settings, current, next := s.settings, s.current, s.next
	s.mu.Unlock()
	if !settings.entered() || current == nil {
		return "", ErrNotSetUp
	}
	limited, cancel := context.WithTimeout(ctx, tokenPatience)
	defer cancel()
	if next != nil {
		token, life, err := s.ask(limited, settings, next)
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
	token, life, err := s.ask(limited, settings, current)
	if err != nil {
		return "", err
	}
	return s.keep(settings, token, life), nil
}

// Check requests a new token now, ignoring the cache, so an Administrator
// who changed the registration sees the result.
func (s *Service) Check(ctx context.Context) error {
	// A request begun earlier says nothing about the registration as it is
	// now, so wait for it and then make a new one.
	if err := s.queue(ctx); err != nil {
		return err
	}
	defer s.leave()
	s.forget()
	_, err := s.request(ctx)
	return err
}

func (s *Service) forget() {
	s.mu.Lock()
	s.token = ""
	s.mu.Unlock()
}

// keep caches a token for later calls, unless the registration changed
// while the token was being requested.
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

// ask requests a token with a client assertion signed by the credential.
func (s *Service) ask(ctx context.Context, settings Settings, c *credential) (string, time.Duration, error) {
	endpoint := settings.tokenURL()
	assertion, err := assert(c, settings.ClientID, endpoint, s.now())
	if err != nil {
		return "", 0, err
	}
	// The permissions are the application permissions granted in the
	// tenant, so the scope is Graph's /.default and nothing narrower.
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
	status, header, err := send(s.client, request, &answer)
	switch {
	case err != nil:
		return "", 0, err
	case status != http.StatusOK:
		err := s.refusal(status, header, answer.Error, answer.Description)
		if refused, is := errors.AsType[*Refused](err); is {
			refused.Registration = true
		}
		return "", 0, err
	case answer.Token == "" || answer.Seconds <= 0:
		return "", 0, unavailable(errors.New("the token endpoint returned no token"))
	}
	return answer.Token, time.Duration(answer.Seconds) * time.Second, nil
}

// Brief returns as much of a text from another system as a page or a log
// line shows: its first line, and of that at most 300 bytes.
func Brief(text string) string {
	text, _, _ = strings.Cut(strings.TrimSpace(text), "\n")
	text = strings.TrimSpace(text)
	// A cut inside a character leaves its first bytes, which are dropped.
	return strings.ToValidUTF8(text[:min(len(text), 300)], "")
}

// refusal classifies an error response. A 4xx other than 429 is a *Refused if
// it has Microsoft's error code. Without one it is not Microsoft's word on the
// request but, for example, the page of a proxy in between, and like any other
// response it is ErrUnavailable. Every 429, and any 5xx with Retry-After, is
// also a *pace.Wait.
func (s *Service) refusal(status int, header http.Header, code, detail string) error {
	if status < 500 && status != http.StatusTooManyRequests {
		if status >= 400 && code != "" {
			return &Refused{Status: status, Code: code, Detail: Brief(detail)}
		}
		return unavailable(fmt.Errorf("an unexpected response (%d)", status))
	}
	err := unavailable(&Busy{Status: status, Code: code})
	wait, stated := pace.RetryAfter(header.Get("Retry-After"), s.now())
	switch {
	case stated:
		return &pace.Wait{For: wait, Err: err}
	case status == http.StatusTooManyRequests:
		// Microsoft throttles, and did not say for how long.
		return &pace.Wait{For: pace.Unstated, Err: err}
	}
	return err
}

// send makes one request and decodes the response body, which is JSON or
// empty. It returns the response's status and headers, and the status also
// with the error of a 2xx whose body cannot be read.
func send(client *http.Client, request *http.Request, into any) (int, http.Header, error) {
	response, err := client.Do(request)
	if err != nil {
		// The error includes the request URL, which can contain a person's
		// directory name. Keep the cause and drop the URL.
		if asked, is := errors.AsType[*url.Error](err); is {
			err = fmt.Errorf("%s: %w", asked.Op, asked.Err)
		}
		return 0, nil, unavailable(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer+1))
	switch {
	case err != nil:
	case len(body) > maxAnswer:
		err = fmt.Errorf("a response larger than %d bytes", maxAnswer)
	case len(bytes.TrimSpace(body)) > 0:
		if err = json.Unmarshal(body, into); err != nil {
			err = fmt.Errorf("a response that is not JSON: %w", err)
		}
	}
	// For a redirect or an error with an unreadable body, the status code
	// alone gives the reason.
	if err != nil && response.StatusCode < 300 {
		return response.StatusCode, nil, unavailable(err)
	}
	return response.StatusCode, response.Header, nil
}
