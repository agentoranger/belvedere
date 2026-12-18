package auth

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/agentoranger/belvedere/internal/m365"
)

// Login holds the state of a sign-in through Entra ID that is in progress:
// the state, the nonce and the PKCE verifier. They are carried in a
// short-lived cookie held only by the browser that started the sign-in.
type Login struct {
	State, Nonce, Verifier string
}

// NewLogin generates the three values for a new sign-in.
func NewLogin() Login {
	return Login{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier()}
}

// Registered reports whether a usable Microsoft 365 app registration exists
// for reaching Entra ID.
func (s *Sources) Registered() bool {
	_, _, ok := s.m365.Registration()
	return ok
}

// discover returns the OIDC configuration of the registration's tenant. It
// is fetched at the first sign-in through Entra ID, not at startup, because
// the lobby must work while Microsoft is unreachable. A failure is not
// cached: the next sign-in retries. Without a usable registration, Entra ID
// is off.
func (s *Sources) discover(ctx context.Context) (*oidc.Provider, *oauth2.Config, OIDC, error) {
	// Read first, so that a fetch that fails from here on is one that this
	// request waited for.
	missed := s.missed.Load()
	issuer, client, registered := s.m365.Registration()
	s.mu.Lock()
	o, redirect := s.settings.OIDC, s.redirect()
	s.mu.Unlock()
	if !o.On || !registered {
		return nil, nil, o, ErrOff
	}
	provider := s.found(issuer)
	if provider == nil {
		var err error
		if provider, err = s.find(ctx, issuer, missed); err != nil {
			return nil, nil, o, err
		}
	}
	// The registration has no client secret. A request sends the client ID
	// in its parameters, and Redeem adds a client assertion that proves the
	// caller's identity.
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInParams
	return provider, &oauth2.Config{
		ClientID:    client,
		Endpoint:    endpoint,
		RedirectURL: redirect,
		// The sign-in requests only the person's identity, none of their
		// data.
		Scopes: []string{oidc.ScopeOpenID, "profile"},
	}, o, nil
}

// found returns the fetched configuration of the tenant that issuer names,
// or nil. A configuration of another tenant is not used.
func (s *Sources) found(issuer string) *oidc.Provider {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issuer != issuer {
		return nil
	}
	return s.provider
}

// find fetches the configuration of the tenant that issuer names. One fetch
// runs at a time. A request that arrives during it waits and takes its
// result, so that a Microsoft that does not respond is asked once and not
// by every request. missed is the count of failed fetches when the request
// arrived.
func (s *Sources) find(ctx context.Context, issuer string, missed uint32) (*oidc.Provider, error) {
	// The fetch runs without holding mu, which every staff page takes to
	// read the settings, so no page waits for a provider that does not
	// respond.
	s.finding.Lock()
	defer s.finding.Unlock()
	if provider := s.found(issuer); provider != nil {
		return provider, nil
	}
	if s.missed.Load() != missed {
		return nil, s.miss
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, s.m365.Client()), issuer)
	if err != nil {
		err = unavailable(reason(err))
		// A fetch that ended with its request says nothing about Microsoft,
		// so no other request takes its error.
		if ctx.Err() == nil {
			s.miss = err
			s.missed.Add(1)
		}
		return nil, err
	}
	s.mu.Lock()
	s.provider, s.issuer = provider, issuer
	s.mu.Unlock()
	return provider, nil
}

// reason returns the error of a call that a library made to Microsoft as a
// log line may hold it. A rejected token request keeps its status and its
// error code and loses the text sent with them, which can quote the
// request. Any other error keeps the start of its text, because a failed
// fetch is reported with the whole response. A request that ended with its
// context stays the error it is.
func reason(err error) error {
	refused, isRefused := errors.AsType[*oauth2.RetrieveError](err)
	switch {
	case isRefused:
		return &m365.Refused{Status: refused.Response.StatusCode, Code: refused.ErrorCode}
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	}
	return errors.New(m365.Brief(err.Error()))
}

// Reach fetches the tenant's configuration from Entra ID, so that an
// Administrator who just saved the settings learns whether they work.
func (s *Sources) Reach(ctx context.Context) error {
	_, _, _, err := s.discover(ctx)
	return err
}

// AuthCodeURL starts the authorization code flow with PKCE. It returns the
// Entra ID URL to redirect the browser to.
func (s *Sources) AuthCodeURL(ctx context.Context, l Login) (string, error) {
	_, config, _, err := s.discover(ctx)
	if err != nil {
		return "", err
	}
	// Without a public address, Entra ID has no URL to redirect the browser
	// back to, so the source is treated as turned off.
	if config.RedirectURL == "" {
		return "", ErrOff
	}
	return config.AuthCodeURL(l.State, oidc.Nonce(l.Nonce), oauth2.S256ChallengeOption(l.Verifier)), nil
}

// Redeem completes the flow. It exchanges the code for an ID token,
// authenticating with the registration's certificate, validates the token's
// signature, issuer, audience, expiry and nonce, and asks Microsoft Graph
// which of the two groups the person belongs to, at any depth of nesting. A
// member of both is an Administrator. With ErrNoRole, the returned identity
// still names the person who was refused.
func (s *Sources) Redeem(ctx context.Context, l Login, code string) (Identity, error) {
	provider, config, o, err := s.discover(ctx)
	if err != nil {
		return Identity{}, err
	}
	if config.RedirectURL == "" {
		return Identity{}, ErrOff
	}
	// The client assertion is bound to the token endpoint and is valid for
	// one use.
	proof, err := s.m365.Assertion(config.Endpoint.TokenURL)
	if err != nil {
		return Identity{}, unavailable(err)
	}
	ctx = oidc.ClientContext(ctx, s.m365.Client())
	token, err := config.Exchange(ctx, code, oauth2.VerifierOption(l.Verifier),
		oauth2.SetAuthURLParam("client_assertion_type", m365.AssertionType), oauth2.SetAuthURLParam("client_assertion", proof))
	if err != nil {
		// A rejected code (invalid_grant) is a problem of this sign-in only.
		// Any other rejection, most often an unknown certificate, is a
		// problem of the registration and affects every sign-in until it is
		// fixed.
		if refused, ok := errors.AsType[*oauth2.RetrieveError](err); ok && refused.ErrorCode == "invalid_grant" {
			return Identity{}, Refusal("the provider refused the code")
		}
		return Identity{}, unavailable(reason(err))
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return Identity{}, Refusal("the provider sent no ID token")
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: config.ClientID}).Verify(ctx, raw)
	if err != nil {
		return Identity{}, Refusal("the ID token is not valid: " + m365.Brief(err.Error()))
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(l.Nonce)) != 1 {
		return Identity{}, Refusal("the nonce is not this sign-in's")
	}
	var claims struct {
		Object   string `json:"oid"`
		Name     string `json:"name"`
		Username string `json:"preferred_username"`
		// Two optional claims a registration can add to its tokens: the user
		// principal name, and the security identifier of the Active
		// Directory account that an Entra ID account was synchronized from.
		UPN string `json:"upn"`
		SID string `json:"onprem_sid"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return Identity{}, Refusal("the ID token's claims cannot be read")
	}
	// The object ID is the account's stable identifier in the tenant: it is
	// the same in every token and in every group member list. The token's
	// subject identifies the account only for this registration. It is kept
	// as Was, because earlier versions stored it as the identifier.
	object := strings.ToLower(claims.Object)
	if !m365.Identifier(object) {
		return Identity{}, Refusal("the ID token names no object ID")
	}
	// The display name from the directory is preferred, because a tablet
	// suggests a Host to a guest by name, and an email address should not be
	// shown in a lobby. A work account's sign-in name is its user principal
	// name, so it is used as the UPN even when the token has no upn claim.
	id := Identity{Person: Person{
		Subject: object, Was: idToken.Subject, Name: cmp.Or(strings.TrimSpace(claims.Name), claims.Username, object),
		SignIn: claims.Username, UPN: cmp.Or(claims.UPN, claims.Username), SID: claims.SID,
	}}
	groups := []string{o.AdminGroup}
	if o.HostGroup != "" {
		groups = append(groups, o.HostGroup)
	}
	in, err := s.m365.MemberOf(ctx, object, groups...)
	if err != nil {
		return id, unavailable(err)
	}
	switch {
	case slices.Contains(in, o.AdminGroup):
		id.Administrator = true
	case o.HostGroup != "" && slices.Contains(in, o.HostGroup):
	default:
		return id, ErrNoRole
	}
	return id, nil
}

// EntraMembers lists the people in a group of the tenant, including members
// of nested groups. A group with more than MaxPeople members is not read,
// and EntraMembers returns ErrTooMany. For a group that the tenant does not
// have, it returns ErrNoGroup.
func (s *Sources) EntraMembers(ctx context.Context, group string) ([]Person, error) {
	if !s.Registered() {
		return nil, ErrOff
	}
	found, err := s.m365.Members(ctx, group, MaxPeople)
	refused, isRefused := errors.AsType[*m365.Refused](err)
	switch {
	case errors.Is(err, m365.ErrTooMany):
		return nil, ErrTooMany
	case isRefused && refused.Status == http.StatusNotFound:
		// The tenant answered, so this is no reason to stop asking it. A
		// missing permission (403) concerns every group and stays
		// unavailable.
		return nil, fmt.Errorf("%w: %w", ErrNoGroup, err)
	case err != nil:
		return nil, unavailable(err)
	}
	people := make([]Person, len(found))
	for i, person := range found {
		people[i] = Person{Subject: person.ID, Name: cmp.Or(strings.TrimSpace(person.Name), person.UPN, person.ID), SignIn: person.UPN, UPN: person.UPN, Mail: person.Mail}
	}
	return people, nil
}
