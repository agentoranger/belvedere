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

// Login holds the state, nonce and PKCE verifier of an Entra ID sign-in in
// progress, carried in a short-lived cookie held only by the browser that
// started it.
type Login struct {
	State, Nonce, Verifier string
	// Choose has Microsoft ask which account to use, where it would otherwise
	// sign in the last one without a question. It shapes the start of the
	// sign-in alone and is not in the cookie.
	Choose bool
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

// discover returns the OIDC configuration of the registration's tenant,
// fetched at the first Entra ID sign-in rather than at startup, because the
// lobby must work while Microsoft is unreachable. A failure is not cached.
func (s *Sources) discover(ctx context.Context) (*oidc.Provider, *oauth2.Config, OIDC, error) {
	// Read first, so a fetch failing after this is one this request awaited.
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
	// No client secret: the client ID goes in the parameters, and Redeem
	// adds a client assertion.
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInParams
	return provider, &oauth2.Config{
		ClientID:    client,
		Endpoint:    endpoint,
		RedirectURL: redirect,
		// Identity only, none of the person's data.
		Scopes: []string{oidc.ScopeOpenID, "profile"},
	}, o, nil
}

// found returns the fetched configuration if it is issuer's tenant, else nil.
func (s *Sources) found(issuer string) *oidc.Provider {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issuer != issuer {
		return nil
	}
	return s.provider
}

// find fetches the tenant's configuration, one fetch at a time; a request
// arriving during it takes its result, so a silent Microsoft is asked once.
// missed is the count of failed fetches when the request arrived.
func (s *Sources) find(ctx context.Context, issuer string, missed uint32) (*oidc.Provider, error) {
	// Not under mu, which every staff page takes to read the settings.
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
		// A fetch ended by its own request says nothing about Microsoft.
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

// reason makes a library's error from Microsoft fit for a log line. A rejected
// token request keeps only its status and error code, since its text can
// quote the request; another error keeps the start of its text, since a
// failed fetch carries the whole response. A context error is kept as is.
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

// Reach fetches the tenant's configuration, so an Administrator who saved the
// settings learns whether they work.
func (s *Sources) Reach(ctx context.Context) error {
	_, _, _, err := s.discover(ctx)
	return err
}

// AuthCodeURL starts the authorization code flow with PKCE and returns the
// Entra ID URL to redirect the browser to.
func (s *Sources) AuthCodeURL(ctx context.Context, l Login) (string, error) {
	_, config, _, err := s.discover(ctx)
	if err != nil {
		return "", err
	}
	// Without a public address there is no redirect URL: the source is off.
	if config.RedirectURL == "" {
		return "", ErrOff
	}
	options := []oauth2.AuthCodeOption{oidc.Nonce(l.Nonce), oauth2.S256ChallengeOption(l.Verifier)}
	if l.Choose {
		options = append(options, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	return config.AuthCodeURL(l.State, options...), nil
}

// Redeem completes the flow: it exchanges the code for an ID token using the
// registration's certificate, validates the token's signature, issuer,
// audience, expiry and nonce, and asks Microsoft Graph for the person's
// groups, nested included. A member of both is an Administrator. With
// ErrNoRole the identity still names the person refused.
func (s *Sources) Redeem(ctx context.Context, l Login, code string) (Identity, error) {
	provider, config, o, err := s.discover(ctx)
	if err != nil {
		return Identity{}, err
	}
	if config.RedirectURL == "" {
		return Identity{}, ErrOff
	}
	// The assertion is bound to the token endpoint, valid for one use.
	proof, err := s.m365.Assertion(config.Endpoint.TokenURL)
	if err != nil {
		return Identity{}, unavailable(err)
	}
	ctx = oidc.ClientContext(ctx, s.m365.Client())
	token, err := config.Exchange(ctx, code, oauth2.VerifierOption(l.Verifier),
		oauth2.SetAuthURLParam("client_assertion_type", m365.AssertionType), oauth2.SetAuthURLParam("client_assertion", proof))
	if err != nil {
		// invalid_grant concerns this sign-in only; any other rejection,
		// most often an unknown certificate, is the registration's.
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
		// Optional claims: the UPN, and the SID of the Active Directory
		// account the Entra ID account was synchronized from.
		UPN string `json:"upn"`
		SID string `json:"onprem_sid"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return Identity{}, Refusal("the ID token's claims cannot be read")
	}
	// The object ID is stable across tokens and group member lists; the
	// token's subject is per registration and is kept as Was, the identifier
	// earlier versions stored.
	object := strings.ToLower(claims.Object)
	if !m365.Identifier(object) {
		return Identity{}, Refusal("the ID token names no object ID")
	}
	// The display name is preferred: a tablet suggests Hosts by name, and
	// an email address should not show in a lobby. A work account's sign-in
	// name is its UPN, used when the token has no upn claim.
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

// EntraMembers lists the people in a tenant group, nested groups included. It
// returns ErrTooMany past MaxPeople members and ErrNoGroup for a group the
// tenant does not have.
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
		// The tenant answered, so it stays available; a missing
		// permission (403) concerns every group and does not.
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
