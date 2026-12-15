package auth

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/agentoranger/belvedere/internal/m365"
)

// Login is one sign-in through Entra ID while it is under way: the state,
// the nonce and the PKCE verifier, which ride in a short-lived cookie that
// only the browser that started it holds.
type Login struct {
	State, Nonce, Verifier string
}

// NewLogin makes the three values of a sign-in.
func NewLogin() Login {
	return Login{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier()}
}

// registration returns the tenant's issuer and the application's ID, and
// whether the registration with Microsoft 365 can act at all.
func (s *Sources) registration() (issuer, client string, ok bool) {
	if s.m365 == nil {
		return "", "", false
	}
	return s.m365.Registration()
}

// Registered reports whether there is a registration with Microsoft 365 for
// Entra ID to be reached through.
func (s *Sources) Registered() bool {
	_, _, ok := s.registration()
	return ok
}

// discover reads the configuration of the registration's tenant when the
// first user signs in through it, and not at startup: the lobby has to work
// while Microsoft cannot be reached. A failure is not kept; the next sign-in
// tries again. Entra ID without a registration that can act is Entra ID
// turned off.
func (s *Sources) discover(ctx context.Context) (*oidc.Provider, *oauth2.Config, OIDC, error) {
	issuer, client, registered := s.registration()
	s.mu.Lock()
	o, provider, redirect := s.settings.OIDC, s.provider, s.redirect()
	// Another tenant's configuration is not this one's.
	if s.issuer != issuer {
		provider = nil
	}
	s.mu.Unlock()
	if !o.On || !registered {
		return nil, nil, o, ErrOff
	}
	if provider == nil {
		// Asked without the lock, which every staff page takes to read the
		// settings: none of them waits for a provider that does not answer.
		var err error
		if provider, err = oidc.NewProvider(oidc.ClientContext(ctx, s.client), issuer); err != nil {
			return nil, nil, o, unavailable(err)
		}
		s.mu.Lock()
		s.provider, s.issuer = provider, issuer
		s.mu.Unlock()
	}
	// The registration has no secret. A request names it, and Redeem adds the
	// proof that it is the one asking.
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInParams
	return provider, &oauth2.Config{
		ClientID:    client,
		Endpoint:    endpoint,
		RedirectURL: redirect,
		// The sign-in asks who the person is and nothing of their data.
		Scopes: []string{oidc.ScopeOpenID, "profile"},
	}, o, nil
}

// Reach asks Entra ID for the tenant's configuration, to tell an
// Administrator who just saved the settings whether they lead anywhere.
func (s *Sources) Reach(ctx context.Context) error {
	_, _, _, err := s.discover(ctx)
	return err
}

// AuthCodeURL starts the authorization code flow with PKCE: it returns
// where at Entra ID the browser goes.
func (s *Sources) AuthCodeURL(ctx context.Context, l Login) (string, error) {
	_, config, _, err := s.discover(ctx)
	if err != nil {
		return "", err
	}
	// Without a public address there is nowhere for Entra ID to send the
	// browser back to, which is the source turned off.
	if config.RedirectURL == "" {
		return "", ErrOff
	}
	return config.AuthCodeURL(l.State, oidc.Nonce(l.Nonce), oauth2.S256ChallengeOption(l.Verifier)), nil
}

// Redeem finishes the flow. It trades the code for an ID token, proving
// itself with the registration's certificate, validates the token's
// signature, issuer, audience, expiry and nonce, and asks Microsoft Graph
// which of the two groups hold the person, through however many groups
// inside them. Someone in both is an Administrator. With ErrNoRole the
// identity still names who was refused.
func (s *Sources) Redeem(ctx context.Context, l Login, code string) (Identity, error) {
	provider, config, o, err := s.discover(ctx)
	if err != nil {
		return Identity{}, err
	}
	if config.RedirectURL == "" {
		return Identity{}, ErrOff
	}
	// The proof is for the endpoint the code is redeemed at, and for once.
	proof, err := s.m365.Assertion(config.Endpoint.TokenURL)
	if err != nil {
		return Identity{}, unavailable(err)
	}
	ctx = oidc.ClientContext(ctx, s.client)
	token, err := config.Exchange(ctx, code, oauth2.VerifierOption(l.Verifier),
		oauth2.SetAuthURLParam("client_assertion_type", m365.AssertionType), oauth2.SetAuthURLParam("client_assertion", proof))
	if err != nil {
		// A code Entra ID does not take is this sign-in's fault. Anything else
		// it refuses, a certificate it does not know first of all, is the
		// registration's, and every sign-in's until it is put right.
		if refused, ok := errors.AsType[*oauth2.RetrieveError](err); ok && refused.ErrorCode == "invalid_grant" {
			return Identity{}, Refusal("the provider refused the code")
		}
		return Identity{}, unavailable(err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return Identity{}, Refusal("the provider sent no ID token")
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: config.ClientID}).Verify(ctx, raw)
	if err != nil {
		return Identity{}, Refusal("the ID token is not valid: " + err.Error())
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(l.Nonce)) != 1 {
		return Identity{}, Refusal("the nonce is not this sign-in's")
	}
	var claims struct {
		Object   string `json:"oid"`
		Name     string `json:"name"`
		Username string `json:"preferred_username"`
		// Two claims a registration can add to its tokens: the user principal
		// name, and the security identifier of the account in Active Directory
		// that an Entra ID account was synchronized from.
		UPN string `json:"upn"`
		SID string `json:"onprem_sid"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return Identity{}, Refusal("the ID token's claims cannot be read")
	}
	// The object ID is the account's lasting name in the tenant: the same in
	// every token and in every list of a group. The token's subject is the
	// account's name for this one registration, which is how an earlier
	// version knew it.
	object := strings.ToLower(claims.Object)
	if !m365.Identifier(object) {
		return Identity{}, Refusal("the ID token names no object ID")
	}
	// The display name first, as the directory gives one: a Host's name is
	// what a tablet suggests to a guest, and an address is not for a lobby.
	// A work account's sign-in name is its user principal name, also where
	// the token carries no claim of that name.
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

// EntraMembers lists the people of a group of the tenant, those of the
// groups inside it included. A group of more than MaxPeople is not read:
// the answer is ErrTooMany.
func (s *Sources) EntraMembers(ctx context.Context, group string) ([]Person, error) {
	if !s.Registered() {
		return nil, ErrOff
	}
	found, err := s.m365.Members(ctx, group, MaxPeople)
	switch {
	case errors.Is(err, m365.ErrTooMany):
		return nil, ErrTooMany
	case err != nil:
		return nil, unavailable(err)
	}
	people := make([]Person, len(found))
	for i, person := range found {
		people[i] = Person{Subject: person.ID, Name: cmp.Or(strings.TrimSpace(person.Name), person.UPN, person.ID), SignIn: person.UPN, UPN: person.UPN, Mail: person.Mail}
	}
	return people, nil
}
