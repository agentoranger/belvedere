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

// discover reads Entra ID's configuration when the first user signs in
// through it, and not at startup: the lobby has to work while the provider
// cannot be reached. A failure is not kept; the next sign-in tries again.
func (s *Sources) discover(ctx context.Context) (*oidc.Provider, *oauth2.Config, OIDC, error) {
	s.mu.Lock()
	o, provider, secret, redirect := s.settings.OIDC, s.provider, s.secret(secretFile), s.redirect()
	s.mu.Unlock()
	if !o.On {
		return nil, nil, o, ErrOff
	}
	if provider == nil {
		// Asked without the lock, which every staff page takes to read the
		// settings: none of them waits for a provider that does not answer.
		var err error
		if provider, err = oidc.NewProvider(oidc.ClientContext(ctx, s.client), o.Issuer); err != nil {
			return nil, nil, o, unavailable(err)
		}
		s.mu.Lock()
		if s.settings.OIDC.Issuer == o.Issuer {
			s.provider = provider
		}
		s.mu.Unlock()
	}
	return provider, &oauth2.Config{
		ClientID:     o.ClientID,
		ClientSecret: secret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  redirect,
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}, o, nil
}

// Reach asks Entra ID for its configuration, to tell an Administrator who
// just saved the settings whether they lead anywhere.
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

// Redeem finishes the flow: it trades the code for an ID token, validates
// the token's signature, issuer, audience, expiry and nonce, and reads the
// role from its roles claim. Someone who holds both roles is an
// Administrator. With ErrNoRole the identity still names who was refused.
func (s *Sources) Redeem(ctx context.Context, l Login, code string) (Identity, error) {
	provider, config, o, err := s.discover(ctx)
	if err != nil {
		return Identity{}, err
	}
	if config.RedirectURL == "" {
		return Identity{}, ErrOff
	}
	ctx = oidc.ClientContext(ctx, s.client)
	token, err := config.Exchange(ctx, code, oauth2.VerifierOption(l.Verifier))
	if err != nil {
		var refused *oauth2.RetrieveError
		if errors.As(err, &refused) {
			return Identity{}, Refusal("the provider refused the code")
		}
		return Identity{}, unavailable(err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return Identity{}, Refusal("the provider sent no ID token")
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: o.ClientID}).Verify(ctx, raw)
	if err != nil {
		return Identity{}, Refusal("the ID token is not valid: " + err.Error())
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(l.Nonce)) != 1 {
		return Identity{}, Refusal("the nonce is not this sign-in's")
	}
	var claims struct {
		Roles    []string `json:"roles"`
		Name     string   `json:"name"`
		Username string   `json:"preferred_username"`
		Email    string   `json:"email"`
		// Two claims a registration can add to its tokens: the user principal
		// name, and the security identifier of the account in Active Directory
		// that an Entra ID account was synchronized from.
		UPN string `json:"upn"`
		SID string `json:"onprem_sid"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return Identity{}, Refusal("the ID token's claims cannot be read")
	}
	// The display name first, as the directory gives one: a Host's name is
	// what a tablet suggests to a guest, and an address is not for a lobby.
	// A work account's sign-in name is its user principal name, also where
	// the token carries no claim of that name.
	id := Identity{Person: Person{
		Subject: idToken.Subject, Name: cmp.Or(strings.TrimSpace(claims.Name), claims.Username, claims.Email, idToken.Subject),
		SignIn: cmp.Or(claims.Username, claims.Email), UPN: cmp.Or(claims.UPN, claims.Username), SID: claims.SID,
	}}
	switch {
	case slices.Contains(claims.Roles, o.AdminRole):
		id.Administrator = true
	case o.HostRole != "" && slices.Contains(claims.Roles, o.HostRole):
	default:
		return id, ErrNoRole
	}
	return id, nil
}
