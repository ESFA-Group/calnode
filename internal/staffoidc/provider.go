// Package staffoidc handles identity verification for an operator-configured OIDC provider.
package staffoidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	Group        string
}

func (c Config) Validate() error {
	if c == (Config{}) {
		return nil
	}
	if strings.TrimSpace(c.Issuer) == "" || strings.TrimSpace(c.ClientID) == "" ||
		strings.TrimSpace(c.ClientSecret) == "" || strings.TrimSpace(c.Group) == "" {
		return errors.New("OIDC requires issuer, client ID, client secret and group")
	}
	u, err := endpointURL(c.Issuer)
	if err != nil || u.ForceQuery || u.RawQuery != "" {
		return errors.New("OIDC issuer must be an HTTPS URL (HTTP allowed on loopback), without query, fragment or userinfo")
	}
	return nil
}

func endpointURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Contains(raw, "#") {
		return nil, errors.New("invalid OIDC endpoint URL")
	}
	host := u.Hostname()
	if u.Scheme != "https" && !(u.Scheme == "http" && (strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback())) {
		return nil, errors.New("OIDC endpoints require HTTPS outside loopback")
	}
	return u, nil
}

type Identity struct {
	Issuer  string
	Subject string
	Email   string
	IDToken string `json:"-"`
}

type Logout struct {
	Issuer      string
	Endpoint    string
	ClientID    string
	RedirectURI string
}

type Provider struct {
	config   Config
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	client   *http.Client
	logout   Logout
}

// New discovers the provider before accepting logins. Empty config disables this login method.
func New(ctx context.Context, cfg Config, baseURL string) (*Provider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg == (Config{}) {
		return nil, nil
	}
	client := &http.Client{
		// JWKS refreshes use a detached context, so bound the HTTP client itself.
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	discovered, err := oidc.NewProvider(oidc.ClientContext(ctx, client), cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	var metadata struct {
		JWKSURL   string `json:"jwks_uri"`
		LogoutURL string `json:"end_session_endpoint"`
	}
	if err := discovered.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("OIDC discovery metadata: %w", err)
	}
	endpoint := discovered.Endpoint()
	for _, raw := range []string{endpoint.AuthURL, endpoint.TokenURL, metadata.JWKSURL} {
		if _, err := endpointURL(raw); err != nil {
			return nil, err
		}
	}
	baseURL = strings.TrimRight(baseURL, "/")
	p := &Provider{
		config: cfg,
		oauth: oauth2.Config{
			Endpoint:     endpoint,
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  baseURL + "/v1/auth/oidc/callback",
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
		verifier: discovered.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		client:   client,
	}
	if metadata.LogoutURL != "" {
		if _, err := endpointURL(metadata.LogoutURL); err != nil {
			return nil, err
		}
		p.logout = Logout{
			Issuer:      cfg.Issuer,
			Endpoint:    metadata.LogoutURL,
			ClientID:    cfg.ClientID,
			RedirectURI: baseURL + "/admin/login",
		}
	}
	return p, nil
}

func (p *Provider) AuthURL(state, nonce, verifier string) string {
	return p.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
}

func (p *Provider) Verify(ctx context.Context, code, nonce, verifier string) (Identity, error) {
	if code == "" || nonce == "" || verifier == "" {
		return Identity{}, errors.New("OIDC login parameters missing")
	}
	tok, err := p.oauth.Exchange(oidc.ClientContext(ctx, p.client), code, oauth2.VerifierOption(verifier))
	if err != nil {
		return Identity{}, errors.New("OIDC code exchange failed")
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return Identity{}, errors.New("OIDC ID token missing")
	}
	id, err := p.verifier.Verify(ctx, raw)
	if err != nil {
		return Identity{}, errors.New("OIDC ID token verification failed")
	}
	if id.Issuer != p.config.Issuer || id.Nonce != nonce || strings.TrimSpace(id.Subject) == "" || id.IssuedAt.IsZero() {
		return Identity{}, errors.New("OIDC identity claims invalid")
	}
	var claims struct {
		AuthorizedParty json.RawMessage `json:"azp"`
		Email           string          `json:"email"`
		EmailVerified   bool            `json:"email_verified"`
		Groups          []string        `json:"groups"`
	}
	if err := id.Claims(&claims); err != nil {
		return Identity{}, errors.New("OIDC identity claims invalid")
	}
	// The verifier checks audience membership but leaves authorized-party validation to callers.
	if len(claims.AuthorizedParty) > 0 || len(id.Audience) > 1 {
		var authorizedParty string
		if err := json.Unmarshal(claims.AuthorizedParty, &authorizedParty); err != nil || authorizedParty != p.config.ClientID {
			return Identity{}, errors.New("OIDC authorized party invalid")
		}
	}
	if !claims.EmailVerified || strings.TrimSpace(claims.Email) == "" {
		return Identity{}, errors.New("OIDC verified email required")
	}
	if !slices.Contains(claims.Groups, p.config.Group) {
		return Identity{}, errors.New("OIDC group membership required")
	}
	return Identity{Issuer: id.Issuer, Subject: id.Subject, Email: claims.Email, IDToken: raw}, nil
}

func (p *Provider) Logout() Logout {
	return p.logout
}
