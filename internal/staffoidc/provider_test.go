package staffoidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

func testConfig(issuer string) Config {
	return Config{Issuer: issuer, ClientID: "test-client", ClientSecret: "test-secret", Group: "/staff"}
}

func TestConfigValidate(t *testing.T) {
	for _, cfg := range []Config{
		{},
		testConfig("https://example.test/realms/staff"),
		testConfig("http://localhost:18080/realms/staff"),
		testConfig("http://127.0.0.1:18080"),
		testConfig("http://[::1]:18080"),
	} {
		if err := cfg.Validate(); err != nil {
			t.Errorf("valid config rejected: %v", err)
		}
	}
	for _, cfg := range []Config{
		{Issuer: "https://example.test"},
		testConfig("http://example.test"),
		testConfig("https://example.test/?"),
		testConfig("https://example.test/?client_id=unexpected"),
		testConfig("https://example.test/#"),
		testConfig("https://user@example.test"),
		testConfig("/issuer"),
		testConfig("https:issuer"),
	} {
		if err := cfg.Validate(); err == nil {
			t.Errorf("invalid issuer accepted: %s", cfg.Issuer)
		}
	}
	p, err := New(t.Context(), Config{}, "https://app.example.test")
	if err != nil || p != nil {
		t.Fatal("empty config must disable provider")
	}
}

func TestOIDC(t *testing.T) {
	const baseURL = "https://app.example.test"
	const callback = baseURL + "/v1/auth/oidc/callback"
	const verifier = "test-verifier"
	const nonce = "test-nonce"
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	newSigner := func(key *rsa.PrivateKey) jose.Signer {
		t.Helper()
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "test-key"}},
			nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	signer := newSigner(privateKey)
	var issuer string
	var responseToken atomic.Value
	var logoutEndpoint atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var response any
		switch r.URL.Path {
		case "/realm/.well-known/openid-configuration":
			response = map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/auth",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/certs",
				"end_session_endpoint":                  logoutEndpoint.Load().(string),
				"id_token_signing_alg_values_supported": []string{"RS256"},
			}
		case "/realm/certs":
			response = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
				Key: &privateKey.PublicKey, KeyID: "test-key", Algorithm: "RS256", Use: "sig",
			}}}
		case "/realm/token":
			clientID, secret, basicAuth := r.BasicAuth()
			if err := r.ParseForm(); err != nil || !basicAuth || clientID != "test-client" ||
				secret != "test-secret" || r.Form.Get("code") != "test-code" ||
				r.Form.Get("code_verifier") != verifier || r.Form.Get("redirect_uri") != callback {
				t.Error("unexpected token exchange parameters")
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			response = map[string]string{
				"access_token": "test-access-token", "token_type": "Bearer", "id_token": responseToken.Load().(string),
			}
		default:
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Errorf("encode mock response: %v", err)
		}
	}))
	defer server.Close()
	issuer = server.URL + "/realm"
	logoutEndpoint.Store(issuer + "/logout?existing=yes")
	p, err := New(t.Context(), testConfig(issuer), baseURL)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(p.AuthURL("test-state", nonce, verifier))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Path != "/realm/auth" || q.Get("client_id") != "test-client" || q.Get("redirect_uri") != callback ||
		q.Get("state") != "test-state" || q.Get("nonce") != nonce || q.Get("response_type") != "code" ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(verifier) ||
		!strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("unexpected authorization URL: %s", u)
	}
	if p.Logout() != (Logout{Issuer: issuer, Endpoint: issuer + "/logout?existing=yes", ClientID: "test-client", RedirectURI: baseURL + "/admin/login"}) {
		t.Fatal("unexpected logout configuration")
	}

	claims := func() map[string]any {
		return map[string]any{
			"iss": issuer, "sub": "existing-identity", "aud": "test-client",
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
			"email": "staff@example.test", "email_verified": true, "nonce": nonce,
			"groups": []string{"/another-group", "/staff"},
		}
	}
	setToken := func(signer jose.Signer, fields map[string]any) {
		t.Helper()
		token, err := jwt.Signed(signer).Claims(fields).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		responseToken.Store(token)
	}

	verify := func(ctx context.Context) (Identity, error) {
		return p.Verify(ctx, "test-code", nonce, verifier)
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"valid", nil},
		{"valid multiple audiences", func(c map[string]any) { c["aud"] = []string{"test-client", "other-client"}; c["azp"] = "test-client" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := claims()
			if tc.edit != nil {
				tc.edit(fields)
			}
			setToken(signer, fields)
			id, err := verify(t.Context())
			if err != nil || id != (Identity{Issuer: issuer, Subject: "existing-identity", Email: "staff@example.test", IDToken: responseToken.Load().(string)}) {
				t.Fatal("unexpected verified identity")
			}
			encoded, err := json.Marshal(id)
			if err != nil || strings.Contains(string(encoded), id.IDToken) || strings.Contains(string(encoded), "IDToken") {
				t.Fatal("identity serialization must omit ID token")
			}
		})
	}

	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"other issuer", func(c map[string]any) { c["iss"] = "https://other.example.test" }},
		{"other audience", func(c map[string]any) { c["aud"] = "other-client" }},
		{"wrong authorized party", func(c map[string]any) { c["azp"] = "other-client" }},
		{"empty authorized party", func(c map[string]any) { c["azp"] = "" }},
		{"null authorized party", func(c map[string]any) { c["azp"] = nil }},
		{"missing authorized party", func(c map[string]any) { c["aud"] = []string{"test-client", "other-client"} }},
		{"other nonce", func(c map[string]any) { c["nonce"] = "other-nonce" }},
		{"missing nonce", func(c map[string]any) { delete(c, "nonce") }},
		{"missing subject", func(c map[string]any) { delete(c, "sub") }},
		{"expired", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }},
		{"unverified email", func(c map[string]any) { c["email_verified"] = false }},
		{"missing email verification", func(c map[string]any) { delete(c, "email_verified") }},
		{"wrong email verification type", func(c map[string]any) { c["email_verified"] = "true" }},
		{"missing email", func(c map[string]any) { delete(c, "email") }},
		{"unassigned", func(c map[string]any) { c["groups"] = []string{"/staff/another-group", "staff", "/Staff"} }},
		{"missing groups", func(c map[string]any) { delete(c, "groups") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := claims()
			tc.edit(fields)
			setToken(signer, fields)
			id, err := verify(t.Context())
			if err == nil || id != (Identity{}) {
				t.Fatal("invalid token accepted")
			}
		})
	}
	t.Run("bad signature", func(t *testing.T) {
		other, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		setToken(newSigner(other), claims())
		if id, err := verify(t.Context()); err == nil || id != (Identity{}) {
			t.Fatal("invalid signature accepted")
		}
	})
	t.Run("missing token", func(t *testing.T) {
		responseToken.Store("")
		if id, err := verify(t.Context()); err == nil || id != (Identity{}) {
			t.Fatal("missing ID token accepted")
		}
	})
	t.Run("logout unsupported", func(t *testing.T) {
		logoutEndpoint.Store("")
		p, err := New(t.Context(), testConfig(issuer), baseURL)
		if err != nil || p.Logout() != (Logout{}) {
			t.Fatal("missing end session endpoint must disable provider logout")
		}
	})
	t.Run("insecure logout endpoint", func(t *testing.T) {
		logoutEndpoint.Store("http://example.test/logout")
		if p, err := New(t.Context(), testConfig(issuer), baseURL); err == nil || p != nil {
			t.Fatal("insecure logout endpoint accepted")
		}
	})
}
