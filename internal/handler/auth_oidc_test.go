package handler

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/calnode/calnode/internal/db"
	"github.com/calnode/calnode/internal/secret"
	"github.com/calnode/calnode/internal/staffoidc"
)

type testOIDCProvider struct {
	identity               staffoidc.Identity
	state, nonce, verifier string
	verifyCalls            int
	verifyErr              error
	logout                 staffoidc.Logout
}

func (p *testOIDCProvider) AuthURL(state, nonce, verifier string) string {
	p.state, p.nonce, p.verifier = state, nonce, verifier
	return "https://idp.example.test/authorize?state=" + url.QueryEscape(state)
}

func (p *testOIDCProvider) Verify(_ context.Context, code, nonce, verifier string) (staffoidc.Identity, error) {
	p.verifyCalls++
	if code != "test-code" || nonce != p.nonce || verifier != p.verifier {
		return staffoidc.Identity{}, errors.New("unexpected OIDC exchange")
	}
	return p.identity, p.verifyErr
}

func (p *testOIDCProvider) Logout() staffoidc.Logout { return p.logout }

func TestOIDCLoginAndLogout(t *testing.T) {
	database, err := db.Open("sqlite://:memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	if err := db.Migrate(database); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`INSERT INTO users (id, email, name, is_admin) VALUES ('host-1', 'host@example.test', 'Host', 1)`,
		`INSERT INTO users (id, email, name, archived_at) VALUES ('host-2', 'archived@example.test', 'Archived', '2026-01-01T00:00:00Z')`,
		`INSERT INTO oidc_bindings (issuer, subject, user_id) VALUES ('https://idp.example.test', 'subject-1', 'host-1'), ('https://idp.example.test', 'subject-2', 'host-2')`,
	} {
		if _, err := database.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	h := New(database, slog.New(slog.DiscardHandler))
	h.SetCookieSecure(true)
	h.encKey[0] = 1
	status := func() string {
		rec := httptest.NewRecorder()
		h.AuthStatus(rec, httptest.NewRequest(http.MethodGet, "/v1/auth/status", nil))
		return rec.Body.String()
	}
	if strings.Contains(status(), `"oidc"`) {
		t.Fatal("OIDC advertised without provider")
	}
	disabled := httptest.NewRecorder()
	h.LoginOIDC(disabled, httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/login", nil))
	if disabled.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled login status = %d", disabled.Code)
	}

	approved := staffoidc.Identity{Issuer: "https://idp.example.test", Subject: "subject-1", Email: "HOST@example.test", IDToken: "test-logout-hint-token"}
	provider := staffoidc.Logout{Issuer: approved.Issuer, Endpoint: "https://idp.example.test/logout", ClientID: "test-client", RedirectURI: "https://app.example.test/admin/login"}
	p := &testOIDCProvider{identity: approved, logout: provider}
	h.oidc = p
	if !strings.Contains(status(), `"oidc"`) {
		t.Fatal("OIDC provider missing from auth status")
	}
	login := func(t *testing.T) *http.Cookie {
		t.Helper()
		rec := httptest.NewRecorder()
		h.LoginOIDC(rec, httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/login", nil))
		if rec.Code != http.StatusFound || p.state == "" || p.nonce == "" || p.verifier == "" || p.state == p.nonce || p.nonce == p.verifier {
			t.Fatal("login did not produce independent state, nonce and verifier")
		}
		for _, cookie := range rec.Result().Cookies() {
			if cookie.Name == "__Host-calnode_oidc_state" && cookie.Secure && cookie.HttpOnly && cookie.SameSite == http.SameSiteLaxMode && cookie.MaxAge == int(stateDuration.Seconds()) {
				return cookie
			}
		}
		t.Fatal("short-lived secure state cookie missing")
		return nil
	}
	for _, tc := range []struct {
		name, state, want string
		identity          staffoidc.Identity
		missingCookie     bool
		providerError     error
	}{
		{name: "missing state cookie", identity: approved, missingCookie: true, want: "state"},
		{name: "wrong state", identity: approved, state: "wrong", want: "state"},
		{name: "provider rejects identity", identity: approved, providerError: errors.New("missing group"), want: "oauth"},
		{name: "unbound subject matching email", identity: staffoidc.Identity{Issuer: approved.Issuer, Subject: "unknown", Email: approved.Email}, want: "denied"},
		{name: "other issuer", identity: staffoidc.Identity{Issuer: "https://external.example.test", Subject: approved.Subject, Email: approved.Email}, want: "denied"},
		{name: "changed email", identity: staffoidc.Identity{Issuer: approved.Issuer, Subject: approved.Subject, Email: "other@example.test"}, want: "denied"},
		{name: "archived host", identity: staffoidc.Identity{Issuer: approved.Issuer, Subject: "subject-2", Email: "archived@example.test"}, want: "denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.identity, p.verifyErr = tc.identity, tc.providerError
			stateCookie := login(t)
			state := p.state
			if tc.state != "" {
				state = tc.state
			}
			req := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/callback?code=test-code&state="+url.QueryEscape(state), nil)
			if !tc.missingCookie {
				req.AddCookie(stateCookie)
			}
			calls := p.verifyCalls
			rec := httptest.NewRecorder()
			h.CallbackOIDC(rec, req)
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/login?error="+tc.want {
				t.Fatalf("unexpected callback response: %d %q", rec.Code, rec.Header().Get("Location"))
			}
			if tc.want == "state" && p.verifyCalls != calls {
				t.Fatal("invalid state triggered exchange")
			}
			cleared := false
			for _, cookie := range rec.Result().Cookies() {
				if cookie.Name == sessionCookieName {
					t.Fatal("denied callback set a session")
				}
				if cookie.Name == stateCookie.Name {
					cleared = cookie.MaxAge == -1 && cookie.Path == "/" && cookie.HttpOnly &&
						cookie.Secure && cookie.SameSite == http.SameSiteLaxMode
				}
			}
			if !cleared {
				t.Fatal("callback did not clear the secure challenge cookie")
			}
		})
	}
	var sessions int
	if err := database.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("denied callbacks created sessions: count=%d, err=%v", sessions, err)
	}
	var users int
	if err := database.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&users); err != nil || users != 2 {
		t.Fatalf("OIDC altered existing users: count=%d, err=%v", users, err)
	}
	p.identity, p.verifyErr = approved, nil
	stateCookie := login(t)
	req := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/callback?code=test-code&state="+url.QueryEscape(p.state), nil)
	req.AddCookie(stateCookie)
	req.AddCookie(&http.Cookie{Name: oauthReturnCookie, Value: "/oauth/authorize?client_id=example"})
	rec := httptest.NewRecorder()
	h.CallbackOIDC(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/oauth/authorize?client_id=example" {
		t.Fatalf("OIDC login did not return to OAuth consent: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	var session *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == sessionCookieName {
			session = cookie
		}
	}
	if session == nil || !session.Secure || !session.HttpOnly || session.MaxAge != int(oidcSessionDuration.Seconds()) {
		t.Fatalf("invalid OIDC session cookie: %v", session)
	}
	var marked bool
	var expiry, logoutEnc string
	if err := database.QueryRow(`SELECT oidc, expires_at, oidc_logout_enc FROM sessions WHERE id = ?`, session.Value).Scan(&marked, &expiry, &logoutEnc); err != nil || !marked {
		t.Fatalf("OIDC session marker missing: %v", err)
	}
	if logoutEnc == "" || strings.Contains(logoutEnc, approved.IDToken) {
		t.Fatal("OIDC logout hint was not encrypted")
	}
	plain, err := secret.Decrypt(h.encKey, logoutEnc)
	var hint oidcLogoutHint
	if err != nil || json.Unmarshal([]byte(plain), &hint) != nil || hint.IDToken != approved.IDToken || hint.Provider != provider || hint.SessionID != session.Value {
		t.Fatal("encrypted logout hint does not match the verified session")
	}
	expires, err := time.Parse(time.RFC3339, expiry)
	if err != nil || time.Until(expires) > oidcSessionDuration || time.Until(expires) < oidcSessionDuration-time.Minute {
		t.Fatalf("unexpected OIDC expiry: %v (%v)", expires, err)
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/users/me", nil)
	req.AddCookie(session)
	rec = httptest.NewRecorder()
	h.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		user, ok := userFromContext(r.Context())
		if !ok || user.ID != "host-1" || !user.IsAdmin || user.IsOwner {
			t.Fatalf("OIDC did not preserve the local identity and role: %+v", user)
		}
		w.WriteHeader(http.StatusNoContent)
	})(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("session authentication failed: %d", rec.Code)
	}

	logout := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/logout", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		h.Logout(rec, req)
		return rec
	}
	rec = logout(session)
	if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
		t.Fatal("OIDC logout did not return a POST form")
	}
	for _, want := range []string{
		`<form method="post" action="` + provider.Endpoint + `">`,
		`name="id_token_hint" value="` + approved.IDToken + `"`,
		`name="client_id" value="` + provider.ClientID + `"`,
		`name="post_logout_redirect_uri" value="` + provider.RedirectURI + `"`,
		`<button type="submit">`,
		`document.forms[0].submit();`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatal("OIDC logout form lacks required input or submit behavior")
		}
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Referrer-Policy") != "no-referrer" || rec.Header().Get("X-Frame-Options") != "DENY" ||
		!strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
		!strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'nonce-") {
		t.Fatal("OIDC logout form is missing security headers")
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookieName || cookies[0].MaxAge != -1 || cookies[0].Value != "" {
		t.Fatal("OIDC logout did not clear the session cookie")
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("OIDC logout did not remove local session: count=%d, err=%v", sessions, err)
	}
	for _, tc := range []struct {
		name  string
		query string
	}{
		{name: "stale OIDC cookie"},
		{name: "expired OIDC session", query: `INSERT INTO sessions (id, user_id, expires_at, oidc) VALUES ('other', 'host-1', '2000-01-01T00:00:00Z', 1)`},
		{name: "archived OIDC host", query: `INSERT INTO sessions (id, user_id, expires_at, oidc) VALUES ('other', 'host-2', '2099-01-01T00:00:00Z', 1)`},
		{name: "existing local session", query: `INSERT INTO sessions (id, user_id, expires_at) VALUES ('other', 'host-1', '2099-01-01T00:00:00Z')`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.query != "" {
				if _, err := database.Exec(tc.query); err != nil {
					t.Fatal(err)
				}
			}
			rec = logout(&http.Cookie{Name: sessionCookieName, Value: "other"})
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/login" {
				t.Fatalf("local logout redirected to issuer: %d %q", rec.Code, rec.Header().Get("Location"))
			}
		})
	}
	differentIssuer := provider
	differentIssuer.Issuer = "https://different.example.test"
	differentClient := provider
	differentClient.ClientID = "other-client"
	for _, tc := range []struct {
		name, enc string
		provider  staffoidc.Logout
		copied    bool
	}{
		{name: "legacy logout", provider: provider},
		{name: "corrupt hint", enc: "invalid-ciphertext", provider: provider},
		{name: "changed issuer", enc: logoutEnc, provider: differentIssuer},
		{name: "changed client", enc: logoutEnc, provider: differentClient},
		{name: "hint copied from another session", enc: logoutEnc, provider: provider, copied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.logout = tc.provider
			id := session.Value
			if tc.copied {
				id = "different-session"
			}
			if _, err := database.Exec(`INSERT INTO sessions (id, user_id, expires_at, oidc, oidc_logout_enc) VALUES (?, 'host-1', '2099-01-01T00:00:00Z', 1, ?)`, id, tc.enc); err != nil {
				t.Fatal(err)
			}
			rec := logout(&http.Cookie{Name: sessionCookieName, Value: id})
			dest, err := url.Parse(rec.Header().Get("Location"))
			if rec.Code != http.StatusSeeOther || err != nil || dest.Host != "idp.example.test" || dest.Path != "/logout" ||
				dest.Query().Get("client_id") != tc.provider.ClientID || dest.Query().Get("post_logout_redirect_uri") != tc.provider.RedirectURI ||
				dest.Query().Has("id_token_hint") || strings.Contains(rec.Body.String(), approved.IDToken) {
				t.Fatal("fallback logout did not use confirmation without a token")
			}
		})
	}
}
