package handler

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/calnode/calnode/internal/secret"
	"github.com/calnode/calnode/internal/staffoidc"
	"golang.org/x/oauth2"
)

const oidcSessionDuration = 12 * time.Hour

type oidcLoginProvider interface {
	AuthURL(state, nonce, verifier string) string
	Verify(ctx context.Context, code, nonce, verifier string) (staffoidc.Identity, error)
	Logout() staffoidc.Logout
}

// SetOIDC configures the optional sign-in provider at startup.
func (h *Handler) SetOIDC(p *staffoidc.Provider) {
	if p == nil {
		h.oidc = nil
		return
	}
	h.oidc = p
}

func (h *Handler) oidcStateCookieName() string {
	if h.secureCookie {
		return "__Host-calnode_oidc_state"
	}
	return "calnode_oidc_state"
}

func (h *Handler) setOIDCStateCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- Secure follows the instance HTTPS setting, including on deletion.
		Name:     h.oidcStateCookieName(),
		Value:    value,
		MaxAge:   maxAge,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

// LoginOIDC starts the browser authorization flow with browser-bound state, nonce and PKCE.
func (h *Handler) LoginOIDC(w http.ResponseWriter, r *http.Request) {
	if h.oidc == nil {
		http.Error(w, "OIDC login not configured", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	state, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	h.setOIDCStateCookie(w, strings.Join([]string{state, nonce, verifier}, "."), int(stateDuration.Seconds()))
	http.Redirect(w, r, h.oidc.AuthURL(state, nonce, verifier), http.StatusFound) // #nosec G710 -- discovered from the configured OIDC issuer
}

// CallbackOIDC consumes the browser challenge and signs in an explicitly bound user.
func (h *Handler) CallbackOIDC(w http.ResponseWriter, r *http.Request) {
	if h.oidc == nil {
		http.Error(w, "OIDC login not configured", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	cookie, err := r.Cookie(h.oidcStateCookieName())
	h.setOIDCStateCookie(w, "", -1)
	query := r.URL.Query()
	if err != nil {
		http.Redirect(w, r, "/admin/login?error=state", http.StatusFound)
		return
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" ||
		subtle.ConstantTimeCompare([]byte(parts[0]), []byte(query.Get("state"))) != 1 {
		http.Redirect(w, r, "/admin/login?error=state", http.StatusFound)
		return
	}
	if query.Get("error") != "" {
		http.Redirect(w, r, "/admin/login?error=denied", http.StatusFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	identity, err := h.oidc.Verify(ctx, query.Get("code"), parts[1], parts[2])
	if err != nil {
		h.logger.WarnContext(r.Context(), "OIDC login rejected by provider")
		http.Redirect(w, r, "/admin/login?error=oauth", http.StatusFound)
		return
	}
	if err := h.createOIDCSession(r.Context(), w, identity); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Redirect(w, r, "/admin/login?error=denied", http.StatusFound)
			return
		}
		h.logger.ErrorContext(r.Context(), "OIDC session creation failed")
		http.Redirect(w, r, "/admin/login?error=session", http.StatusFound)
		return
	}
	h.redirectAfterOAuthLogin(w, r)
}

func (h *Handler) createOIDCSession(ctx context.Context, w http.ResponseWriter, identity staffoidc.Identity) error {
	sessID, err := newSessionID()
	if err != nil {
		return err
	}
	var logoutEnc string
	if provider := h.oidc.Logout(); provider.Endpoint != "" && provider.Issuer == identity.Issuer && identity.IDToken != "" {
		plain, err := json.Marshal(oidcLogoutHint{SessionID: sessID, Provider: provider, IDToken: identity.IDToken})
		if err != nil {
			return err
		}
		logoutEnc, err = secret.Encrypt(h.encKey, string(plain))
		if err != nil {
			return err
		}
	}
	expiresAt := time.Now().UTC().Add(oidcSessionDuration).Format(time.RFC3339)
	// Authorize the binding and insert the session atomically to avoid races with offboarding.
	res, err := h.db.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, expires_at, oidc, oidc_logout_enc)
		SELECT ?, u.id, ?, 1, ? FROM oidc_bindings b JOIN users u ON u.id = b.user_id
		WHERE b.issuer = ? AND b.subject = ? AND u.email = ? COLLATE NOCASE AND u.archived_at IS NULL`,
		sessID, expiresAt, logoutEnc, identity.Issuer, identity.Subject, identity.Email)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	h.setSessionCookie(w, sessID, oidcSessionDuration)
	return nil
}

type oidcLogoutHint struct {
	SessionID string
	Provider  staffoidc.Logout
	IDToken   string
}

var oidcLogoutForm = template.Must(template.New("oidc-logout").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Signing out</title></head>
<body><p>Signing out…</p>
<form method="post" action="{{.Provider.Endpoint}}">
<input type="hidden" name="id_token_hint" value="{{.IDToken}}">
<input type="hidden" name="client_id" value="{{.Provider.ClientID}}">
<input type="hidden" name="post_logout_redirect_uri" value="{{.Provider.RedirectURI}}">
<button type="submit">Continue signing out</button>
</form><script nonce="{{.Nonce}}">document.forms[0].submit();</script></body></html>`))

// logoutOIDC completes the provider logout after the local session has been deleted.
func (h *Handler) logoutOIDC(w http.ResponseWriter, r *http.Request, sessionID, logoutEnc string) bool {
	provider := h.oidc.Logout()
	if provider.Endpoint == "" {
		return false
	}
	endpoint, err := url.Parse(provider.Endpoint)
	if err != nil {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	var hint oidcLogoutHint
	plain, err := secret.Decrypt(h.encKey, logoutEnc)
	if err != nil || json.Unmarshal([]byte(plain), &hint) != nil || hint.SessionID != sessionID || hint.Provider != provider || hint.IDToken == "" {
		// Existing sessions or changed provider settings still support logout with confirmation.
		q := endpoint.Query()
		q.Set("client_id", provider.ClientID)
		q.Set("post_logout_redirect_uri", provider.RedirectURI)
		endpoint.RawQuery = q.Encode()
		http.Redirect(w, r, endpoint.String(), http.StatusSeeOther) // #nosec G710 -- discovered from the configured OIDC issuer
		return true
	}
	nonce := oauth2.GenerateVerifier()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; form-action 'self' "+endpoint.Scheme+"://"+endpoint.Host+"; frame-ancestors 'none'; base-uri 'none'")
	if err := oidcLogoutForm.Execute(w, struct {
		oidcLogoutHint
		Nonce string
	}{hint, nonce}); err != nil {
		h.logger.WarnContext(r.Context(), "OIDC logout form could not be rendered")
	}
	return true
}
