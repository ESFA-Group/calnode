package handler

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/calnode/calnode/internal/staffoidc"
	"golang.org/x/oauth2"
)

const oidcSessionDuration = 12 * time.Hour

type oidcLoginProvider interface {
	AuthURL(state, nonce, verifier string) string
	Verify(ctx context.Context, code, nonce, verifier string) (staffoidc.Identity, error)
	LogoutURL() string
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
	expiresAt := time.Now().UTC().Add(oidcSessionDuration).Format(time.RFC3339)
	// Authorize the binding and insert the session atomically to avoid races with offboarding.
	res, err := h.db.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, expires_at, oidc)
		SELECT ?, u.id, ?, 1 FROM oidc_bindings b JOIN users u ON u.id = b.user_id
		WHERE b.issuer = ? AND b.subject = ? AND u.email = ? COLLATE NOCASE AND u.archived_at IS NULL`,
		sessID, expiresAt, identity.Issuer, identity.Subject, identity.Email)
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
