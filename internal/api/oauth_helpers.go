// ABOUTME: OAuth helper functions: state/nonce generation, cookie management, and the
// ABOUTME: end of a provider sign-in shared by the GitHub, Google and OIDC callbacks.
package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/scarson/cvert-ops/internal/secure"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// finishProviderSignIn ends a sign-in through GitHub, Google or an OIDC
// connection once the callback has resolved the provider identity to user.
// It applies the steps password sign-in applies (MFA challenge, unless the
// remember-device cookie is valid; forced password reset; MFA enrollment
// under a mandate) and redirects to the SPA: to /login?continue=1 with a
// pending token when steps remain, to the root with full tokens otherwise. The
// redirect carries no step names and no token. Issuing either token ends the
// browser session the request's access cookie names. A disabled account gets no
// tokens, any pending or enrollment cookie in the browser is expired, and it
// is redirected to /login?error=account_disabled. The lockout
// counter is not touched: no password was tried.
func (srv *Server) finishProviderSignIn(w http.ResponseWriter, r *http.Request, user *generated.User) {
	ctx := r.Context()

	// Password sign-in answers a disabled account like a wrong password, so
	// as not to reveal account status to someone without the credential. The
	// provider has authenticated this user, so that concern does not apply.
	if user.DisabledAt.Valid {
		if srv.eventWriter != nil {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:       secure.EventAuthLoginFailed,
				Severity:   secure.SeverityWarning,
				ActorIP:    clientIP(ctx),
				ActorEmail: user.Email,
				UserID:     &user.ID,
				Details:    map[string]any{"reason": "account disabled"},
			})
		}
		// Expire any half-finished sign-in in this browser, so its pending or
		// enrollment token cannot outlive the refusal.
		for _, c := range clearSignInCookies(srv.cfg.CookieSecure) {
			w.Header().Add("Set-Cookie", c)
		}
		http.Redirect(w, r, srv.frontendURL(ctx, "/login", url.Values{"error": {"account_disabled"}}), http.StatusFound)
		return
	}

	var deviceToken string
	if c, err := r.Cookie("mfa_device_token"); err == nil {
		deviceToken = c.Value
	}
	pending, methods, err := srv.signInSteps(ctx, user, deviceToken)
	if err != nil {
		slog.ErrorContext(ctx, "provider sign-in: sign-in steps", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var priorAccessToken string
	if c, err := r.Cookie("access_token"); err == nil {
		priorAccessToken = c.Value
	}
	cookies, err := srv.issueSignInTokens(ctx, user, user.Email, pending, methods, priorAccessToken)
	if err != nil {
		// issueSignInTokens has logged the error.
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	for _, c := range cookies {
		w.Header().Add("Set-Cookie", c)
	}
	var target string
	if len(pending) > 0 {
		target = srv.frontendURL(ctx, "/login", url.Values{"continue": {"1"}})
	} else {
		target = srv.frontendURL(ctx, "/", nil)
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// generateOAuthState generates 32 random bytes as a hex string for the OAuth state param.
func generateOAuthState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// setStateCookie sets the oauth_state HttpOnly cookie with a 5-minute expiry.
// SameSite=Lax is REQUIRED (not Strict) — the callback is a cross-site redirect.
func (srv *Server) setStateCookie(w http.ResponseWriter, state string) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "oauth_state",
		Value:    state,
		HttpOnly: true,
		Secure:   srv.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode, // NOT Strict — cross-site callback
		MaxAge:   300,                  // 5 minutes
		Path:     "/",
	})
}

// validateStateCookie reads and deletes the oauth_state cookie, returning an error
// if the cookie is missing or its value doesn't match the stateParam from the query string.
func (srv *Server) validateStateCookie(r *http.Request, w http.ResponseWriter, stateParam string) error {
	cookie, err := r.Cookie("oauth_state")
	if err != nil {
		return errors.New("missing oauth_state cookie")
	}
	// Delete the cookie immediately (one-time use).
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "oauth_state",
		Value:    "",
		HttpOnly: true,
		Secure:   srv.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Path:     "/",
	})
	if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(stateParam)) != 1 {
		return errors.New("oauth_state mismatch")
	}
	return nil
}

// setNonceCookie sets the oidc_nonce HttpOnly cookie for Google OIDC nonce verification.
// SameSite=Lax required — same cross-site redirect reasoning as state.
func (srv *Server) setNonceCookie(w http.ResponseWriter, nonce string) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "oidc_nonce",
		Value:    nonce,
		HttpOnly: true,
		Secure:   srv.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   300, // 5 minutes
		Path:     "/",
	})
}

// validateNonceCookie reads and deletes the oidc_nonce cookie, returning its value.
// Returns an error if the cookie is missing.
func (srv *Server) validateNonceCookie(r *http.Request, w http.ResponseWriter) (string, error) {
	cookie, err := r.Cookie("oidc_nonce")
	if err != nil {
		return "", errors.New("missing oidc_nonce cookie")
	}
	// Delete the cookie immediately (one-time use).
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "oidc_nonce",
		Value:    "",
		HttpOnly: true,
		Secure:   srv.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Path:     "/",
	})
	return cookie.Value, nil
}
