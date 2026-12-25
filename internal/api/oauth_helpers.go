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
	"strings"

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

// Purposes of a sign-in state for the providers that the server's configuration names. An SSO
// connection's is ssoStatePurpose. None is the end of another.
const (
	gitHubStatePurpose = "github"
	googleStatePurpose = "google"
)

// newSignInState returns the state of a sign-in that is starting: a random value and the purpose,
// which takeSignInState compares, so that a state finishes only the kind of sign-in it was made for.
func newSignInState(purpose string) (string, error) {
	random, err := generateOAuthState()
	if err != nil {
		return "", err
	}
	return random + "_" + purpose, nil
}

// signInFlowCookie returns a cookie that carries a started sign-in to the provider's callback. It
// is sent to that callback only, so sign-ins with several providers can run side by side in one
// browser; with one provider, the last one started counts. SameSite=Lax is REQUIRED (not
// Strict): the callback is a cross-site redirect.
func (srv *Server) signInFlowCookie(name, value, callbackPath string, maxAge int) *http.Cookie {
	return &http.Cookie{ //nolint:gosec,exhaustruct // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     name,
		Value:    value,
		HttpOnly: true,
		Secure:   srv.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode, // NOT Strict — cross-site callback
		MaxAge:   maxAge,
		Path:     callbackPath,
	}
}

// signInFlowMaxAge is how many seconds the person has at the provider.
const signInFlowMaxAge = 300

// setStateCookie sets the oauth_state HttpOnly cookie with a 5-minute expiry.
func (srv *Server) setStateCookie(w http.ResponseWriter, state, callbackPath string) {
	http.SetCookie(w, srv.signInFlowCookie("oauth_state", state, callbackPath, signInFlowMaxAge))
}

// errStateOfAnotherSignIn reports a state that does not name the sign-in the callback finishes.
var errStateOfAnotherSignIn = errors.New("it was made for another sign-in")

// takeSignInState checks that the callback's state parameter is the one in the oauth_state cookie
// and was made for purpose, and deletes the cookie (one-time use). A state that is not the
// cookie's leaves it: the cookie belongs to a sign-in started later, which can still finish.
func (srv *Server) takeSignInState(w http.ResponseWriter, r *http.Request, callbackPath, purpose string) error {
	cookie, err := r.Cookie("oauth_state")
	if err != nil {
		return errors.New("missing oauth_state cookie")
	}
	state := r.URL.Query().Get("state")
	if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		return errors.New("oauth_state mismatch")
	}
	http.SetCookie(w, srv.signInFlowCookie("oauth_state", "", callbackPath, -1))
	// The random part is hex, so the first underscore ends it.
	if _, madeFor, _ := strings.Cut(state, "_"); madeFor != purpose {
		return errStateOfAnotherSignIn
	}
	return nil
}

// setNonceCookie sets the oidc_nonce HttpOnly cookie, whose value the ID token must carry.
func (srv *Server) setNonceCookie(w http.ResponseWriter, nonce, callbackPath string) {
	http.SetCookie(w, srv.signInFlowCookie("oidc_nonce", nonce, callbackPath, signInFlowMaxAge))
}

// validateNonceCookie reads and deletes the oidc_nonce cookie, returning its value.
// Returns an error if the cookie is missing.
func (srv *Server) validateNonceCookie(r *http.Request, w http.ResponseWriter, callbackPath string) (string, error) {
	cookie, err := r.Cookie("oidc_nonce")
	if err != nil {
		return "", errors.New("missing oidc_nonce cookie")
	}
	// Delete the cookie immediately (one-time use).
	http.SetCookie(w, srv.signInFlowCookie("oidc_nonce", "", callbackPath, -1))
	return cookie.Value, nil
}
