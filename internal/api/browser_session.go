// ABOUTME: Browser session timing constants, auth cookies, and ending the browser session
// ABOUTME: named by an access cookie. Shared by sign-in, logout, refresh and DBSC (Device Bound Session Credentials) handlers.
package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
)

const (
	// boundAccessTokenTTL is the access-cookie lifetime for a session registered
	// with DBSC. Chrome refreshes 120 s before expiry and signs at most 6 times
	// per 9 minutes, so this must stay well above about 3.5 minutes.
	boundAccessTokenTTL = 10 * time.Minute
	// sessionIdleTTL ends a session not renewed for this long.
	sessionIdleTTL = refreshTokenTTL
	// dbscRegistrationChallengeTTL bounds how long a registration offer stays usable.
	dbscRegistrationChallengeTTL = 5 * time.Minute
	// dbscRefreshChallengeTTL bounds how long a refresh challenge stays usable.
	// Challenges sent in advance must outlive the bound cookie.
	dbscRefreshChallengeTTL = 15 * time.Minute
	// dbscOfferInterval is the shortest time between two registration offers
	// for one session, so repeated /auth/me calls do not spend Chrome's signing quota.
	dbscOfferInterval = 2 * time.Minute
	// dbscRegistrationLapse is how long a registered session may stay
	// unconfirmed before it may be offered registration again.
	dbscRegistrationLapse = 2 * boundAccessTokenTTL
	// dbscRequestDeadline bounds the work of one DBSC request. Chrome holds the
	// user's request for up to 20 s per refresh request, so answer 503 well before.
	dbscRequestDeadline = 5 * time.Second
)

// sessionNamedByAccessToken returns the browser session named by the sid claim of
// rawAccessToken, or uuid.Nil when the token is missing, expired or unparseable,
// or has no sid. It reads the claim only: the account's state is not checked.
func (srv *Server) sessionNamedByAccessToken(rawAccessToken string) uuid.UUID {
	if rawAccessToken == "" {
		return uuid.Nil
	}
	active, previous := srv.jwtVerifySecrets()
	claims, err := auth.ParseAccessToken(rawAccessToken, active, previous)
	if err != nil {
		return uuid.Nil
	}
	return claims.SessionID
}

// endSessionNamedByAccessCookie ends the browser session named by the sid claim
// of rawAccessToken, if the token parses and names one. A missing, expired or
// unparseable token, or one without sid, ends nothing. reason is recorded on
// the session row.
func (srv *Server) endSessionNamedByAccessCookie(ctx context.Context, rawAccessToken, reason string) error {
	sessionID := srv.sessionNamedByAccessToken(rawAccessToken)
	if sessionID == uuid.Nil {
		return nil
	}
	return srv.endBrowserSession(ctx, sessionID, reason)
}

// endBrowserSession ends the browser session sessionID now for reason, which is
// recorded on the session row.
func (srv *Server) endBrowserSession(ctx context.Context, sessionID uuid.UUID, reason string) error {
	if err := srv.store.EndBrowserSession(ctx, sessionID, reason, time.Now()); err != nil {
		return fmt.Errorf("end browser session %s: %w", sessionID, err)
	}
	return nil
}

// endSessionBeforeProviderSignIn ends the browser session the request's access
// cookie names, as a provider sign-in start must before it redirects to the
// provider: the callback may not carry the earlier session's cookie. When it ends
// a session it adds Set-Cookie headers that expire the auth cookies, so the
// browser keeps neither the ended session's access token nor its retired refresh
// token. It returns true when the caller should go on to redirect to the provider.
//
// A start that another site sent (Sec-Fetch-Site present and neither same-origin
// nor none) while the access cookie names a session ends nothing: it redirects to
// the app, where the user is still signed in, and returns false. SameSite=Lax
// sends the access cookie on a cross-site top-level GET, so without this check any
// site could sign a user out by linking to a start route. A cross-site start with
// no usable access cookie proceeds, as there is no session to end.
//
// The guard cannot stop two cases. A browser that sends no Sec-Fetch-Site (for
// example Safari before 16.4) still ends the session on a start another site
// links to, and a link opened from a desktop application arrives as "none" and
// ends it too. The impact is low: the oauth_state cookie binds the callback to
// this browser's start, so the user can only sign back in as their own provider
// identity.
//
// On a store error it logs, answers 500 and returns false; the caller then stops.
func (srv *Server) endSessionBeforeProviderSignIn(w http.ResponseWriter, r *http.Request) bool {
	ctx := r.Context()
	var access string
	if c, err := r.Cookie("access_token"); err == nil {
		access = c.Value
	}
	sessionID := srv.sessionNamedByAccessToken(access)
	if sessionID == uuid.Nil {
		return true
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		http.Redirect(w, r, srv.frontendURL(ctx, "/", nil), http.StatusFound)
		return false
	}
	if err := srv.endBrowserSession(ctx, sessionID, "sign_in"); err != nil {
		slog.ErrorContext(ctx, "provider sign-in start: end earlier session", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return false
	}
	for _, c := range clearAuthCookies(srv.cfg.CookieSecure) {
		w.Header().Add("Set-Cookie", c)
	}
	return true
}

// accessCookie returns the Set-Cookie header value for an access token that
// expires after ttl. dbscCookieAttributes describes the same cookie.
func accessCookie(token string, ttl time.Duration, secure bool) string {
	c := &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "access_token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl.Seconds()),
	}
	return c.String()
}

// dbscCookieAttributes returns the attributes of the access cookie as a DBSC
// session registration names them for its bound cookie. It must describe the
// cookie accessCookie sets.
func dbscCookieAttributes(secure bool) string {
	attrs := "Path=/; HttpOnly; SameSite=Lax"
	if secure {
		attrs += "; Secure"
	}
	return attrs
}

// refreshCookie returns the Set-Cookie header value for a refresh token.
// refresh_token is scoped to /api/v1/auth to limit its transmission surface.
func refreshCookie(token string, secure bool) string {
	c := &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "refresh_token",
		Value:    token,
		Path:     "/api/v1/auth",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(refreshTokenTTL.Seconds()),
	}
	return c.String()
}

// clearRefreshCookie returns a Set-Cookie header value that immediately expires
// the refresh token cookie.
func clearRefreshCookie(secure bool) string {
	c := &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "refresh_token",
		Value:    "",
		Path:     "/api/v1/auth",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	}
	return c.String()
}
