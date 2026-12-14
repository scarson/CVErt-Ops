// ABOUTME: Browser session timing constants and the auth cookies a browser session uses.
// ABOUTME: Shared by sign-in, refresh and DBSC (Device Bound Session Credentials) handlers.
package api

import (
	"net/http"
	"time"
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
