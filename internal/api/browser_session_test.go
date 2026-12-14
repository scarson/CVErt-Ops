// ABOUTME: Unit tests for the browser session cookie helpers.
// ABOUTME: Checks that the DBSC cookie attributes describe the access cookie the server sets.
package api

import (
	"net/http"
	"testing"
	"time"
)

// parseSetCookie parses one Set-Cookie header value, failing the test on error.
func parseSetCookie(t *testing.T, header string) *http.Cookie {
	t.Helper()
	c, err := http.ParseSetCookie(header)
	if err != nil {
		t.Fatalf("parse Set-Cookie %q: %v", header, err)
	}
	return c
}

// TestAccessCookie_MatchesDBSCCookieAttributes verifies that the attributes a
// DBSC session registration names for its bound cookie describe the same cookie
// accessCookie sets: Chrome matches the bound cookie by name and attributes.
func TestAccessCookie_MatchesDBSCCookieAttributes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		secure    bool
		wantAttrs string
	}{
		{secure: true, wantAttrs: "Path=/; HttpOnly; SameSite=Lax; Secure"},
		{secure: false, wantAttrs: "Path=/; HttpOnly; SameSite=Lax"},
	} {
		attrs := dbscCookieAttributes(tc.secure)
		if attrs != tc.wantAttrs {
			t.Errorf("dbscCookieAttributes(%v) = %q, want %q", tc.secure, attrs, tc.wantAttrs)
		}
		access := parseSetCookie(t, accessCookie("token", boundAccessTokenTTL, tc.secure))
		described := parseSetCookie(t, "access_token=token; "+attrs)
		if access.Name != "access_token" {
			t.Errorf("secure=%v: access cookie name = %q, want access_token", tc.secure, access.Name)
		}
		if access.Path != described.Path || access.Domain != described.Domain || access.HttpOnly != described.HttpOnly ||
			access.SameSite != described.SameSite || access.Secure != described.Secure {
			t.Errorf("secure=%v: access cookie path=%q domain=%q httponly=%v samesite=%v secure=%v, DBSC attributes describe path=%q domain=%q httponly=%v samesite=%v secure=%v",
				tc.secure, access.Path, access.Domain, access.HttpOnly, access.SameSite, access.Secure,
				described.Path, described.Domain, described.HttpOnly, described.SameSite, described.Secure)
		}
	}
}

// TestAccessCookie_MaxAgeFollowsTTL verifies that accessCookie sets the token as
// its value and the given lifetime as its Max-Age, so a bound session's shorter
// access token gets a cookie that expires with it.
func TestAccessCookie_MaxAgeFollowsTTL(t *testing.T) {
	t.Parallel()
	for _, ttl := range []time.Duration{accessTokenTTL, boundAccessTokenTTL} {
		c := parseSetCookie(t, accessCookie("token-value", ttl, true))
		if c.Value != "token-value" {
			t.Errorf("ttl %v: value = %q, want token-value", ttl, c.Value)
		}
		if c.MaxAge != int(ttl.Seconds()) {
			t.Errorf("ttl %v: Max-Age = %d, want %d", ttl, c.MaxAge, int(ttl.Seconds()))
		}
	}
}

// TestRefreshCookies_ScopedToAuthPath verifies that refreshCookie and
// clearRefreshCookie set and expire the same cookie: refresh_token at
// /api/v1/auth with the access cookie's protections.
func TestRefreshCookies_ScopedToAuthPath(t *testing.T) {
	t.Parallel()
	for _, secure := range []bool{true, false} {
		set := parseSetCookie(t, refreshCookie("refresh-value", secure))
		cleared := parseSetCookie(t, clearRefreshCookie(secure))
		for _, c := range []*http.Cookie{set, cleared} {
			if c.Name != "refresh_token" || c.Path != "/api/v1/auth" || !c.HttpOnly ||
				c.SameSite != http.SameSiteLaxMode || c.Secure != secure {
				t.Errorf("secure=%v: cookie name=%q path=%q httponly=%v samesite=%v secure=%v, want refresh_token at /api/v1/auth, HttpOnly, Lax, secure=%v",
					secure, c.Name, c.Path, c.HttpOnly, c.SameSite, c.Secure, secure)
			}
		}
		if set.Value != "refresh-value" || set.MaxAge != int(refreshTokenTTL.Seconds()) {
			t.Errorf("secure=%v: refresh cookie value=%q Max-Age=%d, want refresh-value and %d",
				secure, set.Value, set.MaxAge, int(refreshTokenTTL.Seconds()))
		}
		if cleared.Value != "" || cleared.MaxAge >= 0 {
			t.Errorf("secure=%v: cleared refresh cookie value=%q Max-Age=%d, want empty and expired",
				secure, cleared.Value, cleared.MaxAge)
		}
	}
}
