// ABOUTME: Tests of the mock OIDC provider: unchanged defaults, options, reserved claims, key sharing
// ABOUTME: and the Google preset, verifying each ID token against the key set the mock serves.
package testutil

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// mustGetOIDCJSON decodes the JSON at u, which must answer 200.
func mustGetOIDCJSON(t *testing.T, u string, into any) {
	t.Helper()
	if err := getJSON(t.Context(), u, into); err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
}

// getStatus returns the status code of a GET of u.
func getStatus(t *testing.T, u string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	if err != nil {
		t.Fatalf("request %s: %v", u, err)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: URL is the test's own httptest server
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type oidcKey struct {
	Kty, Kid, Use, Alg, N, E string
}

type oidcTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	IDToken     string `json:"id_token"`
	ExpiresIn   int    `json:"expires_in"`
}

// discover reads the mock's discovery document.
func discover(t *testing.T, m *MockOIDC) oidcDiscovery {
	t.Helper()
	var d oidcDiscovery
	mustGetOIDCJSON(t, m.Server.URL+"/.well-known/openid-configuration", &d)
	return d
}

// keySet reads the keys the mock serves at keySetURL.
func keySet(t *testing.T, keySetURL string) []oidcKey {
	t.Helper()
	var set struct {
		Keys []oidcKey `json:"keys"`
	}
	mustGetOIDCJSON(t, keySetURL, &set)
	return set.Keys
}

// issueToken asks the mock for a token response, as an OIDC client's code
// exchange would.
func issueToken(t *testing.T, m *MockOIDC) oidcTokenResponse {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, m.Server.URL+"/token",
		strings.NewReader(url.Values{"code": {"test-code"}}.Encode()))
	if err != nil {
		t.Fatalf("token request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: URL is the test's own httptest server
	if err != nil {
		t.Fatalf("POST /token: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only response body
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /token: status %d", resp.StatusCode)
	}
	var tr oidcTokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	return tr
}

// verifyIDToken checks token's RS256 signature against the one key in the set
// at keySetURL whose ID matches the token's, and returns its claims. It does
// not check the issuer: two mocks have different issuers by design, and the
// cross-key test needs to see the signature result alone.
func verifyIDToken(t *testing.T, token, keySetURL string) (jwt.MapClaims, error) {
	t.Helper()
	keys := keySet(t, keySetURL)
	claims := jwt.MapClaims{}
	_, err := jwt.NewParser(jwt.WithValidMethods([]string{"RS256"})).ParseWithClaims(token, claims,
		func(tok *jwt.Token) (any, error) {
			kid, _ := tok.Header["kid"].(string)
			if kid == "" {
				return nil, errors.New("token has no kid")
			}
			var match []oidcKey
			for _, k := range keys {
				if k.Kid == kid {
					match = append(match, k)
				}
			}
			if len(match) != 1 {
				return nil, fmt.Errorf("key set has %d keys with kid %q, want 1", len(match), kid)
			}
			k := match[0]
			if k.Kty != "RSA" || k.Use != "sig" || k.Alg != "RS256" {
				return nil, fmt.Errorf("key %q is %s/%s/%s, want RSA/sig/RS256", kid, k.Kty, k.Use, k.Alg)
			}
			n, err := base64.RawURLEncoding.DecodeString(k.N)
			if err != nil {
				return nil, fmt.Errorf("decode n: %w", err)
			}
			e, err := base64.RawURLEncoding.DecodeString(k.E)
			if err != nil {
				return nil, fmt.Errorf("decode e: %w", err)
			}
			return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
		})
	return claims, err
}

// modulus is the RSA modulus of the single key the mock serves at keySetURL.
func modulus(t *testing.T, keySetURL string) string {
	t.Helper()
	keys := keySet(t, keySetURL)
	if len(keys) != 1 {
		t.Fatalf("key set %s has %d keys, want 1", keySetURL, len(keys))
	}
	return keys[0].N
}

func TestNewMockOIDC_DefaultsUnchanged(t *testing.T) {
	t.Parallel()
	m := NewMockOIDC(t)
	base := m.Server.URL

	d := discover(t, m)
	if d.Issuer != base || d.AuthorizationEndpoint != base+"/authorize" || d.TokenEndpoint != base+"/token" || d.JWKSURI != base+"/keys" {
		t.Errorf("discovery = %+v, want issuer %s and /authorize, /token, /keys", d, base)
	}
	if keys := keySet(t, base+"/keys"); len(keys) != 1 || keys[0].Kid != "sso-test-key" {
		t.Errorf("key set = %+v, want one key sso-test-key", keys)
	}

	m.SetNonce("nonce-1")
	tr := issueToken(t, m)
	if tr.AccessToken != "mock_access_token" || tr.TokenType != "bearer" || tr.ExpiresIn != 3600 {
		t.Errorf("token response = %+v, want mock_access_token, bearer, 3600", tr)
	}
	claims, err := verifyIDToken(t, tr.IDToken, base+"/keys")
	if err != nil {
		t.Fatalf("verify ID token: %v", err)
	}
	names := make([]string, 0, len(claims))
	for k := range claims {
		names = append(names, k)
	}
	sort.Strings(names)
	if want := []string{"aud", "email", "exp", "iat", "iss", "nonce", "sub"}; !slices.Equal(names, want) {
		t.Errorf("claim names = %v, want exactly %v", names, want)
	}
	aud, _ := claims.GetAudience()
	exp, _ := claims.GetExpirationTime()
	iat, _ := claims.GetIssuedAt()
	if claims["iss"] != base || claims["sub"] != "sso-test-sub-001" || claims["email"] != "sso-user@example.com" ||
		!slices.Equal(aud, []string{"test-sso-client"}) || claims["nonce"] != "nonce-1" {
		t.Errorf("claims = %v, want the defaults and nonce-1", claims)
	}
	if exp == nil || iat == nil || !exp.After(iat.Time) {
		t.Errorf("exp %v, iat %v: want both, exp after iat", exp, iat)
	}
}

func TestNewMockOIDC_OptionsChangePathsKeyIDAndClaims(t *testing.T) {
	t.Parallel()
	m := NewMockOIDC(t, WithAuthorizationPath("/auth"), WithKeySetPath("/jwks"), WithKeyID("k2"),
		WithClaims(map[string]any{"email_verified": true}))
	base := m.Server.URL

	d := discover(t, m)
	if d.AuthorizationEndpoint != base+"/auth" || d.JWKSURI != base+"/jwks" {
		t.Errorf("discovery = %+v, want /auth and /jwks", d)
	}
	if code := getStatus(t, base+"/keys"); code != http.StatusNotFound {
		t.Errorf("GET /keys = %d, want 404 once the key set moved", code)
	}
	if keys := keySet(t, base+"/jwks"); len(keys) != 1 || keys[0].Kid != "k2" {
		t.Errorf("key set = %+v, want one key k2", keys)
	}
	tr := issueToken(t, m)
	tok, _, err := jwt.NewParser().ParseUnverified(tr.IDToken, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("parse ID token header: %v", err)
	}
	if tok.Header["kid"] != "k2" {
		t.Errorf("token kid = %v, want k2", tok.Header["kid"])
	}
	claims, err := verifyIDToken(t, tr.IDToken, base+"/jwks")
	if err != nil {
		t.Fatalf("verify ID token: %v", err)
	}
	if claims["email_verified"] != true {
		t.Errorf("email_verified = %v, want true", claims["email_verified"])
	}
}

func TestWithClaims_CopiesTheMapAndMerges(t *testing.T) {
	t.Parallel()
	extra := map[string]any{"team": "red"}
	opt := WithClaims(extra)
	extra["team"] = "green" // between building the option and applying it
	m := NewMockOIDC(t, opt, WithClaims(map[string]any{"tier": "gold"}),
		WithClaims(map[string]any{"tier": "platinum"}))
	extra["team"] = "blue" // after the mock started; no later option sets this key, so merging cannot hide the change

	claims, err := verifyIDToken(t, issueToken(t, m).IDToken, m.Server.URL+"/keys")
	if err != nil {
		t.Fatalf("verify ID token: %v", err)
	}
	if claims["team"] != "red" {
		t.Errorf("team = %v, want red: a change the caller made after WithClaims reached the mock", claims["team"])
	}
	if claims["tier"] != "platinum" {
		t.Errorf("tier = %v, want platinum, the later WithClaims value", claims["tier"])
	}
}

func TestNewMockOIDCConfig_RejectsReservedClaims(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"iss", "sub", "email", "aud", "exp", "iat", "nonce"} {
		if _, err := newMockOIDCConfig(WithClaims(map[string]any{name: "x"})); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("WithClaims(%q) error = %v, want one naming the reserved claim", name, err)
		}
	}
	if _, err := newMockOIDCConfig(WithClaims(map[string]any{"email_verified": true})); err != nil {
		t.Errorf("WithClaims(email_verified) error = %v, want nil", err)
	}
}

func TestNewMockOIDCConfig_RejectsBadPaths(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		opt  MockOIDCOption
	}{
		{"key set on the token endpoint", WithKeySetPath("/token")},
		{"key set on the discovery document", WithKeySetPath("/.well-known/openid-configuration")},
		{"empty key-set path", WithKeySetPath("")},
		{"relative key-set path", WithKeySetPath("jwks")},
		{"empty authorization path", WithAuthorizationPath("")},
		{"relative authorization path", WithAuthorizationPath("auth")},
	} {
		if _, err := newMockOIDCConfig(tc.opt); err == nil {
			t.Errorf("%s: newMockOIDCConfig accepted it, want an error", tc.name)
		}
	}
	if _, err := newMockOIDCConfig(WithKeySetPath("/jwks"), WithAuthorizationPath("/auth")); err != nil {
		t.Errorf("/jwks and /auth: error = %v, want nil", err)
	}
}

// TestNewMockOIDC_KeysIndependentUnlessShared pins the strict default: two
// default mocks refuse each other's tokens, and only mocks that opt into the
// shared key accept each other's.
func TestNewMockOIDC_KeysIndependentUnlessShared(t *testing.T) {
	t.Parallel()
	a, b := NewMockOIDC(t), NewMockOIDC(t)
	if modulus(t, a.Server.URL+"/keys") == modulus(t, b.Server.URL+"/keys") {
		t.Error("two default mocks serve the same key, want independent keys")
	}
	for _, pair := range [][2]*MockOIDC{{a, b}, {b, a}} {
		_, err := verifyIDToken(t, issueToken(t, pair[0]).IDToken, pair[1].Server.URL+"/keys")
		if !errors.Is(err, jwt.ErrTokenSignatureInvalid) {
			t.Errorf("a default mock's token against another default mock's keys: %v, want a signature error", err)
		}
	}

	c, d := NewMockOIDC(t, WithSharedKey()), NewMockOIDC(t, WithSharedKey())
	if modulus(t, c.Server.URL+"/keys") != modulus(t, d.Server.URL+"/keys") {
		t.Error("two WithSharedKey mocks serve different keys, want one shared key")
	}
	for _, pair := range [][2]*MockOIDC{{c, d}, {d, c}} {
		if _, err := verifyIDToken(t, issueToken(t, pair[0]).IDToken, pair[1].Server.URL+"/keys"); err != nil {
			t.Errorf("a shared-key mock's token against another shared-key mock's keys: %v, want it to verify", err)
		}
	}
}

func TestNewMockGoogle_ServesGoogleValues(t *testing.T) {
	t.Parallel()
	g := NewMockGoogle(t)
	base := g.Server.URL

	d := discover(t, g)
	if d.Issuer != base || d.AuthorizationEndpoint != base+"/auth" || d.TokenEndpoint != base+"/token" || d.JWKSURI != base+"/jwks" {
		t.Errorf("discovery = %+v, want issuer %s and /auth, /token, /jwks", d, base)
	}
	keys := keySet(t, base+"/jwks")
	if len(keys) != 1 || keys[0].Kid != "test-key-1" {
		t.Fatalf("key set = %+v, want one key test-key-1", keys)
	}

	g.SetNonce("google-nonce")
	claims, err := verifyIDToken(t, issueToken(t, g).IDToken, base+"/jwks")
	if err != nil {
		t.Fatalf("verify ID token: %v", err)
	}
	aud, _ := claims.GetAudience()
	if claims["iss"] != base || claims["sub"] != "google-sub-12345" || claims["email"] != "guser@example.com" ||
		claims["email_verified"] != true || !slices.Equal(aud, []string{"test-google-client-id"}) || claims["nonce"] != "google-nonce" {
		t.Errorf("claims = %v, want issuer %s, the Google values and google-nonce", claims, base)
	}

	shared := NewMockOIDC(t, WithSharedKey())
	sharedKeys := keySet(t, shared.Server.URL+"/keys")
	if len(sharedKeys) != 1 || sharedKeys[0].Kid != "sso-test-key" {
		t.Fatalf("generic shared-key mock serves %+v, want one key sso-test-key", sharedKeys)
	}
	if keys[0].N != sharedKeys[0].N {
		t.Error("NewMockGoogle does not serve the shared key")
	}
	if keys[0].Kid == sharedKeys[0].Kid {
		t.Errorf("NewMockGoogle and a generic shared-key mock both use key ID %q, want different IDs", keys[0].Kid)
	}
}
