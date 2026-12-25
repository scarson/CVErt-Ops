// ABOUTME: Mock OIDC Identity Provider for integration testing SSO flows.
// ABOUTME: Serves discovery, JWKS, and token endpoints; issues real RSA-signed ID tokens.
package testutil

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// MockOIDC is a configurable OIDC identity provider for tests.
type MockOIDC struct {
	Server     *httptest.Server
	Sub        string // subject claim in issued ID tokens
	Email      string // email claim in issued ID tokens
	ClientID   string // expected client_id in audience
	privateKey *rsa.PrivateKey
	cfg        mockOIDCConfig
	mu         sync.Mutex
	nextNonce  string
	tokenURL   string // token_endpoint in the discovery document; empty means the mock's own /token
	jwksURL    string // jwks_uri in the discovery document; empty means the mock's own /keys
}

// SetNonce configures the nonce claim for the next ID token issued by the mock.
func (m *MockOIDC) SetNonce(nonce string) {
	m.mu.Lock()
	m.nextNonce = nonce
	m.mu.Unlock()
}

func (m *MockOIDC) getNonce() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nextNonce
}

// SetTokenEndpoint makes the discovery document name rawURL as its token_endpoint.
func (m *MockOIDC) SetTokenEndpoint(rawURL string) {
	m.mu.Lock()
	m.tokenURL = rawURL
	m.mu.Unlock()
}

// SetJWKSURI makes the discovery document name rawURL as its jwks_uri.
func (m *MockOIDC) SetJWKSURI(rawURL string) {
	m.mu.Lock()
	m.jwksURL = rawURL
	m.mu.Unlock()
}

// endpoints returns the token_endpoint and jwks_uri the discovery document names.
func (m *MockOIDC) endpoints(baseURL string) (tokenURL, jwksURL string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tokenURL, jwksURL = baseURL+"/token", baseURL+m.cfg.keySetPath
	if m.tokenURL != "" {
		tokenURL = m.tokenURL
	}
	if m.jwksURL != "" {
		jwksURL = m.jwksURL
	}
	return tokenURL, jwksURL
}

// MockOIDCOption changes one setting of a MockOIDC before its server starts.
type MockOIDCOption func(*mockOIDCConfig)

// mockOIDCConfig is what the options set. The server starts only after every
// option has run and the config has been checked, so the handler reads it
// without a lock.
type mockOIDCConfig struct {
	authorizationPath string
	keySetPath        string
	keyID             string
	sub, email        string
	clientID          string
	claims            map[string]any // extra ID-token claims, owned by the config
	sharedKey         bool
	metadata          map[string]any // extra members of the discovery document, owned by the config
}

// reservedClaims are the ID-token claims the mock sets itself.
var reservedClaims = []string{"iss", "sub", "email", "aud", "exp", "iat", "nonce"}

// WithAuthorizationPath sets the authorization endpoint the discovery document
// names (default /authorize).
func WithAuthorizationPath(path string) MockOIDCOption {
	return func(c *mockOIDCConfig) { c.authorizationPath = path }
}

// WithKeySetPath sets the path the key set is served at (default /keys).
func WithKeySetPath(path string) MockOIDCOption {
	return func(c *mockOIDCConfig) { c.keySetPath = path }
}

// WithKeyID sets the key ID of the signing key (default sso-test-key).
func WithKeyID(id string) MockOIDCOption {
	return func(c *mockOIDCConfig) { c.keyID = id }
}

// WithClaims adds claims to every ID token. The map is copied at the top level,
// so later changes to it do not reach the mock; claim values must not be
// changed after the call, since a nested slice or map is shared. Several
// WithClaims merge, a later value for a key replacing an earlier one. A key the
// mock sets itself (iss, sub, email, aud, exp, iat, nonce) fails NewMockOIDC.
func WithClaims(claims map[string]any) MockOIDCOption {
	copied := maps.Clone(claims)
	return func(c *mockOIDCConfig) {
		if c.claims == nil {
			c.claims = map[string]any{}
		}
		maps.Copy(c.claims, copied)
	}
}

// WithMetadata adds members to the discovery document, or replaces the ones the mock sets. The
// map is copied at the top level.
func WithMetadata(metadata map[string]any) MockOIDCOption {
	copied := maps.Clone(metadata)
	return func(c *mockOIDCConfig) { c.metadata = copied }
}

// WithSharedKey signs with one 2048-bit key generated once per test binary and
// shared by every mock that asks for it. The key ID, server, nonce and claims
// stay per mock.
func WithSharedKey() MockOIDCOption {
	return func(c *mockOIDCConfig) { c.sharedKey = true }
}

// withIdentity sets the subject, email and audience before the server starts.
func withIdentity(sub, email, clientID string) MockOIDCOption {
	return func(c *mockOIDCConfig) { c.sub, c.email, c.clientID = sub, email, clientID }
}

// newMockOIDCConfig applies opts to the defaults and checks the result.
func newMockOIDCConfig(opts ...MockOIDCOption) (mockOIDCConfig, error) {
	cfg := mockOIDCConfig{
		authorizationPath: "/authorize",
		keySetPath:        "/keys",
		keyID:             "sso-test-key",
		sub:               "sso-test-sub-001",
		email:             "sso-user@example.com",
		clientID:          "test-sso-client",
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	var reserved []string
	for _, name := range reservedClaims {
		if _, ok := cfg.claims[name]; ok {
			reserved = append(reserved, name)
		}
	}
	if len(reserved) > 0 {
		sort.Strings(reserved)
		return mockOIDCConfig{}, fmt.Errorf("WithClaims sets claims the mock sets itself: %v", reserved)
	}
	// Discovery appends the paths to the server URL, and the handler routes the
	// key-set path before falling through, so a path that is relative or names
	// another endpoint would make the mock misbehave instead of failing.
	for name, path := range map[string]string{"authorization": cfg.authorizationPath, "key-set": cfg.keySetPath} {
		if !strings.HasPrefix(path, "/") {
			return mockOIDCConfig{}, fmt.Errorf("%s path %q must start with /", name, path)
		}
	}
	if cfg.keySetPath == "/token" || cfg.keySetPath == "/.well-known/openid-configuration" {
		return mockOIDCConfig{}, fmt.Errorf("key-set path %q is another endpoint of the mock", cfg.keySetPath)
	}
	return cfg, nil
}

var (
	sharedOIDCKeyOnce sync.Once
	sharedOIDCKey     *rsa.PrivateKey
	sharedOIDCKeyErr  error
)

// signingKey returns the shared key or a new one, as cfg asks.
func (cfg mockOIDCConfig) signingKey() (*rsa.PrivateKey, error) {
	if !cfg.sharedKey {
		return rsa.GenerateKey(rand.Reader, 2048)
	}
	sharedOIDCKeyOnce.Do(func() { sharedOIDCKey, sharedOIDCKeyErr = rsa.GenerateKey(rand.Reader, 2048) })
	return sharedOIDCKey, sharedOIDCKeyErr
}

// NewMockOIDC creates a mock OIDC server that serves:
//   - GET /.well-known/openid-configuration
//   - POST /token — exchanges code for tokens (returns RSA-signed ID token)
//   - GET /keys — JWKS endpoint with the test RSA public key
//
// Options change the paths, the key ID, the extra claims and whether the key is
// shared; with none, each mock has its own key.
func NewMockOIDC(t *testing.T, opts ...MockOIDCOption) *MockOIDC {
	t.Helper()
	cfg, err := newMockOIDCConfig(opts...)
	if err != nil {
		t.Fatalf("mock OIDC: %v", err)
	}
	privateKey, err := cfg.signingKey()
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	mock := &MockOIDC{
		privateKey: privateKey,
		cfg:        cfg,
		Sub:        cfg.sub,
		Email:      cfg.email,
		ClientID:   cfg.clientID,
	}
	mock.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		baseURL := "http://" + r.Host
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			tokenURL, jwksURL := mock.endpoints(baseURL)
			metadata := map[string]any{
				"issuer":                                baseURL,
				"authorization_endpoint":                baseURL + mock.cfg.authorizationPath,
				"token_endpoint":                        tokenURL,
				"jwks_uri":                              jwksURL,
				"response_types_supported":              []string{"code"},
				"subject_types_supported":               []string{"public"},
				"id_token_signing_alg_values_supported": []string{"RS256"},
			}
			maps.Copy(metadata, mock.cfg.metadata)
			_ = json.NewEncoder(w).Encode(metadata) //nolint:gosec // G104: test mock
		case mock.cfg.keySetPath:
			pub := &mock.privateKey.PublicKey
			n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
			e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
			_ = json.NewEncoder(w).Encode(map[string]any{ //nolint:gosec // G104: test mock
				"keys": []map[string]any{
					{"kty": "RSA", "kid": mock.cfg.keyID, "use": "sig", "alg": "RS256", "n": n, "e": e},
				},
			})
		case "/token":
			nonce := mock.getNonce()
			claims := jwt.MapClaims{
				"iss":   baseURL,
				"sub":   mock.Sub,
				"email": mock.Email,
				"aud":   jwt.ClaimStrings{mock.ClientID},
				"exp":   jwt.NewNumericDate(time.Now().Add(time.Hour)),
				"iat":   jwt.NewNumericDate(time.Now()),
				"nonce": nonce,
			}
			maps.Copy(claims, mock.cfg.claims)
			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			tok.Header["kid"] = mock.cfg.keyID
			idTokenStr, signErr := tok.SignedString(mock.privateKey)
			if signErr != nil {
				http.Error(w, "sign id token: "+signErr.Error(), http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{ //nolint:gosec // G104: test mock
				"access_token": "mock_access_token",
				"token_type":   "bearer",
				"id_token":     idTokenStr,
				"expires_in":   3600,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(mock.Server.Close)
	return mock
}

// NewMockGoogle is a MockOIDC with the values of Google's provider the api
// tests depend on: /auth and /jwks, key ID test-key-1, subject google-sub-12345,
// email guser@example.com with email_verified true, client
// test-google-client-id, and the shared key. opts apply after them.
func NewMockGoogle(t *testing.T, opts ...MockOIDCOption) *MockOIDC {
	t.Helper()
	return NewMockOIDC(t, append([]MockOIDCOption{
		WithAuthorizationPath("/auth"),
		WithKeySetPath("/jwks"),
		WithKeyID("test-key-1"),
		withIdentity("google-sub-12345", "guser@example.com", "test-google-client-id"),
		WithClaims(map[string]any{"email_verified": true}),
		WithSharedKey(),
	}, opts...)...)
}
