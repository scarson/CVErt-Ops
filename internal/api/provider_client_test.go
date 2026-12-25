// ABOUTME: Test of the HTTP client that NewServer gives Google's discovery and key fetches.
// ABOUTME: A local server stands in for every host the client dials; no request leaves the machine.
package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"

	"github.com/scarson/cvert-ops/internal/config"
)

// TestNewServer_GoogleClient starts a server that has Google credentials and verifies an ID
// token, for which the provider fetches Google's keys. Google answers that request with a
// redirect, and the provider must not follow it: both requests go through newProviderClient's
// client. Not parallel: it replaces http.DefaultTransport.
func TestNewServer_GoogleClient(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	google := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Host+r.URL.Path)
		mu.Unlock()
		switch r.Host + r.URL.Path {
		case "accounts.google.com/.well-known/openid-configuration":
			answer(http.StatusOK, `{"issuer":"https://accounts.google.com","authorization_endpoint":"https://accounts.google.com/auth",
				"token_endpoint":"https://oauth2.googleapis.com/token","jwks_uri":"https://www.googleapis.com/certs"}`)(w, r)
		case "www.googleapis.com/certs":
			http.Redirect(w, r, "https://other.example.com/certs", http.StatusFound)
		default:
			answer(http.StatusOK, `{"keys":[]}`)(w, r)
		}
	}))
	t.Cleanup(google.Close)
	usual := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = usual })
	http.DefaultTransport = &http.Transport{
		// The connection counts as encrypted, so https addresses reach the plain local server.
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", google.Listener.Addr().String())
		},
		DisableKeepAlives: true,
	}

	srv, err := NewServer(nil, &config.Config{ //nolint:exhaustruct,gosec // test: only relevant fields set; G101 false positive
		JWTSecret: "client-test-secret-32-bytes-aaaaa", GoogleClientID: "client", GoogleClientSecret: "secret", ExternalURL: "http://localhost",
	}, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": "https://accounts.google.com", "aud": "client", "sub": "1", "exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(key)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	_, err = srv.googleOIDC.Verifier(&oidc.Config{ClientID: "client"}).Verify(t.Context(), token)
	if err == nil || !strings.Contains(err.Error(), "302") {
		t.Errorf("Verify = %v, want an error that holds the status 302", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if got, want := strings.Join(requests, " "), "accounts.google.com/.well-known/openid-configuration www.googleapis.com/certs"; got != want {
		t.Errorf("requests = %s, want %s", got, want)
	}
}
