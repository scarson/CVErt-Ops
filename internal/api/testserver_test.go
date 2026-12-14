// ABOUTME: Test helpers that start an API server over a test database and send authenticated requests to it.
// ABOUTME: newTestServer builds the server with options; doAuthed sends a request with the session cookie and CSRF header.
package api

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// testServer is an API server running over a test database.
type testServer struct {
	srv *Server
	ts  *httptest.Server
	db  *testutil.TestDB
}

// newTestServer starts an API server over db. Its configuration is the one most
// tests in this package need: open registration, the package's JWT secret, and an
// SSO encryption key. Each option edits the configuration before the server is
// built. The server and its HTTP listener are closed when the test ends.
func newTestServer(t *testing.T, db *testutil.TestDB, opts ...func(*config.Config)) *testServer {
	t.Helper()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:           testJWTSecret,
		RegistrationMode:    "open",
		Argon2MaxConcurrent: 5,
		MFAPendingTokenTTL:  5 * time.Minute,
		SSOEncryptionKey:    channelEncryptionKeyHex,
	}
	for _, opt := range opts {
		opt(cfg)
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return &testServer{srv: srv, ts: ts, db: db}
}

// do sends an authenticated request to the server; see doAuthed.
func (s *testServer) do(t *testing.T, accessToken, method, path, body string) *http.Response {
	t.Helper()
	return doAuthed(t, context.Background(), s.ts, accessToken, method, path, body)
}

// doAuthed sends a request to ts. It sets the access_token cookie when
// accessToken is not empty, a JSON content type when body is not empty, and the
// X-Requested-By header that the CSRF middleware requires for every method but
// GET and HEAD. The caller closes the response body.
func doAuthed(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, method, path, body string) *http.Response {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, ts.URL+path, reader)
	if err != nil {
		t.Fatalf("build %s %s request: %v", method, path, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if accessToken != "" {
		req.AddCookie(requestCookie("access_token", accessToken))
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("X-Requested-By", "CVErt-Ops")
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}
