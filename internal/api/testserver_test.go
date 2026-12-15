// ABOUTME: Test helpers that start an API server over a test database and send authenticated requests to it.
// ABOUTME: newTestServer builds the server, firstUser and user create signed-in callers, doAuthed sends their requests; newOwnTransport gives a test its own transport.
package api

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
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

// testCaller is a signed-in user of a testServer: the user's ID, the org it owns
// ("" for a user without one), and an access token for the session cookie. The IDs
// are strings, as the registration response carries them.
type testCaller struct {
	UserID string
	Email  string
	OrgID  string
	Token  string
}

// firstUser creates the server's first user as registration does: the user, its
// promotion to site admin, and its bootstrap org named "<local part>'s
// Organization" with the user as owner. It fails the test if another user exists,
// because then registration would give the user no org. The token is signed as
// login signs one, without running Argon2. The password hash never verifies, so a
// test that must log in with a password registers through the HTTP API instead.
func (s *testServer) firstUser(t *testing.T, email string) testCaller {
	t.Helper()
	ctx := context.Background()
	u := s.createUser(t, email)
	if err := s.db.SetFirstSiteAdmin(ctx, u.ID); err != nil {
		t.Fatalf("set first site admin %s: %v", email, err)
	}
	org, err := s.db.BootstrapFirstUserOrg(ctx, u.ID, u.DisplayName+"'s Organization")
	if err != nil {
		t.Fatalf("bootstrap org for %s: %v", email, err)
	}
	if org == nil {
		t.Fatalf("bootstrap org for %s: no org, so %s is not the first user", email, email)
	}
	return testCaller{UserID: u.ID.String(), Email: email, OrgID: org.ID.String(), Token: s.signIn(t, u.ID)}
}

// user creates a later user as registration does once a first user exists: the
// user alone, with no org and no site-admin role. Registration's site-admin
// promotion and org bootstrap are both no-ops at that point, so user calls
// neither; it assumes firstUser already ran.
func (s *testServer) user(t *testing.T, email string) testCaller {
	t.Helper()
	u := s.createUser(t, email)
	return testCaller{UserID: u.ID.String(), Email: email, Token: s.signIn(t, u.ID)}
}

// createUser creates a user with the display name registration derives from the
// email's local part and a password hash that never verifies.
func (s *testServer) createUser(t *testing.T, email string) *generated.User {
	t.Helper()
	displayName := email
	if at := strings.Index(email, "@"); at > 0 {
		displayName = email[:at]
	}
	return s.db.MustCreateUser(t, context.Background(), email, displayName, "fakehash", 1)
}

// signIn returns an access token for the user, signed with the server's secret,
// the user's current token version and the access-token lifetime login uses.
func (s *testServer) signIn(t *testing.T, userID uuid.UUID) string {
	t.Helper()
	u, err := s.db.GetUserByID(context.Background(), userID)
	if err != nil {
		t.Fatalf("get user %s: %v", userID, err)
	}
	if u == nil {
		t.Fatalf("get user %s: not found", userID)
	}
	token, err := auth.IssueAccessToken(s.srv.jwtSecret(), userID, int(u.TokenVersion), uuid.Nil, accessTokenTTL)
	if err != nil {
		t.Fatalf("issue access token: %v", err)
	}
	return token
}

// do sends an authenticated request to the server; see doAuthed.
func (s *testServer) do(t *testing.T, accessToken, method, path, body string) *http.Response {
	t.Helper()
	return doAuthed(t, context.Background(), s.ts, accessToken, method, path, body)
}

// doAuthed sends a request to ts with sendAuthed and fails the test if the
// request cannot be built or sent. It must run on the test's own goroutine; a
// worker goroutine calls sendAuthed and hands the error back. The caller closes
// the response body.
func doAuthed(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, method, path, body string) *http.Response {
	t.Helper()
	resp, err := sendAuthed(ctx, ts, accessToken, method, path, body)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return resp
}

// sendAuthed sends a request to ts. It sets the access_token cookie when
// accessToken is not empty, a JSON content type when body is not empty, and, on
// every method but GET and HEAD, the X-Requested-By header that the CSRF
// middleware checks on cookie-authenticated state-changing requests. Its error
// says whether building or sending the request failed. The caller closes the
// response body.
func sendAuthed(ctx context.Context, ts *httptest.Server, accessToken, method, path, body string) (*http.Response, error) {
	var reader io.Reader
	if body != "" {
		reader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, ts.URL+path, reader)
	if err != nil {
		return nil, fmt.Errorf("build %s %s request: %w", method, path, err)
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
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	return resp, nil
}

// newOwnTransport returns a clone of the default transport for one test, closed when
// the test ends. Another test's httptest.Server.Close closes the default transport's
// idle connections, which can break a request whose response has no body; it cannot
// reach this clone.
func newOwnTransport(t *testing.T) *http.Transport {
	t.Helper()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	t.Cleanup(transport.CloseIdleConnections)
	return transport
}
