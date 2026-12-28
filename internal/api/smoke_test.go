// ABOUTME: Smoke tests for the HTTP handler: liveness, security headers, request input limits and middleware.
// ABOUTME: Most use a server with no database; TestSmokeHealthz and TestPathTraversal_CVEEndpoint use private databases cloned from the shared Postgres template.
package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/api"
	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestSmokeHealthz builds the HTTP handler on a migrated test database, pings
// that database's pool, and asserts that /healthz returns 200 {"status":"alive"}
// and that /metrics returns 200.
//
// This is a coarse integration test of the router wiring with a real database
// pool. It is intentionally minimal.
func TestSmokeHealthz(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	db := testutil.NewTestDB(t)
	if err := db.Store.Pool().Ping(ctx); err != nil {
		t.Fatalf("ping db: %v", err)
	}

	// ── Build handler and test server ────────────────────────────────────────
	cfg := &config.Config{Argon2MaxConcurrent: 5}
	apiSrv, err := api.NewServer(db.Store, cfg, api.ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(apiSrv.Close)
	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)

	// ── /healthz ─────────────────────────────────────────────────────────────
	// Using srv.Client().Do with a literal path so gosec taint analysis sees
	// no user-controlled data flowing to the HTTP sink.
	hReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/healthz", nil)
	if err != nil {
		t.Fatalf("new request /healthz: %v", err)
	}
	resp, err := srv.Client().Do(hReq) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /healthz: got status %d, want %d", resp.StatusCode, http.StatusOK)
	}

	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode /healthz body: %v", err)
	}
	if body.Status != "alive" {
		t.Errorf("GET /healthz: got status %q, want %q", body.Status, "alive")
	}

	// ── /metrics ─────────────────────────────────────────────────────────────
	mReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/metrics", nil)
	if err != nil {
		t.Fatalf("new request /metrics: %v", err)
	}
	mResp, err := srv.Client().Do(mReq) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer mResp.Body.Close() //nolint:errcheck

	if mResp.StatusCode != http.StatusOK {
		t.Errorf("GET /metrics: got status %d, want %d", mResp.StatusCode, http.StatusOK)
	}
}

// TestSmokeHealthzNilDB verifies that /healthz returns 200 even when the DB
// pool is nil — liveness checks no external dependencies.
func TestSmokeHealthzNilDB(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cfg := &config.Config{Argon2MaxConcurrent: 5}
	apiSrv, err := api.NewServer(nil, cfg, api.ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(apiSrv.Close)
	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/healthz", nil)
	if err != nil {
		t.Fatalf("new request /healthz: %v", err)
	}
	resp, err := srv.Client().Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /healthz (nil db): %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /healthz (nil db): got status %d, want %d",
			resp.StatusCode, http.StatusOK)
	}

	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode /healthz body: %v", err)
	}
	if body.Status != "alive" {
		t.Errorf("GET /healthz (nil db): got status %q, want %q", body.Status, "alive")
	}
}

// newNilDBServer creates a Server with no DB (nil store) for testing middleware
// behavior that doesn't need a database (security headers, body limits, routing).
func newNilDBServer(t *testing.T) *httptest.Server {
	t.Helper()
	cfg := &config.Config{Argon2MaxConcurrent: 5}
	apiSrv, err := api.NewServer(nil, cfg, api.ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(apiSrv.Close)
	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)
	return srv
}

// ── Security header tests ────────────────────────────────────────────────────

// TestSecurityHeaders_Healthz verifies that the security headers the server's
// middleware sets are present on a successful /healthz response.
func TestSecurityHeaders_Healthz(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	// Liveness probe always returns 200; security headers must be present.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/healthz", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := srv.Client().Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	assertSecurityHeaders(t, resp)
}

// TestSecurityHeaders_SPAFallback verifies that security headers are present
// on SPA fallback responses (the middleware runs before routing, so even
// paths handled by the SPA catch-all must include them).
func TestSecurityHeaders_SPAFallback(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/nonexistent-path", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := srv.Client().Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /nonexistent-path: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	// The SPA handler serves index.html for unknown paths (client-side routing).
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 (SPA fallback), got %d", resp.StatusCode)
	}

	assertSecurityHeaders(t, resp)
}

// wantContentSecurityPolicy is the policy the server sends on every response
// except huma's documentation page, which sets its own.
const wantContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// TestSecurityHeaders_SPARoot verifies that the SPA's index page carries the
// security headers, including the Content-Security-Policy the SPA runs under.
func TestSecurityHeaders_SPARoot(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := srv.Client().Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	assertSecurityHeaders(t, resp)
}

// TestSecurityHeaders_DocsPageKeepsHumaPolicy verifies that huma's
// documentation page replaces the server's Content-Security-Policy with its
// own, which allows the Stoplight Elements script and styles from unpkg.
func TestSecurityHeaders_DocsPageKeepsHumaPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/docs", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := srv.Client().Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /api/v1/docs: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	policies := resp.Header.Values("Content-Security-Policy")
	if len(policies) != 1 {
		t.Fatalf("Content-Security-Policy values = %q, want exactly one", policies)
	}
	if policies[0] == wantContentSecurityPolicy {
		t.Errorf("docs page has the server's policy; want huma's")
	}
	// The renderer loads its script and its stylesheet from unpkg.
	for _, directive := range []string{"script-src", "style-src"} {
		if !strings.Contains(cspDirective(policies[0], directive), "https://unpkg.com/") {
			t.Errorf("docs page policy %s = %q, want it to allow unpkg (policy %q)",
				directive, cspDirective(policies[0], directive), policies[0])
		}
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
}

// cspDirective returns the sources of one directive of a Content-Security-Policy,
// or "" when the policy does not have that directive.
func cspDirective(policy, name string) string {
	for directive := range strings.SplitSeq(policy, ";") {
		fields := strings.Fields(directive)
		if len(fields) > 0 && fields[0] == name {
			return strings.Join(fields[1:], " ")
		}
	}
	return ""
}

// assertSecurityHeaders checks that every security header the server sets is
// present with its expected value.
func assertSecurityHeaders(t *testing.T, resp *http.Response) {
	t.Helper()

	checks := []struct {
		header string
		want   string
	}{
		{"X-Content-Type-Options", "nosniff"},
		{"X-Frame-Options", "DENY"},
		{"Referrer-Policy", "strict-origin-when-cross-origin"},
		{"Content-Security-Policy", wantContentSecurityPolicy},
	}
	// A browser enforces every Content-Security-Policy value it receives, so
	// each header must appear exactly once, with the expected value.
	for _, c := range checks {
		got := resp.Header.Values(c.header)
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("header %s = %q, want exactly [%q]", c.header, got, c.want)
		}
	}
}

// ── Body size limit test ─────────────────────────────────────────────────────

// TestBodySizeLimit verifies that the 1 MB request body limit middleware
// rejects oversized payloads. The middleware (middleware.RequestSize(1 << 20))
// is registered globally in server.go.
func TestBodySizeLimit(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	// 1 MB = 1,048,576 bytes. Send 1 MB + 1 byte to exceed the limit.
	oversizedBody := bytes.Repeat([]byte("A"), (1<<20)+1)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/v1/auth/register", bytes.NewReader(oversizedBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := srv.Client().Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("POST oversized body: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	// chi's RequestSize middleware returns 413 Request Entity Too Large.
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: got status %d, want %d", resp.StatusCode, http.StatusRequestEntityTooLarge)
	}
}

// ── Input validation tests ───────────────────────────────────────────────────

// noRedirectClient returns srv's client with redirect following turned off, so a
// test reads the answer to the request it sent, not to a redirect's target.
func noRedirectClient(srv *httptest.Server) *http.Client {
	client := *srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

// knownCVE is the one CVE the CVE-endpoint fixture stores.
const knownCVE = "CVE-2021-44228"

// cveEndpointFixture is a server on a test database that stores knownCVE, and an
// access token for a user of it, so requests reach the CVE handler.
type cveEndpointFixture struct {
	srv   *httptest.Server
	token string
}

func newCVEEndpointFixture(t *testing.T) *cveEndpointFixture {
	t.Helper()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	if err := merge.Ingest(ctx, db.Store, testutil.GoldenPatch(t, "mitre", knownCVE), "mitre"); err != nil {
		t.Fatalf("ingest %s: %v", knownCVE, err)
	}
	user := db.MustCreateUser(t, ctx, "cve-endpoint@example.com", "CVE Endpoint", "hash", 1)
	const secret = "smoke-cve-endpoint-secret-32-byte" //nolint:gosec // G101 false positive: the JWT secret of a test server
	token, err := auth.IssueAccessToken([]byte(secret), user.ID, int(user.TokenVersion), uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue access token: %v", err)
	}
	apiSrv, err := api.NewServer(db.Store, &config.Config{JWTSecret: secret, Argon2MaxConcurrent: 5}, api.ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(apiSrv.Close)
	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)
	return &cveEndpointFixture{srv: srv, token: token}
}

// get sends an authenticated GET of path and returns the status, content type and body.
func (f *cveEndpointFixture) get(t *testing.T, path string) (int, string, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.srv.URL+path, nil)
	if err != nil {
		t.Fatalf("new request %s: %v", path, err)
	}
	req.Header.Set("Cookie", "access_token="+f.token)
	resp, err := noRedirectClient(f.srv).Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body of %s: %v", path, err)
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), body
}

// requireKnownCVE runs the positive control: knownCVE answers 200 with its record,
// which shows the fixture's requests reach the CVE handler. If it fails, the parent
// test stops before its negative request.
func (f *cveEndpointFixture) requireKnownCVE(t *testing.T) {
	t.Helper()
	ok := t.Run("known_cve", func(t *testing.T) {
		status, _, body := f.get(t, "/api/v1/cves/"+knownCVE)
		var detail struct {
			CVEID string `json:"cve_id"`
		}
		if err := json.Unmarshal(body, &detail); err != nil {
			t.Fatalf("decode %s: %v (body %s)", knownCVE, err, body)
		}
		if status != http.StatusOK || detail.CVEID != knownCVE {
			t.Fatalf("GET %s: status %d, cve_id %q; want 200, %q", knownCVE, status, detail.CVEID, knownCVE)
		}
	})
	if !ok {
		t.FailNow()
	}
}

// requireCVENotFound asserts the CVE handler's not-found answer for path: 404, a
// problem document whose detail is "CVE not found", and a body that contains
// neither the stored CVE's ID nor the "root:" marker of /etc/passwd.
func (f *cveEndpointFixture) requireCVENotFound(t *testing.T, path string) {
	t.Helper()
	status, contentType, body := f.get(t, path)
	if status != http.StatusNotFound {
		t.Errorf("GET %s: status %d, want 404 (body %s)", path, status, body)
	}
	if contentType != "application/problem+json" {
		t.Errorf("GET %s: Content-Type %q, want application/problem+json", path, contentType)
	}
	var problem struct {
		Status int    `json:"status"`
		Title  string `json:"title"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("GET %s: decode problem: %v (body %s)", path, err, body)
	}
	if problem.Status != http.StatusNotFound || problem.Title == "" || problem.Detail != "CVE not found" {
		t.Errorf("GET %s: problem %+v, want status 404, a title, and detail %q", path, problem, "CVE not found")
	}
	if bytes.Contains(body, []byte(knownCVE)) || bytes.Contains(body, []byte("root:")) {
		t.Errorf("GET %s: body contains %s or \"root:\": %s", path, knownCVE, body)
	}
}

// TestPathTraversal_CVEEndpoint verifies that a path traversal sequence in the
// cve_id path parameter reaches the CVE handler as an ID that matches no stored
// CVE. GET /cves/{cve_id} does not validate the ID's format: it looks the ID up
// and answers the 404 problem "CVE not found" when nothing matches, so the
// request must get that answer, with no file contents.
func TestPathTraversal_CVEEndpoint(t *testing.T) {
	t.Parallel()
	f := newCVEEndpointFixture(t)
	f.requireKnownCVE(t)
	f.requireCVENotFound(t, "/api/v1/cves/..%2F..%2Fetc%2Fpasswd")
}

// TestNullByte_CVEEndpoint verifies that null bytes in the cve_id path
// parameter are handled safely (rejected or treated as a non-matching ID).
func TestNullByte_CVEEndpoint(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	// %00 is a null byte — some backends truncate at null, potentially matching
	// a different resource than intended.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/cves/CVE-2024-1234%00injected", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := srv.Client().Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET null byte cve_id: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	// The server should not treat this as a valid CVE lookup for "CVE-2024-1234".
	// 404 (not found) or 400 (bad request) are both acceptable.
	if resp.StatusCode == http.StatusOK {
		t.Error("null byte in cve_id returned 200 — possible null byte injection vulnerability")
	}
}

// ── Middleware ordering tests ─────────────────────────────────────────────────

// TestMiddleware_RequestID verifies that chi's RequestID middleware sets the
// X-Request-Id response header on every request.
func TestMiddleware_RequestID(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/healthz", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := srv.Client().Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	reqID := resp.Header.Get("X-Request-Id")
	if reqID == "" {
		t.Error("X-Request-Id header is missing — RequestID middleware not active")
	}
}

// TestMiddleware_RequestID_404 verifies that X-Request-Id is also set on
// 404 responses (middleware runs before routing). An unknown path under
// /api/v1 is answered 404 by the API router; a path outside it would be
// served by the SPA fallback.
func TestMiddleware_RequestID_404(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/does-not-exist", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := noRedirectClient(srv).Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /api/v1/does-not-exist: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /api/v1/does-not-exist: got status %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
	if resp.Header.Get("X-Request-Id") == "" {
		t.Error("X-Request-Id header missing on 404 response")
	}
}

// TestAuthDiscover_NilStoreAnswers503AndServerStaysUp verifies that POST
// /auth/discover (public, no auth required) on a server with no store answers
// 503 from the handler's nil-store check, and that the server still answers
// afterwards. Nothing panics here; TestHandler_RecoversHandlerPanic
// (server_test.go) tests the panic recoverer.
func TestAuthDiscover_NilStoreAnswers503AndServerStaysUp(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	body := strings.NewReader(`{"email":"test@example.com"}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/v1/auth/discover", body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := srv.Client().Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("POST /auth/discover (nil store): %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	// Handler detects nil store and returns 503 Service Unavailable.
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("nil store: got status %d, want %d", resp.StatusCode, http.StatusServiceUnavailable)
	}

	// The server still answers after the 503.
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/healthz", nil)
	if err != nil {
		t.Fatalf("new request /healthz: %v", err)
	}
	resp2, err := srv.Client().Do(req2) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /healthz after the 503: %v", err)
	}
	defer resp2.Body.Close() //nolint:errcheck

	// Liveness probe returns 200 regardless of DB state — the point is it responded.
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("healthz after the 503: got status %d, want %d", resp2.StatusCode, http.StatusOK)
	}
}

// TestMiddleware_SecurityHeaders_APIRoute verifies that security headers are
// present on API route responses (not just infrastructure endpoints).
func TestMiddleware_SecurityHeaders_APIRoute(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	// The request has no credentials, so authentication rejects it before it
	// reaches the (nil) store; the error response must still carry the headers.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/cves", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := srv.Client().Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /api/v1/cves: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", resp.StatusCode)
	}
	assertSecurityHeaders(t, resp)
}
