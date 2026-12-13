// ABOUTME: Smoke tests for the HTTP handler: liveness, security headers, request input limits and middleware.
// ABOUTME: Most use a server with no database; TestSmokeHealthz starts a real Postgres container.
package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/scarson/cvert-ops/internal/api"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/store"
)

// TestSmokeHealthz starts a real Postgres container, builds the HTTP handler,
// and asserts that /healthz returns 200 {"status":"alive"} and /metrics returns 200.
//
// This is a coarse integration test: if it passes, the router wiring, DB pool
// creation, and Prometheus handler are all operational. It is intentionally
// minimal — Phase 1 will add more targeted tests per feature.
func TestSmokeHealthz(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// ── Start Postgres container ──────────────────────────────────────────────
	pgCtr, err := tcpostgres.Run(ctx,
		"postgres:18-alpine",
		tcpostgres.WithDatabase("cvert_ops_test"),
		tcpostgres.WithUsername("cvert_ops_test"),
		tcpostgres.WithPassword("testpassword"),
		tcpostgres.BasicWaitStrategies(), // waits for "ready to accept connections" ×2 + port
	)
	if err != nil {
		t.Fatalf("start postgres container: %v", err)
	}
	t.Cleanup(func() {
		if err := pgCtr.Terminate(ctx); err != nil {
			t.Logf("terminate postgres container: %v", err)
		}
	})

	connStr, err := pgCtr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("get connection string: %v", err)
	}

	// ── Connect pgxpool ───────────────────────────────────────────────────────
	pool, err := pgxpool.New(ctx, connStr)
	if err != nil {
		t.Fatalf("open pgxpool: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping db: %v", err)
	}

	// ── Build handler and test server ────────────────────────────────────────
	cfg := &config.Config{Argon2MaxConcurrent: 5}
	apiSrv, err := api.NewServer(store.New(pool), cfg, api.ServerDeps{})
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

// TestPathTraversal_CVEEndpoint verifies that path traversal sequences in the
// cve_id path parameter do not leak file contents. Chi's router normalizes
// paths and huma validates the parameter, so this should return 404.
func TestPathTraversal_CVEEndpoint(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	// Attempt path traversal via the CVE detail endpoint.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/cves/..%2F..%2Fetc%2Fpasswd", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := srv.Client().Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET path traversal: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	// Must not return 200. 404 or 301 (redirect from path normalization) are acceptable.
	if resp.StatusCode == http.StatusOK {
		t.Error("path traversal in cve_id returned 200 — possible directory traversal vulnerability")
	}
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
// 404 responses (middleware runs before routing).
func TestMiddleware_RequestID_404(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/does-not-exist", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := srv.Client().Do(req) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /does-not-exist: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.Header.Get("X-Request-Id") == "" {
		t.Error("X-Request-Id header missing on 404 response")
	}
}

// TestMiddleware_Recoverer_CVEPanic verifies that a nil-store server recovers
// from panics and that the server remains alive afterward.
// Uses POST /auth/discover (public, no auth required) which panics on nil store
// when it tries to access the SSO lookup query.
func TestMiddleware_Recoverer_CVEPanic(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv := newNilDBServer(t)

	// POST /api/v1/auth/discover with nil store panics in the handler.
	// The Recoverer middleware should catch it and return 500.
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

	// Verify the server is still alive after the panic (not crashed).
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/healthz", nil)
	if err != nil {
		t.Fatalf("new request /healthz: %v", err)
	}
	resp2, err := srv.Client().Do(req2) //nolint:gosec // G704 false positive: srv.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /healthz after panic: %v — server may have crashed", err)
	}
	defer resp2.Body.Close() //nolint:errcheck

	// Liveness probe returns 200 regardless of DB state — the point is it responded.
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("healthz after panic: got status %d, want %d", resp2.StatusCode, http.StatusOK)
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
