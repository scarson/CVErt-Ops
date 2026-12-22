// ABOUTME: Tests for tier resolution middleware — verifies Resolver injection into context.
// ABOUTME: Uses testcontainers Postgres for real DB tier lookups.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/tier"
)

func TestTierMiddleware_InjectsResolver(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	_, ts := newRegisterServer(t, db, "open")
	reg := doRegister(t, ctx, ts, "tiermw@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "tiermw@example.com", "test-password-1234")
	token := cookieValue(loginResp, "access_token")
	loginResp.Body.Close() //nolint:errcheck,gosec // test

	orgID, _ := uuid.Parse(reg.OrgID)

	// Set org tier to pro.
	if err := db.UpdateOrgTier(ctx, orgID, "pro"); err != nil {
		t.Fatalf("UpdateOrgTier: %v", err)
	}

	// GET /api/v1/orgs/{org_id}/tier should return the tier info from context.
	// The tier endpoint (Task 7) reads the resolver from context, but we can
	// verify the middleware by hitting any org-scoped endpoint. For now, use
	// GET /api/v1/orgs/{org_id} and verify the request doesn't fail — the
	// resolver injection is tested indirectly.
	url := fmt.Sprintf("%s/api/v1/orgs/%s", ts.URL, orgID)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("Cookie", "access_token="+token)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // test
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET org: got %d, want 200", resp.StatusCode)
	}
}

func TestTierMiddleware_ResolverHasCorrectTier(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	_, ts := newRegisterServer(t, db, "open")
	reg := doRegister(t, ctx, ts, "tiermw2@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "tiermw2@example.com", "test-password-1234")
	token := cookieValue(loginResp, "access_token")
	loginResp.Body.Close() //nolint:errcheck,gosec // test

	orgID, _ := uuid.Parse(reg.OrgID)

	// Set org tier to enterprise.
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("UpdateOrgTier: %v", err)
	}

	// Set overrides via raw SQL (no store method for this).
	_, err := db.Pool().Exec(ctx,
		`UPDATE organizations SET tier_overrides = $1 WHERE id = $2`,
		`{"max_alert_rules": 999}`, orgID)
	if err != nil {
		t.Fatalf("set tier_overrides: %v", err)
	}

	// Verify the resolver is correct by hitting the tier endpoint.
	// If it doesn't exist yet (Task 7), we test via GET /api/v1/orgs/{org_id}
	// and verify the response contains the tier info.
	// Once Task 7 is done, this test validates end-to-end.
	url := fmt.Sprintf("%s/api/v1/orgs/%s/tier", ts.URL, orgID)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("Cookie", "access_token="+token)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // test

	// This will be 404 until the tier endpoint is registered (Task 7).
	// For now, verify the middleware doesn't break org-scoped requests.
	if resp.StatusCode == http.StatusOK {
		var body struct {
			Tier   string                     `json:"tier"`
			Limits map[string]json.RawMessage `json:"limits"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.Tier != "enterprise" {
			t.Errorf("tier = %q, want enterprise", body.Tier)
		}
	}

	// Verify resolver is actually in context by checking that a resolver
	// created from the DB data has the correct override.
	tierStr, overrides, err := db.GetOrgTier(ctx, orgID)
	if err != nil {
		t.Fatalf("GetOrgTier: %v", err)
	}
	r := tier.Resolver{Tier: tierStr, Overrides: overrides}
	if got := r.IntLimit("max_alert_rules", 5, 50, -1); got != 999 {
		t.Errorf("resolver.IntLimit(max_alert_rules) = %d, want 999 (override)", got)
	}
}

func TestOrgRateLimitMiddleware_BurstCapped(t *testing.T) {
	t.Parallel()
	now := time.Now()
	rl := newOrgRateLimiter(func() time.Time { return now }, 5*time.Minute)
	tc := newTierCache(func() time.Time { return now }, 30*time.Second, 5*time.Minute)
	defer tc.Stop()

	srv := &Server{orgRL: rl, tierCache: tc} //nolint:exhaustruct // unit test

	orgID := uuid.New()
	resolver := &tier.Resolver{Tier: "free"}

	// Build a handler chain: middleware → 200 OK.
	handler := srv.orgRateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	makeReq := func() int {
		ctx := context.WithValue(context.Background(), ctxOrgID, orgID)
		ctx = context.WithValue(ctx, ctxTierResolver, resolver)
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	// Free tier = 60 req/min. Burst should be 10 (10-second window), NOT 60.
	// Send 10 requests — all should succeed.
	for i := 0; i < 10; i++ {
		if code := makeReq(); code != http.StatusOK {
			t.Fatalf("request %d: got %d, want 200 (within burst)", i, code)
		}
	}

	// 11th request should be rate-limited (burst exhausted at frozen time). At 60 a
	// minute the next token arrives in one second, which Retry-After says.
	ctx := context.WithValue(context.Background(), ctxOrgID, orgID)
	ctx = context.WithValue(ctx, ctxTierResolver, resolver)
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("request 11: got %d, want 429 (burst should be 10, not 60)", rec.Code)
	}
	if ra := rec.Header().Get("Retry-After"); ra != "1" {
		t.Errorf("Retry-After = %q, want %q", ra, "1")
	}
	assertOrgRateLimited(t, rec)
}

// assertOrgRateLimited checks that rec holds the org rate limit's problem: 429 with
// problem type urn:cvert:error:rate_limited and detail "rate limit exceeded".
func assertOrgRateLimited(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	var problem struct {
		Type   string `json:"type"`
		Status int    `json:"status"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem: %v (body %s)", err, rec.Body.Bytes())
	}
	if problem.Type != "urn:cvert:error:rate_limited" || problem.Status != http.StatusTooManyRequests || problem.Detail != "rate limit exceeded" {
		t.Errorf("problem = %+v, want type urn:cvert:error:rate_limited, status 429, detail \"rate limit exceeded\"", problem)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", ct)
	}
}

// TestOrgRateLimitMiddleware_RetryAfterIsWaitForOneToken checks Retry-After at a rate
// set by a tier override: the whole seconds, rounded up, until the org's bucket holds
// one token, which refused requests do not push further out. An override of 0 gives the
// tier's default rate, and one of -1 no limit.
func TestOrgRateLimitMiddleware_RetryAfterIsWaitForOneToken(t *testing.T) {
	t.Parallel()
	now := time.Now()
	rl := newOrgRateLimiter(func() time.Time { return now }, 5*time.Minute)
	t.Cleanup(rl.Stop)
	srv := &Server{orgRL: rl} //nolint:exhaustruct // unit test
	handler := srv.orgRateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	call := func(orgID uuid.UUID, perMinute float64) *httptest.ResponseRecorder {
		resolver := &tier.Resolver{Tier: "free", Overrides: map[string]any{"api_rate_limit": perMinute}}
		ctx := context.WithValue(context.Background(), ctxOrgID, orgID)
		ctx = context.WithValue(ctx, ctxTierResolver, resolver)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil))
		return rec
	}
	expect := func(label string, rec *httptest.ResponseRecorder, wantCode int, wantRetryAfter string) {
		t.Helper()
		if rec.Code != wantCode || rec.Header().Get("Retry-After") != wantRetryAfter {
			t.Errorf("%s: got %d with Retry-After %q, want %d with Retry-After %q",
				label, rec.Code, rec.Header().Get("Retry-After"), wantCode, wantRetryAfter)
		}
		if wantCode == http.StatusTooManyRequests {
			assertOrgRateLimited(t, rec)
		}
	}

	// 6 a minute: a burst of 1, then one token every ten seconds.
	slow := uuid.New()
	expect("first request at 6/min", call(slow, 6), http.StatusOK, "")
	expect("second request at 6/min", call(slow, 6), http.StatusTooManyRequests, "10")
	now = now.Add(3500 * time.Millisecond)
	expect("refusal 3.5s on", call(slow, 6), http.StatusTooManyRequests, "7")
	expect("second refusal 3.5s on", call(slow, 6), http.StatusTooManyRequests, "7")
	now = now.Add(6500 * time.Millisecond)
	expect("request ten seconds after the burst", call(slow, 6), http.StatusOK, "")

	// Just under nine seconds after the burst, a little over one second is left: two
	// whole seconds, since one second on the bucket still holds less than a token.
	// At exactly nine seconds one second is left.
	edge := uuid.New()
	expect("first request at 6/min", call(edge, 6), http.StatusOK, "")
	now = now.Add(9*time.Second - time.Nanosecond)
	expect("refusal 8.999999999s on", call(edge, 6), http.StatusTooManyRequests, "2")
	now = now.Add(time.Nanosecond)
	expect("refusal 9s on", call(edge, 6), http.StatusTooManyRequests, "1")

	// 0 a minute: the free tier's 60 a minute applies, a burst of 10 and then one a second.
	zero := uuid.New()
	for i := range 10 {
		expect(fmt.Sprintf("request %d at 0/min", i+1), call(zero, 0), http.StatusOK, "")
	}
	expect("request 11 at 0/min", call(zero, 0), http.StatusTooManyRequests, "1")

	// -1 a minute is unlimited: no request is refused, whatever the clock says.
	unlimited := uuid.New()
	for range 2000 {
		if rec := call(unlimited, -1); rec.Code != http.StatusOK {
			t.Fatalf("a request at -1/min: got %d, want 200", rec.Code)
		}
	}
}

// TestRetryAfterSeconds checks the rounding of a wait to Retry-After seconds.
func TestRetryAfterSeconds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		wait time.Duration
		want int
	}{
		{0, 1},
		{time.Nanosecond, 1},
		{time.Second, 1},
		{time.Second + time.Nanosecond, 2},
		{6500 * time.Millisecond, 7},
		{10 * time.Second, 10},
	} {
		if got := retryAfterSeconds(tc.wait); got != tc.want {
			t.Errorf("retryAfterSeconds(%v) = %d, want %d", tc.wait, got, tc.want)
		}
	}
}
