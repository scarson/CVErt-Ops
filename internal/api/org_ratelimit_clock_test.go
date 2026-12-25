// ABOUTME: The org rate limiter's clock given through ServerDeps: with the clock held, a spent bucket stays spent
// ABOUTME: and the request after the burst is refused; advancing the clock refills it. The shared test servers hold theirs.
package api

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestServerDepsOrgRateLimitClockHoldsTheBucket(t *testing.T) {
	t.Parallel()
	var nowNanos atomic.Int64
	nowNanos.Store(time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC).UnixNano())
	clock := func() time.Time { return time.Unix(0, nowNanos.Load()) }
	srv, err := NewServer(nil, &config.Config{JWTSecret: testJWTSecret}, ServerDeps{OrgRateLimitClock: clock}) //nolint:exhaustruct // test: only the JWT secret is needed
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	orgID := uuid.New()
	limit := orgRateLimitFromPerMinute(60) // a burst of 10, refilled at one a second
	for i := range limit.burst {
		if !srv.allowOrgRequest(httptest.NewRecorder(), orgID, limit) {
			t.Fatalf("request %d of the burst was refused", i+1)
		}
	}
	rec := httptest.NewRecorder()
	if srv.allowOrgRequest(rec, orgID, limit) || rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the request after the burst: code %d, want 429 with the clock held", rec.Code)
	}
	nowNanos.Add(int64(time.Second))
	if !srv.allowOrgRequest(httptest.NewRecorder(), orgID, limit) {
		t.Error("the request one second later was refused, want it admitted by the refill")
	}
}

// TestSharedTestServersHoldTheOrgRateLimitClock checks that the package's shared test
// servers refill no org's bucket, so a test that sends more requests than the burst is
// refused on a slow machine too.
func TestSharedTestServersHoldTheOrgRateLimitClock(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	registerServer, _ := newRegisterServer(t, db, "open")
	for name, srv := range map[string]*Server{
		"newTestServer":     newTestServer(t, db).srv,
		"newRegisterServer": registerServer,
	} {
		if first, second := srv.orgRL.now(), srv.orgRL.now(); !first.Equal(second) {
			t.Errorf("%s: the org rate limiter's clock went from %v to %v, want it held still", name, first, second)
		}
	}
}
