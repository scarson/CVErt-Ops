// ABOUTME: Unit tests for push ingest's charge of one org rate limit token per patch.
// ABOUTME: Drives the handler with a frozen limiter clock and no database: both refusals answer before any merge.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/tier"
)

// freeTierIngestRate and freeTierIngestBurst are the free tier's org rate limit: 60 a
// minute, one token a second, with a burst of 10.
const (
	freeTierIngestRate  = rate.Limit(1)
	freeTierIngestBurst = 10
)

// ingestRefusal sends an ingest request of n patches to srv's handler for org, on the
// free tier, and returns the recorded refusal.
func ingestRefusal(t *testing.T, srv *Server, org uuid.UUID, n int) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	if admitted := ingestAdmitted(t, srv, org, &tier.Resolver{Tier: "free"}, rec, n); admitted {
		t.Fatalf("%d patches: the handler admitted the batch and reached the merge", n)
	}
	return rec
}

// ingestAdmitted sends an ingest request of n patches to srv's handler for org, with the
// given tier limits, records any refusal in rec, and reports whether the handler admitted
// the batch: srv has no store, so the first merge panics.
func ingestAdmitted(t *testing.T, srv *Server, org uuid.UUID, limits *tier.Resolver, rec *httptest.ResponseRecorder, n int) (admitted bool) {
	t.Helper()
	patches := make([]string, n)
	for i := range patches {
		patches[i] = fmt.Sprintf(`{"cve_id":"CVE-2026-%04d"}`, 3000+i)
	}
	body := `{"source_name":"scanner","patches":[` + strings.Join(patches, ",") + `]}`
	ctx := context.WithValue(t.Context(), ctxOrgID, org)
	ctx = context.WithValue(ctx, ctxTierResolver, limits)
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/ingest", strings.NewReader(body))
	defer func() { admitted = recover() != nil }()
	srv.ingestHandler(rec, req)
	return false
}

// newFrozenIngestServer returns a Server with no store whose org limiter's clock stands
// still at the returned time.
func newFrozenIngestServer(t *testing.T) (*Server, time.Time) {
	t.Helper()
	frozen := time.Now()
	srv := &Server{orgRL: newOrgRateLimiter(func() time.Time { return frozen }, time.Hour)}
	t.Cleanup(srv.orgRL.Stop)
	return srv, frozen
}

// TestIngestHandler_BatchLargerThanBurstIs422 checks that a batch with more patches than
// the org's bucket can hold, which no wait would admit, is refused with 422 at
// body.patches, naming the largest batch the org's limit admits.
func TestIngestHandler_BatchLargerThanBurstIs422(t *testing.T) {
	t.Parallel()
	srv, _ := newFrozenIngestServer(t)

	rec := ingestRefusal(t, srv, uuid.New(), freeTierIngestBurst+1)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422 (body %s)", rec.Code, rec.Body.Bytes())
	}
	if got := rec.Header().Get("Retry-After"); got != "" {
		t.Errorf("Retry-After = %q, want none: waiting does not help", got)
	}
	var problem struct {
		Errors []struct {
			Message  string `json:"message"`
			Location string `json:"location"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if len(problem.Errors) != 1 || problem.Errors[0].Location != "body.patches" ||
		!strings.Contains(problem.Errors[0].Message, fmt.Sprint(freeTierIngestBurst)) {
		t.Errorf("errors = %s, want one at body.patches naming %d", rec.Body.Bytes(), freeTierIngestBurst)
	}
}

// TestIngestHandler_RateLimitedBatchWaitsForWholeBatch checks that a batch the bucket
// cannot pay for now is answered 429 with problem type rate_limited and a Retry-After
// after which the bucket holds a token for every patch of the batch sent again, the
// first patch's included, and that the refusal spends no token.
func TestIngestHandler_RateLimitedBatchWaitsForWholeBatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		spent     int // tokens spent before the handler runs, the request's own first token included
		patches   int
		wantAfter string
	}{
		// Three tokens left; five patches need two more seconds at one token a second.
		{"three left, five patches", 7, 5, "2"},
		// An empty bucket; ten patches need the whole burst, ten seconds, not one.
		{"none left, ten patches", 10, 10, "10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, frozen := newFrozenIngestServer(t)
			org := uuid.New()
			for i := range tc.spent {
				if allowed, _ := srv.orgRL.Allow(org, freeTierIngestRate, freeTierIngestBurst); !allowed {
					t.Fatalf("token %d: refused within the burst", i)
				}
			}

			rec := ingestRefusal(t, srv, org, tc.patches)
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("status = %d, want 429 (body %s)", rec.Code, rec.Body.Bytes())
			}
			if got := rec.Header().Get("Retry-After"); got != tc.wantAfter {
				t.Errorf("Retry-After = %q, want %q", got, tc.wantAfter)
			}
			var problem struct {
				Type string `json:"type"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if problem.Type != problemTypeRateLimited {
				t.Errorf("type = %q, want %q", problem.Type, problemTypeRateLimited)
			}
			left := float64(freeTierIngestBurst - tc.spent)
			if got := srv.orgRL.entries[org].limiter.TokensAt(frozen); got != left {
				t.Errorf("tokens after the refusal = %v, want %v: the refusal spent tokens", got, left)
			}
		})
	}
}

// TestIngestHandler_UnlimitedRateAdmitsWholeBatch checks that an org whose rate override is
// -1 may send the largest batch the endpoint takes: no bucket bounds it.
func TestIngestHandler_UnlimitedRateAdmitsWholeBatch(t *testing.T) {
	t.Parallel()
	srv, _ := newFrozenIngestServer(t)
	unlimited := &tier.Resolver{Tier: "free", Overrides: map[string]any{"api_rate_limit": float64(-1)}}
	rec := httptest.NewRecorder()
	if !ingestAdmitted(t, srv, uuid.New(), unlimited, rec, maxIngestPatches) {
		t.Errorf("%d patches refused with %d: %s", maxIngestPatches, rec.Code, rec.Body)
	}
}
