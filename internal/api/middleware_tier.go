// ABOUTME: Tier resolution middleware and per-org rate limiting middleware.
// ABOUTME: Must run after RequireOrgRole (which sets ctxOrgID).
package api

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/tier"
)

// tierMiddleware loads the org's tier and overrides from the store and injects
// a *tier.Resolver into the request context. Downstream handlers read the
// resolver via ctxTierResolver.
func (srv *Server) tierMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
		if !ok {
			// No org context — skip tier resolution (should not happen after RequireOrgRole).
			next.ServeHTTP(w, r)
			return
		}

		resolver, err := srv.orgTierResolver(r.Context(), orgID)
		if err != nil {
			slog.ErrorContext(r.Context(), "tier middleware: failed to load org tier",
				"org_id", orgID, "error", err)
			writeProblem(w, http.StatusInternalServerError, "internal server error")
			return
		}

		ctx := context.WithValue(r.Context(), ctxTierResolver, resolver)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// orgRateLimitMiddleware enforces per-org API rate limits. Must run after
// tierMiddleware (which sets ctxTierResolver) and RequireOrgRole (which sets ctxOrgID).
func (srv *Server) orgRateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}

		// Resolve rate from tier; default free=60, pro=300, enterprise=1000 req/min.
		limit := orgRateLimitFromPerMinute(60)
		if resolver, ok := r.Context().Value(ctxTierResolver).(*tier.Resolver); ok {
			limit = orgRateLimitFor(resolver)
		}
		if !srv.allowOrgRequest(w, orgID, limit) {
			return
		}

		next.ServeHTTP(w, r)
	})
}

// orgTierResolver returns a resolver for the org's tier and overrides, read from the
// tier cache when it holds them and from the store otherwise.
func (srv *Server) orgTierResolver(ctx context.Context, orgID uuid.UUID) (*tier.Resolver, error) {
	tierName, overrides, cached := srv.tierCache.Get(orgID)
	if !cached {
		var err error
		tierName, overrides, err = srv.store.GetOrgTier(ctx, orgID)
		if err != nil {
			return nil, err
		}
		srv.tierCache.Set(orgID, tierName, overrides)
	}
	return &tier.Resolver{Tier: tierName, Overrides: overrides}, nil
}

// orgRateLimit is an org's API rate limit: a token bucket refilled at perMinute
// requests a minute that holds at most burst tokens. Both are tier.Unlimited for an org
// whose requests no bucket limits.
type orgRateLimit struct {
	perMinute int
	burst     int
}

// orgRateLimitFor returns the API rate limit of the resolver's tier.
func orgRateLimitFor(resolver *tier.Resolver) orgRateLimit {
	return orgRateLimitFromPerMinute(resolver.APIRatePerMinute())
}

// orgRateLimitFromPerMinute sets the burst to about ten seconds of requests, and at least one.
// A negative perMinute is an unlimited rate.
func orgRateLimitFromPerMinute(perMinute int) orgRateLimit {
	if perMinute < 0 {
		return orgRateLimit{perMinute: tier.Unlimited, burst: tier.Unlimited}
	}
	return orgRateLimit{perMinute: perMinute, burst: max(perMinute/6, 1)}
}

// problemTypeRateLimited marks a 429 for a request over its org's API rate limit. The
// budget is shared by every API key and session acting in the org. The caller waits
// the Retry-After seconds, when the bucket holds a token again, before sending more.
const problemTypeRateLimited = "urn:cvert:error:rate_limited"

// allowOrgRequest spends one request from the org's bucket. When the bucket is
// empty it writes a 429 whose Retry-After is the seconds until it holds a token,
// and returns false. It spends nothing when the org's rate is unlimited.
func (srv *Server) allowOrgRequest(w http.ResponseWriter, orgID uuid.UUID, limit orgRateLimit) bool {
	if limit.unlimited() {
		return true
	}
	allowed, wait := srv.orgRL.Allow(orgID, limit.rate(), limit.burst)
	if allowed {
		return true
	}
	writeRateLimited(w, wait)
	return false
}

// unlimited reports whether no bucket limits the org's requests.
func (l orgRateLimit) unlimited() bool {
	return l.perMinute < 0
}

// rate is the bucket's refill rate in tokens a second.
func (l orgRateLimit) rate() rate.Limit {
	return rate.Limit(float64(l.perMinute) / 60.0)
}

// writeRateLimited writes the 429 rate_limited problem with a Retry-After of wait in
// whole seconds (retryAfterSeconds).
func writeRateLimited(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(wait)))
	writeProblemTyped(w, http.StatusTooManyRequests, problemTypeRateLimited, "rate limit exceeded")
}

// retryAfterSeconds rounds wait up to whole seconds, and at least 1, for Retry-After.
func retryAfterSeconds(wait time.Duration) int {
	return max(int((wait+time.Second-1)/time.Second), 1)
}
