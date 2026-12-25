// ABOUTME: Tier resolution middleware and the rate limits of the org routes and the global CVE routes.
// ABOUTME: The org middleware must run after RequireOrgRole, which sets ctxOrgID.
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

// corpusSessionRequestsPerMinute is each user's rate on the global CVE routes and whoami
// together when signed in with a session. A session names no org there, so no tier sets it.
const corpusSessionRequestsPerMinute = 300

// corpusRateLimitMiddleware limits the global CVE routes, which are outside the org routes and
// their limiter. An API key spends from a bucket shared by its org's keys, at the org's API
// rate, and a session from its user's. The buckets are apart from the org's own, so reading
// the corpus takes nothing from its org-scoped requests. Must run after RequireAuthenticated.
func (srv *Server) corpusRateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, limit := uuid.Nil, orgRateLimitFromPerMinute(corpusSessionRequestsPerMinute)
		if orgID, ok := r.Context().Value(ctxAPIKeyOrgID).(uuid.UUID); ok {
			resolver, err := srv.orgTierResolver(r.Context(), orgID)
			if err != nil {
				slog.ErrorContext(r.Context(), "corpus rate limit: failed to load org tier",
					"org_id", orgID, "error", err)
				writeProblem(w, http.StatusInternalServerError, "internal server error")
				return
			}
			id, limit = orgID, orgRateLimitFor(resolver)
		} else if userID, ok := r.Context().Value(ctxUserID).(uuid.UUID); ok {
			id = userID
		}
		if !allowRequest(w, srv.corpusRL, id, limit) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Each user may create createOrgBurst orgs at once and then one every createOrgInterval. An
// empty bucket is full again after createOrgRefill, so evicting one idle for that long gives
// nothing extra.
const (
	createOrgBurst    = 5
	createOrgInterval = 3 * time.Minute
	createOrgRefill   = createOrgBurst * createOrgInterval
)

// allowOrgCreation spends one org creation from the user's bucket. When the bucket is empty
// it writes a 429 with Retry-After and returns false.
func (srv *Server) allowOrgCreation(w http.ResponseWriter, userID uuid.UUID) bool {
	allowed, wait := srv.createOrgRL.Allow(userID, rate.Every(createOrgInterval), createOrgBurst)
	if !allowed {
		writeRateLimited(w, wait)
	}
	return allowed
}

// orgTierResolver returns a resolver for the org's tier and overrides, read from the
// tier cache when it holds them and from the store otherwise.
func (srv *Server) orgTierResolver(ctx context.Context, orgID uuid.UUID) (*tier.Resolver, error) {
	tierName, overrides, err := srv.tierCache.Load(orgID, func() (string, map[string]any, error) {
		return srv.store.GetOrgTier(ctx, orgID)
	})
	if err != nil {
		return nil, err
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

// problemTypeRateLimited marks a 429 for a request whose bucket is empty: the org's, shared
// by every API key and session acting in it, or outside the org routes the caller's own (see
// corpusRateLimitMiddleware, whoamiHandler and allowOrgCreation). The caller waits the Retry-After seconds, when the
// bucket holds a token again, before sending more.
const problemTypeRateLimited = "urn:cvert:error:rate_limited"

// allowOrgRequest spends one request from the org's bucket. When the bucket is
// empty it writes a 429 whose Retry-After is the seconds until it holds a token,
// and returns false. It spends nothing when the org's rate is unlimited.
func (srv *Server) allowOrgRequest(w http.ResponseWriter, orgID uuid.UUID, limit orgRateLimit) bool {
	return allowRequest(w, srv.orgRL, orgID, limit)
}

// allowRequest is allowOrgRequest for the bucket that id has in buckets.
func allowRequest(w http.ResponseWriter, buckets *orgRateLimiter, id uuid.UUID, limit orgRateLimit) bool {
	if limit.unlimited() {
		return true
	}
	allowed, wait := buckets.Allow(id, limit.rate(), limit.burst)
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
