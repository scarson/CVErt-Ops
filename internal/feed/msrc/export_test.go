// ABOUTME: Exposes an adapter without a rate limit to the msrc_test golden tests.
// ABOUTME: Those tests live in an external package and cannot reach the unexported limiter.
package msrc

import (
	"net/http"

	"golang.org/x/time/rate"
)

// NewUnlimited returns New(client) with no rate limit. The golden tests assert
// how captured documents are parsed, not how requests are paced;
// TestNew_RateLimitIsOneRequestPerSecond pins the limit New configures.
func NewUnlimited(client *http.Client) *Adapter {
	a := New(client)
	a.rateLimiter = rate.NewLimiter(rate.Inf, 1)
	return a
}
