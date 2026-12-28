// ABOUTME: Exposes an adapter without a rate limit to the redhat_test golden tests.
// ABOUTME: Those tests live in an external package and cannot reach the unexported limiter.
package redhat

import (
	"net/http"

	"golang.org/x/time/rate"
)

// NewUnlimited returns New(client) with no rate limit. The golden tests assert
// how captured responses are parsed, not how requests are paced;
// TestNew_RateLimitIsOneRequestPer500ms pins the limit New configures.
func NewUnlimited(client *http.Client) *Adapter {
	a := New(client)
	a.rateLimiter = rate.NewLimiter(rate.Inf, 1)
	return a
}
