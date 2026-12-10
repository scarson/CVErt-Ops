// ABOUTME: Unit tests for the retry delay a receiver's 429 asks for: parsing Retry-After, its
// ABOUTME: jittered delay, and the one-hour limit beyond which a 429 fails the delivery.
package notify

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestRetryAfterSeconds(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want int
	}{
		{name: "whole seconds", err: &StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 30 * time.Second}, want: 30},
		{name: "fraction rounds up", err: &StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 1200 * time.Millisecond}, want: 2},
		{name: "wrapped", err: fmt.Errorf("chunk 2 of 3: %w", &StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 5 * time.Second}), want: 5},
		{name: "no wait asked", err: &StatusError{StatusCode: http.StatusInternalServerError}, want: 0},
		{name: "not a status error", err: errors.New("dial tcp: refused"), want: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := retryAfterSeconds(tc.err); got != tc.want {
				t.Errorf("retryAfterSeconds(%v) = %d, want %d", tc.err, got, tc.want)
			}
		})
	}
}

// TestRetryDelaySeconds checks the delay before a retry: the backoff when a 429's
// Retry-After is not longer, and otherwise the Retry-After plus jitter of less than a
// quarter of it, never below the wait asked for.
func TestRetryDelaySeconds(t *testing.T) {
	t.Parallel()
	if got := retryDelaySeconds(40, 30); got != 40 {
		t.Errorf("retryDelaySeconds(backoff 40, Retry-After 30) = %d, want the backoff 40", got)
	}
	if got := retryDelaySeconds(40, 40); got != 40 {
		t.Errorf("retryDelaySeconds(backoff 40, Retry-After 40) = %d, want 40", got)
	}
	// A quarter of a wait under 4s is under a second, so no jitter is added.
	if got := retryDelaySeconds(0, 3); got != 3 {
		t.Errorf("retryDelaySeconds(backoff 0, Retry-After 3) = %d, want 3", got)
	}

	// 200 draws from 100 possible values: without jitter every draw is 400, and with
	// it the chance that all 200 are equal is 100^-199.
	seen := make(map[int]bool)
	for range 200 {
		got := retryDelaySeconds(1, 400)
		if got < 400 || got >= 500 {
			t.Fatalf("retryDelaySeconds(backoff 1, Retry-After 400) = %d, want within [400, 500)", got)
		}
		seen[got] = true
	}
	if len(seen) < 2 {
		t.Errorf("retryDelaySeconds(backoff 1, Retry-After 400) gave only %v over 200 draws, want the delay spread", seen)
	}
}

// TestParseRetryAfter checks the wait a Retry-After value asks for, read against a
// fixed now.
func TestParseRetryAfter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{name: "seconds", value: "120", want: 120 * time.Second},
		{name: "seconds with spaces", value: " 120 ", want: 120 * time.Second},
		{name: "zero seconds", value: "0", want: 0},
		{name: "HTTP-date", value: now.Add(90 * time.Second).Format(http.TimeFormat), want: 90 * time.Second},
		{name: "HTTP-date now", value: now.Format(http.TimeFormat), want: 0},
		{name: "HTTP-date passed", value: now.Add(-time.Hour).Format(http.TimeFormat), want: 0},
		{name: "empty", value: "", want: 0},
		{name: "garbage", value: "soon", want: 0},
		{name: "negative", value: "-5", want: 0},
		{name: "fraction", value: "1.5", want: 0},
		{name: "seconds beyond the cap", value: "99999999999999999999999", want: retryAfterCapSeconds * time.Second},
		{name: "HTTP-date beyond the cap", value: "Fri, 31 Dec 9999 23:59:59 GMT", want: retryAfterCapSeconds * time.Second},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := parseRetryAfter(tc.value, now); got != tc.want {
				t.Errorf("parseRetryAfter(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

// TestStatusError_RetryAfterLimit checks that a 429 asking for longer than
// maxRetryAfter is a permanent failure whose text names the wait, and that one at the
// limit is retried with the plain text.
func TestStatusError_RetryAfterLimit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		err           error
		wantPermanent bool
		wantText      string
	}{
		{
			name:     "at limit",
			err:      &StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: time.Hour},
			wantText: "webhook POST: unexpected status 429",
		},
		{
			name:          "beyond limit",
			err:           &StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 86400 * time.Second},
			wantPermanent: true,
			wantText:      "webhook POST: unexpected status 429; receiver asked to retry after 86400s, longer than the 1h limit",
		},
		{
			name:          "fraction beyond limit rounds up",
			err:           &StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: time.Hour + 300*time.Millisecond},
			wantPermanent: true,
			wantText:      "webhook POST: unexpected status 429; receiver asked to retry after 3601s, longer than the 1h limit",
		},
		{
			name:          "chunk beyond limit",
			err:           &chunkError{index: 2, total: 3, err: &StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 2 * time.Hour}},
			wantPermanent: true,
			wantText:      "chunk 2 of 3: webhook POST: unexpected status 429; receiver asked to retry after 7200s, longer than the 1h limit",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isPermanentDeliveryError(tc.err, "webhook"); got != tc.wantPermanent {
				t.Errorf("isPermanentDeliveryError = %v, want %v", got, tc.wantPermanent)
			}
			if tc.err.Error() != tc.wantText {
				t.Errorf("Error() = %q, want %q", tc.err.Error(), tc.wantText)
			}
			// The receiver's own answer, so org members read it whole.
			if got := ErrorForOrg(tc.err); got != tc.err {
				t.Errorf("ErrorForOrg = %v, want the error itself", got)
			}
		})
	}
}
