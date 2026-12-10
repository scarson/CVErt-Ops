// ABOUTME: Unit tests for the retry delay a receiver's 429 asks for: retryAfterSeconds and
// ABOUTME: the one-hour limit beyond which a 429 fails the delivery instead of retrying it.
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
			if got := isPermanentDeliveryError(tc.err); got != tc.wantPermanent {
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
