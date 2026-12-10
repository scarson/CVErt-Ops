// ABOUTME: Unit tests for retryAfterSeconds, the retry delay a receiver's 429 asks for.
// ABOUTME: Covers rounding up, wrapped status errors, and errors that carry no wait.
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
