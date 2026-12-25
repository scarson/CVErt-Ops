// ABOUTME: Unit tests for isPermanentDeliveryError covering permanentDeliveryError wrapper,
// ABOUTME: email outcomes, and 5xx codes in an error's text for email only.
package notify

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestIsPermanentDeliveryError_Nil(t *testing.T) {
	t.Parallel()
	if isPermanentDeliveryError(nil, "email") {
		t.Error("nil error should not be permanent")
	}
}

func TestIsPermanentDeliveryError_PermanentWrapper(t *testing.T) {
	t.Parallel()
	err := &permanentDeliveryError{err: errors.New("bad config")}
	if !isPermanentDeliveryError(err, "webhook") {
		t.Error("permanentDeliveryError should be permanent")
	}
}

func TestIsPermanentDeliveryError_WrappedPermanent(t *testing.T) {
	t.Parallel()
	inner := &permanentDeliveryError{err: errors.New("no recipients")}
	wrapped := fmt.Errorf("delivery failed: %w", inner)
	if !isPermanentDeliveryError(wrapped, "webhook") {
		t.Error("wrapped permanentDeliveryError should be permanent")
	}
}

func TestIsPermanentDeliveryError_TransientError(t *testing.T) {
	t.Parallel()
	err := errors.New("connection refused")
	if isPermanentDeliveryError(err, "email") {
		t.Error("generic connection error should not be permanent")
	}
}

// TestIsPermanentDeliveryError_WebhookTextLikeSMTPCode covers webhook errors whose text
// holds what looks like an SMTP 5xx code: chunk 550 of a long Slack delivery answered
// 429 must be retried after its Retry-After, not failed for good.
func TestIsPermanentDeliveryError_WebhookTextLikeSMTPCode(t *testing.T) {
	t.Parallel()
	for _, err := range []error{
		&chunkError{index: 550, total: 600, err: &StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 300 * time.Second}},
		&chunkError{index: 2, total: 554, err: &StatusError{StatusCode: http.StatusInternalServerError}},
		errors.New("webhook POST: dial tcp 10.0.0.1:443: 553 bytes read"),
	} {
		if isPermanentDeliveryError(err, "webhook") {
			t.Errorf("webhook error %q classified as permanent, want retryable", err)
		}
	}
	// The same match still applies to email, where the text is an SMTP reply.
	if smtp := errors.New("email send: 550 mailbox unavailable"); !isPermanentDeliveryError(smtp, "email") {
		t.Errorf("email error %q classified as retryable, want permanent", smtp)
	}
}

// TestIsPermanentDeliveryError_LookupTextLikeSMTPCode covers a database error, met while an
// email was prepared, whose text holds what looks like an SMTP 5xx code.
func TestIsPermanentDeliveryError_LookupTextLikeSMTPCode(t *testing.T) {
	t.Parallel()
	err := &storeError{op: "rule name lookup", err: errors.New("ERROR: could not read block 550 in file (SQLSTATE XX001)")}
	if isPermanentDeliveryError(err, "email") {
		t.Errorf("lookup error %q classified as permanent, want retryable", err)
	}
}

func TestIsPermanentDeliveryError_StringFallback5xx(t *testing.T) {
	t.Parallel()

	permanentCodes := []string{
		"550 User not found",
		"551 User not local",
		"552 Mailbox full",
		"553 Invalid address",
		"554 Transaction failed",
		"555 Syntax error",
	}
	for _, msg := range permanentCodes {
		t.Run(msg[:3], func(t *testing.T) {
			t.Parallel()
			err := errors.New(msg)
			if !isPermanentDeliveryError(err, "email") {
				t.Errorf("%q should be detected as permanent via string fallback", msg)
			}
		})
	}
}

func TestIsPermanentDeliveryError_StringFallback4xx(t *testing.T) {
	t.Parallel()

	// 4xx errors should NOT be detected as permanent by string fallback.
	transientMsgs := []string{
		"421 Service not available",
		"450 Mailbox busy",
		"451 Local error in processing",
		"452 Insufficient storage",
	}
	for _, msg := range transientMsgs {
		t.Run(msg[:3], func(t *testing.T) {
			t.Parallel()
			err := errors.New(msg)
			if isPermanentDeliveryError(err, "email") {
				t.Errorf("%q should NOT be permanent (4xx is transient)", msg)
			}
		})
	}
}

// TestIsPermanentDeliveryError_EnhancedStatusCode covers the mail server's code followed by
// an enhanced status code, as the mail library's errors quote it.
func TestIsPermanentDeliveryError_EnhancedStatusCode(t *testing.T) {
	t.Parallel()

	// A 5xx reply is permanent.
	err550 := fmt.Errorf("550 5.1.1 User unknown")
	if !isPermanentDeliveryError(err550, "email") {
		t.Error("error containing '550 ' should be permanent via string fallback")
	}

	// A wrapped 4xx error should not be permanent.
	err421 := fmt.Errorf("421 service temporarily unavailable")
	if isPermanentDeliveryError(err421, "email") {
		t.Error("error containing '421 ' should not be permanent")
	}
}
