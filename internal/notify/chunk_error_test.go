// ABOUTME: Unit tests for chunked delivery errors and destinations: what org members read
// ABOUTME: when a chunk fails, and the chunks_destination value for a channel's format and URL.
package notify

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestErrorForOrg_ChunkError(t *testing.T) {
	t.Parallel()

	// A receiver's answer passes through with the chunk named.
	answered := &chunkError{index: 2, total: 3, err: &StatusError{StatusCode: http.StatusInternalServerError}}
	if got := ErrorForOrg(answered); got != error(answered) {
		t.Errorf("ErrorForOrg(%v) = %v, want the error itself", answered, got)
	}

	// Any other cause is withheld, but which chunk failed is still shown.
	for _, err := range []error{
		&chunkError{index: 2, total: 3, err: errors.New("dial tcp 10.0.0.7:443: connect: connection refused")},
		fmt.Errorf("deliver: %w", &chunkError{index: 2, total: 3, err: errors.New("dial tcp 10.0.0.7:443: refused")}),
	} {
		got := ErrorForOrg(err)
		if want := "chunk 2 of 3: " + ErrCauseWithheld.Error(); got.Error() != want {
			t.Errorf("ErrorForOrg(%v) = %q, want %q", err, got, want)
		}
		if !errors.Is(got, ErrCauseWithheld) {
			t.Errorf("ErrorForOrg(%v) = %v, want it to wrap ErrCauseWithheld", err, got)
		}
		if strings.Contains(got.Error(), "10.0.0.7") {
			t.Errorf("ErrorForOrg(%v) = %q names the address", err, got)
		}
	}
}

func TestChunkError_UnwrapsCause(t *testing.T) {
	t.Parallel()
	cause := &StatusError{StatusCode: http.StatusTooManyRequests}
	err := error(&chunkError{index: 1, total: 4, err: cause})
	if err.Error() != "chunk 1 of 4: webhook POST: unexpected status 429" {
		t.Errorf("Error() = %q", err.Error())
	}
	statusErr, ok := errors.AsType[*StatusError](err)
	if !ok || statusErr != cause {
		t.Errorf("errors.AsType[*StatusError] = %v, %v; want the cause", statusErr, ok)
	}
}

func TestChunkDestination(t *testing.T) {
	t.Parallel()
	slack := WebhookConfig{URL: "https://hooks.slack.com/services/T/B/x", Format: WebhookFormatSlack}
	want := chunkDestination(slack, slackCVEsPerMessage)
	// The SHA-256 of "slack\nhttps://hooks.slack.com/services/T/B/x\n20". Deliveries
	// in progress store this value, so another one would send their messages again.
	if stored := "e51cb404de6a8ed1d1c519b13195077c2ded7f6f4bcc1031ae966691df04053d"; want != stored {
		t.Errorf("chunkDestination = %q, want %q", want, stored)
	}

	// Secrets and headers do not change where chunks went.
	withSecret := slack
	withSecret.SigningSecret = "s"
	withSecret.CustomHeaders = map[string]string{"X-A": "b"}
	if chunkDestination(withSecret, slackCVEsPerMessage) != want {
		t.Error("chunkDestination depends on the signing secret or headers")
	}

	otherURL := slack
	otherURL.URL += "y"
	teams := slack
	teams.Format = WebhookFormatTeams
	for _, tc := range []struct {
		name           string
		cfg            WebhookConfig
		cvesPerMessage int
	}{
		{"another URL", otherURL, slackCVEsPerMessage},
		{"another chunk size", slack, slackCVEsPerMessage + 1},
		{"another format", teams, slackCVEsPerMessage},
		{"Teams at the same URL", teams, teamsCVEsPerMessage},
	} {
		if chunkDestination(tc.cfg, tc.cvesPerMessage) == want {
			t.Errorf("%s: chunkDestination equals the Slack channel's", tc.name)
		}
	}
}
