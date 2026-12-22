// ABOUTME: Unit tests of the webhook formats that send several messages per delivery: which formats they are,
// ABOUTME: that their attempt budgets fit the stuck threshold, and that every Worker shares their pacers.
package notify

import (
	"testing"
	"time"
)

func TestChunkedFormats_BudgetWithinStuckThreshold(t *testing.T) {
	t.Parallel()
	w := NewWorker(nil, nil, WorkerConfig{MaxConcurrentPerOrg: 1}, FixedSMTP(SmtpConfig{}), "", SecretKeys)
	for _, format := range []string{WebhookFormatSlack, WebhookFormatTeams} {
		f, ok := w.chunkedFormat(format)
		if !ok {
			t.Errorf("format %q is not sent in chunks", format)
			continue
		}
		if f.attemptBudget <= 0 || f.attemptBudget+outboundClientTimeout > minStuckThreshold {
			t.Errorf("format %q: attempt budget %v and one request of %v do not fit the stuck threshold %v",
				format, f.attemptBudget, outboundClientTimeout, minStuckThreshold)
		}
	}
	if _, ok := w.chunkedFormat(WebhookFormatJSON); ok {
		t.Error("format json is sent in chunks, want one body")
	}
}

// TestTeamsPace checks the pace of 25 posts per 300 seconds that Microsoft allows, and
// that an attempt ends rather than wait for a second slot.
func TestTeamsPace(t *testing.T) {
	t.Parallel()
	if got := 25 * teamsPacer.interval; got < 300*time.Second {
		t.Errorf("25 Teams messages take %v, want at least 300s", got)
	}
	if teamsAttemptBudget >= teamsPacer.interval {
		t.Errorf("attempt budget %v reaches the next slot, %v later", teamsAttemptBudget, teamsPacer.interval)
	}
}

// TestNewWorker_SharesTeamsPacer checks that Workers in one process pace Teams messages
// on the same pacer, which is not the Slack one.
func TestNewWorker_SharesTeamsPacer(t *testing.T) {
	t.Parallel()
	for range 2 {
		w := NewWorker(nil, nil, WorkerConfig{MaxConcurrentPerOrg: 1}, FixedSMTP(SmtpConfig{}), "", SecretKeys)
		f, _ := w.chunkedFormat(WebhookFormatTeams)
		if f.pacer != teamsPacer || f.pacer == slackPacer {
			t.Errorf("Teams pacer = %p, want teamsPacer (%p), not slackPacer (%p)", f.pacer, teamsPacer, slackPacer)
		}
	}
}
