// ABOUTME: Unit tests of the webhook formats that send several messages per delivery: which formats they are,
// ABOUTME: that their attempt budgets fit the stuck threshold, and that every Worker shares their pacers.
package notify

import (
	"context"
	"encoding/json"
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

// TestChunkedFormats_CVEsPerMessage checks that cvesPerMessage, which is part of the
// destination that progress is recorded for, is the number of CVEs at which each format's
// renderer splits.
func TestChunkedFormats_CVEsPerMessage(t *testing.T) {
	t.Parallel()
	w := NewWorker(nil, nil, WorkerConfig{MaxConcurrentPerOrg: 1}, FixedSMTP(SmtpConfig{}), "", SecretKeys)
	for _, format := range []string{WebhookFormatSlack, WebhookFormatTeams} {
		f, _ := w.chunkedFormat(format)
		for extra, want := range []int{1, 2} {
			payload, err := json.Marshal(make([]cveSnapshot, f.cvesPerMessage+extra))
			if err != nil {
				t.Fatalf("encode payload: %v", err)
			}
			messages, err := f.render("alert", payload, "Rule", "")
			if err != nil {
				t.Fatalf("format %q: %v", format, err)
			}
			if len(messages) != want {
				t.Errorf("format %q: %d CVEs make %d messages, want %d", format, f.cvesPerMessage+extra, len(messages), want)
			}
		}
	}
}

// TestTeamsPace_KeepsMicrosoftLimits checks that a sender that always has a message
// waiting for one URL stays within every limit Microsoft publishes for posts to a Teams
// channel, in any window of the limit's length.
func TestTeamsPace_KeepsMicrosoftLimits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clock := NewSteppingClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), 0)
	pacer := newDestinationPacer(teamsPacer.interval, clock)
	grants := recordGrants(pacer)
	end := clock.Now().Add(48 * time.Hour)
	for clock.Now().Before(end) {
		if err := pacer.Wait(ctx, "https://workflow.example/x", end.Add(time.Hour)); err != nil {
			t.Fatalf("Wait: %v", err)
		}
	}
	sent := grants()

	for _, limit := range []struct {
		posts  int
		window time.Duration
	}{
		{4, time.Second},
		{60, 30 * time.Second},
		{25, 300 * time.Second},
		{100, time.Hour},
		{150, 2 * time.Hour},
		{1800, 24 * time.Hour},
	} {
		// More than limit.posts in a window means that some post and the one limit.posts
		// after it are less than the window apart.
		if len(sent) <= limit.posts {
			t.Fatalf("messages sent in 48h = %d, too few to check %d", len(sent), limit.posts)
		}
		for i := range len(sent) - limit.posts {
			if apart := sent[i+limit.posts].At.Sub(sent[i].At); apart < limit.window {
				t.Errorf("%d messages in %v from message %d on, want at most %d in %v",
					limit.posts+1, apart, i+1, limit.posts, limit.window)
				break
			}
		}
	}
}

// TestTeamsAttemptBudget_EndsBeforeNextSlot checks that an attempt ends rather than wait
// for a second slot.
func TestTeamsAttemptBudget_EndsBeforeNextSlot(t *testing.T) {
	t.Parallel()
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
