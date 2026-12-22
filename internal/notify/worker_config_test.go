// ABOUTME: Unit tests of NewWorker's checks of its configuration: a per-org delivery limit below 1,
// ABOUTME: and a stuck threshold a Slack delivery attempt can outlast, are refused.
package notify

import (
	"strings"
	"testing"
	"time"
)

func TestNewWorker_RefusesMaxConcurrentPerOrgBelowOne(t *testing.T) {
	t.Parallel()
	for _, limit := range []int{0, -1} {
		func() {
			defer func() {
				r := recover()
				msg, _ := r.(string)
				if !strings.Contains(msg, "MaxConcurrentPerOrg") {
					t.Errorf("NewWorker with MaxConcurrentPerOrg %d: recovered %v, want a panic naming MaxConcurrentPerOrg", limit, r)
				}
			}()
			NewWorker(nil, nil, WorkerConfig{MaxConcurrentPerOrg: limit}, FixedSMTP(SmtpConfig{}), "", SecretKeys)
		}()
	}
	if w := NewWorker(nil, nil, WorkerConfig{MaxConcurrentPerOrg: 1}, FixedSMTP(SmtpConfig{}), "", SecretKeys); w == nil {
		t.Error("NewWorker with MaxConcurrentPerOrg 1 returned nil")
	}
}

// TestNewWorker_RefusesStuckThresholdBelowSlackAttempt checks that a stuck threshold a
// Slack attempt can outlast (the attempt budget plus one client timeout) is refused: the
// delivery could be handed to another claim while this attempt still sends.
func TestNewWorker_RefusesStuckThresholdBelowSlackAttempt(t *testing.T) {
	t.Parallel()
	for _, threshold := range []time.Duration{time.Second, slackAttemptBudget, minStuckThreshold - time.Millisecond, -time.Minute} {
		func() {
			defer func() {
				r := recover()
				msg, _ := r.(string)
				if !strings.Contains(msg, "StuckThreshold") {
					t.Errorf("NewWorker with StuckThreshold %v: recovered %v, want a panic naming StuckThreshold", threshold, r)
				}
			}()
			NewWorker(nil, nil, WorkerConfig{MaxConcurrentPerOrg: 1, StuckThreshold: threshold}, FixedSMTP(SmtpConfig{}), "", SecretKeys)
		}()
	}
	if minStuckThreshold != 40*time.Second {
		t.Errorf("minStuckThreshold = %v, want 40s (30s attempt budget plus 10s client timeout)", minStuckThreshold)
	}
	for _, threshold := range []time.Duration{0, minStuckThreshold, 2 * time.Minute} {
		if w := NewWorker(nil, nil, WorkerConfig{MaxConcurrentPerOrg: 1, StuckThreshold: threshold}, FixedSMTP(SmtpConfig{}), "", SecretKeys); w == nil {
			t.Errorf("NewWorker with StuckThreshold %v returned nil", threshold)
		}
	}
}
