// ABOUTME: Store wrappers for bounded-batch retention cleanup queries.
// ABOUTME: All methods use withBypassTx — retention is a cross-org background worker operation.
package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// CleanupCveRawPayloads deletes up to batchSize rows older than cutoff.
func (s *Store) CleanupCveRawPayloads(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupCveRawPayloads(ctx, generated.CleanupCveRawPayloadsParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup cve_raw_payloads: %w", err)
	}
	return n, nil
}

// CleanupFeedFetchLog deletes up to batchSize rows older than cutoff.
func (s *Store) CleanupFeedFetchLog(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupFeedFetchLog(ctx, generated.CleanupFeedFetchLogParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup feed_fetch_log: %w", err)
	}
	return n, nil
}

// CleanupAlertRuleRuns deletes up to batchSize alert rule runs, across all orgs, that
// started before cutoff, whatever their status.
func (s *Store) CleanupAlertRuleRuns(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupAlertRuleRuns(ctx, generated.CleanupAlertRuleRunsParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup alert_rule_runs: %w", err)
	}
	return n, nil
}

// CleanupAlertEvents deletes up to batchSize alert events of the given orgs: events that
// resolved before cutoff, and then open events older than cutoff that nothing can resolve
// (CleanupUnresolvableAlertEvents). Every other open event stays, whatever its age: without
// it the rule would fire again at the CVE's next change, and send no resolution when the
// CVE stops matching. Each kind has a transaction of its own, so a failure of the second,
// which reads every old open event, does not bring back the resolved ones.
func (s *Store) CleanupAlertEvents(ctx context.Context, orgIDs []uuid.UUID, cutoff time.Time, batchSize int) (int64, error) {
	var resolved, unresolvable int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		resolved, err = q.CleanupResolvedAlertEvents(ctx, generated.CleanupResolvedAlertEventsParams{
			OrgIds:    orgIDs,
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup alert_events, resolved: %w", err)
	}
	if resolved >= int64(batchSize) {
		return resolved, nil
	}
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		unresolvable, err = q.CleanupUnresolvableAlertEvents(ctx, generated.CleanupUnresolvableAlertEventsParams{
			OrgIds:    orgIDs,
			Cutoff:    cutoff,
			BatchSize: int32(int64(batchSize) - resolved), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return resolved, fmt.Errorf("cleanup alert_events, unresolvable: %w", err)
	}
	return resolved + unresolvable, nil
}

// CleanupNotificationDeliveries deletes up to batchSize rows for the given orgs older than cutoff.
func (s *Store) CleanupNotificationDeliveries(ctx context.Context, orgIDs []uuid.UUID, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupNotificationDeliveries(ctx, generated.CleanupNotificationDeliveriesParams{
			OrgIds:    orgIDs,
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup notification_deliveries: %w", err)
	}
	return n, nil
}

// CleanupAuditLog deletes up to batchSize rows for the given orgs older than cutoff.
func (s *Store) CleanupAuditLog(ctx context.Context, orgIDs []uuid.UUID, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupAuditLog(ctx, generated.CleanupAuditLogParams{
			OrgIds:    orgIDs,
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup audit_log: %w", err)
	}
	return n, nil
}

// CleanupJobQueue deletes up to batchSize succeeded/dead rows older than cutoff.
func (s *Store) CleanupJobQueue(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupJobQueue(ctx, generated.CleanupJobQueueParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup job_queue: %w", err)
	}
	return n, nil
}

// CleanupRefreshTokens deletes up to batchSize expired tokens older than cutoff.
// Caller should compute cutoff = now() - a retention margin past expiry that is
// longer than the refresh grace window (e.g., 60s).
func (s *Store) CleanupRefreshTokens(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupRefreshTokens(ctx, generated.CleanupRefreshTokensParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup refresh_tokens: %w", err)
	}
	return n, nil
}

// CleanupDBSCChallenges deletes up to batchSize DBSC challenges that expired before cutoff.
func (s *Store) CleanupDBSCChallenges(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupDBSCChallenges(ctx, generated.CleanupDBSCChallengesParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup dbsc_challenges: %w", err)
	}
	return n, nil
}

// CleanupBrowserSessions deletes up to batchSize browser sessions that ended, or went
// idle, before cutoff and have no refresh token expiring at or after cutoff. Their
// challenges and refresh tokens are deleted with them.
func (s *Store) CleanupBrowserSessions(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupBrowserSessions(ctx, generated.CleanupBrowserSessionsParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup browser_sessions: %w", err)
	}
	return n, nil
}

// CleanupAIRequestLogBatch deletes up to batchSize rows older than cutoff.
func (s *Store) CleanupAIRequestLogBatch(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupAIRequestLog(ctx, generated.CleanupAIRequestLogParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup ai_request_log: %w", err)
	}
	return n, nil
}

// CleanupAICacheBatch deletes up to batchSize expired cache entries.
func (s *Store) CleanupAICacheBatch(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupAICache(ctx, generated.CleanupAICacheParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup ai_cache: %w", err)
	}
	return n, nil
}

// CleanupSecurityEvents deletes up to batchSize rows older than cutoff.
func (s *Store) CleanupSecurityEvents(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupSecurityEvents(ctx, generated.CleanupSecurityEventsParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup security_events: %w", err)
	}
	return n, nil
}

// CleanupWatchlistItems hard-deletes up to batchSize watchlist items, across all
// orgs, that were soft-deleted before cutoff. Live items are never deleted.
func (s *Store) CleanupWatchlistItems(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupWatchlistItems(ctx, generated.CleanupWatchlistItemsParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup watchlist_items: %w", err)
	}
	return n, nil
}

// CleanupAIUsageCounters deletes up to batchSize daily usage rows older than cutoff date.
func (s *Store) CleanupAIUsageCounters(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupAIUsageCounters(ctx, generated.CleanupAIUsageCountersParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup ai_usage_counters: %w", err)
	}
	return n, nil
}

// CleanupPasswordResetTokens deletes up to batchSize password reset tokens, used or not, that
// expired before cutoff.
func (s *Store) CleanupPasswordResetTokens(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupPasswordResetTokens(ctx, generated.CleanupPasswordResetTokensParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup password_reset_tokens: %w", err)
	}
	return n, nil
}

// CleanupEmailVerificationTokens deletes up to batchSize email verification tokens, used or
// not, that expired before cutoff.
func (s *Store) CleanupEmailVerificationTokens(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupEmailVerificationTokens(ctx, generated.CleanupEmailVerificationTokensParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup email_verification_tokens: %w", err)
	}
	return n, nil
}

// CleanupOrgInvitations deletes up to batchSize invitations, across all orgs, that were
// accepted before cutoff or, never accepted, expired before it.
func (s *Store) CleanupOrgInvitations(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupOrgInvitations(ctx, generated.CleanupOrgInvitationsParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup org_invitations: %w", err)
	}
	return n, nil
}

// CleanupInvitationMails deletes up to batchSize records of invitation mails, across all orgs,
// that were sent before cutoff.
func (s *Store) CleanupInvitationMails(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CleanupInvitationMails(ctx, generated.CleanupInvitationMailsParams{
			Cutoff:    cutoff,
			BatchSize: int32(batchSize), //nolint:gosec // G115: batch sizes are always small
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cleanup invitation_mails: %w", err)
	}
	return n, nil
}
