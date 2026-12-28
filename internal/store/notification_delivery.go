// ABOUTME: Store methods for the notification_deliveries delivery job queue.
// ABOUTME: Worker ops use withBypassTx; API-facing ops (List, Get, Replay) use withOrgTx.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/dbutil"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// ClaimedDelivery is the row returned by ClaimPendingDeliveries. ClaimedAt is the
// last_attempted_at this claim stored. The worker's writes under the claim
// (CompleteDelivery, RetryDelivery, ExhaustDelivery, ReleaseDelivery,
// BeginChunkedDelivery, RecordChunkSent, RecordEmailRecipients and RenewDeliveryClaim)
// take the ClaimedDelivery and update the row only while it is still processing under that
// claim. When they report owned = false, stuck-delivery recovery has returned the row to
// pending and another claim may own it: the worker must stop sending and must not record a
// result.
type ClaimedDelivery = generated.ClaimPendingDeliveriesRow

// upsertDeliverySQL is the debounce INSERT: creates an open batch or appends the CVE
// snapshot to the open batch for the same (rule_id, channel_id) pair. Claiming a batch
// closes it, so CVEs never join a batch that has been sent or is waiting out a retry.
// The ON CONFLICT targets the partial unique index uq_deliveries_open_alert_batch.
const upsertDeliverySQL = `
INSERT INTO notification_deliveries (org_id, rule_id, channel_id, kind, payload, send_after, batch_open)
VALUES ($1, $2, $3, 'alert', jsonb_build_array($4::jsonb), now() + ($5 * interval '1 second'), true)
ON CONFLICT (rule_id, channel_id) WHERE status = 'pending' AND kind = 'alert' AND batch_open` + appendToOpenBatchSQL

// upsertResolutionDeliverySQL is the debounce INSERT for resolution notifications.
// The ON CONFLICT targets the partial unique index uq_deliveries_open_resolution_batch.
const upsertResolutionDeliverySQL = `
INSERT INTO notification_deliveries (org_id, rule_id, channel_id, kind, payload, send_after, batch_open)
VALUES ($1, $2, $3, 'resolution', jsonb_build_array($4::jsonb), now() + ($5 * interval '1 second'), true)
ON CONFLICT (rule_id, channel_id) WHERE status = 'pending' AND kind = 'resolution' AND batch_open` + appendToOpenBatchSQL

// appendToOpenBatchSQL adds a CVE to the conflicting open batch and restarts its debounce window.
const appendToOpenBatchSQL = `
DO UPDATE SET
    payload    = notification_deliveries.payload || jsonb_build_array($4::jsonb),
    send_after = now() + ($5 * interval '1 second'),
    updated_at = now()`

// UpsertDelivery creates a pending delivery row or, if an open batch already exists for
// the same (rule_id, channel_id), appends the CVE snapshot to its payload array.
// debounceSeconds controls when send_after is set (debounce window or retry backoff).
func (s *Store) UpsertDelivery(ctx context.Context, orgID, ruleID, channelID uuid.UUID, payload []byte, debounceSeconds int) error {
	return s.upsertOpenBatch(ctx, upsertDeliverySQL, orgID, ruleID, channelID, payload, debounceSeconds)
}

// UpsertResolutionDelivery is UpsertDelivery for resolution notifications, which batch
// separately from alerts.
func (s *Store) UpsertResolutionDelivery(ctx context.Context, orgID, ruleID, channelID uuid.UUID, payload []byte, debounceSeconds int) error {
	return s.upsertOpenBatch(ctx, upsertResolutionDeliverySQL, orgID, ruleID, channelID, payload, debounceSeconds)
}

// upsertOpenBatch runs one of the debounce INSERTs. Uses an explicit transaction so the
// raw SQL executes on the same connection as the RLS bypass SET LOCAL — s.db.ExecContext
// would acquire a different pool connection.
func (s *Store) upsertOpenBatch(ctx context.Context, query string, orgID, ruleID, channelID uuid.UUID, payload []byte, debounceSeconds int) error {
	return s.withBypassRawTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, orgID, ruleID, channelID, payload, debounceSeconds)
		if err != nil {
			return fmt.Errorf("upsert delivery: %w", err)
		}
		return nil
	})
}

// FanOutAlertEvent fans out the alert event's stored payload in one transaction: it
// claims the payload, lists the rule's recipients and writes one debounced delivery per
// recipient with the claimed payload, as UpsertDelivery does. It returns claimed true
// when this call claimed the payload.
//
// The claim takes the payload only if it is not null, the org is not suspended, and,
// with onlyIfOpen (recovery), the event is open. Otherwise the call writes nothing and
// returns false: the fan-out was committed or retired by another call, or the org is
// suspended and the payload stays for after unsuspend.
//
// The suspension is read with a share lock on the org row, as in RecordAlertEvent, so it
// cannot change before this transaction ends: a suspend waits for the call, however long
// the claim waits for the event row, and the call waits for an uncommitted suspend and
// reads its result. A suspension committed after the call does not undo it; the delivery
// worker holds the deliveries until unsuspend.
//
// With no recipient (see enqueueForRecipients) the claim commits with no delivery, and
// the obligation is retired. If any delivery write fails, the transaction rolls back, no
// channel gets a delivery, and the payload stays on the event for recovery.
//
// Locks: the org row (shared), then the event row, then the channels' open alert batch
// rows in channel-ID order, so two fan-outs on one rule take them in the same order. Event
// writers take the org's feed lock, the org row (shared), for a match that is judged again
// the rule's row and one CVE's row (shared, see AlertRecheck), and then event rows; of them
// only ResolveAlertEvent goes on to batch rows, the open resolution batches, also in
// channel-ID order. A suspend or unsuspend takes only the org row. An edit of a rule takes
// the rule's row and none of the others. A merge takes the feed locks of the orgs whose
// events it moves, if any, before the first CVE row; to start over with more orgs it first
// releases both. An EPSS update takes only CVE rows.
// The delivery worker takes batch rows with SKIP LOCKED and never takes event rows. Every
// path that takes two of these locks takes them in the order feed lock, org row, rule row,
// CVE row, event row, batch rows, so no wait cycle is possible.
// Worker path: uses bypass_rls since this is called from the dispatcher.
func (s *Store) FanOutAlertEvent(ctx context.Context, orgID, eventID uuid.UUID, onlyIfOpen bool, debounceSeconds int) (claimed bool, err error) {
	err = s.withBypassRawTx(ctx, func(tx *sql.Tx) error {
		q := generated.New(tx)
		suspended, err := q.GetOrgSuspendedForShare(ctx, orgID)
		if err != nil {
			return fmt.Errorf("check org suspended: %w", err)
		}
		if suspended {
			return nil
		}
		row, err := q.ClaimAlertEventPayload(ctx, generated.ClaimAlertEventPayloadParams{
			ID:         eventID,
			OrgID:      orgID,
			OnlyIfOpen: onlyIfOpen,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("claim alert event payload: %w", err)
		}
		if err := enqueueForRecipients(ctx, tx, upsertDeliverySQL, orgID, row.RuleID,
			row.FanoutPayload.RawMessage, debounceSeconds); err != nil {
			return err
		}
		claimed = true
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("fan out alert event: %w", err)
	}
	return claimed, nil
}

// enqueueForRecipients adds payload to the open batch of each of the rule's recipients in
// tx, with one of the debounce INSERTs. The recipients are the rule's bound, not-deleted
// channels of the rule's org, read in one statement with the rule's state and written in
// channel-ID order. A deleted rule, a draft or disabled rule, or a rule with no such
// channel has none, and nothing is written. The caller's transaction bypasses RLS and must
// roll back on an error, so that no channel keeps a delivery another one missed.
func enqueueForRecipients(ctx context.Context, tx *sql.Tx, upsertSQL string, orgID, ruleID uuid.UUID, payload json.RawMessage, debounceSeconds int) error {
	channels, err := generated.New(tx).ListFanoutRecipients(ctx, generated.ListFanoutRecipientsParams{
		RuleID: ruleID,
		OrgID:  orgID,
	})
	if err != nil {
		return fmt.Errorf("list fan-out recipients: %w", err)
	}
	for _, channelID := range channels {
		if _, err := tx.ExecContext(ctx, upsertSQL, orgID, ruleID, channelID, []byte(payload), debounceSeconds); err != nil {
			return fmt.Errorf("upsert delivery for channel %s: %w", channelID, err)
		}
	}
	return nil
}

// ClaimPendingDeliveries atomically claims up to limit pending delivery rows
// that are ready to send (send_after <= now()) and transitions them to
// "processing". Both SELECT FOR UPDATE SKIP LOCKED and the status UPDATE
// happen in the same transaction, preventing TOCTOU races between workers.
func (s *Store) ClaimPendingDeliveries(ctx context.Context, limit int) ([]ClaimedDelivery, error) {
	var result []ClaimedDelivery
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		result, err = q.ClaimPendingDeliveries(ctx, int32(limit)) //nolint:gosec // G115: limit validated by caller
		if err != nil || len(result) == 0 {
			return err
		}
		ids := make([]uuid.UUID, len(result))
		for i, r := range result {
			ids[i] = r.ID
		}
		// Every row of one claim carries the same claimed_at: the claim query's now().
		return q.MarkDeliveriesProcessing(ctx, generated.MarkDeliveriesProcessingParams{
			ClaimedAt: result[0].ClaimedAt,
			Ids:       ids,
		})
	})
	if err != nil {
		return nil, fmt.Errorf("claim pending deliveries: %w", err)
	}
	return result, nil
}

// CompleteDelivery marks a delivery as succeeded. For an email that reached a recipient
// it also clears the failure an earlier attempt recorded. owned is false, and the row
// unchanged, when the delivery is no longer processing under claim.
func (s *Store) CompleteDelivery(ctx context.Context, claim ClaimedDelivery) (owned bool, err error) {
	var n int64
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CompleteDelivery(ctx, generated.CompleteDeliveryParams{
			ID:        claim.ID,
			ClaimedAt: claim.ClaimedAt,
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("complete delivery: %w", err)
	}
	return n == 1, nil
}

// DeliveryFailure is the most recent failure of a delivery attempt. Detail is
// the full text, shown only to site admins. ForOrg is the text org members may
// read, which must not describe the instance's network. Both are set or both
// are empty: the notification_deliveries_last_error_pair constraint rejects one
// without the other.
type DeliveryFailure struct {
	Detail string
	ForOrg string
}

// RetryDelivery moves a delivery back to pending with incremented attempt_count and a
// backoff delay of backoffSeconds. failure records the most recent failure. Chunk
// progress and an email's recipient answers are kept, so the retry resumes at the first
// unsent chunk, or goes only to the recipients without an answer. owned is false,
// and the row unchanged, when the delivery is no longer processing under claim.
func (s *Store) RetryDelivery(ctx context.Context, claim ClaimedDelivery, backoffSeconds int, failure DeliveryFailure) (owned bool, err error) {
	var n int64
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.RetryDelivery(ctx, generated.RetryDeliveryParams{
			ID:              claim.ID,
			ClaimedAt:       claim.ClaimedAt,
			BackoffSeconds:  int32(min(max(backoffSeconds, 0), math.MaxInt32)), //nolint:gosec // G115: clamped to [0, MaxInt32]; the worker's backoff has no upper bound, and 68 years is as good as longer
			LastError:       dbutil.NullString(failure.Detail),
			LastErrorForOrg: dbutil.NullString(failure.ForOrg),
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("retry delivery: %w", err)
	}
	return n == 1, nil
}

// ExhaustDelivery ends a delivery that no further attempt will be made for: as failed, or
// as succeeded when it is an email that reached at least one recipient. failure then says
// who did not get it. owned is false, and the row unchanged, when the delivery is no longer processing
// under claim.
func (s *Store) ExhaustDelivery(ctx context.Context, claim ClaimedDelivery, failure DeliveryFailure) (owned bool, err error) {
	var n int64
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.ExhaustDelivery(ctx, generated.ExhaustDeliveryParams{
			ID:              claim.ID,
			ClaimedAt:       claim.ClaimedAt,
			LastError:       dbutil.NullString(failure.Detail),
			LastErrorForOrg: dbutil.NullString(failure.ForOrg),
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("exhaust delivery: %w", err)
	}
	return n == 1, nil
}

// ReleaseDelivery returns the delivery under claim to pending, due after delaySeconds
// (a delay below zero is taken as zero), without counting an attempt or changing the
// recorded error. The worker releases a delivery it did not attempt because the org had
// no free delivery slot, and a chunked delivery it stopped at the attempt's time budget
// with chunks left to send. Chunk progress is kept, so the next claim resumes at the
// first unsent chunk. owned is false, and the row unchanged, when the delivery is no
// longer processing under claim.
func (s *Store) ReleaseDelivery(ctx context.Context, claim ClaimedDelivery, delaySeconds int) (owned bool, err error) {
	var n int64
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.ReleaseDelivery(ctx, generated.ReleaseDeliveryParams{
			ID:           claim.ID,
			ClaimedAt:    claim.ClaimedAt,
			DelaySeconds: int32(min(max(delaySeconds, 0), math.MaxInt32)), //nolint:gosec // G115: clamped to [0, MaxInt32]
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("release delivery: %w", err)
	}
	return n == 1, nil
}

// BeginChunkedDelivery records that the delivery under claim is about to be sent in
// chunks to destination, which identifies the channel's format and URL, and returns
// the number of chunks already sent there: the worker resumes with the chunk after
// alreadySent. Progress recorded for another destination does not apply and restarts
// at 0. owned is false, and the row unchanged, when the delivery is no longer
// processing under claim. An empty destination is an error.
func (s *Store) BeginChunkedDelivery(ctx context.Context, claim ClaimedDelivery, destination string) (alreadySent int, owned bool, err error) {
	if destination == "" {
		return 0, false, errors.New("begin chunked delivery: empty destination")
	}
	var sent int32
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		sent, err = q.BeginChunkedDelivery(ctx, generated.BeginChunkedDeliveryParams{
			ID:          claim.ID,
			ClaimedAt:   claim.ClaimedAt,
			Destination: destination,
		})
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("begin chunked delivery: %w", err)
	}
	return int(sent), true, nil
}

// RecordChunkSent records chunk number sent (counted from 1) of the delivery under
// claim as accepted at destination. It also refreshes updated_at, so a long chunked
// delivery is not reset as stuck. owned is false, and the row unchanged, when the
// delivery is no longer processing under claim, its progress is for another
// destination, or the chunk does not follow the last one recorded. An empty
// destination or a chunk number below 1 is an error.
func (s *Store) RecordChunkSent(ctx context.Context, claim ClaimedDelivery, destination string, sent int) (owned bool, err error) {
	if destination == "" {
		return false, errors.New("record chunk sent: empty destination")
	}
	if sent < 1 {
		return false, fmt.Errorf("record chunk sent: chunk number %d, want 1 or more", sent)
	}
	var n int64
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.RecordChunkSent(ctx, generated.RecordChunkSentParams{
			ID:          claim.ID,
			ClaimedAt:   claim.ClaimedAt,
			Destination: destination,
			Sent:        int32(sent), //nolint:gosec // G115: chunk numbers are bounded by a delivery's payload size
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("record chunk sent: %w", err)
	}
	return n == 1, nil
}

// RecordEmailRecipients records what the mail server answered in one attempt at the email
// delivery under claim: it took the message for the accepted addresses and refused the
// refused ones for good. A later claim reads both, with those of earlier attempts, from
// RecipientsAccepted and RecipientsRefused. owned is false, and the row unchanged, when the
// delivery is no longer processing under claim.
func (s *Store) RecordEmailRecipients(ctx context.Context, claim ClaimedDelivery, accepted, refused []string) (owned bool, err error) {
	var n int64
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.RecordEmailRecipients(ctx, generated.RecordEmailRecipientsParams{
			ID:        claim.ID,
			ClaimedAt: claim.ClaimedAt,
			Accepted:  accepted,
			Refused:   refused,
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("record email recipients: %w", err)
	}
	return n == 1, nil
}

// RenewDeliveryClaim confirms that the delivery is still processing under claim and
// refreshes its updated_at. The worker calls it right before it sends an email or a chunk of
// a chunked delivery, so a worker that stalled after its pacing wait learns that it lost
// the claim before it sends, and stuck-delivery recovery measures from the send. owned
// is false, and the row unchanged, when the delivery is no longer processing under
// claim.
func (s *Store) RenewDeliveryClaim(ctx context.Context, claim ClaimedDelivery) (owned bool, err error) {
	var n int64
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.RenewDeliveryClaim(ctx, generated.RenewDeliveryClaimParams{
			ID:        claim.ID,
			ClaimedAt: claim.ClaimedAt,
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("renew delivery claim: %w", err)
	}
	return n == 1, nil
}

// ResetStuckDeliveries resets processing rows that have not been updated within
// stuckThreshold back to pending so they can be reclaimed by a healthy worker.
func (s *Store) ResetStuckDeliveries(ctx context.Context, stuckThreshold time.Duration) error {
	thresholdSeconds := int(stuckThreshold.Seconds())
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		return q.ResetStuckDeliveries(ctx, thresholdSeconds)
	})
	if err != nil {
		return fmt.Errorf("reset stuck deliveries: %w", err)
	}
	return nil
}

// OrphanedAlertEvents returns up to limit orphans for the recovery scanner to fan out:
// open events whose fan-out payload is still owed, that fired before bound, read in
// (last_fired_at, id) order after the cursor (cursorTime, cursorID). Suspended orgs'
// events are left out until the org is unsuspended. Pass the zero time and uuid.Nil to
// start before every row. Deliveries do not decide orphan status: a fan-out claims the
// payload in the transaction that writes its deliveries.
func (s *Store) OrphanedAlertEvents(ctx context.Context, cursorTime time.Time, cursorID uuid.UUID, bound time.Time, limit int) ([]generated.OrphanedAlertEventsRow, error) {
	var result []generated.OrphanedAlertEventsRow
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		result, err = q.OrphanedAlertEvents(ctx, generated.OrphanedAlertEventsParams{
			Bound:      bound,
			CursorTime: cursorTime,
			CursorID:   cursorID,
			RowLimit:   int32(limit), //nolint:gosec // G115: limit validated by caller
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("orphaned alert events: %w", err)
	}
	return result, nil
}

// AlertRecoveryBound returns the newest fire time orphan recovery reads: the database's
// now() minus five minutes. An event that fired more recently may still have its own
// fan-out running.
func (s *Store) AlertRecoveryBound(ctx context.Context) (time.Time, error) {
	var bound time.Time
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		bound, err = q.AlertRecoveryBound(ctx)
		return err
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("alert recovery bound: %w", err)
	}
	return bound, nil
}

// ListDeliveries returns delivery rows for an org, optionally filtered by rule, channel,
// and status. Uses keyset pagination on (created_at DESC, id DESC).
// Pass uuid.Nil for ruleID or channelID to skip that filter; pass "" for status to return all.
func (s *Store) ListDeliveries(ctx context.Context, orgID uuid.UUID, ruleID, channelID uuid.UUID, status string, cursorTime time.Time, cursorID uuid.UUID, limit int) ([]generated.ListDeliveriesRow, error) {
	var result []generated.ListDeliveriesRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		result, err = q.ListDeliveries(ctx, generated.ListDeliveriesParams{
			OrgID:     orgID,
			Column2:   ruleID,
			Column3:   channelID,
			Column4:   status,
			CreatedAt: cursorTime,
			ID:        cursorID,
			Limit:     int32(limit), //nolint:gosec // G115: limit validated by caller
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list deliveries: %w", err)
	}
	return result, nil
}

// GetDelivery returns the delivery row with the given id within orgID, or nil if not found.
func (s *Store) GetDelivery(ctx context.Context, id, orgID uuid.UUID) (*generated.GetDeliveryRow, error) {
	var result *generated.GetDeliveryRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetDelivery(ctx, generated.GetDeliveryParams{
			ID:    id,
			OrgID: orgID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get delivery: %w", err)
		}
		result = &row
		return nil
	})
	return result, err
}

// ReplayDelivery resets a failed or cancelled delivery back to pending with attempt_count=0
// and no chunk progress, so every chunk is sent again, and an email goes to every recipient
// that did not get it. It reports false, and changes
// nothing, if the delivery is not in a replayable state.
func (s *Store) ReplayDelivery(ctx context.Context, id, orgID uuid.UUID) (bool, error) {
	var changed int64
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		changed, err = q.ReplayDelivery(ctx, generated.ReplayDeliveryParams{
			ID:    id,
			OrgID: orgID,
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("replay delivery: %w", err)
	}
	return changed > 0, nil
}

// InsertDigestDelivery inserts a digest delivery for a report+channel.
// Uses bypass-RLS (worker context). ON CONFLICT DO NOTHING prevents double-dispatch.
func (s *Store) InsertDigestDelivery(ctx context.Context, orgID uuid.UUID, reportID, channelID uuid.UUID, payload json.RawMessage) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		return insertDigestDelivery(ctx, q, orgID, reportID, channelID, payload)
	})
}

// insertDigestDelivery inserts a digest delivery for a report+channel in q's transaction.
func insertDigestDelivery(ctx context.Context, q *generated.Queries, orgID, reportID, channelID uuid.UUID, payload json.RawMessage) error {
	return q.InsertDigestDelivery(ctx, generated.InsertDigestDeliveryParams{
		OrgID:     orgID,
		ReportID:  uuid.NullUUID{UUID: reportID, Valid: true},
		ChannelID: channelID,
		Payload:   payload,
	})
}

// DigestSentCVE identifies one version of a CVE that a digest has already sent.
// date_modified_canonical changes only when the CVE's material content does.
type DigestSentCVE struct {
	CVEID                 string    `json:"cve_id"`
	DateModifiedCanonical time.Time `json:"date_modified_canonical"`
}

// marshalDigestSentCVEs encodes sent CVE versions as a JSON array; nil encodes as [].
func marshalDigestSentCVEs(sent []DigestSentCVE) (json.RawMessage, error) {
	if sent == nil {
		sent = []DigestSentCVE{}
	}
	raw, err := json.Marshal(sent)
	if err != nil {
		return nil, fmt.Errorf("marshal sent digest CVEs: %w", err)
	}
	return raw, nil
}
