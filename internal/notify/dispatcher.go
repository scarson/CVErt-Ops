// ABOUTME: Dispatcher fans out alert events to notification delivery rows via debounced upsert.
// ABOUTME: Alert fan-out sends the event's stored payload; only resolution builds a CVE snapshot.
package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
)

// cveSnapshot is the alert delivery payload for a single CVE match.
type cveSnapshot = store.CVESnapshot

// resolutionSnapshot is the delivery payload for a CVE that stopped matching a rule.
// Its scores are the CVE's current values.
type resolutionSnapshot struct {
	cveSnapshot
	Reason string `json:"reason"`
}

// resolutionReason says why a CVE stopped matching a rule, given its current status.
// Feeds send the retraction statuses in mixed case.
func resolutionReason(status string) string {
	switch strings.ToLower(status) {
	case "rejected":
		return "CVE was rejected by its source"
	case "withdrawn":
		return "CVE was withdrawn by its source"
	default:
		return "CVE no longer matches this rule's conditions"
	}
}

// Dispatcher fans out alert events to notification delivery rows.
type Dispatcher struct {
	st              *store.Store
	debounceSeconds int
}

// NewDispatcher creates a Dispatcher backed by st.
// debounceSeconds controls the UpsertDelivery window: 0 means deliver immediately.
func NewDispatcher(st *store.Store, debounceSeconds int) *Dispatcher {
	return &Dispatcher{st: st, debounceSeconds: debounceSeconds}
}

// Fanout enqueues the alert event's stored fan-out payload, the snapshot recorded when it
// fired, to every channel bound to the event's rule. The evaluator calls it right after
// the fire commits. It claims the payload and writes one debounced delivery per channel
// in one transaction (store.FanOutAlertEvent). It writes nothing when the payload was
// already claimed or retired, or the org is suspended, which leaves the payload for
// after unsuspend. A deleted, draft or disabled rule, or one with no bound channel,
// has no recipient: the claim retires the payload with no delivery. It does not require
// the event to be open, so a resolve committed between the fire and this call does not
// stop the fire's alert. The call names the event, not the fire: if the event resolved
// and fired again before it, it enqueues the later fire's payload, which replaced this
// one's, and the later fire's own call finds nothing. If any channel's write fails, no
// channel gets a delivery, the payload stays on the event for recovery, and Fanout
// returns the error.
func (d *Dispatcher) Fanout(ctx context.Context, orgID, eventID uuid.UUID) error {
	_, err := d.st.FanOutAlertEvent(ctx, orgID, eventID, false, d.debounceSeconds)
	return err
}

// RecoverFanout is Fanout for orphan recovery: its claim also requires the event to be
// open, so an event that resolved after the recovery scan read it is not sent.
func (d *Dispatcher) RecoverFanout(ctx context.Context, orgID, eventID uuid.UUID) error {
	_, err := d.st.FanOutAlertEvent(ctx, orgID, eventID, true, d.debounceSeconds)
	return err
}

// FanoutResolution creates or appends to pending resolution deliveries for all channels
// bound to ruleID, each saying why the CVE stopped matching. Its payload is built from
// the CVE's current row. Each channel's upsert runs in its own transaction: a failure is
// logged and does not stop the other channels, and FanoutResolution still returns nil.
// It returns an error only if listing the channels or marshaling the payload fails.
func (d *Dispatcher) FanoutResolution(ctx context.Context, orgID, ruleID uuid.UUID, cveID string) error {
	return d.fanout(ctx, orgID, ruleID, cveID, d.st.UpsertResolutionDelivery, func(snap cveSnapshot, status string) any {
		return resolutionSnapshot{cveSnapshot: snap, Reason: resolutionReason(status)}
	})
}

// upsertDeliveryFunc writes one channel's delivery row for a CVE.
type upsertDeliveryFunc func(ctx context.Context, orgID, ruleID, channelID uuid.UUID, payload []byte, debounceSeconds int) error

// fanout upserts the payload built from the CVE's snapshot and status for each channel
// bound to ruleID.
func (d *Dispatcher) fanout(
	ctx context.Context,
	orgID, ruleID uuid.UUID,
	cveID string,
	upsert upsertDeliveryFunc,
	buildPayload func(snap cveSnapshot, status string) any,
) error {
	channels, err := d.st.ListActiveChannelsForFanout(ctx, ruleID, orgID)
	if err != nil {
		return fmt.Errorf("fanout: list channels: %w", err)
	}
	if len(channels) == 0 {
		return nil
	}

	payload, err := json.Marshal(buildPayload(d.buildSnapshot(ctx, cveID)))
	if err != nil {
		return fmt.Errorf("fanout: marshal snapshot: %w", err)
	}

	for _, ch := range channels {
		if err := upsert(ctx, orgID, ruleID, ch.ID, payload, d.debounceSeconds); err != nil {
			slog.ErrorContext(ctx, "fanout: upsert delivery failed",
				"org_id", orgID,
				"rule_id", ruleID,
				"channel_id", ch.ID,
				"cve_id", cveID,
				"error", err,
			)
		}
	}

	return nil
}

// buildSnapshot fetches a CVE snapshot and status from the database. If the CVE does not
// exist, it logs a warning and returns a minimal snapshot containing only the cve_id.
func (d *Dispatcher) buildSnapshot(ctx context.Context, cveID string) (cveSnapshot, string) {
	row, err := d.st.GetCVESnapshot(ctx, cveID)
	if err != nil {
		slog.WarnContext(ctx, "fanout: get cve snapshot failed, using minimal snapshot",
			"cve_id", cveID,
			"error", err,
		)
		return cveSnapshot{CVEID: cveID}, ""
	}
	if row == nil {
		slog.WarnContext(ctx, "fanout: cve not found, using minimal snapshot",
			"cve_id", cveID,
		)
		return cveSnapshot{CVEID: cveID}, ""
	}

	snap := store.NewCVESnapshot(row.CveID, row.Severity, row.CvssV3Score, row.CvssV4Score, row.EpssScore,
		row.DescriptionPrimary.String, row.ExploitAvailable, row.InCisaKev)

	return snap, row.Status.String
}
