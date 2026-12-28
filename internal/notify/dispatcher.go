// ABOUTME: Dispatcher fans out alert events to notification delivery rows via debounced upsert.
// ABOUTME: Alert fan-out sends the event's stored payload; a resolution's payload is built from the CVE's current row.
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
// debounceSeconds is the debounce window of the deliveries: 0 means deliver immediately.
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

// ResolutionDelivery returns the delivery that tells a rule's channels that cveID stopped
// matching: the CVE's current row and the reason. store.ResolveAlertEvent enqueues it in
// the transaction that resolves the event. A CVE with no row gets a payload of its ID and
// the general reason. If the row cannot be read, it returns an error and no delivery: the
// payload would lack the CVE's data and might state the wrong reason.
func (d *Dispatcher) ResolutionDelivery(ctx context.Context, cveID string) (*store.ResolutionDelivery, error) {
	row, err := d.st.GetCVESnapshot(ctx, cveID)
	if err != nil {
		return nil, fmt.Errorf("resolution delivery: %w", err)
	}
	snap := resolutionSnapshot{cveSnapshot: cveSnapshot{CVEID: cveID}, Reason: resolutionReason("")}
	if row == nil {
		slog.WarnContext(ctx, "resolution delivery: cve not found, using minimal snapshot", "cve_id", cveID)
	} else {
		snap.cveSnapshot = store.NewCVESnapshot(row.CveID, row.Severity, row.CvssV3Score, row.CvssV4Score, row.EpssScore,
			row.DescriptionPrimary.String, row.ExploitAvailable, row.InCisaKev)
		snap.Reason = resolutionReason(row.Status.String)
	}
	payload, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("resolution delivery: marshal snapshot: %w", err)
	}
	return &store.ResolutionDelivery{Payload: payload, DebounceSeconds: d.debounceSeconds}, nil
}
