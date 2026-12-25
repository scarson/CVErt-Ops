// ABOUTME: Holds a tier's limit on the number of an org's resources when several are created at once.
// ABOUTME: One lock per org and resource covers the count and the insert of a create transaction.
package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// ErrTierLimit reports that the org already has as many of the resource as its tier allows.
var ErrTierLimit = errors.New("tier limit reached")

// limitedResource names what a tier limits the number of. It is the first key of the
// advisory lock LockTierLimit takes, so no value may equal the first key of another
// two-key advisory lock (LockAlertEventFeed, LockInvitationMailAddress).
type limitedResource int32

const (
	limitedAlertRules  limitedResource = 0x544C0001
	limitedWatchlists  limitedResource = 0x544C0002
	limitedMemberSlots limitedResource = 0x544C0003 // members and pending invitations; ResendOrgInvitation takes its lock too
)

// noTierLimit is a limit that does not apply, as every negative limit.
const noTierLimit = -1

// requireBelowTierLimit returns ErrTierLimit if the org has limit or more of resource, as
// count counts them; a negative limit does not apply. Until the transaction ends, another
// create of the resource in the org waits here, with or without a limit, so what this
// transaction has read about the org's resources of this kind still holds at the insert.
//
// Lock order: this lock is the first a transaction takes, before any row and before every
// other advisory lock, and a transaction takes it for one resource only. The holder may
// then wait for row locks (a foreign key takes FOR KEY SHARE on the org, the group or the
// user); a transaction that holds those never waits for this lock.
func requireBelowTierLimit(ctx context.Context, q *generated.Queries, orgID uuid.UUID, resource limitedResource, limit int, count func(ctx context.Context, orgID uuid.UUID) (int64, error)) error {
	if err := q.LockTierLimit(ctx, generated.LockTierLimitParams{Resource: int32(resource), OrgID: orgID}); err != nil {
		return fmt.Errorf("lock tier limit: %w", err)
	}
	if limit < 0 {
		return nil
	}
	n, err := count(ctx, orgID)
	if err != nil {
		return fmt.Errorf("count for tier limit: %w", err)
	}
	if n >= int64(limit) {
		return ErrTierLimit
	}
	return nil
}
