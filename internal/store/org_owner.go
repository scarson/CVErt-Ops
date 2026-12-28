// ABOUTME: Keeps an org's last active owner when a membership is removed or deactivated.
// ABOUTME: One set of row locks per org covers the check and the write that depends on it.
package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// An active owner is an owner whose membership is not deactivated and whose account is not
// disabled. An owner's membership is removed or deactivated only while another active owner
// stays, however many such changes run at once: each holds the membership of the owner it
// relies on (lockMemberToTakeAway), so no other can take that owner away before it commits. The
// locks are step 2 of the order in scim_roles.go. An owner's role is never changed
// (UpdateOrgMemberRole, setSCIMRole).
//
// A site admin can disable the account of any owner, also of an org's only one
// (AdminDisableUser). That org has no active owner until the account is enabled again.

var (
	// ErrSoleOwner reports that a change would leave the org without an active owner.
	ErrSoleOwner = errors.New("the organization has no other active owner")
	// ErrMemberIsOwner reports that a change which may not be made to an owner names one.
	ErrMemberIsOwner = errors.New("the member is an owner")
)

// lockMemberToTakeAway locks userID's membership, which the caller's transaction is about to
// remove or deactivate, together with those of the org's owners that are not deactivated, and
// returns it as it is under the lock, or nil if the user is not a member. For an owner it
// returns ErrMemberIsOwner if mayBeOwner is false, and ErrSoleOwner if no other owner is active.
// An owner who is reactivated while it waits does not count, because it does not hold that
// membership.
func lockMemberToTakeAway(ctx context.Context, q *generated.Queries, orgID, userID uuid.UUID, mayBeOwner bool) (*generated.LockMemberAndActiveOwnersRow, error) {
	locked, err := q.LockMemberAndActiveOwners(ctx, generated.LockMemberAndActiveOwnersParams{OrgID: orgID, UserID: userID})
	if err != nil {
		return nil, fmt.Errorf("lock active owners: %w", err)
	}
	var member *generated.LockMemberAndActiveOwnersRow
	var otherOwners []uuid.UUID
	for _, row := range locked {
		if row.UserID == userID {
			member = &row
		} else {
			otherOwners = append(otherOwners, row.UserID)
		}
	}
	if member == nil || member.Role != "owner" {
		return member, nil
	}
	if !mayBeOwner {
		return nil, ErrMemberIsOwner
	}
	enabled, err := q.IsAnyAccountEnabled(ctx, otherOwners)
	if err != nil {
		return nil, fmt.Errorf("check other owners: %w", err)
	}
	if !enabled {
		return nil, ErrSoleOwner
	}
	return member, nil
}
