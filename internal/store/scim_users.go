// ABOUTME: Store methods for SCIM user provisioning: link, create and update, each in one transaction.
// ABOUTME: Holds the rules on which accounts and account fields an org's SCIM configuration may change.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// Accounts (users, user_identities) are global and an org owns only its
// memberships. A SCIM configuration therefore cannot add an existing account to
// its org, and changes an account's email or display name only while the account
// is wholly its own (IsAccountManagedBySCIM).
//
// A SCIM user transaction locks the org_members row (and those of the org's active
// owners for a deactivation, in user ID order), then the users row, then writes
// user_identities. This follows the order in scim_roles.go, where inserts
// into group tables take a foreign key lock on the users row after the
// org_members row.

var (
	// ErrSCIMAccountNotMember is returned when the account a SCIM create names
	// exists and is not a member of the org.
	ErrSCIMAccountNotMember = errors.New("account is not a member of the organization")
	// ErrSCIMAccountNotManaged is returned for a change of the email or display
	// name of an account the SCIM configuration does not wholly manage.
	ErrSCIMAccountNotManaged = errors.New("account is not managed by the SCIM configuration")
	// ErrSCIMExternalIDTaken is returned when the externalId is linked to another user.
	ErrSCIMExternalIDTaken = errors.New("externalId is linked to another user")
	// ErrSCIMUserNameTaken is returned when the userName is another account's
	// email, or that of a member linked under another externalId.
	ErrSCIMUserNameTaken = errors.New("userName is taken")
	// ErrSCIMProfileNotStorable is returned for an email or display name that
	// PostgreSQL cannot store (notStorable).
	ErrSCIMProfileNotStorable = errors.New("userName or displayName cannot be stored")
	// ErrSCIMSoleOwner is returned for a deactivation of the org's only active owner.
	ErrSCIMSoleOwner = errors.New("member is the sole active owner")
)

// SCIMUserResult is a member's state after a SCIM user operation, with the
// membership changes the operation made.
type SCIMUserResult struct {
	Member      generated.GetOrgMemberFullRow
	ExternalID  string // empty if the configuration has no link to the user
	Reactivated bool
	Deactivated bool
	// Refused holds the refusals of attributes that a deactivation left as they are.
	Refused []error
}

// SCIMUserUpdate holds the attributes a SCIM request sets. A nil field is left as it is.
type SCIMUserUpdate struct {
	UserName    *string
	DisplayName *string
	// ResetDisplayName sets the display name to the account's email. On an account
	// the configuration does not manage it leaves the display name as it is.
	ResetDisplayName bool
	ExternalID       *string
	Active           *bool
}

// LinkSCIMUser finds the member a SCIM create names, by externalId and otherwise
// by email, makes the externalId their only link, and activates or deactivates the
// membership unless the member is SCIM-exempt. It returns (nil, nil) if no
// account has the externalId or the email. It changes nothing when it returns an
// error: ErrSCIMAccountNotMember, ErrSCIMExternalIDTaken if the account linked to
// the externalId has another email, ErrSCIMUserNameTaken if the member is linked
// under another externalId, ErrSCIMSoleOwner, or ErrProviderUserIDInvalid.
// Activating a member needs no check of the tier's member limit: a deactivated member
// holds a slot already (CountMemberSlotsUsedByOrg).
func (s *Store) LinkSCIMUser(ctx context.Context, orgID uuid.UUID, provider, externalID, userName string, active bool) (*SCIMUserResult, error) {
	if err := CheckProviderUserID(provider, externalID); err != nil {
		return nil, fmt.Errorf("link scim user: %w", err)
	}
	userName = TrimEmail(userName)
	var result *SCIMUserResult
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		linked := true
		var userID uuid.UUID
		identity := generated.GetAccountBySCIMIdentityParams{UserName: userName, Provider: provider, ExternalID: externalID}
		account, err := q.GetAccountBySCIMIdentity(ctx, identity)
		switch {
		case err == nil:
			if !account.UserNameMatches {
				return ErrSCIMExternalIDTaken
			}
			userID = account.ID
		case errors.Is(err, sql.ErrNoRows):
			linked = false
			userID, err = q.FindAccountForSCIMUserName(ctx, userName)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return fmt.Errorf("find account by userName: %w", err)
			}
		default:
			return fmt.Errorf("find account by externalId: %w", err)
		}

		member, err := lockSCIMMembership(ctx, q, orgID, userID, !active)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrSCIMAccountNotMember
		}
		if err != nil {
			return err
		}

		if linked {
			// A request that held the membership may have changed the member's externalId.
			account, err = q.GetAccountBySCIMIdentity(ctx, identity)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("find account by externalId: %w", err)
			}
			linked = err == nil && account.ID == userID
		}
		if !linked {
			current, err := scimExternalID(ctx, q, provider, userID)
			if err != nil {
				return err
			}
			if current != "" && current != externalID {
				return ErrSCIMUserNameTaken
			}
		}
		if err := setSCIMExternalID(ctx, q, provider, userID, externalID, userName); err != nil {
			return err
		}

		change := SCIMUserResult{}
		if !member.ScimExempt {
			if err := setSCIMActive(ctx, q, orgID, userID, member, active, &change); err != nil {
				return err
			}
		}
		if err := readSCIMUser(ctx, q, orgID, provider, userID, &change); err != nil {
			return err
		}
		result = &change
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("link scim user: %w", err)
	}
	return result, nil
}

// CreateSCIMUser creates an account with no password, its link to the externalId
// and its membership of the org, deactivated unless active, in one transaction: an
// account left without its membership could not be provisioned again
// (ErrSCIMAccountNotMember). The org's tier allows limit members, counted as for an
// invitation (InviteToOrg): deactivated members and pending invitations included; a
// negative limit does not apply. It returns ErrTierLimit if the org has that many,
// ErrSCIMUserNameTaken if the email exists in any letter case, ErrSCIMExternalIDTaken, or
// ErrProviderUserIDInvalid, and then creates nothing.
func (s *Store) CreateSCIMUser(ctx context.Context, orgID uuid.UUID, limit int, provider, externalID, userName, displayName, role string, active bool) (*SCIMUserResult, error) {
	if err := CheckProviderUserID(provider, externalID); err != nil {
		return nil, fmt.Errorf("create scim user: %w", err)
	}
	userName = TrimEmail(userName)
	var result SCIMUserResult
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if err := requireBelowTierLimit(ctx, q, orgID, limitedMemberSlots, limit, q.CountMemberSlotsUsedByOrg); err != nil {
			return err
		}
		taken, err := q.IsUserNameTakenByOther(ctx, generated.IsUserNameTakenByOtherParams{UserName: userName, ID: uuid.Nil})
		if err != nil {
			return fmt.Errorf("check userName: %w", err)
		}
		if taken {
			return ErrSCIMUserNameTaken
		}
		user, err := q.CreateUser(ctx, generated.CreateUserParams{Email: userName, DisplayName: displayName}) //nolint:exhaustruct // no password
		if IsUniqueViolation(err) {
			return ErrSCIMUserNameTaken
		}
		if err != nil {
			return fmt.Errorf("create account: %w", err)
		}
		if err := setSCIMExternalID(ctx, q, provider, user.ID, externalID, userName); err != nil {
			return err
		}
		if _, err := q.CreateOrgMember(ctx, generated.CreateOrgMemberParams{OrgID: orgID, UserID: user.ID, Role: role}); err != nil {
			return fmt.Errorf("create membership: %w", err)
		}
		if !active {
			if err := q.DeactivateOrgMember(ctx, generated.DeactivateOrgMemberParams{OrgID: orgID, UserID: user.ID}); err != nil {
				return fmt.Errorf("deactivate membership: %w", err)
			}
		}
		return readSCIMUser(ctx, q, orgID, provider, user.ID, &result)
	})
	if err != nil {
		return nil, fmt.Errorf("create scim user: %w", err)
	}
	return &result, nil
}

// UpdateSCIMUser applies update to a member of the org. It returns (nil, nil) if
// the user is not a member. A SCIM-exempt member is returned unchanged. It changes
// nothing when it returns an error: ErrSCIMAccountNotManaged, ErrSCIMUserNameTaken,
// ErrSCIMProfileNotStorable, ErrSCIMExternalIDTaken, ErrProviderUserIDInvalid or
// ErrSCIMSoleOwner.
//
// Only the last stops an update that deactivates the member, because the person
// would keep their access to the org: after another, the email and display name, or
// the externalId, are left as they are, and Refused says why. Each attempt is a
// transaction of its own that applies all or nothing, so an attribute left out of
// one is not half applied.
func (s *Store) UpdateSCIMUser(ctx context.Context, orgID uuid.UUID, provider string, userID uuid.UUID, update SCIMUserUpdate) (*SCIMUserResult, error) {
	deactivates := update.Active != nil && !*update.Active
	var refused []error
	for {
		result, err := s.applySCIMUserUpdate(ctx, orgID, provider, userID, update)
		if err == nil {
			if result != nil {
				result.Refused = refused
			}
			return result, nil
		}
		// An update without the refused attribute cannot be refused for it again,
		// so the loop ends.
		switch {
		case deactivates && (errors.Is(err, ErrSCIMAccountNotManaged) || errors.Is(err, ErrSCIMUserNameTaken) ||
			errors.Is(err, ErrSCIMProfileNotStorable)):
			update.UserName, update.DisplayName, update.ResetDisplayName = nil, nil, false
		case deactivates && (errors.Is(err, ErrSCIMExternalIDTaken) || errors.Is(err, ErrProviderUserIDInvalid)):
			update.ExternalID = nil
		default:
			return nil, err
		}
		refused = append(refused, err)
	}
}

// applySCIMUserUpdate applies all of update in one transaction, or nothing.
// Uses withBypassTx: whether the account is managed depends on memberships of
// other orgs, which RLS hides from this org. Every statement but that check names
// orgID or the member's own rows.
func (s *Store) applySCIMUserUpdate(ctx context.Context, orgID uuid.UUID, provider string, userID uuid.UUID, update SCIMUserUpdate) (*SCIMUserResult, error) {
	var result *SCIMUserResult
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		member, err := lockSCIMMembership(ctx, q, orgID, userID, update.Active != nil && !*update.Active)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		change := SCIMUserResult{}
		if !member.ScimExempt {
			if err := updateSCIMProfile(ctx, q, orgID, provider, userID, update); notStorable(err) {
				return ErrSCIMProfileNotStorable
			} else if err != nil {
				return err
			}
			if update.ExternalID != nil {
				account, err := q.GetUserByID(ctx, userID)
				if err != nil {
					return fmt.Errorf("read account: %w", err)
				}
				if err := setSCIMExternalID(ctx, q, provider, userID, *update.ExternalID, account.Email); err != nil {
					return err
				}
			}
			if update.Active != nil {
				if err := setSCIMActive(ctx, q, orgID, userID, member, *update.Active, &change); err != nil {
					return err
				}
			}
		}
		if err := readSCIMUser(ctx, q, orgID, provider, userID, &change); err != nil {
			return err
		}
		result = &change
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("update scim user: %w", err)
	}
	return result, nil
}

// notStorable reports whether err is PostgreSQL's refusal of a text value: one with
// a NUL character (22021), or one too long for an index on its column (54000).
func notStorable(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "22021" || pgErr.Code == "54000")
}

// lockSCIMMembership locks and reads the membership a SCIM user request changes. A
// deactivation also locks the org's active owners, so that of two that run at the
// same time the later one sees the owners the earlier one leaves. The error wraps
// sql.ErrNoRows if the user is not a member.
func lockSCIMMembership(ctx context.Context, q *generated.Queries, orgID, userID uuid.UUID, deactivates bool) (generated.LockMembershipForSCIMUserRow, error) {
	if deactivates {
		if err := q.LockSCIMDeactivation(ctx, generated.LockSCIMDeactivationParams{OrgID: orgID, UserID: userID}); err != nil {
			return generated.LockMembershipForSCIMUserRow{}, fmt.Errorf("lock active owners: %w", err)
		}
	}
	member, err := q.LockMembershipForSCIMUser(ctx, generated.LockMembershipForSCIMUserParams{OrgID: orgID, UserID: userID})
	if err != nil {
		return member, fmt.Errorf("lock membership: %w", err)
	}
	return member, nil
}

// updateSCIMProfile sets the account's email and display name. Values equal to
// the current ones, an email in another letter case included, are no change: they
// are accepted for any account. A change needs an account the configuration
// manages, read while the account row is locked.
func updateSCIMProfile(ctx context.Context, q *generated.Queries, orgID uuid.UUID, provider string, userID uuid.UUID, update SCIMUserUpdate) error {
	if update.UserName == nil && update.DisplayName == nil && !update.ResetDisplayName {
		return nil
	}
	userName := ""
	if update.UserName != nil {
		userName = TrimEmail(*update.UserName)
	}
	account, err := q.LockAccountForSCIMUser(ctx, generated.LockAccountForSCIMUserParams{UserName: userName, ID: userID})
	if err != nil {
		return fmt.Errorf("lock account: %w", err)
	}
	managed, err := q.IsAccountManagedBySCIM(ctx, generated.IsAccountManagedBySCIMParams{
		Provider: provider,
		OrgID:    orgID,
		ID:       userID,
	})
	if err != nil {
		return fmt.Errorf("check account ownership: %w", err)
	}
	if !managed {
		if (update.UserName != nil && !account.UserNameMatches) ||
			(update.DisplayName != nil && *update.DisplayName != account.DisplayName) {
			return ErrSCIMAccountNotManaged
		}
		return nil
	}

	email, displayName := account.Email, account.DisplayName
	if update.UserName != nil {
		email = userName
	}
	switch {
	case update.DisplayName != nil:
		displayName = *update.DisplayName
	case update.ResetDisplayName:
		displayName = email
	}
	if email == account.Email && displayName == account.DisplayName {
		return nil
	}
	if email != account.Email {
		taken, err := q.IsUserNameTakenByOther(ctx, generated.IsUserNameTakenByOtherParams{UserName: email, ID: userID})
		if err != nil {
			return fmt.Errorf("check userName: %w", err)
		}
		if taken {
			return ErrSCIMUserNameTaken
		}
	}
	err = setUserEmail(ctx, q, userID, email)
	if IsUniqueViolation(err) {
		return ErrSCIMUserNameTaken
	}
	if err != nil {
		return err
	}
	if err := q.UpdateUserDisplayName(ctx, generated.UpdateUserDisplayNameParams{ID: userID, DisplayName: displayName}); err != nil {
		return fmt.Errorf("update display name: %w", err)
	}
	return nil
}

// setSCIMExternalID makes externalID the provider's only link to the user.
func setSCIMExternalID(ctx context.Context, q *generated.Queries, provider string, userID uuid.UUID, externalID, email string) error {
	if err := CheckProviderUserID(provider, externalID); err != nil {
		return err
	}
	_, err := q.LinkSCIMIdentity(ctx, generated.LinkSCIMIdentityParams{
		UserID:     userID,
		Provider:   provider,
		ExternalID: externalID,
		Email:      email,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrSCIMExternalIDTaken
	}
	if err != nil {
		return fmt.Errorf("link externalId: %w", err)
	}
	if err := q.UnlinkOtherSCIMIdentities(ctx, generated.UnlinkOtherSCIMIdentitiesParams{
		UserID:     userID,
		Provider:   provider,
		ExternalID: externalID,
	}); err != nil {
		return fmt.Errorf("unlink other externalIds: %w", err)
	}
	return nil
}

// setSCIMActive activates or deactivates the membership, whose row the
// transaction holds (lockSCIMMembership), and records the change. The org's sole
// active owner is not deactivated.
func setSCIMActive(ctx context.Context, q *generated.Queries, orgID, userID uuid.UUID, member generated.LockMembershipForSCIMUserRow, active bool, change *SCIMUserResult) error {
	if active == !member.DeactivatedAt.Valid {
		return nil
	}
	if active {
		if err := q.ReactivateOrgMember(ctx, generated.ReactivateOrgMemberParams{OrgID: orgID, UserID: userID}); err != nil {
			return fmt.Errorf("reactivate member: %w", err)
		}
		change.Reactivated = true
		return nil
	}
	if member.Role == "owner" {
		owners, err := q.CountActiveOrgOwners(ctx, orgID)
		if err != nil {
			return fmt.Errorf("count owners: %w", err)
		}
		if owners <= 1 {
			return ErrSCIMSoleOwner
		}
	}
	if err := q.DeactivateOrgMember(ctx, generated.DeactivateOrgMemberParams{OrgID: orgID, UserID: userID}); err != nil {
		return fmt.Errorf("deactivate member: %w", err)
	}
	change.Deactivated = true
	return nil
}

// readSCIMUser reads the member's state and externalId into result.
func readSCIMUser(ctx context.Context, q *generated.Queries, orgID uuid.UUID, provider string, userID uuid.UUID, result *SCIMUserResult) error {
	member, err := q.GetOrgMemberFull(ctx, generated.GetOrgMemberFullParams{OrgID: orgID, UserID: userID})
	if err != nil {
		return fmt.Errorf("read member: %w", err)
	}
	result.Member = member
	result.ExternalID, err = scimExternalID(ctx, q, provider, userID)
	return err
}

// scimExternalID returns the externalId the provider links to the user, or "" if none.
func scimExternalID(ctx context.Context, q *generated.Queries, provider string, userID uuid.UUID) (string, error) {
	identity, err := q.GetIdentityByProviderAndUser(ctx, generated.GetIdentityByProviderAndUserParams{
		Provider: provider,
		UserID:   userID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read externalId: %w", err)
	}
	return identity.ProviderUserID, nil
}
