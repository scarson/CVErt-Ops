// ABOUTME: Store methods for user authentication: creation, lookup, token versioning.
// ABOUTME: These are global-table operations — no orgID parameter, no RLS.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/dbutil"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// TrimEmail returns the address without the spaces around it, which are not part of it. Every
// store method that stores or looks up an account's or an invitation's address applies it,
// so callers may pass the address as typed.
func TrimEmail(email string) string {
	return strings.TrimSpace(email)
}

// CreateUser inserts a new user row. Returns the created user, who is not site admin. A person
// who signs up is created by SignUpUser instead.
// Pass an empty passwordHash for accounts without a password.
// Uses withBypassTx — SCIM provisioning creates the user before its org membership.
func (s *Store) CreateUser(ctx context.Context, email, displayName, passwordHash string, hashVersion int) (*generated.User, error) {
	var row generated.User
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		row, err = q.CreateUser(ctx, generated.CreateUserParams{
			Email:               TrimEmail(email),
			DisplayName:         displayName,
			PasswordHash:        dbutil.NullString(passwordHash),
			PasswordHashVersion: int32(hashVersion), //nolint:gosec // hashVersion is a small constant (1-255)
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("create user: %w", err)
	}
	return &row, nil
}

// SignUp describes the account of a person who signs up: with a password, or through GitHub or
// Google.
type SignUp struct {
	Email               string
	DisplayName         string
	PasswordHash        string // empty for an account without a password
	PasswordHashVersion int
	// Provider ("github" or "google") and ProviderUserID are the identity the person signs up
	// with, linked to the account under Email. Both are empty for a sign-up with a password.
	Provider       string
	ProviderUserID string
	// EmailVerified tells that the provider has verified that Email is the person's.
	EmailVerified bool
	// FirstUserOnly refuses the sign-up with ErrUserExists unless it is the installation's first.
	FirstUserOnly bool
}

// ErrUserExists reports that the installation has a user already, so a sign-up that only its
// first user may make is refused.
var ErrUserExists = errors.New("the installation has a user already")

// ErrProviderIdentityTaken reports that the provider identity of a sign-up is linked to another
// user.
var ErrProviderIdentityTaken = errors.New("the provider identity is linked to another user")

// SignUpUser creates the account that signUp describes. If no user existed before, in any state
// and however created, the account is the installation's first: it becomes owner of a new org
// named "<DisplayName>'s Organization", and site admin if it has a password. The org is nil for
// every later user. The user, the role, the link to the provider identity and the org are written
// in one transaction, so a failure leaves none of them, and sign-ups run one at a time, so exactly
// one of several concurrent ones is first, whichever server process runs them. If the identity is
// linked to another user, it returns ErrProviderIdentityTaken; if the identity is not valid
// (CheckProviderUserID), ErrProviderUserIDInvalid.
// Uses withBypassTx — runs during registration before org context is established.
func (s *Store) SignUpUser(ctx context.Context, signUp SignUp) (*generated.User, *generated.Organization, error) {
	if signUp.Provider != "" {
		if err := CheckProviderUserID(signUp.Provider, signUp.ProviderUserID); err != nil {
			return nil, nil, fmt.Errorf("sign up user: %w", err)
		}
	}
	var user generated.User
	var org *generated.Organization
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		if err := q.LockSignUp(ctx); err != nil {
			return fmt.Errorf("lock sign-up: %w", err)
		}
		row, err := q.SignUpUser(ctx, generated.SignUpUserParams{
			Email:               TrimEmail(signUp.Email),
			DisplayName:         signUp.DisplayName,
			PasswordHash:        dbutil.NullString(signUp.PasswordHash),
			PasswordHashVersion: int32(signUp.PasswordHashVersion), //nolint:gosec // the version is a small constant (1-255)
			EmailVerified:       signUp.EmailVerified,
			FirstUserOnly:       signUp.FirstUserOnly,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserExists
		}
		if err != nil {
			return fmt.Errorf("create user: %w", err)
		}
		user = row.User
		if signUp.Provider != "" {
			linked, err := q.LinkUserIdentity(ctx, generated.LinkUserIdentityParams{
				UserID:         user.ID,
				Provider:       signUp.Provider,
				ProviderUserID: signUp.ProviderUserID,
				Email:          user.Email,
			})
			if err != nil {
				return fmt.Errorf("link provider identity: %w", err)
			}
			if linked == 0 {
				return ErrProviderIdentityTaken
			}
		}
		if !row.IsFirst {
			return nil
		}
		created, err := createOrgWithOwner(ctx, q, firstOrgName(signUp.DisplayName), user.ID)
		if err != nil {
			return err
		}
		org = &created
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("sign up user: %w", err)
	}
	return &user, org, nil
}

// firstOrgName returns the name of the org created for the installation's first user. The
// display name in it is cut where the whole would be longer than a name may be.
func firstOrgName(displayName string) string {
	const suffix = "'s Organization"
	return truncateRunes(displayName, MaxNameLength-len(suffix)) + suffix
}

// GetUserByID returns the user with the given ID, or (nil, nil) if not found.
func (s *Store) GetUserByID(ctx context.Context, id uuid.UUID) (*generated.User, error) {
	row, err := s.q.GetUserByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get user by id: %w", err)
	}
	return &row, nil
}

// GetUserByEmail returns the user with the given email, or (nil, nil) if not found.
// Letter case and the spaces around the address are ignored (TrimEmail):
// users_email_lower_uq allows one account per address in any case. Postgres
// does the folding for the index and for every lookup, so
// callers pass the address as typed: Go's case mapping differs from Postgres's for
// some non-ASCII letters.
// SECURITY: call only from auth flows — never from org-admin endpoints.
func (s *Store) GetUserByEmail(ctx context.Context, email string) (*generated.User, error) {
	row, err := s.q.GetUserByEmail(ctx, TrimEmail(email))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get user by email: %w", err)
	}
	return &row, nil
}

// CountUsers returns the total number of user rows (including soft-deleted ones).
// Used to refuse a registration in invite-only mode early, before its password is hashed.
// Uses withBypassTx — runs during registration before org context is established.
func (s *Store) CountUsers(ctx context.Context) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CountUsers(ctx)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("count users: %w", err)
	}
	return n, nil
}

// UpdateLastLogin sets last_login_at to now for the given user.
func (s *Store) UpdateLastLogin(ctx context.Context, id uuid.UUID) error {
	if err := s.q.UpdateLastLogin(ctx, id); err != nil {
		return fmt.Errorf("update last login: %w", err)
	}
	return nil
}

// IncrementTokenVersion increments token_version and returns the new value.
// An admin's forced password reset calls it to invalidate all of the user's
// outstanding access and refresh tokens at once.
func (s *Store) IncrementTokenVersion(ctx context.Context, id uuid.UUID) (int32, error) {
	v, err := s.q.IncrementTokenVersion(ctx, id)
	if err != nil {
		return 0, fmt.Errorf("increment token version: %w", err)
	}
	return v, nil
}

// ErrTokenVersionChanged reports that a user is no longer at the token_version a
// request was verified at: the user's credentials changed or the user's sessions were
// ended in between, so the request must not take effect.
var ErrTokenVersionChanged = errors.New("user is at another token_version")

// UpdatePasswordHash sets the password of a user (see replacePassword) and returns
// the user's new token_version. tokenVersion is the version of the session or pending
// sign-in that asks for the change. When the user is at another one, it changes
// nothing and returns ErrTokenVersionChanged. Every password change increments the
// version, so a password the caller verified at tokenVersion is also still the
// current one.
// Uses withBypassTx — runs from the change-password flow before org context.
func (s *Store) UpdatePasswordHash(ctx context.Context, id uuid.UUID, tokenVersion int32, passwordHash string, hashVersion int) (int32, error) {
	var newVersion int32
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		newVersion, err = replacePassword(ctx, q, id, tokenVersion, passwordHash, hashVersion)
		return err
	})
	if err != nil {
		return 0, err
	}
	return newVersion, nil
}

// replacePassword replaces the password hash of a user at tokenVersion, or returns
// ErrTokenVersionChanged, and returns the user's new token_version. It increments
// token_version to invalidate all active sessions (forces re-login after password
// change) and clears force_password_reset. It also deletes the user's remember-device
// tokens, so a sign-in with the new password needs the MFA challenge, and invalidates
// the user's outstanding password reset tokens, so a link mailed earlier cannot
// replace the new password.
func replacePassword(ctx context.Context, q *generated.Queries, id uuid.UUID, tokenVersion int32, passwordHash string, hashVersion int) (int32, error) {
	// The user's row comes first, as in ResetUserMFA and ResetPassword: each locks it
	// and the user's mfa_challenges or password_reset_tokens rows, and opposite
	// orders could deadlock.
	newVersion, err := q.UpdatePasswordHash(ctx, generated.UpdatePasswordHashParams{
		ID:                  id,
		TokenVersion:        tokenVersion,
		PasswordHash:        dbutil.NullString(passwordHash),
		PasswordHashVersion: int32(hashVersion), //nolint:gosec // hashVersion is a small constant (1-255)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrTokenVersionChanged
	}
	if err != nil {
		return 0, fmt.Errorf("update password hash: %w", err)
	}
	if err := revokeDevicesAndResetLinks(ctx, q, id); err != nil {
		return 0, err
	}
	return newVersion, nil
}

// revokeDevicesAndResetLinks deletes the user's remember-device tokens and invalidates the
// user's outstanding password reset tokens. The caller's transaction holds the lock on the
// user's row, which every transaction that writes these rows takes first.
func revokeDevicesAndResetLinks(ctx context.Context, q *generated.Queries, userID uuid.UUID) error {
	if _, err := q.DeleteRememberDeviceTokens(ctx, userID); err != nil {
		return fmt.Errorf("delete remember device tokens: %w", err)
	}
	if err := q.InvalidatePasswordResetTokens(ctx, userID); err != nil {
		return fmt.Errorf("invalidate password reset tokens: %w", err)
	}
	return nil
}

// UpsertUserIdentity creates or updates a user_identities row for the given provider. It
// returns ErrProviderUserIDInvalid for an ID that CheckProviderUserID refuses.
func (s *Store) UpsertUserIdentity(ctx context.Context, userID uuid.UUID, provider, providerUserID, email string) error {
	if err := CheckProviderUserID(provider, providerUserID); err != nil {
		return fmt.Errorf("upsert user identity: %w", err)
	}
	if err := s.q.UpsertUserIdentity(ctx, generated.UpsertUserIdentityParams{
		UserID:         userID,
		Provider:       provider,
		ProviderUserID: providerUserID,
		Email:          TrimEmail(email),
	}); err != nil {
		return fmt.Errorf("upsert user identity: %w", err)
	}
	return nil
}

// GetUserByProviderID returns the user linked to the given OAuth provider identity,
// or (nil, nil) if no such identity exists. It returns ErrProviderUserIDInvalid for an ID that
// CheckProviderUserID refuses.
func (s *Store) GetUserByProviderID(ctx context.Context, provider, providerUserID string) (*generated.User, error) {
	if err := CheckProviderUserID(provider, providerUserID); err != nil {
		return nil, fmt.Errorf("get user by provider id: %w", err)
	}
	row, err := s.q.GetUserByProviderID(ctx, generated.GetUserByProviderIDParams{
		Provider:       provider,
		ProviderUserID: providerUserID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get user by provider id: %w", err)
	}
	return &row, nil
}

// refreshTokenParams builds the CreateRefreshToken query parameters for one token.
func refreshTokenParams(jti, userID, sessionID uuid.UUID, tokenVersion int, expiresAt, now time.Time) generated.CreateRefreshTokenParams {
	return generated.CreateRefreshTokenParams{
		Jti:          jti,
		UserID:       userID,
		TokenVersion: int32(tokenVersion), //nolint:gosec // tokenVersion is a small counter
		ExpiresAt:    expiresAt,
		SessionID:    sessionID,
		CreatedAt:    now,
	}
}

// GetRefreshToken returns the refresh token for the given JTI, or (nil, nil) if not found.
func (s *Store) GetRefreshToken(ctx context.Context, jti uuid.UUID) (*generated.RefreshToken, error) {
	row, err := s.q.GetRefreshToken(ctx, jti)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get refresh token: %w", err)
	}
	return &row, nil
}

// DeleteExpiredRefreshTokens removes tokens expired more than 60 seconds ago.
// Returns the number of rows deleted.
func (s *Store) DeleteExpiredRefreshTokens(ctx context.Context) (int64, error) {
	n, err := s.q.DeleteExpiredRefreshTokens(ctx)
	if err != nil {
		return 0, fmt.Errorf("delete expired refresh tokens: %w", err)
	}
	return n, nil
}

// IsSiteAdmin returns whether the given user has the site admin flag set.
// Uses withBypassTx since it runs from middleware before org context is established.
func (s *Store) IsSiteAdmin(ctx context.Context, userID uuid.UUID) (bool, error) {
	var isAdmin bool
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		isAdmin, err = q.IsSiteAdmin(ctx, userID)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("is site admin: %w", err)
	}
	return isAdmin, nil
}

// IsUserEnabled returns true if the user exists and is not disabled.
// Used by auth middleware to reject disabled users. Uses withBypassTx since
// it runs from middleware before org context is established.
func (s *Store) IsUserEnabled(ctx context.Context, userID uuid.UUID) (bool, error) {
	var enabled bool
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		enabled, err = q.IsUserEnabled(ctx, userID)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("is user enabled: %w", err)
	}
	return enabled, nil
}

// UserAuthStatus holds what decides whether an access token of the user is accepted.
type UserAuthStatus struct {
	Enabled            bool
	ForcePasswordReset bool
	TokenVersion       int // a token issued at another version has been revoked
}

// GetUserAuthStatus returns the user's UserAuthStatus, read in one statement.
// Uses withBypassTx since it runs from auth middleware before org context.
func (s *Store) GetUserAuthStatus(ctx context.Context, userID uuid.UUID) (*UserAuthStatus, error) {
	var status UserAuthStatus
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.GetUserAuthStatus(ctx, userID)
		if err != nil {
			return err
		}
		status.Enabled = row.Enabled
		status.ForcePasswordReset = row.ForcePasswordReset
		status.TokenVersion = int(row.TokenVersion)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("get user auth status: %w", err)
	}
	return &status, nil
}

// LoginLockoutState holds the lockout-relevant fields for a user.
type LoginLockoutState struct {
	FailedCount int32
	LockedAt    *time.Time
}

// RecordLoginFailure atomically increments the failed login count and locks the
// account if the threshold is reached. Returns the resulting lockout state.
// Uses withBypassTx since it runs from the login flow before org context.
func (s *Store) RecordLoginFailure(ctx context.Context, email string, threshold int) (*LoginLockoutState, error) {
	var state LoginLockoutState
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.RecordLoginFailure(ctx, generated.RecordLoginFailureParams{
			Email:     TrimEmail(email),
			Threshold: int32(threshold), //nolint:gosec // threshold is a small config constant (1-100)
		})
		if err != nil {
			return err
		}
		state.FailedCount = row.FailedLoginCount
		if row.LockedAt.Valid {
			t := row.LockedAt.Time
			state.LockedAt = &t
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("record login failure: %w", err)
	}
	return &state, nil
}

// RecordLoginSuccess resets lockout state after a successful login.
// Uses withBypassTx since it runs from the login flow before org context.
func (s *Store) RecordLoginSuccess(ctx context.Context, email string) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		return q.RecordLoginSuccess(ctx, TrimEmail(email))
	})
}

// ClearLoginLock resets the lockout state of an account whose current lock was set at
// lockedAt. It changes nothing when the account has no lock or another one, so of the
// attempts that find one lock expired, only the first resets the failure count.
// Uses withBypassTx since it runs from the login flow before org context.
func (s *Store) ClearLoginLock(ctx context.Context, email string, lockedAt time.Time) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		return q.ClearLoginLock(ctx, generated.ClearLoginLockParams{Email: TrimEmail(email), LockedAt: lockedAt})
	})
}

// GetLoginLockoutState returns the lockout state for a user by email.
// Uses withBypassTx since it runs from the login flow before org context.
func (s *Store) GetLoginLockoutState(ctx context.Context, email string) (*LoginLockoutState, error) {
	var state LoginLockoutState
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.GetLoginLockoutState(ctx, TrimEmail(email))
		if err != nil {
			return err
		}
		state.FailedCount = row.FailedLoginCount
		if row.LockedAt.Valid {
			t := row.LockedAt.Time
			state.LockedAt = &t
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("get login lockout state: %w", err)
	}
	return &state, nil
}

// UpdateUserEmail changes a user's email address as setUserEmail describes.
// Uses withBypassTx — users is a global table with no RLS.
func (s *Store) UpdateUserEmail(ctx context.Context, id uuid.UUID, email string) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		return setUserEmail(ctx, q, id, email)
	})
}

// setUserEmail makes email the address of an existing account. Every change of an address goes
// through it. Nobody has shown yet that another address than before, letter case aside, is the
// user's: it is unverified. Whoever reads the mailbox before the change must not act for the
// account after it, so the verification links, password reset links and sign-in codes mailed so
// far stop working.
//
// The user's row is locked first, as by every transaction that stores or uses such a link, or
// stores such a code. So a link stored or used at the same time comes wholly before or after.
func setUserEmail(ctx context.Context, q *generated.Queries, id uuid.UUID, email string) error {
	email = TrimEmail(email)
	other, err := q.LockUserForEmailChange(ctx, generated.LockUserForEmailChangeParams{Email: email, ID: id})
	if err != nil {
		return fmt.Errorf("lock user for email change: %w", err)
	}
	if err := q.UpdateUserEmail(ctx, generated.UpdateUserEmailParams{Email: email, ID: id}); err != nil {
		return fmt.Errorf("update user email: %w", err)
	}
	if !other {
		return nil
	}
	if err := q.InvalidateEmailVerificationTokens(ctx, id); err != nil {
		return fmt.Errorf("invalidate email verification tokens: %w", err)
	}
	if err := q.InvalidatePasswordResetTokens(ctx, id); err != nil {
		return fmt.Errorf("invalidate password reset tokens: %w", err)
	}
	if err := q.RetireEmailOTPChallenges(ctx, id); err != nil {
		return fmt.Errorf("retire emailed codes: %w", err)
	}
	return nil
}

// UpdateUserDisplayName updates a user's display name.
// Uses withBypassTx — users is a global table with no RLS.
func (s *Store) UpdateUserDisplayName(ctx context.Context, id uuid.UUID, displayName string) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		if err := q.UpdateUserDisplayName(ctx, generated.UpdateUserDisplayNameParams{
			ID:          id,
			DisplayName: displayName,
		}); err != nil {
			return fmt.Errorf("update user display name: %w", err)
		}
		return nil
	})
}

// UpdateUserProfile changes a user's email address, as setUserEmail describes, and display name
// in one transaction.
// Uses withBypassTx — users is a global table with no RLS.
func (s *Store) UpdateUserProfile(ctx context.Context, id uuid.UUID, email, displayName string) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		if err := setUserEmail(ctx, q, id, email); err != nil {
			return err
		}
		if err := q.UpdateUserDisplayName(ctx, generated.UpdateUserDisplayNameParams{ID: id, DisplayName: displayName}); err != nil {
			return fmt.Errorf("update user display name: %w", err)
		}
		return nil
	})
}

// ListIdentitiesByProviderAndUsers returns all identity rows for a provider
// and set of user IDs. Used by SCIM list users to batch-load external IDs.
func (s *Store) ListIdentitiesByProviderAndUsers(ctx context.Context, provider string, userIDs []uuid.UUID) ([]generated.UserIdentity, error) {
	rows, err := s.q.ListIdentitiesByProviderAndUsers(ctx, generated.ListIdentitiesByProviderAndUsersParams{
		Provider: provider,
		Column2:  userIDs,
	})
	if err != nil {
		return nil, fmt.Errorf("list identities by provider and users: %w", err)
	}
	return rows, nil
}

// GetIdentityByProviderAndUser returns the identity row for a provider+user,
// or (nil, nil) if not found.
func (s *Store) GetIdentityByProviderAndUser(ctx context.Context, provider string, userID uuid.UUID) (*generated.UserIdentity, error) {
	row, err := s.q.GetIdentityByProviderAndUser(ctx, generated.GetIdentityByProviderAndUserParams{
		Provider: provider,
		UserID:   userID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get identity by provider and user: %w", err)
	}
	return &row, nil
}
