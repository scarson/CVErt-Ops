// ABOUTME: Store methods for MFA credential, recovery code, challenge, and requirement operations.
// ABOUTME: Credentials/recovery/challenges use withBypassTx (global); requirements use withOrgTx (RLS).
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// CreateMFACredential inserts a new MFA credential for the given user and method.
// secretEnc should be the encrypted TOTP secret (non-nil for TOTP, nil for email_otp).
func (s *Store) CreateMFACredential(ctx context.Context, userID uuid.UUID, method string, secretEnc []byte) (*generated.MfaCredential, error) {
	var row generated.MfaCredential
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		row, err = q.CreateMFACredential(ctx, generated.CreateMFACredentialParams{
			UserID:    userID,
			Method:    method,
			SecretEnc: secretEnc,
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("create mfa credential: %w", err)
	}
	return &row, nil
}

// CreateTOTPCredential inserts a TOTP credential and records the time step of
// the code that confirmed it, in one transaction, so the confirming code cannot
// also pass a later login.
func (s *Store) CreateTOTPCredential(ctx context.Context, userID uuid.UUID, secretEnc []byte, confirmedStep int64) error {
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		cred, err := q.CreateMFACredential(ctx, generated.CreateMFACredentialParams{
			UserID:    userID,
			Method:    "totp",
			SecretEnc: secretEnc,
		})
		if err != nil {
			return err
		}
		return q.UpdateMFACredentialLastUsed(ctx, generated.UpdateMFACredentialLastUsedParams{
			ID:           cred.ID,
			LastUsedStep: sql.NullInt64{Int64: confirmedStep, Valid: true},
		})
	})
	if err != nil {
		return fmt.Errorf("create totp credential: %w", err)
	}
	return nil
}

// GetMFACredentialsByUserID returns all MFA credentials for a user, ordered by created_at.
func (s *Store) GetMFACredentialsByUserID(ctx context.Context, userID uuid.UUID) ([]generated.MfaCredential, error) {
	var rows []generated.MfaCredential
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		rows, err = q.GetMFACredentialsByUserID(ctx, userID)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("get mfa credentials by user: %w", err)
	}
	return rows, nil
}

// GetMFACredentialByUserAndMethod returns the credential for a specific user+method,
// or (nil, nil) if not found.
func (s *Store) GetMFACredentialByUserAndMethod(ctx context.Context, userID uuid.UUID, method string) (*generated.MfaCredential, error) {
	var row generated.MfaCredential
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		row, err = q.GetMFACredentialByUserAndMethod(ctx, generated.GetMFACredentialByUserAndMethodParams{
			UserID: userID,
			Method: method,
		})
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get mfa credential by user and method: %w", err)
	}
	return &row, nil
}

// UpdateMFACredentialLastUsed records the last used TOTP step counter and timestamp.
func (s *Store) UpdateMFACredentialLastUsed(ctx context.Context, id uuid.UUID, lastUsedStep sql.NullInt64) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		return q.UpdateMFACredentialLastUsed(ctx, generated.UpdateMFACredentialLastUsedParams{
			ID:           id,
			LastUsedStep: lastUsedStep,
		})
	})
}

// VerifyAndUpdateTOTPStep atomically checks and updates the TOTP last_used_step.
// Uses FOR UPDATE to prevent concurrent replay. Returns true if the step
// is fresh (not replayed). The step parameter must be the time step the
// submitted code belongs to, not one derived from the time of verification.
func (s *Store) VerifyAndUpdateTOTPStep(ctx context.Context, userID uuid.UUID, step int64) (bool, error) {
	var ok bool
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		cred, err := q.GetMFACredentialByUserAndMethodForUpdate(ctx, generated.GetMFACredentialByUserAndMethodForUpdateParams{
			UserID: userID,
			Method: "totp",
		})
		if err != nil {
			return err
		}
		if cred.LastUsedStep.Valid && cred.LastUsedStep.Int64 >= step {
			ok = false
			return nil
		}
		if err := q.UpdateMFACredentialLastUsed(ctx, generated.UpdateMFACredentialLastUsedParams{
			ID:           cred.ID,
			LastUsedStep: sql.NullInt64{Int64: step, Valid: true},
		}); err != nil {
			return err
		}
		ok = true
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("verify totp step: %w", err)
	}
	return ok, nil
}

// DeleteMFACredential removes a single MFA credential by user and method.
// Returns the number of rows deleted.
func (s *Store) DeleteMFACredential(ctx context.Context, userID uuid.UUID, method string) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.DeleteMFACredential(ctx, generated.DeleteMFACredentialParams{
			UserID: userID,
			Method: method,
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("delete mfa credential: %w", err)
	}
	return n, nil
}

// Refusals of RemoveMFAMethod.
var (
	ErrMFAMethodNotEnrolled = errors.New("MFA method not enrolled")
	ErrMFARequired          = errors.New("MFA is required for the user")
)

// RemoveMFAMethod removes one of the user's MFA methods. With the last one it also
// removes the recovery codes and remembered devices, which must not pass or skip the
// challenge of a method enrolled later, and reports lastRemoved. It changes nothing
// and returns ErrMFAMethodNotEnrolled if the user does not have the method, or
// ErrMFARequired if it is the last one and required is true.
func (s *Store) RemoveMFAMethod(ctx context.Context, userID uuid.UUID, method string, required bool) (lastRemoved bool, err error) {
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		// The user's row comes first, as in ResetUserMFA. It also makes two removals run
		// one after the other, so both cannot count the other's method as remaining.
		if _, err := q.LockUserForCredentialChange(ctx, userID); err != nil {
			return err
		}
		deleted, err := q.DeleteMFACredential(ctx, generated.DeleteMFACredentialParams{UserID: userID, Method: method})
		if err != nil {
			return err
		}
		if deleted == 0 {
			return ErrMFAMethodNotEnrolled
		}
		remaining, err := q.CountMFACredentialsByUser(ctx, userID)
		if err != nil {
			return err
		}
		lastRemoved = remaining == 0
		if !lastRemoved {
			return nil
		}
		if required {
			return ErrMFARequired
		}
		if _, err := q.DeleteAllRecoveryCodes(ctx, userID); err != nil {
			return err
		}
		_, err = q.DeleteRememberDeviceTokens(ctx, userID)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("remove mfa method: %w", err)
	}
	return lastRemoved, nil
}

// DeleteAllMFACredentials removes all MFA credentials for a user.
// Returns the number of rows deleted.
func (s *Store) DeleteAllMFACredentials(ctx context.Context, userID uuid.UUID) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.DeleteAllMFACredentials(ctx, userID)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("delete all mfa credentials: %w", err)
	}
	return n, nil
}

// UserHasMFACredentials returns true if the user has any enrolled MFA methods.
func (s *Store) UserHasMFACredentials(ctx context.Context, userID uuid.UUID) (bool, error) {
	var has bool
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		has, err = q.UserHasMFACredentials(ctx, userID)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("user has mfa credentials: %w", err)
	}
	return has, nil
}

// CountMFACredentialsByUser returns the number of enrolled MFA methods for a user.
func (s *Store) CountMFACredentialsByUser(ctx context.Context, userID uuid.UUID) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CountMFACredentialsByUser(ctx, userID)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("count mfa credentials by user: %w", err)
	}
	return n, nil
}

// recoveryCodeCount is the number of recovery codes generated per user.
const recoveryCodeCount = 10

// generateRecoveryCode produces a single recovery code in xxxxx-xxxxx format (a-z0-9).
func generateRecoveryCode() (string, error) {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 10)
	for i := range b {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			return "", err
		}
		b[i] = chars[idx.Int64()]
	}
	return string(b[:5]) + "-" + string(b[5:]), nil
}

// hashRecoveryCode returns the SHA-256 hex digest of a normalized recovery code.
// Normalization: lowercase, strip dashes — so users can type codes in any format.
func hashRecoveryCode(code string) string {
	normalized := strings.ToLower(strings.ReplaceAll(code, "-", ""))
	h := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(h[:])
}

// GenerateRecoveryCodes creates 10 one-time recovery codes for the user.
// Returns the plaintext codes (shown to the user once); only hashes are stored.
func (s *Store) GenerateRecoveryCodes(ctx context.Context, userID uuid.UUID) ([]string, error) {
	codes := make([]string, recoveryCodeCount)
	for i := range codes {
		code, err := generateRecoveryCode()
		if err != nil {
			return nil, fmt.Errorf("generate recovery code: %w", err)
		}
		codes[i] = code
	}

	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		for _, code := range codes {
			err := q.CreateMFARecoveryCode(ctx, generated.CreateMFARecoveryCodeParams{
				UserID:   userID,
				CodeHash: hashRecoveryCode(code),
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("generate recovery codes: %w", err)
	}
	return codes, nil
}

// VerifyRecoveryCode checks a recovery code and marks it used if valid.
// Returns (success, remaining_unused_count, error).
// Uses SELECT FOR UPDATE SKIP LOCKED to prevent concurrent double-consumption.
func (s *Store) VerifyRecoveryCode(ctx context.Context, userID uuid.UUID, code string) (bool, int, error) {
	var ok bool
	var remaining int64

	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		h := hashRecoveryCode(code)

		row, err := q.GetUnusedRecoveryCodeByHashForUpdate(ctx, generated.GetUnusedRecoveryCodeByHashForUpdateParams{
			UserID:   userID,
			CodeHash: h,
		})
		if errors.Is(err, sql.ErrNoRows) {
			// Code not found or already used; count remaining and return.
			remaining, err = q.CountUnusedRecoveryCodes(ctx, userID)
			if err != nil {
				return err
			}
			ok = false
			return nil
		}
		if err != nil {
			return err
		}

		// Mark the code as consumed.
		if err := q.MarkRecoveryCodeUsed(ctx, row.ID); err != nil {
			return err
		}

		remaining, err = q.CountUnusedRecoveryCodes(ctx, userID)
		if err != nil {
			return err
		}
		ok = true
		return nil
	})
	if err != nil {
		return false, 0, fmt.Errorf("verify recovery code: %w", err)
	}
	return ok, int(remaining), nil
}

// RegenerateRecoveryCodes deletes all existing codes and generates a fresh set.
// Returns the new plaintext codes.
func (s *Store) RegenerateRecoveryCodes(ctx context.Context, userID uuid.UUID) ([]string, error) {
	codes := make([]string, recoveryCodeCount)
	for i := range codes {
		code, err := generateRecoveryCode()
		if err != nil {
			return nil, fmt.Errorf("generate recovery code: %w", err)
		}
		codes[i] = code
	}

	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		if _, err := q.DeleteAllRecoveryCodes(ctx, userID); err != nil {
			return err
		}
		for _, code := range codes {
			err := q.CreateMFARecoveryCode(ctx, generated.CreateMFARecoveryCodeParams{
				UserID:   userID,
				CodeHash: hashRecoveryCode(code),
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("regenerate recovery codes: %w", err)
	}
	return codes, nil
}

// DeleteAllRecoveryCodes removes all recovery codes for a user.
func (s *Store) DeleteAllRecoveryCodes(ctx context.Context, userID uuid.UUID) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		_, err := q.DeleteAllRecoveryCodes(ctx, userID)
		return err
	})
}

// CountUnusedRecoveryCodes returns the number of unused recovery codes for a user.
func (s *Store) CountUnusedRecoveryCodes(ctx context.Context, userID uuid.UUID) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CountUnusedRecoveryCodes(ctx, userID)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("count unused recovery codes: %w", err)
	}
	return n, nil
}

// ResetUserMFA atomically removes all MFA state for a user and increments
// token_version to invalidate all sessions. All operations run in a single
// transaction to prevent inconsistent intermediate states.
func (s *Store) ResetUserMFA(ctx context.Context, userID uuid.UUID) (int32, error) {
	var newVersion int32
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		// The user's row comes first, as in replacePassword: both lock it and the
		// user's mfa_challenges rows, and opposite orders could deadlock.
		var err error
		newVersion, err = q.IncrementTokenVersion(ctx, userID)
		if err != nil {
			return err
		}
		if _, err := q.DeleteAllMFACredentials(ctx, userID); err != nil {
			return err
		}
		if _, err := q.DeleteAllRecoveryCodes(ctx, userID); err != nil {
			return err
		}
		if _, err := q.DeleteAllUserChallenges(ctx, userID); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("reset user mfa: %w", err)
	}
	return newVersion, nil
}

// --- MFA Challenge Operations (Email OTP + Remember Device) ---

// CreateEmailOTPChallenge stores a new email OTP challenge for the user.
// Previous challenges are left in place (expired rows are harmless since
// verification filters on expires_at > now()) so that
// CountRecentEmailOTPChallenges can count all requests within the rate
// limit window.
func (s *Store) CreateEmailOTPChallenge(ctx context.Context, userID uuid.UUID, codeHash string, expiresAt time.Time) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		_, err := q.CreateMFAChallenge(ctx, generated.CreateMFAChallengeParams{
			UserID:        userID,
			ChallengeType: "email_otp",
			TokenHash:     codeHash,
			ExpiresAt:     expiresAt,
		})
		return err
	})
}

// VerifyEmailOTPChallenge atomically looks up the active email OTP challenge,
// increments attempts, checks the hash, and deletes on success or exhaustion.
// Returns matched=true if the code was correct, exhausted=true if max attempts
// were reached (challenge deleted).
func (s *Store) VerifyEmailOTPChallenge(ctx context.Context, userID uuid.UUID, codeHash string, maxAttempts int32) (matched bool, exhausted bool, err error) {
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		challenge, err := q.GetActiveEmailOTPChallengeForUpdate(ctx, userID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}

		attempts, err := q.IncrementChallengeAttempts(ctx, challenge.ID)
		if err != nil {
			return err
		}

		if subtle.ConstantTimeCompare([]byte(challenge.TokenHash), []byte(codeHash)) == 1 {
			// Correct code — delete the challenge and report success.
			if err := q.DeleteChallenge(ctx, challenge.ID); err != nil {
				return err
			}
			matched = true
			return nil
		}

		// Wrong code — delete if max attempts reached.
		if attempts >= maxAttempts {
			if err := q.DeleteChallenge(ctx, challenge.ID); err != nil {
				return err
			}
			exhausted = true
		}
		return nil
	})
	if err != nil {
		return false, false, fmt.Errorf("verify email otp challenge: %w", err)
	}
	return matched, exhausted, nil
}

// CreateRememberDeviceToken stores a remember-device token for the user.
// tokenVersion is the user's token_version when the sign-in that remembers the device
// was accepted. When the user is at another one, it stores nothing and returns
// ErrTokenVersionChanged: a password change or an MFA reset has forgotten the user's
// devices since, and this one must not outlive it.
func (s *Store) CreateRememberDeviceToken(ctx context.Context, userID uuid.UUID, tokenVersion int32, tokenHash string, expiresAt time.Time) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		user, err := q.LockUserForCredentialChange(ctx, userID)
		if err != nil {
			return err
		}
		if user.TokenVersion != tokenVersion {
			return ErrTokenVersionChanged
		}
		_, err = q.CreateMFAChallenge(ctx, generated.CreateMFAChallengeParams{
			UserID:        userID,
			ChallengeType: "remember_device",
			TokenHash:     tokenHash,
			ExpiresAt:     expiresAt,
		})
		return err
	})
}

// ValidateRememberDeviceToken checks whether the user holds an unexpired
// remember-device token with the given hash that the remember-device policy in
// force allows: every org the user belongs to allows remembered devices, and the
// token is younger than the smallest number of days among them. The token's own
// expiry was set from the policy at issue, which an org can tighten afterwards.
// An error reports no decision; the caller must then treat the device as unknown.
func (s *Store) ValidateRememberDeviceToken(ctx context.Context, userID uuid.UUID, tokenHash string) (bool, error) {
	var valid bool
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		valid = false
		token, err := q.GetRememberDeviceToken(ctx, generated.GetRememberDeviceTokenParams{
			UserID:    userID,
			TokenHash: tokenHash,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		allowed, err := q.AllUserOrgsAllowRememberDevice(ctx, userID)
		if err != nil {
			return fmt.Errorf("read org policy: %w", err)
		}
		days, err := q.MinRememberDeviceDays(ctx, userID)
		if err != nil {
			return fmt.Errorf("read org policy days: %w", err)
		}
		valid = allowed && time.Since(token.CreatedAt) < time.Duration(days)*24*time.Hour
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("validate remember device token: %w", err)
	}
	return valid, nil
}

// DeleteRememberDeviceTokens removes all remember-device tokens for a user.
func (s *Store) DeleteRememberDeviceTokens(ctx context.Context, userID uuid.UUID) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		_, err := q.DeleteRememberDeviceTokens(ctx, userID)
		return err
	})
}

// DeleteAllUserChallenges removes all challenges (email OTP + remember-device) for a user.
func (s *Store) DeleteAllUserChallenges(ctx context.Context, userID uuid.UUID) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		_, err := q.DeleteAllUserChallenges(ctx, userID)
		return err
	})
}

// CountRecentEmailOTPChallenges returns the number of email OTP challenges created
// after the given timestamp, for rate limiting.
func (s *Store) CountRecentEmailOTPChallenges(ctx context.Context, userID uuid.UUID, since time.Time) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.CountRecentEmailOTPChallenges(ctx, generated.CountRecentEmailOTPChallengesParams{
			UserID:    userID,
			CreatedAt: since,
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("count recent email otp challenges: %w", err)
	}
	return n, nil
}

// DeleteExpiredChallenges removes all challenges past their expiry time.
// Returns the number of rows deleted.
func (s *Store) DeleteExpiredChallenges(ctx context.Context) (int64, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		n, err = q.DeleteExpiredChallenges(ctx)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("delete expired challenges: %w", err)
	}
	return n, nil
}

// --- MFA Requirement Operations (Org-Scoped, RLS) ---

// CreateMFARequirement adds a per-member MFA mandate within an org.
// Idempotent: ON CONFLICT DO NOTHING if the requirement already exists.
func (s *Store) CreateMFARequirement(ctx context.Context, orgID, userID, requiredByID uuid.UUID) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		return q.CreateMFARequirement(ctx, generated.CreateMFARequirementParams{
			OrgID:      orgID,
			UserID:     userID,
			RequiredBy: uuid.NullUUID{UUID: requiredByID, Valid: true},
		})
	})
}

// DeleteMFARequirement removes the MFA mandate for a user in an org.
func (s *Store) DeleteMFARequirement(ctx context.Context, orgID, userID uuid.UUID) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		_, err := q.DeleteMFARequirement(ctx, generated.DeleteMFARequirementParams{
			OrgID:  orgID,
			UserID: userID,
		})
		return err
	})
}

// GetMFARequirementsByOrg returns all MFA requirements for an org, ordered by created_at.
func (s *Store) GetMFARequirementsByOrg(ctx context.Context, orgID uuid.UUID) ([]generated.MfaRequirement, error) {
	var rows []generated.MfaRequirement
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		rows, err = q.GetMFARequirementsByOrg(ctx, orgID)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("get mfa requirements by org: %w", err)
	}
	return rows, nil
}

// UserHasMFARequirement checks whether a user has an MFA requirement in any org.
// Uses withBypassTx for login-time cross-org checks.
func (s *Store) UserHasMFARequirement(ctx context.Context, userID uuid.UUID) (bool, error) {
	var has bool
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		has, err = q.UserHasMFARequirement(ctx, userID)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("user has mfa requirement: %w", err)
	}
	return has, nil
}

// UserInMFARequiredOrg checks whether a user belongs to any org with mfa_required_all=true.
// Uses withBypassTx for login-time cross-org checks.
func (s *Store) UserInMFARequiredOrg(ctx context.Context, userID uuid.UUID) (bool, error) {
	var required bool
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		required, err = q.UserInMFARequiredOrg(ctx, userID)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("user in mfa required org: %w", err)
	}
	return required, nil
}

// UserMFARequiredOrgNames returns org names where the user is a member and org has mfa_required_all=true.
func (s *Store) UserMFARequiredOrgNames(ctx context.Context, userID uuid.UUID) ([]string, error) {
	var names []string
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		names, err = q.UserMFARequiredOrgNames(ctx, userID)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("mfa required org names: %w", err)
	}
	return names, nil
}

// UserMFARequirementOrgNames returns org names from the mfa_requirements table for this user.
func (s *Store) UserMFARequirementOrgNames(ctx context.Context, userID uuid.UUID) ([]string, error) {
	var names []string
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		names, err = q.UserMFARequirementOrgNames(ctx, userID)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("mfa requirement org names: %w", err)
	}
	return names, nil
}

// MFAConfig holds the site-level config fields needed for the mandate check.
type MFAConfig struct {
	RequiredSiteAdmins bool
	RequiredOrgOwners  bool
}

// UserMFARequired checks all three enforcement layers to determine if this user
// must have MFA. Runs at login time under withBypassTx (cross-org queries).
// The isSiteAdmin flag is passed in by the caller — this function does not query
// the users table.
func (s *Store) UserMFARequired(ctx context.Context, userID uuid.UUID, isSiteAdmin bool, cfg MFAConfig) (bool, error) {
	// Layer 1: site config — site admins must have MFA.
	if cfg.RequiredSiteAdmins && isSiteAdmin {
		return true, nil
	}

	// Layer 2a: site config — org owners must have MFA.
	if cfg.RequiredOrgOwners {
		isOwner, err := s.IsOrgOwner(ctx, userID)
		if err != nil {
			return false, fmt.Errorf("check org owner: %w", err)
		}
		if isOwner {
			return true, nil
		}
	}

	// Layer 2b: org-wide MFA requirement.
	inRequiredOrg, err := s.UserInMFARequiredOrg(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("check org-wide mfa: %w", err)
	}
	if inRequiredOrg {
		return true, nil
	}

	// Layer 3: per-member MFA requirement.
	hasReq, err := s.UserHasMFARequirement(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("check per-member mfa: %w", err)
	}
	return hasReq, nil
}

// IsOrgOwner checks whether a user has the 'owner' role in any org.
func (s *Store) IsOrgOwner(ctx context.Context, userID uuid.UUID) (bool, error) {
	var isOwner bool
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		isOwner, err = q.IsOrgOwner(ctx, userID)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("is org owner: %w", err)
	}
	return isOwner, nil
}

// AllUserOrgsAllowRememberDevice checks whether all orgs the user belongs to
// allow remember-device tokens. If any org disallows, returns false.
func (s *Store) AllUserOrgsAllowRememberDevice(ctx context.Context, userID uuid.UUID) (bool, error) {
	var allowed bool
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		allowed, err = q.AllUserOrgsAllowRememberDevice(ctx, userID)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("all orgs allow remember device: %w", err)
	}
	return allowed, nil
}

// MinRememberDeviceDays returns the minimum remember-device retention days
// across all orgs the user belongs to. Uses most-restrictive org setting.
func (s *Store) MinRememberDeviceDays(ctx context.Context, userID uuid.UUID) (int32, error) {
	var days int32
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		days, err = q.MinRememberDeviceDays(ctx, userID)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("min remember device days: %w", err)
	}
	return days, nil
}
