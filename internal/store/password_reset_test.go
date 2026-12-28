// ABOUTME: Integration tests for password reset token store methods.
// ABOUTME: Uses testutil.NewTestDB which starts a real Postgres container with migrations.
package store_test

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// resetTokenHash is the stored form of a test reset token.
func resetTokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// resetTokenUsable reports whether the reset token is stored, unused and unexpired.
func resetTokenUsable(t *testing.T, ctx context.Context, db *testutil.TestDB, token string) bool {
	t.Helper()
	tok, err := db.GetPasswordResetTokenByHash(ctx, resetTokenHash(token))
	if err != nil {
		t.Fatalf("GetPasswordResetTokenByHash: %v", err)
	}
	return tok != nil
}

func TestCreateAndGetPasswordResetToken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "reset@example.com", "Reset User", "$argon2id$stub", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	tokenHash := sha256.Sum256([]byte("test-token-123"))
	expiresAt := time.Now().Add(1 * time.Hour)

	if err := s.CreatePasswordResetToken(ctx, user.ID, tokenHash[:], expiresAt, 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}

	got, err := s.GetPasswordResetTokenByHash(ctx, tokenHash[:])
	if err != nil {
		t.Fatalf("GetPasswordResetTokenByHash: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil token, got nil")
	}
	if got.UserID != user.ID {
		t.Errorf("UserID = %v, want %v", got.UserID, user.ID)
	}
}

func TestGetPasswordResetToken_Expired(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "expired@example.com", "Expired User", "$argon2id$stub", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	tokenHash := sha256.Sum256([]byte("expired-token"))
	expiresAt := time.Now().Add(-1 * time.Hour) // already expired

	if err := s.CreatePasswordResetToken(ctx, user.ID, tokenHash[:], expiresAt, 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}

	got, err := s.GetPasswordResetTokenByHash(ctx, tokenHash[:])
	if err != nil {
		t.Fatalf("GetPasswordResetTokenByHash: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for expired token, got %+v", got)
	}
}

func TestGetPasswordResetToken_Used(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "used@example.com", "Used User", "$argon2id$stub", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	tokenHash := sha256.Sum256([]byte("used-token"))
	expiresAt := time.Now().Add(1 * time.Hour)

	if err := s.CreatePasswordResetToken(ctx, user.ID, tokenHash[:], expiresAt, 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}

	// Get the token to find its ID, then mark it used.
	tok, err := s.GetPasswordResetTokenByHash(ctx, tokenHash[:])
	if err != nil {
		t.Fatalf("GetPasswordResetTokenByHash: %v", err)
	}
	if tok == nil {
		t.Fatal("expected non-nil token before marking used")
	}

	if err := s.MarkPasswordResetTokenUsed(ctx, tok.ID); err != nil {
		t.Fatalf("MarkPasswordResetTokenUsed: %v", err)
	}

	// Retrieval should now return nil (used tokens are excluded).
	got, err := s.GetPasswordResetTokenByHash(ctx, tokenHash[:])
	if err != nil {
		t.Fatalf("GetPasswordResetTokenByHash after used: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for used token, got %+v", got)
	}
}

func TestMarkPasswordResetTokenUsed(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "mark@example.com", "Mark User", "$argon2id$stub", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	tokenHash := sha256.Sum256([]byte("mark-token"))
	expiresAt := time.Now().Add(1 * time.Hour)

	if err := s.CreatePasswordResetToken(ctx, user.ID, tokenHash[:], expiresAt, 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}

	tok, err := s.GetPasswordResetTokenByHash(ctx, tokenHash[:])
	if err != nil || tok == nil {
		t.Fatalf("GetPasswordResetTokenByHash: err=%v, tok=%v", err, tok)
	}

	if err := s.MarkPasswordResetTokenUsed(ctx, tok.ID); err != nil {
		t.Fatalf("MarkPasswordResetTokenUsed: %v", err)
	}

	// Verify token is no longer retrievable.
	got, err := s.GetPasswordResetTokenByHash(ctx, tokenHash[:])
	if err != nil {
		t.Fatalf("GetPasswordResetTokenByHash: %v", err)
	}
	if got != nil {
		t.Error("expected nil after marking used")
	}
}

func TestCountRecentPasswordResetTokens(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "count@example.com", "Count User", "$argon2id$stub", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	since := time.Now().Add(-1 * time.Minute)

	// Create 3 tokens.
	for i := range 3 {
		h := sha256.Sum256([]byte("count-token-" + string(rune('a'+i))))
		if err := s.CreatePasswordResetToken(ctx, user.ID, h[:], time.Now().Add(1*time.Hour), 5); err != nil {
			t.Fatalf("CreatePasswordResetToken[%d]: %v", i, err)
		}
	}

	count, err := s.CountRecentPasswordResetTokens(ctx, user.ID, since)
	if err != nil {
		t.Fatalf("CountRecentPasswordResetTokens: %v", err)
	}
	if count != 3 {
		t.Errorf("count = %d, want 3", count)
	}
}

func TestCleanupPasswordResetTokens(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "delete@example.com", "Delete User", "$argon2id$stub", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Create an expired token.
	expiredHash := sha256.Sum256([]byte("delete-expired"))
	if err := s.CreatePasswordResetToken(ctx, user.ID, expiredHash[:], time.Now().Add(-1*time.Hour), 5); err != nil {
		t.Fatalf("CreatePasswordResetToken (expired): %v", err)
	}

	// Create a valid token.
	validHash := sha256.Sum256([]byte("delete-valid"))
	if err := s.CreatePasswordResetToken(ctx, user.ID, validHash[:], time.Now().Add(1*time.Hour), 5); err != nil {
		t.Fatalf("CreatePasswordResetToken (valid): %v", err)
	}

	// Delete expired.
	if n, err := s.CleanupPasswordResetTokens(ctx, time.Now(), 10); err != nil || n != 1 {
		t.Fatalf("CleanupPasswordResetTokens = %d, %v; want 1 token deleted", n, err)
	}

	// Verify: valid token still exists, no tokens created since (both would show as 1).
	since := time.Now().Add(-5 * time.Minute)
	count, err := s.CountRecentPasswordResetTokens(ctx, user.ID, since)
	if err != nil {
		t.Fatalf("CountRecentPasswordResetTokens: %v", err)
	}
	// Only the valid token should remain.
	if count != 1 {
		t.Errorf("count after delete = %d, want 1", count)
	}
}

// userPassword reads the user's password hash and token_version.
func userPassword(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID) (hash string, tokenVersion int32) {
	t.Helper()
	user, err := db.GetUserByID(ctx, userID)
	if err != nil || user == nil {
		t.Fatalf("GetUserByID: user=%v err=%v", user, err)
	}
	return user.PasswordHash.String, user.TokenVersion
}

func TestResetPassword_SetsPasswordAndConsumesToken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "reset-ok@example.com", "Reset OK", "$argon2id$old", 1)
	for _, token := range []string{"presented", "other"} {
		if err := s.CreatePasswordResetToken(ctx, user.ID, resetTokenHash(token), time.Now().Add(time.Hour), 5); err != nil {
			t.Fatalf("CreatePasswordResetToken: %v", err)
		}
	}
	if err := s.CreateRememberDeviceToken(ctx, user.ID, user.TokenVersion, hashCode("device"), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateRememberDeviceToken: %v", err)
	}

	if _, err := s.AdminForcePasswordReset(ctx, user.ID); err != nil {
		t.Fatalf("AdminForcePasswordReset: %v", err)
	}

	tok, newVersion, err := s.ResetPassword(ctx, resetTokenHash("presented"), "$argon2id$new", 1)
	if err != nil || tok == nil {
		t.Fatalf("ResetPassword: token=%v err=%v", tok, err)
	}
	if tok.UserID != user.ID || !tok.UsedAt.Valid {
		t.Errorf("token = %+v, want a used token of user %v", tok, user.ID)
	}
	if hash, version := userPassword(t, ctx, s, user.ID); hash != "$argon2id$new" || version != user.TokenVersion+1 {
		t.Errorf("password hash %q at token_version %d, want the new hash at %d", hash, version, user.TokenVersion+1)
	}
	if newVersion != user.TokenVersion+1 {
		t.Errorf("returned token_version = %d, want %d", newVersion, user.TokenVersion+1)
	}
	if status, err := s.GetUserAuthStatus(ctx, user.ID); err != nil || status.ForcePasswordReset {
		t.Errorf("auth status = %+v err=%v, want the forced reset cleared", status, err)
	}
	for _, token := range []string{"presented", "other"} {
		if resetTokenUsable(t, ctx, s, token) {
			t.Errorf("reset token %q is still usable", token)
		}
	}
	if valid, err := s.ValidateRememberDeviceToken(ctx, user.ID, hashCode("device")); err != nil || valid {
		t.Errorf("remembered device valid = %t err=%v, want forgotten", valid, err)
	}
}

func TestResetPassword_Refused(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, userID uuid.UUID, token string)
	}{
		{"unknown token", func(*testing.T, uuid.UUID, string) {}},
		{"expired token", func(t *testing.T, userID uuid.UUID, token string) {
			if err := s.CreatePasswordResetToken(ctx, userID, resetTokenHash(token), time.Now().Add(-time.Minute), 5); err != nil {
				t.Fatalf("CreatePasswordResetToken: %v", err)
			}
		}},
		{"used token", func(t *testing.T, userID uuid.UUID, token string) {
			if err := s.CreatePasswordResetToken(ctx, userID, resetTokenHash(token), time.Now().Add(time.Hour), 5); err != nil {
				t.Fatalf("CreatePasswordResetToken: %v", err)
			}
			tok, err := s.GetPasswordResetTokenByHash(ctx, resetTokenHash(token))
			if err != nil || tok == nil {
				t.Fatalf("GetPasswordResetTokenByHash: token=%v err=%v", tok, err)
			}
			if err := s.MarkPasswordResetTokenUsed(ctx, tok.ID); err != nil {
				t.Fatalf("MarkPasswordResetTokenUsed: %v", err)
			}
		}},
		{"disabled user, whose token is consumed", func(t *testing.T, userID uuid.UUID, token string) {
			if err := s.CreatePasswordResetToken(ctx, userID, resetTokenHash(token), time.Now().Add(time.Hour), 5); err != nil {
				t.Fatalf("CreatePasswordResetToken: %v", err)
			}
			setUserDisabled(t, ctx, s, userID, time.Now())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			user := s.MustCreateUser(t, ctx, uuid.NewString()+"@example.com", "Reset Refused", "$argon2id$old", 1)
			token := user.ID.String()
			tc.prepare(t, user.ID, token)

			tok, _, err := s.ResetPassword(ctx, resetTokenHash(token), "$argon2id$new", 1)
			if err != nil || tok != nil {
				t.Errorf("ResetPassword: token=%+v err=%v, want a refusal (nil, nil)", tok, err)
			}
			if hash, version := userPassword(t, ctx, s, user.ID); hash != "$argon2id$old" || version != user.TokenVersion {
				t.Errorf("password hash %q at token_version %d, want both unchanged", hash, version)
			}
			if resetTokenUsable(t, ctx, s, token) {
				t.Error("the refused token is usable")
			}
		})
	}
}

// A reset whose password cannot be stored does not consume the token.
func TestResetPassword_UpdateFailsKeepsToken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "reset-fails@example.com", "Reset Fails", "$argon2id$old", 1)
	if err := s.CreatePasswordResetToken(ctx, user.ID, resetTokenHash("link"), time.Now().Add(time.Hour), 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx,
		"ALTER TABLE users ADD CONSTRAINT test_refuse_hash CHECK (password_hash <> '$argon2id$new') NOT VALID"); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}

	_, _, err := s.ResetPassword(ctx, resetTokenHash("link"), "$argon2id$new", 1)
	requirePgConstraint(t, err, "23514", "test_refuse_hash", "ResetPassword")
	if !resetTokenUsable(t, ctx, s, "link") {
		t.Error("the token was consumed by a reset that set no password")
	}
}

// Two resets of one user with different tokens: the first in line sets its password
// and invalidates the other token. Each writes the user's row and both token rows,
// so taking a token row before the user's row would deadlock them.
func TestResetPassword_ConcurrentDifferentTokens(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	user := s.MustCreateUser(t, ctx, "reset-two-links@example.com", "Reset Two Links", "$argon2id$old", 1)
	for _, token := range []string{"first", "second"} {
		if err := s.CreatePasswordResetToken(ctx, user.ID, resetTokenHash(token), time.Now().Add(time.Hour), 5); err != nil {
			t.Fatalf("CreatePasswordResetToken: %v", err)
		}
	}

	// Holding the user's row makes both resets wait on it, the first one first in line.
	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if _, err := tx.ExecContext(ctx, "SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE", user.ID); err != nil {
		t.Fatalf("lock user: %v", err)
	}
	type result struct {
		tok *store.PasswordResetToken
		err error
	}
	start := func(token, hash string) <-chan result {
		out := make(chan result, 1)
		go func() {
			tok, _, err := s.ResetPassword(ctx, resetTokenHash(token), hash, 1)
			out <- result{tok, err}
		}()
		return out
	}
	first := start("first", "$argon2id$first")
	s.WaitForLockWaiters(t, ctx, "name: LockUserForCredentialChange", 1)
	second := start("second", "$argon2id$second")
	s.WaitForLockWaiters(t, ctx, "name: LockUserForCredentialChange", 2)
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	if r := <-first; r.err != nil || r.tok == nil {
		t.Errorf("first reset: token=%+v err=%v, want success", r.tok, r.err)
	}
	if r := <-second; r.err != nil || r.tok != nil {
		t.Errorf("second reset: token=%+v err=%v, want a refusal (nil, nil)", r.tok, r.err)
	}
	if hash, version := userPassword(t, ctx, s, user.ID); hash != "$argon2id$first" || version != user.TokenVersion+1 {
		t.Errorf("password hash %q at token_version %d, want the first reset's hash at %d", hash, version, user.TokenVersion+1)
	}
}

// A forced password reset ends the user's sessions, remembered devices and reset
// links together with setting the flag, or changes nothing.
func TestForcePasswordReset(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "force-reset@example.com", "Force Reset", "$argon2id$old", 1)
	if err := s.CreateRememberDeviceToken(ctx, user.ID, user.TokenVersion, hashCode("device"), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateRememberDeviceToken: %v", err)
	}
	if err := s.CreatePasswordResetToken(ctx, user.ID, resetTokenHash("link"), time.Now().Add(time.Hour), 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}
	requireState := func(when string, forced bool, version int32) {
		t.Helper()
		got, err := s.GetUserByID(ctx, user.ID)
		if err != nil || got == nil {
			t.Fatalf("GetUserByID: user=%v err=%v", got, err)
		}
		device, err := s.ValidateRememberDeviceToken(ctx, user.ID, hashCode("device"))
		if err != nil {
			t.Fatalf("ValidateRememberDeviceToken: %v", err)
		}
		link := resetTokenUsable(t, ctx, s, "link")
		if got.ForcePasswordReset != forced || got.TokenVersion != version || device == forced || link == forced {
			t.Errorf("%s: forced=%t token_version=%d device=%t link=%t, want forced=%t token_version=%d and the device and link valid only if not forced",
				when, got.ForcePasswordReset, got.TokenVersion, device, link, forced, version)
		}
	}

	if _, err := s.DB().ExecContext(ctx,
		"ALTER TABLE password_reset_tokens ADD CONSTRAINT test_refuse_use CHECK (used_at IS NULL) NOT VALID"); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}
	requirePgConstraint(t, s.ForcePasswordReset(ctx, user.ID), "23514", "test_refuse_use", "ForcePasswordReset")
	requireState("failed", false, user.TokenVersion)
	if _, err := s.DB().ExecContext(ctx, "ALTER TABLE password_reset_tokens DROP CONSTRAINT test_refuse_use"); err != nil {
		t.Fatalf("drop refusing constraint: %v", err)
	}

	for i := range int32(2) {
		if err := s.ForcePasswordReset(ctx, user.ID); err != nil {
			t.Fatalf("ForcePasswordReset: %v", err)
		}
		requireState("forced", true, user.TokenVersion+1+i)
	}
}
