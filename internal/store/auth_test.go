// ABOUTME: Integration tests for user auth store methods (CreateUser, GetUserByEmail, etc.).
// ABOUTME: Uses testutil.NewTestDB which starts a real Postgres container with migrations.
package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestCreateAndGetUser(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "alice@example.com", "Alice", "$argon2id$stub", 2)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if user.Email != "alice@example.com" {
		t.Errorf("Email = %q, want %q", user.Email, "alice@example.com")
	}
	if user.DisplayName != "Alice" {
		t.Errorf("DisplayName = %q, want %q", user.DisplayName, "Alice")
	}

	got, err := s.GetUserByEmail(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if got == nil {
		t.Fatal("GetUserByEmail returned nil for existing user")
	}
	if got.ID != user.ID {
		t.Errorf("ID mismatch: got %v, want %v", got.ID, user.ID)
	}
}

func TestGetUserByEmail_NotFound(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	got, err := s.GetUserByEmail(ctx, "nobody@example.com")
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for non-existent user, got %+v", got)
	}
}

func TestIncrementTokenVersion(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "bob@example.com", "Bob", "$argon2id$stub", 2)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if user.TokenVersion != 1 {
		t.Errorf("initial TokenVersion = %d, want 1", user.TokenVersion)
	}

	newVersion, err := s.IncrementTokenVersion(ctx, user.ID)
	if err != nil {
		t.Fatalf("IncrementTokenVersion: %v", err)
	}
	if newVersion != 2 {
		t.Errorf("token_version after increment = %d, want 2", newVersion)
	}
}

func TestUpsertUserIdentity(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "carol@example.com", "Carol", "", 2)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	err = s.UpsertUserIdentity(ctx, user.ID, "github", "gh-12345", "carol@github.com")
	if err != nil {
		t.Fatalf("UpsertUserIdentity: %v", err)
	}

	got, err := s.GetUserByProviderID(ctx, "github", "gh-12345")
	if err != nil {
		t.Fatalf("GetUserByProviderID: %v", err)
	}
	if got == nil {
		t.Fatal("GetUserByProviderID returned nil")
	}
	if got.ID != user.ID {
		t.Errorf("user ID mismatch: got %v, want %v", got.ID, user.ID)
	}

	// Update email via second upsert — should not error
	err = s.UpsertUserIdentity(ctx, user.ID, "github", "gh-12345", "carol2@github.com")
	if err != nil {
		t.Fatalf("UpsertUserIdentity update: %v", err)
	}
}

func TestGetUserByProviderID_NotFound(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	got, err := s.GetUserByProviderID(ctx, "github", "nonexistent-id")
	if err != nil {
		t.Fatalf("GetUserByProviderID: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for non-existent provider ID, got %+v", got)
	}
}

// TestGetRefreshToken_ReadsSessionToken verifies that GetRefreshToken returns the
// first refresh token CreateBrowserSession stores: its user, session, times and
// token_version, unused. Rotation and retirement are tested with the methods that
// perform them (RefreshBrowserSession, EndBrowserSession).
func TestGetRefreshToken_ReadsSessionToken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "dave@example.com", "Dave", "$argon2id$stub", 2)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	now := testNow()
	jti := uuid.New()
	expires := now.Add(7 * 24 * time.Hour)
	sessionID := createSessionWithTokenExpiring(t, ctx, s, user.ID, jti, expires, now)

	rt, err := s.GetRefreshToken(ctx, jti)
	if err != nil {
		t.Fatalf("GetRefreshToken: %v", err)
	}
	if rt == nil {
		t.Fatal("GetRefreshToken returned nil for existing token")
	}
	if rt.UserID != user.ID {
		t.Errorf("UserID mismatch: got %v, want %v", rt.UserID, user.ID)
	}
	if rt.UsedAt.Valid {
		t.Error("UsedAt should be null initially")
	}
	if rt.SessionID != sessionID || !rt.CreatedAt.Equal(now) || !rt.ExpiresAt.Equal(expires) {
		t.Errorf("session, created_at, expires_at = %v, %v, %v; want %v, %v, %v", rt.SessionID, rt.CreatedAt, rt.ExpiresAt, sessionID, now, expires)
	}
	if rt.TokenVersion != user.TokenVersion || rt.ReplacedByJti.Valid {
		t.Errorf("token_version, replaced_by_jti = %v, %v; want %v and no replacement", rt.TokenVersion, rt.ReplacedByJti, user.TokenVersion)
	}
}

func TestGetRefreshToken_NotFound(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	rt, err := s.GetRefreshToken(ctx, uuid.New())
	if err != nil {
		t.Fatalf("GetRefreshToken: %v", err)
	}
	if rt != nil {
		t.Errorf("expected nil for non-existent token, got %+v", rt)
	}
}

// assertRefreshTokenReplacedBy checks that the token jti is used and names replacedBy
// as its replacement.
func assertRefreshTokenReplacedBy(t *testing.T, s *testutil.TestDB, ctx context.Context, jti, replacedBy uuid.UUID) {
	t.Helper()
	rt, err := s.GetRefreshToken(ctx, jti)
	if err != nil {
		t.Fatalf("GetRefreshToken(%v): %v", jti, err)
	}
	if rt == nil || !rt.UsedAt.Valid || !rt.ReplacedByJti.Valid || rt.ReplacedByJti.UUID != replacedBy {
		t.Errorf("token %v = %+v, want used and replaced by %v", jti, rt, replacedBy)
	}
}

// assertRefreshTokenAbsent checks that no refresh token row exists for jti.
func assertRefreshTokenAbsent(t *testing.T, s *testutil.TestDB, ctx context.Context, jti uuid.UUID) {
	t.Helper()
	rt, err := s.GetRefreshToken(ctx, jti)
	if err != nil {
		t.Fatalf("GetRefreshToken(%v): %v", jti, err)
	}
	if rt != nil {
		t.Errorf("token %v = %+v, want no row", jti, rt)
	}
}

func TestGetUserByID(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "getbyid@example.com", "GetByID", "$argon2id$stub", 2)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	got, err := s.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if got == nil {
		t.Fatal("GetUserByID returned nil for existing user")
	}
	if got.Email != "getbyid@example.com" {
		t.Errorf("Email = %q, want getbyid@example.com", got.Email)
	}
}

func TestGetUserByID_NotFound(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	got, err := s.GetUserByID(ctx, uuid.New())
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for non-existent user, got %+v", got)
	}
}

func TestCountUsers(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	n0, err := s.CountUsers(ctx)
	if err != nil {
		t.Fatalf("CountUsers (empty): %v", err)
	}
	if n0 != 0 {
		t.Errorf("CountUsers on empty DB = %d, want 0", n0)
	}

	if _, err := s.CreateUser(ctx, "count1@example.com", "Count1", "", 0); err != nil {
		t.Fatalf("setup: CreateUser: %v", err)
	}
	if _, err := s.CreateUser(ctx, "count2@example.com", "Count2", "", 0); err != nil {
		t.Fatalf("setup: CreateUser: %v", err)
	}

	n2, err := s.CountUsers(ctx)
	if err != nil {
		t.Fatalf("CountUsers: %v", err)
	}
	if n2 != 2 {
		t.Errorf("CountUsers = %d, want 2", n2)
	}
}

func TestUpdateLastLogin(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "lastlogin@example.com", "LastLogin", "", 0)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if user.LastLoginAt.Valid {
		t.Error("LastLoginAt should be null initially")
	}

	if err := s.UpdateLastLogin(ctx, user.ID); err != nil {
		t.Fatalf("UpdateLastLogin: %v", err)
	}

	got, err := s.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if !got.LastLoginAt.Valid {
		t.Error("LastLoginAt should be set after UpdateLastLogin")
	}
}

func TestUpdatePasswordHash(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "pwchange@example.com", "PwChange", "$argon2id$old", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	oldVersion := user.TokenVersion

	if _, err := s.AdminForcePasswordReset(ctx, user.ID); err != nil {
		t.Fatalf("AdminForcePasswordReset: %v", err)
	}
	newVersion, err := s.UpdatePasswordHash(ctx, user.ID, user.TokenVersion, "$argon2id$new", 2)
	if err != nil {
		t.Fatalf("UpdatePasswordHash: %v", err)
	}

	got, err := s.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID(after password change): %v", err)
	}
	if !got.PasswordHash.Valid || got.PasswordHash.String != "$argon2id$new" {
		t.Errorf("PasswordHash = %v, want $argon2id$new", got.PasswordHash)
	}
	if got.PasswordHashVersion != 2 {
		t.Errorf("PasswordHashVersion = %d, want 2", got.PasswordHashVersion)
	}
	// UpdatePasswordHash bumps token_version to invalidate sessions.
	if got.TokenVersion <= oldVersion {
		t.Errorf("TokenVersion = %d, expected > %d (should bump on password change)", got.TokenVersion, oldVersion)
	}
	if newVersion != got.TokenVersion {
		t.Errorf("returned token_version = %d, want the stored %d", newVersion, got.TokenVersion)
	}
	if got.ForcePasswordReset {
		t.Error("force_password_reset is still set after the user chose a password")
	}
}

// A password change asked for at an earlier token_version changes nothing.
func TestUpdatePasswordHash_AtAnotherTokenVersion(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "pwchange-stale@example.com", "PwChange Stale", "$argon2id$old", 1)
	version, err := s.IncrementTokenVersion(ctx, user.ID)
	if err != nil {
		t.Fatalf("IncrementTokenVersion: %v", err)
	}
	if err := s.CreateRememberDeviceToken(ctx, user.ID, version, hashCode("device"), time.Now().Add(24*time.Hour)); err != nil {
		t.Fatalf("CreateRememberDeviceToken: %v", err)
	}
	if err := s.CreatePasswordResetToken(ctx, user.ID, resetTokenHash("link"), time.Now().Add(time.Hour), 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}

	if _, err := s.UpdatePasswordHash(ctx, user.ID, user.TokenVersion, "$argon2id$new", 1); !errors.Is(err, store.ErrTokenVersionChanged) {
		t.Fatalf("UpdatePasswordHash: %v, want ErrTokenVersionChanged", err)
	}
	if hash, v := userPassword(t, ctx, s, user.ID); hash != "$argon2id$old" || v != version {
		t.Errorf("password hash %q at token_version %d, want the old hash at %d", hash, v, version)
	}
	if valid, err := s.ValidateRememberDeviceToken(ctx, user.ID, hashCode("device")); err != nil || !valid {
		t.Errorf("remembered device valid = %t err=%v, want kept", valid, err)
	}
	if !resetTokenUsable(t, ctx, s, "link") {
		t.Error("the refused change invalidated the reset link")
	}
}

// A password change forgets the user's remembered devices, and only that user's.
func TestUpdatePasswordHash_DeletesRememberDeviceTokens(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "pwchange-devices@example.com", "PwChange Devices", "$argon2id$old", 1)
	other := s.MustCreateUser(t, ctx, "pwchange-devices-other@example.com", "PwChange Other", "$argon2id$old", 1)
	for _, id := range []uuid.UUID{user.ID, other.ID} {
		if err := s.CreateRememberDeviceToken(ctx, id, 1, hashCode(id.String()), time.Now().Add(24*time.Hour)); err != nil {
			t.Fatalf("CreateRememberDeviceToken: %v", err)
		}
	}

	if _, err := s.UpdatePasswordHash(ctx, user.ID, user.TokenVersion, "$argon2id$new", 1); err != nil {
		t.Fatalf("UpdatePasswordHash: %v", err)
	}

	for _, tc := range []struct {
		name string
		id   uuid.UUID
		want bool
	}{{"the user", user.ID, false}, {"another user", other.ID, true}} {
		valid, err := s.ValidateRememberDeviceToken(ctx, tc.id, hashCode(tc.id.String()))
		if err != nil {
			t.Fatalf("ValidateRememberDeviceToken: %v", err)
		}
		if valid != tc.want {
			t.Errorf("remembered device of %s valid = %t, want %t", tc.name, valid, tc.want)
		}
	}
}

// A password change invalidates the user's outstanding reset links, and only that
// user's, so a link mailed before the change cannot undo it.
func TestUpdatePasswordHash_InvalidatesPasswordResetTokens(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "pwchange-links@example.com", "PwChange Links", "$argon2id$old", 1)
	other := s.MustCreateUser(t, ctx, "pwchange-links-other@example.com", "PwChange Links Other", "$argon2id$old", 1)
	for token, id := range map[string]uuid.UUID{"first": user.ID, "second": user.ID, "other": other.ID} {
		if err := s.CreatePasswordResetToken(ctx, id, resetTokenHash(token), time.Now().Add(time.Hour), 5); err != nil {
			t.Fatalf("CreatePasswordResetToken: %v", err)
		}
	}

	if _, err := s.UpdatePasswordHash(ctx, user.ID, user.TokenVersion, "$argon2id$new", 1); err != nil {
		t.Fatalf("UpdatePasswordHash: %v", err)
	}

	for token, want := range map[string]bool{"first": false, "second": false, "other": true} {
		if got := resetTokenUsable(t, ctx, s, token); got != want {
			t.Errorf("reset token %q usable = %t, want %t", token, got, want)
		}
	}
}

// A password change whose reset links cannot be invalidated does not happen.
func TestUpdatePasswordHash_ResetTokenInvalidationFails(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "pwchange-links-fail@example.com", "PwChange Links Fail", "$argon2id$old", 1)
	if err := s.CreatePasswordResetToken(ctx, user.ID, resetTokenHash("link"), time.Now().Add(time.Hour), 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx,
		"ALTER TABLE password_reset_tokens ADD CONSTRAINT test_refuse_use CHECK (used_at IS NULL) NOT VALID"); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}

	_, err := s.UpdatePasswordHash(ctx, user.ID, user.TokenVersion, "$argon2id$new", 1)
	requirePgConstraint(t, err, "23514", "test_refuse_use", "UpdatePasswordHash")
	got, err := s.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if got.PasswordHash.String != "$argon2id$old" || got.TokenVersion != user.TokenVersion {
		t.Errorf("password hash %q at token_version %d, want both unchanged", got.PasswordHash.String, got.TokenVersion)
	}
}

// A password change and an admin's MFA reset of one user both write the user's row
// and remembered devices. They must take the row first, in the same order, or two
// that overlap deadlock.
func TestUpdatePasswordHash_ConcurrentMFAReset(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	user := s.MustCreateUser(t, ctx, "pwchange-mfa-reset@example.com", "PwChange MFA Reset", "$argon2id$old", 1)
	if err := s.CreateRememberDeviceToken(ctx, user.ID, user.TokenVersion, hashCode("device"), time.Now().Add(24*time.Hour)); err != nil {
		t.Fatalf("CreateRememberDeviceToken: %v", err)
	}

	// Holding the user's row makes both wait on it, the password change first in line.
	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if _, err := tx.ExecContext(ctx, "SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE", user.ID); err != nil {
		t.Fatalf("lock user: %v", err)
	}
	changed, reset := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := s.UpdatePasswordHash(ctx, user.ID, user.TokenVersion, "$argon2id$new", 1)
		changed <- err
	}()
	s.WaitForLockWait(t, ctx, "name: UpdatePasswordHash", nil)
	go func() {
		_, err := s.ResetUserMFA(ctx, user.ID)
		reset <- err
	}()
	s.WaitForLockWait(t, ctx, "name: IncrementTokenVersion", nil)
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	if err := <-changed; err != nil {
		t.Errorf("UpdatePasswordHash: %v", err)
	}
	if err := <-reset; err != nil {
		t.Errorf("ResetUserMFA: %v", err)
	}
	if v := userTokenVersion(t, ctx, s, user.ID); v != 3 {
		t.Errorf("token_version = %d, want 3 (one increment each)", v)
	}
}

func TestUpsertUserIdentity_ConflictDifferentUser(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user1 := s.MustCreateUser(t, ctx, "ident1@example.com", "IdentUser1", "", 0)
	user2 := s.MustCreateUser(t, ctx, "ident2@example.com", "IdentUser2", "", 0)

	// Link provider_user_id to user1.
	err := s.UpsertUserIdentity(ctx, user1.ID, "github", "gh-conflict-99", "ident1@github.com")
	if err != nil {
		t.Fatalf("UpsertUserIdentity (first): %v", err)
	}

	// Upserting the same provider_user_id for a different user updates email only
	// (ON CONFLICT (provider, provider_user_id) DO UPDATE SET email).
	// The user_id is NOT changed because it's not in the SET clause.
	err = s.UpsertUserIdentity(ctx, user2.ID, "github", "gh-conflict-99", "ident2@github.com")
	if err != nil {
		t.Fatalf("UpsertUserIdentity (conflict): %v", err)
	}

	// The identity should still resolve to user1 (user_id not changed by upsert).
	got, err := s.GetUserByProviderID(ctx, "github", "gh-conflict-99")
	if err != nil {
		t.Fatalf("GetUserByProviderID: %v", err)
	}
	if got == nil {
		t.Fatal("GetUserByProviderID returned nil")
	}
	if got.ID != user1.ID {
		t.Errorf("identity resolved to user %v, want %v (user_id should not change on conflict)", got.ID, user1.ID)
	}
}

func TestDeleteExpiredRefreshTokens(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user := s.MustCreateUser(t, ctx, "expire@example.com", "ExpireUser", "", 0)
	now := testNow()

	// Create a token that expired over 60 seconds ago.
	expiredJTI := uuid.New()
	createSessionWithTokenExpiring(t, ctx, s, user.ID, expiredJTI, time.Now().Add(-2*time.Minute), now)

	// Create a token that expires in the future.
	activeJTI := uuid.New()
	createSessionWithTokenExpiring(t, ctx, s, user.ID, activeJTI, time.Now().Add(7*24*time.Hour), now)

	n, err := s.DeleteExpiredRefreshTokens(ctx)
	if err != nil {
		t.Fatalf("DeleteExpiredRefreshTokens: %v", err)
	}
	if n != 1 {
		t.Errorf("deleted %d tokens, want 1", n)
	}

	// The active token should still exist.
	rt, err := s.GetRefreshToken(ctx, activeJTI)
	if err != nil {
		t.Fatalf("GetRefreshToken(active): %v", err)
	}
	if rt == nil {
		t.Error("active token should not have been deleted")
	}

	// The expired token should be gone.
	rt2, err := s.GetRefreshToken(ctx, expiredJTI)
	if err != nil {
		t.Fatalf("GetRefreshToken(expired): %v", err)
	}
	if rt2 != nil {
		t.Error("expired token should have been deleted")
	}
}

func TestSetFirstSiteAdmin(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user1, err := s.CreateUser(ctx, "admin1@example.com", "Admin1", "", 0)
	if err != nil {
		t.Fatalf("CreateUser (first): %v", err)
	}
	user2, err := s.CreateUser(ctx, "admin2@example.com", "Admin2", "", 0)
	if err != nil {
		t.Fatalf("CreateUser (second): %v", err)
	}

	// Neither user is admin initially.
	isAdmin, err := s.IsSiteAdmin(ctx, user1.ID)
	if err != nil {
		t.Fatalf("IsSiteAdmin: %v", err)
	}
	if isAdmin {
		t.Error("user1 should not be site admin initially")
	}

	// Promote first user.
	if err := s.SetFirstSiteAdmin(ctx, user1.ID); err != nil {
		t.Fatalf("SetFirstSiteAdmin (user1): %v", err)
	}
	isAdmin, err = s.IsSiteAdmin(ctx, user1.ID)
	if err != nil {
		t.Fatalf("IsSiteAdmin after promotion: %v", err)
	}
	if !isAdmin {
		t.Error("user1 should be site admin after SetFirstSiteAdmin")
	}

	// Second call for a different user is a no-op (admin already exists).
	if err := s.SetFirstSiteAdmin(ctx, user2.ID); err != nil {
		t.Fatalf("SetFirstSiteAdmin (user2): %v", err)
	}
	isAdmin2, err := s.IsSiteAdmin(ctx, user2.ID)
	if err != nil {
		t.Fatalf("IsSiteAdmin (user2): %v", err)
	}
	if isAdmin2 {
		t.Error("user2 should NOT be site admin — first admin already exists")
	}

	// user1 should still be admin.
	isAdmin, err = s.IsSiteAdmin(ctx, user1.ID)
	if err != nil {
		t.Fatalf("IsSiteAdmin (user1 recheck): %v", err)
	}
	if !isAdmin {
		t.Error("user1 should still be site admin")
	}
}

func TestCreateUser_DuplicateEmail(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	_, err := s.CreateUser(ctx, "dupemail@example.com", "User1", "", 0)
	if err != nil {
		t.Fatalf("CreateUser (first): %v", err)
	}

	_, err = s.CreateUser(ctx, "dupemail@example.com", "User2", "", 0)
	if err == nil {
		t.Error("expected error on duplicate email, got nil")
	}
}

// TestUserEmail_UniqueIgnoringCase requires the database to hold one account per
// address whatever its case, on every statement that writes users.email, and
// lookups to find it by any casing while the stored case is kept.
func TestUserEmail_UniqueIgnoringCase(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "Carol.Case@Example.com", "Carol", "", 0)
	other := s.MustCreateUser(t, ctx, "dave@example.com", "Dave", "", 0)

	for _, typed := range []string{"Carol.Case@Example.com", "carol.case@example.com", "CAROL.CASE@EXAMPLE.COM"} {
		got, err := s.GetUserByEmail(ctx, typed)
		if err != nil {
			t.Fatalf("GetUserByEmail(%s): %v", typed, err)
		}
		if got == nil || got.ID != user.ID || got.Email != "Carol.Case@Example.com" {
			t.Errorf("GetUserByEmail(%s) = %v, want Carol's account with its email as stored", typed, got)
		}
	}

	_, createErr := s.CreateUser(ctx, "carol.case@example.com", "Impostor", "", 0)
	for name, err := range map[string]error{
		"CreateUser":        createErr,
		"UpdateUserEmail":   s.UpdateUserEmail(ctx, other.ID, "CAROL.case@example.com"),
		"UpdateUserProfile": s.UpdateUserProfile(ctx, other.ID, "carol.CASE@example.com", "Dave"),
	} {
		if !store.IsUniqueViolation(err) || !strings.Contains(err.Error(), "users_email_lower_uq") {
			t.Errorf("%s with a case variant of another account's email: error = %v, want a unique violation of users_email_lower_uq", name, err)
		}
	}

	if err := s.UpdateUserEmail(ctx, user.ID, "carol.case@example.com"); err != nil {
		t.Errorf("UpdateUserEmail to another casing of the account's own email: %v", err)
	}
}
