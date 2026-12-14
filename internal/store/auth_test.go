// ABOUTME: Integration tests for user auth store methods (CreateUser, GetUserByEmail, etc.).
// ABOUTME: Uses testutil.NewTestDB which starts a real Postgres container with migrations.
package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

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

func TestRefreshTokenCRUD(t *testing.T) {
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

	// Create the replacement token first — replaced_by_jti is a FK to refresh_tokens(jti).
	// In the real auth flow: issue new token, then mark old as used pointing at the new one.
	newJTI := uuid.New()
	if err = s.CreateRefreshToken(ctx, newJTI, user.ID, sessionID, 1, expires, now); err != nil {
		t.Fatalf("CreateRefreshToken (replacement): %v", err)
	}
	if rt := loadToken(t, ctx, s, newJTI); rt.UserID != user.ID || rt.SessionID != sessionID || rt.TokenVersion != 1 ||
		!rt.CreatedAt.Equal(now) || !rt.ExpiresAt.Equal(expires) || rt.UsedAt.Valid || rt.ReplacedByJti.Valid {
		t.Errorf("replacement = %+v, want unused token of user %v in session %v at token_version 1, created %v, expiring %v",
			rt, user.ID, sessionID, now, expires)
	}
	usedAt := now.Add(time.Minute)
	err = s.MarkRefreshTokenUsed(ctx, jti, newJTI, usedAt)
	if err != nil {
		t.Fatalf("MarkRefreshTokenUsed: %v", err)
	}

	rt2, err := s.GetRefreshToken(ctx, jti)
	if err != nil {
		t.Fatalf("GetRefreshToken after mark: %v", err)
	}
	if !rt2.UsedAt.Valid || !rt2.UsedAt.Time.Equal(usedAt) {
		t.Errorf("UsedAt = %v, want %v after MarkRefreshTokenUsed", rt2.UsedAt, usedAt)
	}
	if rt2.ReplacedByJti.UUID != newJTI {
		t.Errorf("ReplacedByJti = %v, want %v", rt2.ReplacedByJti.UUID, newJTI)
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

// TestConsumeRefreshToken_Sequential covers a first consume, which stores the
// replacement, and a second consume of the same token, which inserts its replacement
// before the conditional update matches nothing and must roll that insert back.
func TestConsumeRefreshToken_Sequential(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user := s.MustCreateUser(t, ctx, "consume-seq@example.com", "ConsumeSeq", "", 0)
	now := testNow()
	expires := now.Add(7 * 24 * time.Hour)
	sessionID, oldJTI := createSessionWithToken(t, ctx, s, user.ID, now)

	firstJTI := uuid.New()
	consumed, err := s.ConsumeRefreshToken(ctx, oldJTI, firstJTI, user.ID, sessionID, 3, expires, now)
	if err != nil || !consumed {
		t.Fatalf("first ConsumeRefreshToken = (%v, %v), want (true, nil)", consumed, err)
	}
	assertRefreshTokenReplacedBy(t, s, ctx, oldJTI, firstJTI)
	replacement, err := s.GetRefreshToken(ctx, firstJTI)
	if err != nil {
		t.Fatalf("GetRefreshToken(replacement): %v", err)
	}
	if replacement == nil {
		t.Fatal("replacement token was not stored")
	}
	if replacement.UserID != user.ID || replacement.TokenVersion != 3 || replacement.UsedAt.Valid || replacement.ReplacedByJti.Valid ||
		replacement.SessionID != sessionID {
		t.Errorf("replacement = %+v, want unused token of user %v in session %v at token_version 3", replacement, user.ID, sessionID)
	}

	secondJTI := uuid.New()
	consumed, err = s.ConsumeRefreshToken(ctx, oldJTI, secondJTI, user.ID, sessionID, 3, expires, now)
	if err != nil || consumed {
		t.Fatalf("second ConsumeRefreshToken = (%v, %v), want (false, nil)", consumed, err)
	}
	assertRefreshTokenAbsent(t, s, ctx, secondJTI)
	assertRefreshTokenReplacedBy(t, s, ctx, oldJTI, firstJTI)
}

// TestConsumeRefreshToken_InsertFails covers a replacement that violates the users
// foreign key: the call reports the error and leaves the old token unused.
func TestConsumeRefreshToken_InsertFails(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user := s.MustCreateUser(t, ctx, "consume-fail@example.com", "ConsumeFail", "", 0)
	now := testNow()
	expires := now.Add(7 * 24 * time.Hour)
	sessionID, oldJTI := createSessionWithToken(t, ctx, s, user.ID, now)

	newJTI := uuid.New()
	consumed, err := s.ConsumeRefreshToken(ctx, oldJTI, newJTI, uuid.New(), sessionID, 1, expires, now)
	if err == nil || consumed {
		t.Fatalf("ConsumeRefreshToken with unknown user = (%v, %v), want (false, error)", consumed, err)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23503" {
		t.Errorf("ConsumeRefreshToken error = %v, want a foreign key violation (SQLSTATE 23503)", err)
	}
	old, err := s.GetRefreshToken(ctx, oldJTI)
	if err != nil {
		t.Fatalf("GetRefreshToken(old): %v", err)
	}
	if old == nil || old.UsedAt.Valid || old.ReplacedByJti.Valid {
		t.Errorf("old token = %+v, want unused with no replacement", old)
	}
	assertRefreshTokenAbsent(t, s, ctx, newJTI)
}

// TestConsumeRefreshToken_UnknownToken covers a consume of a token that has no row:
// the call reports false and stores no replacement.
func TestConsumeRefreshToken_UnknownToken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user := s.MustCreateUser(t, ctx, "consume-unknown@example.com", "ConsumeUnknown", "", 0)
	now := testNow()
	sessionID := insertSessionWithoutToken(t, ctx, s, user.ID, now)
	newJTI := uuid.New()
	consumed, err := s.ConsumeRefreshToken(ctx, uuid.New(), newJTI, user.ID, sessionID, 1, now.Add(7*24*time.Hour), now)
	if err != nil || consumed {
		t.Fatalf("ConsumeRefreshToken of unknown token = (%v, %v), want (false, nil)", consumed, err)
	}
	assertRefreshTokenAbsent(t, s, ctx, newJTI)
}

// TestConsumeRefreshToken_ConcurrentUse covers a consume that waits on the old token's
// row lock while another transaction uses the token and commits. The waiting update
// re-reads the committed row, matches nothing, and the call stores nothing.
func TestConsumeRefreshToken_ConcurrentUse(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user := s.MustCreateUser(t, ctx, "consume-race@example.com", "ConsumeRace", "", 0)
	now := testNow()
	expires := now.Add(7 * 24 * time.Hour)
	sessionID, oldJTI := createSessionWithToken(t, ctx, s, user.ID, now)

	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	type consumeResult struct {
		consumed bool
		err      error
	}
	done := make(chan consumeResult, 1)
	finished := make(chan struct{})
	t.Cleanup(func() {
		_ = tx.Rollback() // no-op after commit
		select {
		case <-finished:
		case <-time.After(10 * time.Second):
			t.Error("ConsumeRefreshToken did not return after the locking transaction ended")
		}
	})
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM refresh_tokens WHERE jti = $1 FOR UPDATE`, oldJTI); err != nil {
		close(finished)
		t.Fatalf("lock old token: %v", err)
	}

	newJTI := uuid.New()
	go func() {
		defer close(finished)
		consumed, err := s.ConsumeRefreshToken(ctx, oldJTI, newJTI, user.ID, sessionID, 1, expires, now)
		done <- consumeResult{consumed, err}
	}()
	s.WaitForLockWait(t, ctx, "MarkRefreshTokenUsedIfUnused", finished)

	otherJTI := uuid.New()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO refresh_tokens (jti, user_id, token_version, expires_at, session_id) VALUES ($1, $2, 1, $3, $4)`,
		otherJTI, user.ID, expires, sessionID); err != nil {
		t.Fatalf("insert other replacement: %v", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_tokens SET used_at = now(), replaced_by_jti = $2 WHERE jti = $1`,
		oldJTI, otherJTI); err != nil {
		t.Fatalf("use old token: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	select {
	case r := <-done:
		if r.err != nil || r.consumed {
			t.Errorf("ConsumeRefreshToken = (%v, %v), want (false, nil)", r.consumed, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ConsumeRefreshToken did not return after the other transaction committed")
	}
	assertRefreshTokenAbsent(t, s, ctx, newJTI)
	assertRefreshTokenReplacedBy(t, s, ctx, oldJTI, otherJTI)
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

	if err := s.UpdatePasswordHash(ctx, user.ID, "$argon2id$new", 2); err != nil {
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
