// ABOUTME: Integration tests for site admin user management store methods.
// ABOUTME: Uses testutil.NewTestDB which starts a real Postgres container with migrations.
package store_test

import (
	"context"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// Disabling an account must end every session it holds: the token_version
// increment makes its refresh tokens and pending sign-in tokens stale.
func TestAdminDisableUser_IncrementsTokenVersion(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "disable-tv@example.com", "Disable TV", "$argon2id$stub", 2)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	disabled, err := s.AdminDisableUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}
	if !disabled.DisabledAt.Valid {
		t.Error("returned user has no disabled_at")
	}
	if disabled.TokenVersion != user.TokenVersion+1 {
		t.Errorf("returned token_version = %d, want %d", disabled.TokenVersion, user.TokenVersion+1)
	}

	stored, err := s.GetUserByID(ctx, user.ID)
	if err != nil || stored == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if stored.TokenVersion != user.TokenVersion+1 {
		t.Errorf("stored token_version = %d, want %d", stored.TokenVersion, user.TokenVersion+1)
	}

	// Re-enabling does not restore the old version: sessions from before the
	// disable stay ended.
	enabled, err := s.AdminEnableUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("AdminEnableUser: %v", err)
	}
	if enabled.TokenVersion != user.TokenVersion+1 {
		t.Errorf("token_version after enable = %d, want %d", enabled.TokenVersion, user.TokenVersion+1)
	}
}
