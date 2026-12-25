// ABOUTME: Integration tests for site admin user management store methods.
// ABOUTME: Uses testutil.NewTestDB which starts a real Postgres container with migrations.
package store_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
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

	// A repeated disable (an admin retrying the request) changes nothing and
	// reports no row, which the handler answers as already disabled.
	if _, err := s.AdminDisableUser(ctx, user.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("second AdminDisableUser: err = %v, want sql.ErrNoRows", err)
	}
	again, err := s.GetUserByID(ctx, user.ID)
	if err != nil || again == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if again.TokenVersion != user.TokenVersion+1 {
		t.Errorf("token_version after repeated disable = %d, want %d", again.TokenVersion, user.TokenVersion+1)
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

// Disabling an account forgets its remembered devices and ends its password reset links
// together with setting disabled_at, or changes nothing, so enabling the account again
// brings none of them back.
func TestAdminDisableUser_ForgetsDevicesAndResetLinks(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "disable-clears@example.com", "Disable Clears", "$argon2id$stub", 1)
	other := s.MustCreateUser(t, ctx, "disable-other@example.com", "Disable Other", "$argon2id$stub", 1)
	links := map[uuid.UUID]string{user.ID: "link", other.ID: "other-link"}
	for id, link := range links {
		if err := s.CreateRememberDeviceToken(ctx, id, 1, hashCode("device"), time.Now().Add(time.Hour)); err != nil {
			t.Fatalf("CreateRememberDeviceToken: %v", err)
		}
		if err := s.CreatePasswordResetToken(ctx, id, resetTokenHash(link), time.Now().Add(time.Hour), 5); err != nil {
			t.Fatalf("CreatePasswordResetToken: %v", err)
		}
	}
	requireUsable := func(when string, id uuid.UUID, want bool) {
		t.Helper()
		device, err := s.ValidateRememberDeviceToken(ctx, id, hashCode("device"))
		if err != nil {
			t.Fatalf("ValidateRememberDeviceToken: %v", err)
		}
		if link := resetTokenUsable(t, ctx, s, links[id]); device != want || link != want {
			t.Errorf("%s: device valid = %t, link usable = %t, want both %t", when, device, link, want)
		}
	}

	if _, err := s.DB().ExecContext(ctx,
		"ALTER TABLE password_reset_tokens ADD CONSTRAINT test_refuse_use CHECK (used_at IS NULL) NOT VALID"); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}
	_, err := s.AdminDisableUser(ctx, user.ID)
	requirePgConstraint(t, err, "23514", "test_refuse_use", "AdminDisableUser")
	if got, err := s.GetUserByID(ctx, user.ID); err != nil || got.DisabledAt.Valid || got.TokenVersion != user.TokenVersion {
		t.Errorf("after a failed disable: user = %+v, err = %v, want it unchanged", got, err)
	}
	requireUsable("after a failed disable", user.ID, true)
	if _, err := s.DB().ExecContext(ctx, "ALTER TABLE password_reset_tokens DROP CONSTRAINT test_refuse_use"); err != nil {
		t.Fatalf("drop refusing constraint: %v", err)
	}

	if _, err := s.AdminDisableUser(ctx, user.ID); err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}
	if _, err := s.AdminEnableUser(ctx, user.ID); err != nil {
		t.Fatalf("AdminEnableUser: %v", err)
	}
	requireUsable("after disable and enable", user.ID, false)
	requireUsable("another user", other.ID, true)
}

// A reset link requested while an admin disables the account waits for the disable and is
// then refused: the disable has already ended the account's links and would miss this one.
func TestCreatePasswordResetToken_RefusedAfterConcurrentDisable(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "disable-race@example.com", "Disable Race", "$argon2id$stub", 1)

	disable, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer disable.Rollback() //nolint:errcheck // no-op after commit
	if _, err := disable.ExecContext(ctx, "UPDATE users SET disabled_at = now() WHERE id = $1", user.ID); err != nil {
		t.Fatalf("disable: %v", err)
	}
	created := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		created <- s.CreatePasswordResetToken(ctx, user.ID, resetTokenHash("link"), time.Now().Add(time.Hour), 5)
	}()
	s.WaitForLockWait(t, ctx, "name: LockUserForCredentialChange", finished)
	if err := disable.Commit(); err != nil {
		t.Fatalf("commit the disable: %v", err)
	}
	if err := <-created; !errors.Is(err, store.ErrUserDisabled) {
		t.Errorf("CreatePasswordResetToken: err = %v, want ErrUserDisabled", err)
	}
	if resetTokenUsable(t, ctx, s, "link") {
		t.Error("a link created during the disable is usable")
	}
}
