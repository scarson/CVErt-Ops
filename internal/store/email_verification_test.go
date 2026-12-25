// ABOUTME: Integration tests for email verification token store methods.
// ABOUTME: Uses testutil.NewTestDB which starts a real Postgres container with migrations.
package store_test

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestCreateAndGetEmailVerificationToken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "verify@example.com", "Verify User", "$argon2id$stub", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	tokenHash := sha256.Sum256([]byte("verify-token-123"))
	expiresAt := time.Now().Add(24 * time.Hour)

	if err := s.CreateEmailVerificationToken(ctx, user.ID, tokenHash[:], expiresAt, 5); err != nil {
		t.Fatalf("CreateEmailVerificationToken: %v", err)
	}

	got, err := s.GetEmailVerificationTokenByHash(ctx, tokenHash[:])
	if err != nil {
		t.Fatalf("GetEmailVerificationTokenByHash: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil token, got nil")
	}
	if got.UserID != user.ID {
		t.Errorf("UserID = %v, want %v", got.UserID, user.ID)
	}
}

func TestGetEmailVerificationToken_Expired(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "verify-exp@example.com", "Expired User", "$argon2id$stub", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	tokenHash := sha256.Sum256([]byte("expired-verify-token"))
	if err := s.CreateEmailVerificationToken(ctx, user.ID, tokenHash[:], time.Now().Add(-1*time.Hour), 5); err != nil {
		t.Fatalf("CreateEmailVerificationToken: %v", err)
	}

	got, err := s.GetEmailVerificationTokenByHash(ctx, tokenHash[:])
	if err != nil {
		t.Fatalf("GetEmailVerificationTokenByHash: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for expired token, got %+v", got)
	}
}

// TestVerifyEmail: a link verifies the address of its own user, once and only while it is valid.
func TestVerifyEmail(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := t.Context()

	verify := func(token string, want bool) {
		t.Helper()
		if ok, err := s.VerifyEmail(ctx, resetTokenHash(token)); err != nil || ok != want {
			t.Errorf("VerifyEmail(%s) = %v, %v, want %v", token, ok, err, want)
		}
	}
	link := func(name string, ttl time.Duration) uuid.UUID {
		t.Helper()
		user := s.MustCreateUser(t, ctx, name+"@example.com", "User", "", 0)
		if err := s.CreateEmailVerificationToken(ctx, user.ID, resetTokenHash(name), time.Now().Add(ttl), 5); err != nil {
			t.Fatalf("CreateEmailVerificationToken: %v", err)
		}
		return user.ID
	}
	valid, expired, unused := link("valid", time.Hour), link("expired", -time.Hour), link("unused", time.Hour)

	verify("valid", true)
	verify("valid", false)
	verify("expired", false)
	verify("unknown", false)

	for id, want := range map[uuid.UUID]bool{valid: true, expired: false, unused: false} {
		user, err := s.GetUserByID(ctx, id)
		if err != nil || user == nil {
			t.Fatalf("GetUserByID: %v, %v", user, err)
		}
		if user.EmailVerified != want {
			t.Errorf("%s: EmailVerified = %v, want %v", user.Email, user.EmailVerified, want)
		}
	}
}

func TestCleanupEmailVerificationTokens(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "delete-evtoken@example.com", "Delete EV User", "$argon2id$stub", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Create an expired token.
	expiredHash := sha256.Sum256([]byte("delete-expired-ev"))
	if err := s.CreateEmailVerificationToken(ctx, user.ID, expiredHash[:], time.Now().Add(-1*time.Hour), 5); err != nil {
		t.Fatalf("CreateEmailVerificationToken (expired): %v", err)
	}

	// Create a valid token.
	validHash := sha256.Sum256([]byte("delete-valid-ev"))
	if err := s.CreateEmailVerificationToken(ctx, user.ID, validHash[:], time.Now().Add(24*time.Hour), 5); err != nil {
		t.Fatalf("CreateEmailVerificationToken (valid): %v", err)
	}

	// Delete expired.
	if n, err := s.CleanupEmailVerificationTokens(ctx, time.Now(), 10); err != nil || n != 1 {
		t.Fatalf("CleanupEmailVerificationTokens = %d, %v; want 1 token deleted", n, err)
	}

	// Valid token should still be retrievable.
	got, err := s.GetEmailVerificationTokenByHash(ctx, validHash[:])
	if err != nil {
		t.Fatalf("GetEmailVerificationTokenByHash (valid): %v", err)
	}
	if got == nil {
		t.Error("expected valid token to survive cleanup, got nil")
	}

	// Expired token should be gone (already excluded by WHERE clause,
	// but verify the row was actually deleted).
	gone, err := s.GetEmailVerificationTokenByHash(ctx, expiredHash[:])
	if err != nil {
		t.Fatalf("GetEmailVerificationTokenByHash (expired): %v", err)
	}
	if gone != nil {
		t.Error("expected expired token to be deleted")
	}
}

func TestSetEmailVerified(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "set-verified@example.com", "Set Verified", "$argon2id$stub", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Verify starts as false.
	u, err := s.GetUserByID(ctx, user.ID)
	if err != nil || u == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if u.EmailVerified {
		t.Error("expected email_verified = false initially")
	}

	// Proof of another address says nothing of this one.
	if err := s.SetEmailVerified(ctx, user.ID, "earlier@example.com"); err != nil {
		t.Fatalf("SetEmailVerified: %v", err)
	}
	u, err = s.GetUserByID(ctx, user.ID)
	if err != nil || u == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if u.EmailVerified {
		t.Error("expected email_verified = false after SetEmailVerified of another address")
	}

	// Set verified.
	if err := s.SetEmailVerified(ctx, user.ID, " SET-verified@example.com "); err != nil {
		t.Fatalf("SetEmailVerified: %v", err)
	}

	// Verify it flipped.
	u, err = s.GetUserByID(ctx, user.ID)
	if err != nil || u == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if !u.EmailVerified {
		t.Error("expected email_verified = true after SetEmailVerified")
	}
}

// TestAddressChange covers what a change of the address leaves of what the address before proved
// or was sent: another address is unverified, and no link or code mailed before works any more.
// The same address in other letter case keeps all of it, as does another user.
func TestAddressChange(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)

	for method, change := range map[string]func(ctx context.Context, id uuid.UUID, email string) error{
		"UpdateUserEmail": s.AppStore.UpdateUserEmail,
		"UpdateUserProfile": func(ctx context.Context, id uuid.UUID, email string) error {
			return s.AppStore.UpdateUserProfile(ctx, id, email, "Changed Name")
		},
		"UpdateSCIMUser": func(ctx context.Context, id uuid.UUID, email string) error {
			org := s.MustCreateOrg(t, ctx, "SCIM address change of "+id.String())
			s.MustCreateOrgMember(t, ctx, org.ID, id, "viewer")
			_, err := s.AppStore.UpdateSCIMUser(ctx, org.ID, testSCIMProvider, id, store.SCIMUserUpdate{UserName: &email})
			return err
		},
	} {
		for _, tc := range []struct {
			name, prefix, changedPrefix string
			wantKept                    bool
		}{
			{"another address", "before-", "after-", false},
			{"other letter case", "same-", " SAME-", true},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				ctx := t.Context()
				user := s.MustCreateUser(t, ctx, tc.prefix+method+"@example.com", "User", "", 0)
				bystander := s.MustCreateUser(t, ctx, "bystander-"+tc.prefix+method+"@example.com", "Bystander", "", 0)
				for _, u := range []*generated.User{user, bystander} {
					hash := resetTokenHash(u.ID.String())
					if err := s.CreateEmailVerificationToken(ctx, u.ID, hash, time.Now().Add(time.Hour), 5); err != nil {
						t.Fatalf("CreateEmailVerificationToken: %v", err)
					}
					if err := s.CreatePasswordResetToken(ctx, u.ID, hash, time.Now().Add(time.Hour), 5); err != nil {
						t.Fatalf("CreatePasswordResetToken: %v", err)
					}
					mustSendCode(t, ctx, s, u.ID, "111111", 5)
					if err := s.SetEmailVerified(ctx, u.ID, u.Email); err != nil {
						t.Fatalf("SetEmailVerified: %v", err)
					}
				}

				if err := change(ctx, user.ID, tc.changedPrefix+method+"@example.com"); err != nil {
					t.Fatalf("%s: %v", method, err)
				}

				for id, want := range map[uuid.UUID]bool{user.ID: tc.wantKept, bystander.ID: true} {
					got, err := s.GetUserByID(ctx, id)
					if err != nil || got == nil {
						t.Fatalf("GetUserByID: %v, %v", got, err)
					}
					tok, err := s.GetEmailVerificationTokenByHash(ctx, resetTokenHash(id.String()))
					if err != nil {
						t.Fatalf("GetEmailVerificationTokenByHash: %v", err)
					}
					for what, kept := range map[string]bool{
						"verified state":    got.EmailVerified,
						"verification link": tok != nil,
						"reset link":        resetTokenUsable(t, ctx, s, id.String()),
						"sign-in code":      guessCode(t, ctx, s, id, "111111"),
					} {
						if kept != want {
							t.Errorf("%s: %s kept = %v, want %v", got.Email, what, kept, want)
						}
					}
				}
			})
		}
	}
}
