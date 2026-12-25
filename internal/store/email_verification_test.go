// ABOUTME: Integration tests for email verification token store methods.
// ABOUTME: Uses testutil.NewTestDB which starts a real Postgres container with migrations.
package store_test

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"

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

func TestMarkEmailVerificationTokenUsed(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := s.CreateUser(ctx, "mark-evtoken@example.com", "Mark EV User", "$argon2id$stub", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	tokenHash := sha256.Sum256([]byte("mark-evtoken-123"))
	expiresAt := time.Now().Add(24 * time.Hour)

	if err := s.CreateEmailVerificationToken(ctx, user.ID, tokenHash[:], expiresAt, 5); err != nil {
		t.Fatalf("CreateEmailVerificationToken: %v", err)
	}

	// Get the token to find its ID.
	tok, err := s.GetEmailVerificationTokenByHash(ctx, tokenHash[:])
	if err != nil || tok == nil {
		t.Fatalf("GetEmailVerificationTokenByHash: err=%v, tok=%v", err, tok)
	}

	if err := s.MarkEmailVerificationTokenUsed(ctx, tok.ID); err != nil {
		t.Fatalf("MarkEmailVerificationTokenUsed: %v", err)
	}

	// Retrieval should now return nil (used tokens are excluded).
	got, err := s.GetEmailVerificationTokenByHash(ctx, tokenHash[:])
	if err != nil {
		t.Fatalf("GetEmailVerificationTokenByHash after used: %v", err)
	}
	if got != nil {
		t.Error("expected nil after marking used")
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

	// Set verified.
	if err := s.SetEmailVerified(ctx, user.ID); err != nil {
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

// TestEmailVerified_AddressChange covers what a change of the address leaves of its
// verification: another address is unverified, and a link mailed to the address before does
// not verify it. The same address in other letter case stays verified, and its links work.
func TestEmailVerified_AddressChange(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)

	for method, change := range map[string]func(ctx context.Context, id uuid.UUID, email string) error{
		"UpdateUserEmail": s.AppStore.UpdateUserEmail,
		"UpdateUserProfile": func(ctx context.Context, id uuid.UUID, email string) error {
			return s.AppStore.UpdateUserProfile(ctx, id, email, "Changed Name")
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
				hashes := map[uuid.UUID][32]byte{}
				for _, id := range []uuid.UUID{user.ID, bystander.ID} {
					hashes[id] = sha256.Sum256([]byte("token of " + id.String()))
					hash := hashes[id]
					if err := s.CreateEmailVerificationToken(ctx, id, hash[:], time.Now().Add(time.Hour), 5); err != nil {
						t.Fatalf("CreateEmailVerificationToken: %v", err)
					}
					if err := s.SetEmailVerified(ctx, id); err != nil {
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
					if got.EmailVerified != want {
						t.Errorf("%s: EmailVerified = %v, want %v", got.Email, got.EmailVerified, want)
					}
					hash := hashes[id]
					tok, err := s.GetEmailVerificationTokenByHash(ctx, hash[:])
					if err != nil {
						t.Fatalf("GetEmailVerificationTokenByHash: %v", err)
					}
					if (tok != nil) != want {
						t.Errorf("%s: token usable = %v, want %v", got.Email, tok != nil, want)
					}
				}
			})
		}
	}
}
