// ABOUTME: Tests what a change of an account's address leaves of the links and codes mailed before it.
// ABOUTME: Covers changes that run at the same moment as a verification, an invitation's acceptance or a mail.
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// runInOrder runs operations that each write the user's row, in the order given: it holds the
// row's lock until all of them wait for it.
func runInOrder(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID, operations ...func()) {
	t.Helper()
	tx, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE`, userID); err != nil {
		t.Fatalf("lock user: %v", err)
	}
	finished := make([]<-chan struct{}, 0, len(operations))
	for i, operation := range operations {
		done := make(chan struct{})
		finished = append(finished, done)
		go func() {
			defer close(done)
			operation()
		}()
		db.WaitForLockWaiters(t, ctx, "-- name: ", i+1, finished...)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	for _, done := range finished {
		<-done
	}
}

// requireVerified checks whether the user's address counts as verified.
func requireVerified(t *testing.T, db *testutil.TestDB, userID uuid.UUID, want bool) {
	t.Helper()
	user, err := db.GetUserByID(t.Context(), userID)
	if err != nil || user == nil {
		t.Fatalf("GetUserByID = %v, %v", user, err)
	}
	if user.EmailVerified != want {
		t.Errorf("EmailVerified of %s = %v, want %v", user.Email, user.EmailVerified, want)
	}
}

// TestVerifyEmail_WhileTheAddressChanges: the link mailed to the address before a change does not
// verify the address after it, whichever of the two comes first.
func TestVerifyEmail_WhileTheAddressChanges(t *testing.T) {
	t.Parallel()
	db, ts := newEmailVerificationServer(t)

	for _, tc := range []struct {
		name        string
		changeFirst bool
		wantStatus  int
	}{
		{"change first", true, http.StatusBadRequest},
		{"link first", false, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			user := db.MustCreateUser(t, ctx, uuid.NewString()+"@example.com", "User", "", 0)
			token := sha256.Sum256([]byte(user.Email))
			hash := sha256.Sum256(token[:])
			if err := db.CreateEmailVerificationToken(ctx, user.ID, hash[:], time.Now().Add(time.Hour), 5); err != nil {
				t.Fatalf("CreateEmailVerificationToken: %v", err)
			}
			change := func() {
				if err := db.UpdateUserEmail(ctx, user.ID, uuid.NewString()+"@example.com"); err != nil {
					t.Errorf("UpdateUserEmail: %v", err)
				}
			}
			var status int
			openLink := func() {
				resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/verify-email",
					`{"token":"`+hex.EncodeToString(token[:])+`"}`, nil)
				defer resp.Body.Close() //nolint:errcheck,gosec // G104
				status = resp.StatusCode
			}

			if tc.changeFirst {
				runInOrder(t, ctx, db, user.ID, change, openLink)
			} else {
				runInOrder(t, ctx, db, user.ID, openLink, change)
			}

			if status != tc.wantStatus {
				t.Errorf("verify-email = %d, want %d", status, tc.wantStatus)
			}
			requireVerified(t, db, user.ID, false)
		})
	}
}

// TestAcceptInvitation_WhileTheAddressChanges: an invitation proves only the address that it was
// sent to.
func TestAcceptInvitation_WhileTheAddressChanges(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	s := newTestServer(t, db)
	owner := s.firstUser(t, "invites@example.com")
	invited := s.user(t, "invited@example.com")
	userID := uuid.MustParse(invited.UserID)
	inv, err := db.CreateOrgInvitation(ctx, uuid.MustParse(owner.OrgID), "invited@example.com", "member",
		uuid.NewString(), uuid.MustParse(owner.UserID), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("CreateOrgInvitation: %v", err)
	}

	runInOrder(t, ctx, db, userID, func() {
		if err := db.UpdateUserEmail(ctx, userID, "changed@example.com"); err != nil {
			t.Errorf("UpdateUserEmail: %v", err)
		}
	}, func() {
		resp := doAcceptInvitation(t, ctx, s.ts, invited.Token, inv.Token)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Errorf("accept invitation = %d, want 200", resp.StatusCode)
		}
	})

	requireVerified(t, db, userID, false)
}

// TestAccountMail_AfterTheAddressChanged: a request that read the account before its address
// changed stores its link or code after the change, which does not end it. So the mail goes to
// the address that the account has by then.
func TestAccountMail_AfterTheAddressChanged(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	srv, _ := newMFAServer(t, db)
	useSharedSMTP(t, srv)
	srv.cfg.EmailVerificationTokenTTL, srv.cfg.PasswordResetTokenTTL = time.Hour, time.Hour
	srv.cfg.PasswordResetMaxPerHour = 3

	for name, send := range map[string]func(ctx context.Context, user *generated.User) error{
		"verification link": func(ctx context.Context, user *generated.User) error {
			return srv.sendVerificationEmail(ctx, user.ID, 3)
		},
		"reset link": func(ctx context.Context, user *generated.User) error {
			srv.sendResetEmail(ctx, user)
			return nil
		},
		"sign-in code": func(ctx context.Context, user *generated.User) error {
			return srv.sendNewEmailCode(ctx, user, "test")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			before, after := newMailbox(t), newMailbox(t)
			user := db.MustCreateUser(t, ctx, before.Address, "Mail User", "fakehash", 2)
			if err := db.UpdateUserEmail(ctx, user.ID, after.Address); err != nil {
				t.Fatalf("UpdateUserEmail: %v", err)
			}

			if err := send(ctx, user); err != nil {
				t.Fatalf("send: %v", err)
			}

			wantMail(t, before)
			after.WaitForMessages(t, 1)
		})
	}
}

// TestSCIMPatchUser_AnotherUserNameEndsMailedLinks: the address that the organization names is
// unverified, and the links mailed to the address before it stop working.
func TestSCIMPatchUser_AnotherUserNameEndsMailedLinks(t *testing.T) {
	t.Parallel()
	env := newSCIMUserTestEnv(t)
	ctx := t.Context()
	user := env.db.MustCreateUser(t, ctx, "patch-before@example.com", "Patch Name", "fakehash", 2)
	if err := env.db.CreateOrgMember(ctx, env.orgID, user.ID, "viewer"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	if err := env.db.SetEmailVerified(ctx, user.ID, user.Email); err != nil {
		t.Fatalf("SetEmailVerified: %v", err)
	}
	hash := sha256.Sum256([]byte("link"))
	if err := env.db.CreateEmailVerificationToken(ctx, user.ID, hash[:], time.Now().Add(time.Hour), 5); err != nil {
		t.Fatalf("CreateEmailVerificationToken: %v", err)
	}
	if err := env.db.CreatePasswordResetToken(ctx, user.ID, hash[:], time.Now().Add(time.Hour), 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}

	resp := env.scimRequest(t, http.MethodPatch, "/Users/"+user.ID.String(), SCIMPatchOp{
		Schemas:    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		Operations: []SCIMPatchOperation{{Op: "replace", Path: "userName", Value: json.RawMessage(`"patch-after@example.com"`)}},
	})
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	requireVerified(t, env.db, user.ID, false)
	if tok, err := env.db.GetEmailVerificationTokenByHash(ctx, hash[:]); err != nil || tok != nil {
		t.Errorf("verification link = %v, %v, want none that works", tok, err)
	}
	if tok, err := env.db.GetPasswordResetTokenByHash(ctx, hash[:]); err != nil || tok != nil {
		t.Errorf("reset link = %v, %v, want none that works", tok, err)
	}
}
