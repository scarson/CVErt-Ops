// ABOUTME: Integration tests for linking SSO identities while the connection's issuer changes.
// ABOUTME: Each test holds one of the two transactions open until the other waits on its lock.
package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// newLinkTarget creates an org with an SSO connection to issuer and a user.
func newLinkTarget(t *testing.T, ctx context.Context, db *testutil.TestDB, issuer string) (orgID, connID, userID uuid.UUID) {
	t.Helper()
	org := db.MustCreateOrg(t, ctx, "SSO Link Org")
	conn, err := db.CreateSSOConnection(ctx, org.ID, "IdP", issuer, "client", []byte("ciphertext"), []string{"openid"}, true)
	if err != nil {
		t.Fatalf("CreateSSOConnection: %v", err)
	}
	return org.ID, conn.ID, db.MustCreateUser(t, ctx, "sso-link@example.com", "Linked", "", 0).ID
}

// A link that starts while the issuer is being changed waits for the change and then links
// nothing, because the issuer that vouched for the identity is no longer the connection's.
func TestLinkSSOIdentity_WaitsForIssuerChange(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	const issuer = "https://idp.example.com"
	orgID, connID, userID := newLinkTarget(t, ctx, db, issuer)

	linked := make(chan error, 1)
	finished := make(chan struct{})
	_, _, removed, err := db.AppStore.UpdateSSOConnection(ctx, orgID, func(conn *store.SSOConnectionRow) error {
		conn.IssuerUrl = "https://other.example.com"
		// The row is locked here, so the link has to wait for this transaction.
		go func() {
			defer close(finished)
			linked <- db.AppStore.LinkSSOIdentity(ctx, connID, issuer, userID, "subject", "sso-link@example.com")
		}()
		db.WaitForLockWait(t, ctx, "LockSSOConnectionForIssuer", finished)
		return nil
	})
	if err != nil || removed != 0 {
		t.Fatalf("UpdateSSOConnection removed %d links (%v), want 0", removed, err)
	}
	if err := <-linked; !errors.Is(err, store.ErrSSOIssuerChanged) {
		t.Errorf("LinkSSOIdentity = %v, want ErrSSOIssuerChanged", err)
	}
	for _, iss := range []string{issuer, "https://other.example.com"} {
		if user, err := db.AppStore.GetUserBySSOIdentity(ctx, connID, iss, "subject"); err != nil || user != nil {
			t.Errorf("GetUserBySSOIdentity(%s) = (%v, %v), want no user", iss, user, err)
		}
	}
}

// An issuer change that starts while an identity is being linked waits for the link and
// removes it.
func TestUpdateSSOConnection_RemovesLinkInProgress(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	const issuer = "https://idp.example.com"
	orgID, connID, userID := newLinkTarget(t, ctx, db, issuer)

	// The user's row is locked, so the link waits on its foreign key, holding the connection.
	userLock, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer userLock.Rollback() //nolint:errcheck // no-op after commit
	if _, err := userLock.ExecContext(ctx, "SELECT 1 FROM users WHERE id = $1 FOR UPDATE", userID); err != nil {
		t.Fatalf("lock user: %v", err)
	}
	linked := make(chan error, 1)
	linkFinished := make(chan struct{})
	go func() {
		defer close(linkFinished)
		linked <- db.AppStore.LinkSSOIdentity(ctx, connID, issuer, userID, "subject", "sso-link@example.com")
	}()
	db.WaitForLockWait(t, ctx, "UpsertUserIdentity", linkFinished)

	type change struct {
		removed int64
		err     error
	}
	changed := make(chan change, 1)
	changeFinished := make(chan struct{})
	go func() {
		defer close(changeFinished)
		_, _, removed, err := db.AppStore.UpdateSSOConnection(ctx, orgID, func(conn *store.SSOConnectionRow) error {
			conn.IssuerUrl = "https://other.example.com"
			return nil
		})
		changed <- change{removed, err}
	}()
	db.WaitForLockWait(t, ctx, "GetSSOConnectionForUpdate", changeFinished)
	if err := userLock.Rollback(); err != nil {
		t.Fatalf("release user row: %v", err)
	}

	if err := <-linked; err != nil {
		t.Errorf("LinkSSOIdentity: %v", err)
	}
	if got := <-changed; got.err != nil || got.removed != 1 {
		t.Errorf("UpdateSSOConnection removed %d links (%v), want 1", got.removed, got.err)
	}
	user, err := db.AppStore.GetUserByProviderID(ctx, store.SSOIdentityProvider(connID), "subject")
	if err != nil || user != nil {
		t.Errorf("GetUserByProviderID = (%v, %v), want no link", user, err)
	}
}
