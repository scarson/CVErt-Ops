// ABOUTME: Integration tests for SSO identity links: who holds them, and what removes them.
// ABOUTME: The concurrent tests hold one of two transactions open until the other waits on its lock.
package store_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// newLinkTarget creates an org with an SSO connection to issuer and a member.
func newLinkTarget(t *testing.T, ctx context.Context, db *testutil.TestDB, issuer string) (orgID, connID, userID uuid.UUID) {
	t.Helper()
	org := db.MustCreateOrg(t, ctx, "SSO Link Org")
	conn, err := db.CreateSSOConnection(ctx, org.ID, "IdP", issuer, "client", []byte("ciphertext"), []string{"openid"}, true)
	if err != nil {
		t.Fatalf("CreateSSOConnection: %v", err)
	}
	userID = db.MustCreateUser(t, ctx, "sso-link@example.com", "Linked", "", 0).ID
	db.MustCreateOrgMember(t, ctx, org.ID, userID, "member")
	return org.ID, conn.ID, userID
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

// An identity that another user linked while this link was starting stays theirs: the
// second link is refused, and does not change the email of the first.
func TestLinkSSOIdentity_LinkedToAnotherUser(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	const issuer = "https://idp.example.com"
	orgID, connID, firstID := newLinkTarget(t, ctx, db, issuer)
	secondID := db.MustCreateUser(t, ctx, "second@example.com", "Second", "", 0).ID
	db.MustCreateOrgMember(t, ctx, orgID, secondID, "member")

	link := func(userID uuid.UUID, email string) error {
		return db.AppStore.LinkSSOIdentity(ctx, connID, issuer, userID, "subject", email)
	}
	if err := link(firstID, "first@idp.example.com"); err != nil {
		t.Fatalf("first link: %v", err)
	}
	if err := link(secondID, "second@idp.example.com"); !errors.Is(err, store.ErrSSOIdentityTaken) {
		t.Errorf("second user's link = %v, want ErrSSOIdentityTaken", err)
	}
	identityEmail := func() (email string) {
		if err := db.DB().QueryRowContext(ctx, "SELECT email FROM user_identities WHERE provider_user_id = 'subject' AND user_id = $1", firstID).Scan(&email); err != nil {
			t.Fatalf("read the first user's link: %v", err)
		}
		return email
	}
	if got := identityEmail(); got != "first@idp.example.com" {
		t.Errorf("email of the first link = %q after the refused one, want first@idp.example.com", got)
	}
	if err := link(firstID, "renamed@idp.example.com"); err != nil {
		t.Errorf("the first user's link again: %v", err)
	}
	if got := identityEmail(); got != "renamed@idp.example.com" {
		t.Errorf("email after linking again = %q, want renamed@idp.example.com", got)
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
	db.WaitForLockWait(t, ctx, "LinkUserIdentity", linkFinished)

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

// linkedProviders returns the user's identities as provider and subject, sorted.
func linkedProviders(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID) []string {
	t.Helper()
	rows, err := db.DB().QueryContext(ctx, "SELECT provider || ' ' || provider_user_id FROM user_identities WHERE user_id = $1", userID)
	if err != nil {
		t.Fatalf("read identities: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read in full below
	found := []string{}
	for rows.Next() {
		var identity string
		if err := rows.Scan(&identity); err != nil {
			t.Fatalf("scan identity: %v", err)
		}
		found = append(found, identity)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read identities: %v", err)
	}
	slices.Sort(found)
	return found
}

func mustUpsertIdentity(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID, provider, subject string) {
	t.Helper()
	if err := db.UpsertUserIdentity(ctx, userID, provider, subject, "sso-link@example.com"); err != nil {
		t.Fatalf("UpsertUserIdentity(%s): %v", provider, err)
	}
}

// Only an active member of the connection's org, while the org is not deleted, is found by an
// SSO identity and can link one. The link itself stays in each case.
func TestSSOIdentity_NeedsAnActiveMembership(t *testing.T) {
	t.Parallel()
	const issuer = "https://idp.example.com"
	const ofMember = " WHERE org_id = $1 AND user_id = $2"
	const ofOrg = " WHERE id = $1 AND $2::uuid IS NOT NULL"
	for name, c := range map[string]struct {
		change string
		active bool
	}{
		"member":             {"UPDATE org_members SET role = 'member'" + ofMember, true},
		"viewer":             {"UPDATE org_members SET role = 'viewer'" + ofMember, true},
		"deactivated member": {"UPDATE org_members SET deactivated_at = now()" + ofMember, false},
		"not a member":       {"DELETE FROM org_members" + ofMember, false},
		"suspended org":      {"UPDATE organizations SET suspended_at = now()" + ofOrg, true},
		"deleted org":        {"UPDATE organizations SET deleted_at = now()" + ofOrg, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := t.Context()
			orgID, connID, userID := newLinkTarget(t, ctx, db, issuer)
			// A membership in another org does not count.
			db.MustCreateOrgMember(t, ctx, db.MustCreateOrg(t, ctx, "Other Org").ID, userID, "owner")
			if err := db.AppStore.LinkSSOIdentity(ctx, connID, issuer, userID, "subject", "sso-link@example.com"); err != nil {
				t.Fatalf("LinkSSOIdentity as a member: %v", err)
			}
			if _, err := db.DB().ExecContext(ctx, c.change, orgID, userID); err != nil {
				t.Fatalf("%s: %v", c.change, err)
			}

			user, err := db.AppStore.GetUserBySSOIdentity(ctx, connID, issuer, "subject")
			if err != nil || (user != nil) != c.active {
				t.Errorf("GetUserBySSOIdentity = %v (%v), want a user: %v", user, err, c.active)
			}
			err = db.AppStore.LinkSSOIdentity(ctx, connID, issuer, userID, "second", "sso-link@example.com")
			provider := store.SSOIdentityProvider(connID)
			want := []string{provider + " second", provider + " subject"}
			if !c.active {
				want = want[1:]
				if !errors.Is(err, store.ErrSSONotActiveMember) {
					t.Errorf("LinkSSOIdentity = %v, want ErrSSONotActiveMember", err)
				}
			} else if err != nil {
				t.Errorf("LinkSSOIdentity: %v", err)
			}
			if got := linkedProviders(t, ctx, db, userID); !slices.Equal(got, want) {
				t.Errorf("identities = %v, want %v", got, want)
			}
		})
	}
}

// Removing a member removes their links to the org's connection and nothing else: their other
// identities stay, and so do other members' links.
func TestRemoveOrgMember_RemovesSSOLinks(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := t.Context()
	const issuer = "https://idp.example.com"
	orgID, connID, leaves := newLinkTarget(t, ctx, db, issuer)
	stays := db.MustCreateUser(t, ctx, "stays@example.com", "Stays", "", 0).ID
	db.MustCreateOrgMember(t, ctx, orgID, stays, "member")
	otherOrg := db.MustCreateOrg(t, ctx, "Other Org")
	db.MustCreateOrgMember(t, ctx, otherOrg.ID, leaves, "member")
	otherConn, err := db.CreateSSOConnection(ctx, otherOrg.ID, "IdP", issuer, "client", []byte("ciphertext"), nil, true)
	if err != nil {
		t.Fatalf("CreateSSOConnection: %v", err)
	}
	provider := store.SSOIdentityProvider(connID)
	kept := []string{store.SSOIdentityProvider(otherConn.ID) + " a", "github 1", "google a", "scim:" + connID.String() + " a"}
	for _, identity := range append([]string{provider + " a", provider + " b"}, kept...) {
		name, subject, _ := strings.Cut(identity, " ")
		mustUpsertIdentity(t, ctx, db, leaves, name, subject)
	}
	mustUpsertIdentity(t, ctx, db, stays, provider, "c")

	if err := db.AppStore.RemoveOrgMember(ctx, orgID, leaves); err != nil {
		t.Fatalf("RemoveOrgMember: %v", err)
	}
	if got := linkedProviders(t, ctx, db, leaves); !slices.Equal(got, slices.Sorted(slices.Values(kept))) {
		t.Errorf("identities of the removed member = %v, want %v", got, kept)
	}
	if got := linkedProviders(t, ctx, db, stays); !slices.Equal(got, []string{provider + " c"}) {
		t.Errorf("identities of the other member = %v, want one link", got)
	}

	// With no membership to remove, nothing changes.
	mustUpsertIdentity(t, ctx, db, leaves, provider, "a")
	if err := db.AppStore.RemoveOrgMember(ctx, orgID, leaves); err != nil {
		t.Fatalf("RemoveOrgMember again: %v", err)
	}
	if got := linkedProviders(t, ctx, db, leaves); len(got) != len(kept)+1 {
		t.Errorf("identities after a removal of nothing = %v, want them unchanged", got)
	}
}

// A removal whose links cannot be removed keeps the membership.
func TestRemoveOrgMember_OneTransactionWithSSOLinks(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := t.Context()
	const issuer = "https://idp.example.com"
	orgID, connID, userID := newLinkTarget(t, ctx, db, issuer)
	mustUpsertIdentity(t, ctx, db, userID, store.SSOIdentityProvider(connID), "subject")
	refuseIdentityDeletes(t, ctx, db)
	if err := db.AppStore.RemoveOrgMember(ctx, orgID, userID); err == nil {
		t.Error("RemoveOrgMember succeeded although the links could not be removed")
	}
	if _, err := db.AppStore.DeleteSSOConnection(ctx, orgID); err == nil {
		t.Error("DeleteSSOConnection succeeded although the links could not be removed")
	}
	if user, err := db.AppStore.GetUserBySSOIdentity(ctx, connID, issuer, "subject"); err != nil || user == nil {
		t.Errorf("GetUserBySSOIdentity = %v (%v), want the member, the connection and the link kept", user, err)
	}
}

// refuseIdentityDeletes makes every delete of an identity fail.
func refuseIdentityDeletes(t *testing.T, ctx context.Context, db *testutil.TestDB) {
	t.Helper()
	if _, err := db.DB().ExecContext(ctx, `
		CREATE FUNCTION refuse_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
		CREATE TRIGGER refuse_delete BEFORE DELETE ON user_identities FOR EACH ROW EXECUTE FUNCTION refuse_delete()`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
}

// Deleting the connection removes every link made through it, and nothing else.
func TestDeleteSSOConnection_RemovesLinks(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := t.Context()
	orgID, connID, userID := newLinkTarget(t, ctx, db, "https://idp.example.com")
	second := db.MustCreateUser(t, ctx, "second@example.com", "Second", "", 0).ID
	provider, scimProvider := store.SSOIdentityProvider(connID), "scim:"+connID.String()
	mustUpsertIdentity(t, ctx, db, userID, provider, "a")
	mustUpsertIdentity(t, ctx, db, userID, scimProvider, "a")
	mustUpsertIdentity(t, ctx, db, second, provider, "b")
	mustUpsertIdentity(t, ctx, db, second, "google", "b")

	for _, want := range []int64{2, 0} {
		if removed, err := db.AppStore.DeleteSSOConnection(ctx, orgID); err != nil || removed != want {
			t.Errorf("DeleteSSOConnection = %d (%v), want %d links removed", removed, err, want)
		}
	}
	if got := linkedProviders(t, ctx, db, userID); !slices.Equal(got, []string{scimProvider + " a"}) {
		t.Errorf("identities = %v, want the SCIM one", got)
	}
	if got := linkedProviders(t, ctx, db, second); !slices.Equal(got, []string{"google b"}) {
		t.Errorf("identities = %v, want the Google one", got)
	}
}

// linkWhileHeld starts a link while a transaction holds what lockSQL locks, waits until the
// query named waits for it, runs then, and releases the lock. It returns the link's error.
func linkWhileHeld(t *testing.T, ctx context.Context, db *testutil.TestDB, connID, userID uuid.UUID, query, lockSQL string, args []any, then func()) error {
	t.Helper()
	hold, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer hold.Rollback() //nolint:errcheck // no-op after commit
	if _, err := hold.ExecContext(ctx, lockSQL, args...); err != nil {
		t.Fatalf("%s: %v", lockSQL, err)
	}
	linked := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		linked <- db.AppStore.LinkSSOIdentity(ctx, connID, "https://idp.example.com", userID, "subject", "sso-link@example.com")
	}()
	db.WaitForLockWait(t, ctx, query, finished)
	then()
	if err := hold.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	return <-linked
}

// A link that starts while the member is being removed waits for the removal and then links
// nothing.
func TestLinkSSOIdentity_WaitsForRemoval(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := t.Context()
	orgID, connID, userID := newLinkTarget(t, ctx, db, "https://idp.example.com")
	err := linkWhileHeld(t, ctx, db, connID, userID, "LockSSOLinkMembership",
		"DELETE FROM org_members WHERE org_id = $1 AND user_id = $2", []any{orgID, userID}, func() {})
	if !errors.Is(err, store.ErrSSONotActiveMember) {
		t.Errorf("LinkSSOIdentity = %v, want ErrSSONotActiveMember", err)
	}
	if got := linkedProviders(t, ctx, db, userID); len(got) != 0 {
		t.Errorf("identities = %v, want none", got)
	}
}

// A removal that starts while an identity is being linked waits for the link and removes it. So
// does a delete of the connection.
func TestSSOLinkInProgress_IsRemoved(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		waits  string
		remove func(ctx context.Context, db *testutil.TestDB, orgID, userID uuid.UUID) error
	}{
		"member removed": {"DeleteOrgMember", func(ctx context.Context, db *testutil.TestDB, orgID, userID uuid.UUID) error {
			return db.AppStore.RemoveOrgMember(ctx, orgID, userID)
		}},
		"connection deleted": {"DeleteSSOConnection", func(ctx context.Context, db *testutil.TestDB, orgID, _ uuid.UUID) error {
			_, err := db.AppStore.DeleteSSOConnection(ctx, orgID)
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := t.Context()
			orgID, connID, userID := newLinkTarget(t, ctx, db, "https://idp.example.com")
			removed := make(chan error, 1)
			// The user's row is locked, so the link waits on its foreign key, holding its locks.
			err := linkWhileHeld(t, ctx, db, connID, userID, "LinkUserIdentity",
				"SELECT 1 FROM users WHERE id = $1 FOR UPDATE", []any{userID}, func() {
					finished := make(chan struct{})
					go func() {
						defer close(finished)
						removed <- c.remove(ctx, db, orgID, userID)
					}()
					db.WaitForLockWait(t, ctx, c.waits, finished)
				})
			if err != nil {
				t.Errorf("LinkSSOIdentity: %v", err)
			}
			if err := <-removed; err != nil {
				t.Errorf("removal: %v", err)
			}
			if got := linkedProviders(t, ctx, db, userID); len(got) != 0 {
				t.Errorf("identities = %v, want none", got)
			}
		})
	}
}
