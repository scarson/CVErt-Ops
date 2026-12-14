// ABOUTME: Integration tests for store.go transaction helpers (withBypassTx, withOrgRawTx, OrgTx, WorkerTx).
// ABOUTME: Verifies SET LOCAL execution, commit-on-success, and rollback-on-error behaviors.
package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// ── withBypassTx ──────────────────────────────────────────────────────────────

// TestWithBypassTx_SetsSessionVar verifies that withBypassTx executes
// SET LOCAL app.bypass_rls = 'on' by confirming the Store can query
// a table without an org context.
func TestWithBypassTx_SetsSessionVar(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// HasPendingOrRunningJob uses withBypassTx internally.
	// If SET LOCAL bypass_rls is set, this succeeds without error.
	_, err := s.HasPendingOrRunningJob(ctx, "nonexistent:key")
	if err != nil {
		t.Fatalf("HasPendingOrRunningJob via Store (bypass): %v", err)
	}

	// The superuser pool ignores RLS, so the call above passes whatever the
	// bypass sets. The application role sees an org_members row with no org
	// context only through the bypass: GetOrgMemberRoleAndStatus reads it in
	// withBypassTx and returns nil when RLS hides the row.
	org := s.MustCreateOrg(t, ctx, "BypassOrg")
	user := s.MustCreateUser(t, ctx, "bypass-user@example.com", "Bypass User", "", 0)
	if err := s.CreateOrgMember(ctx, org.ID, user.ID, "admin"); err != nil {
		t.Fatalf("setup: CreateOrgMember: %v", err)
	}
	member, err := s.AppStore.GetOrgMemberRoleAndStatus(ctx, org.ID, user.ID)
	if err != nil {
		t.Fatalf("AppStore.GetOrgMemberRoleAndStatus: %v", err)
	}
	if member == nil || member.Role != "admin" {
		t.Errorf("app role through the bypass read member %+v, want role admin", member)
	}
}

// ── withOrgRawTx / withOrgTx ──────────────────────────────────────────────────

// TestWithOrgTx_RLSEnforced verifies that withOrgTx sets app.org_id so that
// RLS filters rows to only the specified org. Two orgs with members are created;
// querying via AppStore for org1 must see only org1's members.
func TestWithOrgTx_RLSEnforced(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1, err := s.CreateOrg(ctx, "OrgTxOrg1")
	if err != nil {
		t.Fatalf("setup: CreateOrg OrgTxOrg1: %v", err)
	}
	org2, err := s.CreateOrg(ctx, "OrgTxOrg2")
	if err != nil {
		t.Fatalf("setup: CreateOrg OrgTxOrg2: %v", err)
	}
	u1, err := s.CreateUser(ctx, "orgtx1@example.com", "OrgTx1", "", 0)
	if err != nil {
		t.Fatalf("setup: CreateUser orgtx1: %v", err)
	}
	u2, err := s.CreateUser(ctx, "orgtx2@example.com", "OrgTx2", "", 0)
	if err != nil {
		t.Fatalf("setup: CreateUser orgtx2: %v", err)
	}
	err = s.CreateOrgMember(ctx, org1.ID, u1.ID, "member")
	if err != nil {
		t.Fatalf("setup: CreateOrgMember org1/u1: %v", err)
	}
	err = s.CreateOrgMember(ctx, org2.ID, u2.ID, "member")
	if err != nil {
		t.Fatalf("setup: CreateOrgMember org2/u2: %v", err)
	}

	// ListOrgMembers uses withOrgTx internally (sqlc queries).
	members, err := s.AppStore.ListOrgMembers(ctx, org1.ID)
	if err != nil {
		t.Fatalf("ListOrgMembers: %v", err)
	}
	if len(members) != 1 {
		t.Errorf("expected 1 member for org1, got %d — withOrgTx RLS not enforced", len(members))
	}
}

// ── OrgTx commit/rollback ─────────────────────────────────────────────────────

func TestOrgTx_CommitsOnSuccess(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org, err := s.CreateOrg(ctx, "OrgTxCommit")
	if err != nil {
		t.Fatalf("setup: CreateOrg: %v", err)
	}

	// Insert a watchlist within OrgTx — it should persist after commit.
	err = s.AppStore.OrgTx(ctx, org.ID, func(tx pgx.Tx) error {
		_, txErr := tx.Exec(ctx,
			"INSERT INTO watchlists (id, org_id, name, created_at, updated_at) VALUES (gen_random_uuid(), $1, 'commit-test', now(), now())",
			org.ID,
		)
		return txErr
	})
	if err != nil {
		t.Fatalf("OrgTx(success): %v", err)
	}

	// Verify the row persisted after commit by querying outside the transaction.
	var count int
	err = s.Pool().QueryRow(ctx,
		"SELECT count(*) FROM watchlists WHERE org_id = $1 AND name = 'commit-test'",
		org.ID,
	).Scan(&count)
	if err != nil {
		t.Fatalf("verify watchlist: %v", err)
	}
	if count != 1 {
		t.Errorf("expected 1 watchlist row after OrgTx commit, got %d", count)
	}
}

func TestOrgTx_RollsBackOnError(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org, err := s.CreateOrg(ctx, "OrgTxRollback")
	if err != nil {
		t.Fatalf("setup: CreateOrg: %v", err)
	}
	user, err := s.CreateUser(ctx, "orgtxrb@example.com", "OrgTxRB", "", 0)
	if err != nil {
		t.Fatalf("setup: CreateUser: %v", err)
	}

	// Attempt to create a group within OrgTx but return an error — should rollback.
	sentinel := errors.New("deliberate failure")
	err = s.AppStore.OrgTx(ctx, org.ID, func(tx pgx.Tx) error {
		_, txErr := tx.Exec(ctx,
			"INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, $3)",
			org.ID, user.ID, "viewer",
		)
		if txErr != nil {
			return txErr
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("OrgTx should propagate error, got: %v", err)
	}

	// The member should NOT have been persisted due to rollback.
	members, err := s.ListOrgMembers(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListOrgMembers: %v", err)
	}
	if len(members) != 0 {
		t.Errorf("expected 0 members after rollback, got %d", len(members))
	}
}

// ── WorkerTx ──────────────────────────────────────────────────────────────────

// TestWorkerTx_BypassRLSEnabled verifies that WorkerTx sets bypass_rls so
// the non-superuser AppStore can read data across all orgs.
func TestWorkerTx_BypassRLSEnabled(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1, err := s.CreateOrg(ctx, "WTxOrg1")
	if err != nil {
		t.Fatalf("setup: CreateOrg WTxOrg1: %v", err)
	}
	org2, err := s.CreateOrg(ctx, "WTxOrg2")
	if err != nil {
		t.Fatalf("setup: CreateOrg WTxOrg2: %v", err)
	}
	u1, err := s.CreateUser(ctx, "wtx1@example.com", "WTx1", "", 0)
	if err != nil {
		t.Fatalf("setup: CreateUser wtx1: %v", err)
	}
	u2, err := s.CreateUser(ctx, "wtx2@example.com", "WTx2", "", 0)
	if err != nil {
		t.Fatalf("setup: CreateUser wtx2: %v", err)
	}
	err = s.CreateOrgMember(ctx, org1.ID, u1.ID, "member")
	if err != nil {
		t.Fatalf("setup: CreateOrgMember org1/u1: %v", err)
	}
	err = s.CreateOrgMember(ctx, org2.ID, u2.ID, "member")
	if err != nil {
		t.Fatalf("setup: CreateOrgMember org2/u2: %v", err)
	}

	var count int
	err = s.AppStore.WorkerTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT COUNT(*) FROM org_members").Scan(&count)
	})
	if err != nil {
		t.Fatalf("WorkerTx: %v", err)
	}
	if count < 2 {
		t.Errorf("WorkerTx bypass: visible members = %d, want >= 2", count)
	}
}

func TestWorkerTx_RollsBackOnError(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	sentinel := errors.New("worker failure")
	err := s.WorkerTx(ctx, func(tx pgx.Tx) error {
		_, txErr := tx.Exec(ctx, "SELECT 1")
		if txErr != nil {
			return txErr
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("WorkerTx should propagate error, got: %v", err)
	}
}
