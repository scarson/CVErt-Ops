// ABOUTME: Integration tests for SCIM config store methods.
// ABOUTME: Uses testutil.NewTestDB; each test runs in its own container (t.Parallel).
package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/stretchr/testify/require"
)

// scimSetup creates an org and SSO connection for SCIM config tests.
func scimSetup(t *testing.T, db *testutil.TestDB, ctx context.Context, orgName string) (orgID, ssoConnID uuid.UUID) {
	t.Helper()
	org := db.MustCreateOrg(t, ctx, orgName)
	conn, err := db.CreateSSOConnection(ctx, org.ID, orgName+" IdP", "https://idp.example.com/"+orgName, "client-"+orgName, []byte("enc"), nil, true)
	require.NoError(t, err)
	return org.ID, conn.ID
}

// backdateSCIMConfig moves the org's SCIM config timestamps an hour into the past
// and returns the row as stored, so a later update's updated_at is after the
// baseline's whatever the clock does between transactions.
func backdateSCIMConfig(t *testing.T, db *testutil.TestDB, ctx context.Context, orgID uuid.UUID) *store.SCIMConfigRow {
	t.Helper()
	res, err := db.DB().ExecContext(ctx, `UPDATE scim_configs
		SET created_at = created_at - interval '1 hour', updated_at = updated_at - interval '1 hour'
		WHERE org_id = $1`, orgID)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.Equal(t, int64(1), n, "backdated SCIM config rows")
	baseline, err := db.GetSCIMConfig(ctx, orgID)
	require.NoError(t, err)
	require.NotNil(t, baseline)
	return baseline
}

// requireRecent fails the test unless ts is within ten minutes of the database's
// clock, before or after. With a backdated baseline, an ordering check alone also
// passes for a timestamp written from an old or a future value; this check rejects
// both, and still tolerates the clock steps that make comparisons across
// transactions unreliable.
func requireRecent(t *testing.T, db *testutil.TestDB, ctx context.Context, ts time.Time, what string) {
	t.Helper()
	var recent bool
	require.NoError(t, db.DB().QueryRowContext(ctx,
		"SELECT $1::timestamptz BETWEEN now() - interval '10 minutes' AND now() + interval '10 minutes'", ts).Scan(&recent))
	require.True(t, recent, "%s = %v, want within ten minutes of the database clock", what, ts)
}

func TestCreateSCIMConfig(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ssoConnID := scimSetup(t, db, ctx, "SCIMCreate")

	cfg, err := db.CreateSCIMConfig(ctx, orgID, ssoConnID, true, "hash123", "cvrt_", "viewer")
	require.NoError(t, err)
	require.NotNil(t, cfg)
	require.Equal(t, orgID, cfg.OrgID)
	require.Equal(t, ssoConnID, cfg.SsoConnectionID)
	require.True(t, cfg.Enabled)
	require.Equal(t, "hash123", cfg.TokenHash)
	require.Equal(t, "cvrt_", cfg.TokenPrefix)
	require.Equal(t, "viewer", cfg.DefaultRole)
	require.False(t, cfg.CreatedAt.IsZero())
}

func TestCreateSCIMConfig_Duplicate(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ssoConnID := scimSetup(t, db, ctx, "SCIMDup")

	_, err := db.CreateSCIMConfig(ctx, orgID, ssoConnID, true, "hash1", "cvrt_", "viewer")
	require.NoError(t, err)

	_, err = db.CreateSCIMConfig(ctx, orgID, ssoConnID, true, "hash2", "cvrt_", "viewer")
	require.Error(t, err)
}

func TestGetSCIMConfigByTokenHash(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ssoConnID := scimSetup(t, db, ctx, "SCIMTokenHash")

	_, err := db.CreateSCIMConfig(ctx, orgID, ssoConnID, true, "known_hash", "cvrt_", "member")
	require.NoError(t, err)

	cfg, err := db.LookupSCIMConfigByTokenHash(ctx, "known_hash")
	require.NoError(t, err)
	require.NotNil(t, cfg)
	require.Equal(t, orgID, cfg.OrgID)
	require.True(t, cfg.Enabled)

	// Non-existent hash returns nil, nil.
	cfg, err = db.LookupSCIMConfigByTokenHash(ctx, "nonexistent_hash")
	require.NoError(t, err)
	require.Nil(t, cfg)
}

func TestGetSCIMConfigByOrgID(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ssoConnID := scimSetup(t, db, ctx, "SCIMGetOrg")

	_, err := db.CreateSCIMConfig(ctx, orgID, ssoConnID, false, "hash_org", "cvrt_", "viewer")
	require.NoError(t, err)

	cfg, err := db.GetSCIMConfig(ctx, orgID)
	require.NoError(t, err)
	require.NotNil(t, cfg)
	require.Equal(t, orgID, cfg.OrgID)
	require.Equal(t, "hash_org", cfg.TokenHash)

	// Random UUID returns nil, nil.
	cfg, err = db.GetSCIMConfig(ctx, uuid.New())
	require.NoError(t, err)
	require.Nil(t, cfg)
}

func TestGetSCIMConfigBySSOConnectionID(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ssoConnID := scimSetup(t, db, ctx, "SCIMGetSSO")

	_, err := db.CreateSCIMConfig(ctx, orgID, ssoConnID, true, "hash_sso", "cvrt_", "viewer")
	require.NoError(t, err)

	cfg, err := db.LookupSCIMConfigBySSOConnectionID(ctx, ssoConnID)
	require.NoError(t, err)
	require.NotNil(t, cfg)
	require.Equal(t, orgID, cfg.OrgID)
	require.Equal(t, ssoConnID, cfg.SsoConnectionID)

	// Non-existent returns nil, nil.
	cfg, err = db.LookupSCIMConfigBySSOConnectionID(ctx, uuid.New())
	require.NoError(t, err)
	require.Nil(t, cfg)
}

func TestUpdateSCIMConfig(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ssoConnID := scimSetup(t, db, ctx, "SCIMUpdate")

	_, err := db.CreateSCIMConfig(ctx, orgID, ssoConnID, false, "hash_upd", "cvrt_", "viewer")
	require.NoError(t, err)
	baseline := backdateSCIMConfig(t, db, ctx, orgID)

	before, after, err := db.UpdateSCIMConfig(ctx, orgID, func(cfg *store.SCIMConfigRow) error {
		cfg.Enabled, cfg.DefaultRole = true, "member"
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, baseline, before)

	cfg, err := db.GetSCIMConfig(ctx, orgID)
	require.NoError(t, err)
	require.Equal(t, after, cfg)
	require.True(t, cfg.Enabled)
	require.Equal(t, "member", cfg.DefaultRole)
	require.True(t, cfg.UpdatedAt.After(baseline.UpdatedAt), "updated_at %v, want after %v", cfg.UpdatedAt, baseline.UpdatedAt)
	requireRecent(t, db, ctx, cfg.UpdatedAt, "updated_at")
}

func TestUpdateSCIMConfigToken(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ssoConnID := scimSetup(t, db, ctx, "SCIMRotate")

	_, err := db.CreateSCIMConfig(ctx, orgID, ssoConnID, true, "old_hash", "old_", "viewer")
	require.NoError(t, err)
	baseline := backdateSCIMConfig(t, db, ctx, orgID)

	err = db.RotateSCIMToken(ctx, orgID, "new_hash", "new_")
	require.NoError(t, err)

	cfg, err := db.GetSCIMConfig(ctx, orgID)
	require.NoError(t, err)
	require.NotNil(t, cfg)
	require.Equal(t, "new_hash", cfg.TokenHash)
	require.Equal(t, "new_", cfg.TokenPrefix)
	require.True(t, cfg.UpdatedAt.After(baseline.UpdatedAt), "updated_at %v, want after %v", cfg.UpdatedAt, baseline.UpdatedAt)
	requireRecent(t, db, ctx, cfg.UpdatedAt, "updated_at")
}

func TestDeleteSCIMConfig(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ssoConnID := scimSetup(t, db, ctx, "SCIMDelete")

	_, err := db.CreateSCIMConfig(ctx, orgID, ssoConnID, true, "hash_del", "cvrt_", "viewer")
	require.NoError(t, err)

	err = db.DeleteSCIMConfig(ctx, orgID)
	require.NoError(t, err)

	cfg, err := db.GetSCIMConfig(ctx, orgID)
	require.NoError(t, err)
	require.Nil(t, cfg)
}

func TestSCIMConfig_RLSIsolation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgA, ssoConnA := scimSetup(t, db, ctx, "SCIMRLSA")
	orgB, ssoConnB := scimSetup(t, db, ctx, "SCIMRLSB")

	// Create configs via superuser store.
	_, err := db.CreateSCIMConfig(ctx, orgA, ssoConnA, true, "hash_a", "a_", "viewer")
	require.NoError(t, err)
	_, err = db.CreateSCIMConfig(ctx, orgB, ssoConnB, true, "hash_b", "b_", "member")
	require.NoError(t, err)

	// Query via AppStore (subject to RLS) — org A should only see its own.
	cfgA, err := db.AppStore.GetSCIMConfig(ctx, orgA)
	require.NoError(t, err)
	require.NotNil(t, cfgA)
	require.Equal(t, orgA, cfgA.OrgID)

	// Query via AppStore — org B should only see its own.
	cfgB, err := db.AppStore.GetSCIMConfig(ctx, orgB)
	require.NoError(t, err)
	require.NotNil(t, cfgB)
	require.Equal(t, orgB, cfgB.OrgID)
}
