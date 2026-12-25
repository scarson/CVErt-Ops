// ABOUTME: Must-style test helpers that call t.Fatalf on error instead of returning errors.
// ABOUTME: Eliminates the widespread `x, _ := s.Create*(...)` anti-pattern in test setup code.
package testutil

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// MustCreateOrg creates an org or fatals the test.
func (tdb *TestDB) MustCreateOrg(t *testing.T, ctx context.Context, name string) *generated.Organization {
	t.Helper()
	org, err := tdb.CreateOrg(ctx, name)
	if err != nil {
		t.Fatalf("setup: CreateOrg(%q): %v", name, err)
	}
	return org
}

// MustCreateUser creates a user or fatals the test.
func (tdb *TestDB) MustCreateUser(t *testing.T, ctx context.Context, email, displayName, passwordHash string, hashVersion int) *generated.User {
	t.Helper()
	user, err := tdb.CreateUser(ctx, email, displayName, passwordHash, hashVersion)
	if err != nil {
		t.Fatalf("setup: CreateUser(%q): %v", email, err)
	}
	return user
}

// SetFirstSiteAdmin gives the user the site admin role with SQL, as an operator does
// (docs/deployment/getting-started.md §5), whether or not the user is the installation's first.
// It returns an error if another user holds the role.
func (tdb *TestDB) SetFirstSiteAdmin(ctx context.Context, userID uuid.UUID) error {
	tag, err := tdb.Pool().Exec(ctx, "UPDATE users SET is_site_admin = true WHERE id = $1", userID)
	if err != nil {
		return fmt.Errorf("set site admin: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("set site admin: no user %s", userID)
	}
	return nil
}

// MustCreateGroup creates a group or fatals the test.
func (tdb *TestDB) MustCreateGroup(t *testing.T, ctx context.Context, orgID uuid.UUID, name, description string) *generated.Group {
	t.Helper()
	group, err := tdb.CreateGroup(ctx, orgID, name, description)
	if err != nil {
		t.Fatalf("setup: CreateGroup(%q): %v", name, err)
	}
	return group
}

// MustGetCVE gets a CVE by ID or fatals the test.
func (tdb *TestDB) MustGetCVE(t *testing.T, ctx context.Context, cveID string) *generated.CVE {
	t.Helper()
	cve, err := tdb.GetCVE(ctx, cveID)
	if err != nil {
		t.Fatalf("setup: GetCVE(%q): %v", cveID, err)
	}
	return cve
}

// MustIngest merges one patch from source through the real merge pipeline, on
// the superuser store, or fatals the test.
func (tdb *TestDB) MustIngest(t testing.TB, ctx context.Context, patch feed.CanonicalPatch, source string) {
	t.Helper()
	if err := merge.Ingest(ctx, tdb.Store, patch, source); err != nil {
		t.Fatalf("setup: Ingest(%s, source %s, advisory %s): %v", patch.CVEID, source, patch.SourceID, err)
	}
}

// MustCreateOrgMember adds an existing user to an org with the given role, on
// the superuser store, or fatals the test. A user who is already a member keeps the existing role:
// CreateOrgMember inserts with ON CONFLICT DO NOTHING.
func (tdb *TestDB) MustCreateOrgMember(t testing.TB, ctx context.Context, orgID, userID uuid.UUID, role string) {
	t.Helper()
	if err := tdb.CreateOrgMember(ctx, orgID, userID, role); err != nil {
		t.Fatalf("setup: CreateOrgMember(org %s, user %s, %s): %v", orgID, userID, role, err)
	}
}

// MustCreateAlertRule creates a draft rule matching critical-severity CVEs, on
// the superuser store, or fatals the test.
func (tdb *TestDB) MustCreateAlertRule(t testing.TB, ctx context.Context, orgID uuid.UUID, name string) *store.AlertRuleRow {
	t.Helper()
	r, err := tdb.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{
		Name:       name,
		Logic:      "and",
		Conditions: json.RawMessage(`[{"field":"severity","operator":"eq","value":"critical"}]`),
		Status:     "draft",
	})
	if err != nil {
		t.Fatalf("setup: CreateAlertRule(%q): %v", name, err)
	}
	return r
}

// MustRecordRuleRun records a run of the rule on the batch path that started at startedAt,
// on the superuser store, or fatals the test. A run with status "running" is left without
// its outcome, as by a process that stopped. No store method sets the start of a run, so
// that is raw SQL.
func (tdb *TestDB) MustRecordRuleRun(t testing.TB, ctx context.Context, orgID, ruleID uuid.UUID, status string, startedAt time.Time) uuid.UUID {
	t.Helper()
	run, err := tdb.InsertAlertRuleRun(ctx, ruleID, orgID, "batch")
	if err != nil {
		t.Fatalf("setup: InsertAlertRuleRun: %v", err)
	}
	if status != "running" {
		if err := tdb.UpdateAlertRuleRun(ctx, run.ID, status, 1, 0, nil); err != nil {
			t.Fatalf("setup: UpdateAlertRuleRun(%q): %v", status, err)
		}
	}
	if _, err := tdb.DB().ExecContext(ctx, `UPDATE alert_rule_runs SET started_at = $2 WHERE id = $1`, run.ID, startedAt); err != nil {
		t.Fatalf("setup: set start of run: %v", err)
	}
	return run.ID
}

// FirePayload returns the delivery payload of a fire of cveID with no score, severity or
// description, for a test that records an alert event and does not look at its delivery.
// RecordAlertEvent refuses a deliverable fire without a payload.
func FirePayload(cveID string) json.RawMessage {
	payload, err := json.Marshal(store.NewCVESnapshot(cveID, sql.NullString{},
		sql.NullFloat64{}, sql.NullFloat64{}, sql.NullFloat64{}, "", false, false))
	if err != nil {
		panic(fmt.Sprintf("marshal payload of %s: %v", cveID, err)) // the snapshot holds only strings, numbers and booleans
	}
	return payload
}

// SetOrgSuspended suspends or unsuspends an org through AdminPatchOrg, the path
// production takes, on the superuser store, or fatals the test.
func (tdb *TestDB) SetOrgSuspended(t testing.TB, ctx context.Context, orgID uuid.UUID, suspended bool) {
	t.Helper()
	if _, err := tdb.AdminPatchOrg(ctx, orgID, store.AdminPatchOrgParams{Suspend: &suspended}); err != nil {
		t.Fatalf("setup: set org %s suspended=%v: %v", orgID, suspended, err)
	}
}

// CountPendingDeliveries counts the pending notification deliveries of one rule
// on one channel, reading through the superuser store's *sql.DB.
func (tdb *TestDB) CountPendingDeliveries(t testing.TB, ctx context.Context, ruleID, channelID uuid.UUID) int {
	t.Helper()
	var count int
	if err := tdb.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM notification_deliveries WHERE rule_id=$1 AND channel_id=$2 AND status='pending'`,
		ruleID, channelID,
	).Scan(&count); err != nil {
		t.Fatalf("setup: count pending deliveries: %v", err)
	}
	return count
}

// ReadEncryptionSentinel returns the stored encryption sentinel's bytes, read
// through the superuser pool.
func (tdb *TestDB) ReadEncryptionSentinel(t testing.TB, ctx context.Context) []byte {
	t.Helper()
	var value []byte
	if err := tdb.Pool().QueryRow(ctx,
		"SELECT value FROM system_settings WHERE key = $1", store.EncryptionSentinelSetting,
	).Scan(&value); err != nil {
		t.Fatalf("setup: read encryption sentinel: %v", err)
	}
	return value
}

// SetMFASettings returns an edit for UpdateOrgMFASettings that sets every MFA setting.
func SetMFASettings(requiredAll, rememberDeviceAllowed bool, rememberDeviceDays int32) func(*generated.Organization) error {
	return func(org *generated.Organization) error {
		org.MfaRequiredAll = requiredAll
		org.MfaRememberDeviceAllowed = rememberDeviceAllowed
		org.MfaRememberDeviceDays = rememberDeviceDays
		return nil
	}
}
