// ABOUTME: Tests of the store-level TestDB helpers: ingestion, membership, rules, suspension,
// ABOUTME: pending deliveries and the encryption sentinel, each read back through the store.
package testutil_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestMustIngest_StoresTheCVE(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	// The advisory ID differs from the CVE ID, so a helper that lost it (the
	// merge would then store the CVE ID in its place) fails.
	patch := feed.CanonicalPatch{
		CVEID: "CVE-2026-20001", SourceID: "GHSA-test-must-ingest",
		AffectedPackages: []feed.AffectedPackage{
			{Ecosystem: "npm", PackageName: "left-pad", Introduced: "1.0.0", Fixed: "1.3.0"},
		},
	}

	db.MustIngest(t, ctx, patch, "ghsa")

	if cve := db.MustGetCVE(t, ctx, patch.CVEID); cve == nil {
		t.Fatalf("CVE %s not stored", patch.CVEID)
	}
	sources, err := db.GetCVESources(ctx, patch.CVEID)
	if err != nil {
		t.Fatalf("GetCVESources: %v", err)
	}
	if len(sources) != 1 || sources[0].SourceName != "ghsa" || sources[0].SourceID != patch.SourceID {
		t.Errorf("cve_sources for %s = %+v, want one ghsa row with source ID %s", patch.CVEID, sources, patch.SourceID)
	}
}

func TestMustCreateOrgMember_AddsMembershipWithRole(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	org := db.MustCreateOrg(t, ctx, "membership")
	user := db.MustCreateUser(t, ctx, "member@cvert-ops.test", "Member", "", 0)

	db.MustCreateOrgMember(t, ctx, org.ID, user.ID, "admin")

	role, err := db.GetOrgMemberRole(ctx, org.ID, user.ID)
	if err != nil {
		t.Fatalf("GetOrgMemberRole: %v", err)
	}
	if role == nil {
		t.Fatal("no membership after MustCreateOrgMember, want role admin")
	}
	if *role != "admin" {
		t.Errorf("membership role = %q, want admin", *role)
	}
}

func TestMustCreateAlertRule_CreatesDraftRule(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	org := db.MustCreateOrg(t, ctx, "rules")

	created := db.MustCreateAlertRule(t, ctx, org.ID, "critical rule")

	rule, err := db.GetAlertRule(ctx, org.ID, created.ID)
	if err != nil {
		t.Fatalf("GetAlertRule: %v", err)
	}
	if rule == nil {
		t.Fatal("GetAlertRule returned no rule")
	}
	if rule.Name != "critical rule" || rule.Status != "draft" || rule.Logic != "and" {
		t.Errorf("rule = name %q status %q logic %q, want critical rule, draft, and", rule.Name, rule.Status, rule.Logic)
	}
	var conditions []map[string]string
	if err := json.Unmarshal(rule.Conditions, &conditions); err != nil {
		t.Fatalf("decode conditions %s: %v", rule.Conditions, err)
	}
	want := map[string]string{"field": "severity", "operator": "eq", "value": "critical"}
	if len(conditions) != 1 || len(conditions[0]) != len(want) ||
		conditions[0]["field"] != want["field"] || conditions[0]["operator"] != want["operator"] || conditions[0]["value"] != want["value"] {
		t.Errorf("conditions = %s, want exactly one %v", rule.Conditions, want)
	}
}

func TestSetOrgSuspended_SuspendsAndUnsuspends(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	org := db.MustCreateOrg(t, ctx, "suspension")
	suspended := func() bool {
		t.Helper()
		o, err := db.GetOrgByID(ctx, org.ID)
		if err != nil {
			t.Fatalf("GetOrgByID: %v", err)
		}
		if o == nil {
			t.Fatal("GetOrgByID returned no org")
		}
		return o.SuspendedAt.Valid
	}

	db.SetOrgSuspended(t, ctx, org.ID, true)
	if !suspended() {
		t.Fatal("org is not suspended after SetOrgSuspended(true)")
	}
	db.SetOrgSuspended(t, ctx, org.ID, false)
	if suspended() {
		t.Error("org is still suspended after SetOrgSuspended(false)")
	}
}

// newWebhookChannel creates a webhook channel with stand-in secret bytes; the
// store keeps the bytes it is given and never decrypts them.
func newWebhookChannel(t *testing.T, db *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name string) uuid.UUID {
	t.Helper()
	secret := make([]byte, 60)
	if _, err := rand.Read(secret); err != nil {
		t.Fatalf("secret bytes: %v", err)
	}
	row, err := db.CreateNotificationChannel(ctx, orgID, uuid.New(), name, "webhook",
		json.RawMessage(`{"url":"https://example.com/hook"}`), secret)
	if err != nil {
		t.Fatalf("CreateNotificationChannel(%q): %v", name, err)
	}
	return row.ID
}

func TestCountPendingDeliveries_CountsOnlyPendingForRuleAndChannel(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	org := db.MustCreateOrg(t, ctx, "deliveries")
	rule := db.MustCreateAlertRule(t, ctx, org.ID, "rule R")
	otherRule := db.MustCreateAlertRule(t, ctx, org.ID, "rule S")
	channel := newWebhookChannel(t, db, ctx, org.ID, "channel C")
	otherChannel := newWebhookChannel(t, db, ctx, org.ID, "channel D")
	payload := []byte(`{"cve_id":"CVE-2026-0001"}`)
	upsert := func(name string, f func(context.Context, uuid.UUID, uuid.UUID, uuid.UUID, []byte, int) error, ruleID, chanID uuid.UUID) {
		t.Helper()
		if err := f(ctx, org.ID, ruleID, chanID, payload, 0); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	// 1. An alert delivery for (R, C), claimed, so it is processing, not pending.
	upsert("UpsertDelivery (R, C)", db.UpsertDelivery, rule.ID, channel)
	db.ClaimUntilDeliveriesAttempted(t, ctx, func() {
		if _, err := db.ClaimPendingDeliveries(ctx, 10); err != nil {
			t.Fatalf("ClaimPendingDeliveries: %v", err)
		}
	})
	// 2. A pending alert and a pending resolution for (R, C), which batch apart.
	upsert("UpsertDelivery (R, C) again", db.UpsertDelivery, rule.ID, channel)
	upsert("UpsertResolutionDelivery (R, C)", db.UpsertResolutionDelivery, rule.ID, channel)
	// 3. Pending deliveries for (R, D) and (S, C), which the count must leave out.
	upsert("UpsertDelivery (R, D)", db.UpsertDelivery, rule.ID, otherChannel)
	upsert("UpsertDelivery (S, C)", db.UpsertDelivery, otherRule.ID, channel)

	if n := db.CountPendingDeliveries(t, ctx, rule.ID, channel); n != 2 {
		t.Errorf("CountPendingDeliveries(R, C) = %d, want 2 (the pending alert and resolution)", n)
	}
}

func TestReadEncryptionSentinel_ReadsTheStoredValue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatalf("key bytes: %v", err)
	}
	if err := db.AppStore.EnsureEncryptionSentinel(ctx, key, [32]byte{}); err != nil {
		t.Fatalf("EnsureEncryptionSentinel: %v", err)
	}
	// The sentinel's ciphertext has a random nonce, so the expected bytes are
	// read independently rather than recomputed.
	want, err := generated.New(db.DB()).GetSystemSetting(ctx, store.EncryptionSentinelSetting)
	if err != nil {
		t.Fatalf("GetSystemSetting: %v", err)
	}

	got := db.ReadEncryptionSentinel(t, ctx)

	if !bytes.Equal(got, want) {
		t.Errorf("ReadEncryptionSentinel = %x, want the stored %x", got, want)
	}
}
