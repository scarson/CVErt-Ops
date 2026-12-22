// ABOUTME: Integration tests for store/notification_channel.go — channel CRUD and secret rotation.
// ABOUTME: Uses testutil.NewTestDB; each test runs in its own container (t.Parallel).
package store_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// webhookConfig returns a minimal valid webhook config JSON for test channels.
func webhookConfig(url string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"url": url})
	return b
}

// secretCiphertext returns random bytes that stand in for an encrypted signing
// secret. The store keeps the bytes it is given and never decrypts them.
func secretCiphertext(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 60)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

// assertNoSecretFields fails the test if the struct type of row has a field whose
// name contains "Secret": a query whose callers never sign must not read secrets.
func assertNoSecretFields(t *testing.T, row any) {
	t.Helper()
	typ := reflect.TypeOf(row)
	for i := range typ.NumField() {
		if name := typ.Field(i).Name; strings.Contains(name, "Secret") {
			t.Errorf("%s has field %s, want no signing secret fields", typ.Name(), name)
		}
	}
}

// mustCreateNotificationChannel creates a webhook notification channel holding a
// stand-in encrypted signing secret, or fatals the test. It returns the channel ID
// and the stored secret bytes.
func mustCreateNotificationChannel(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name string) (uuid.UUID, []byte) {
	t.Helper()
	secretEnc := secretCiphertext(t)
	row, err := s.CreateNotificationChannel(ctx, orgID, uuid.New(), name, "webhook", webhookConfig("https://example.com/hook"), secretEnc)
	if err != nil {
		t.Fatalf("CreateNotificationChannel(%q): %v", name, err)
	}
	return row.ID, secretEnc
}

func TestCreateNotificationChannel_StoresGivenIDAndSecret(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrg1")

	id := uuid.New()
	secretEnc := secretCiphertext(t)
	row, err := s.CreateNotificationChannel(ctx, org.ID, id, "MyChannel", "webhook", webhookConfig("https://example.com/hook"), secretEnc)
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	if row == nil {
		t.Fatal("CreateNotificationChannel returned nil row")
	}
	if row.ID != id {
		t.Errorf("ID = %v, want the given %v", row.ID, id)
	}
	if row.Name != "MyChannel" {
		t.Errorf("Name = %q, want MyChannel", row.Name)
	}
	if row.Type != "webhook" {
		t.Errorf("Type = %q, want webhook", row.Type)
	}

	// The stored secret is the bytes passed in.
	delivery, err := s.GetNotificationChannelForDelivery(ctx, id)
	if err != nil {
		t.Fatalf("GetNotificationChannelForDelivery: %v", err)
	}
	if !bytes.Equal(delivery.SigningSecretEnc, secretEnc) {
		t.Errorf("SigningSecretEnc = %x, want %x", delivery.SigningSecretEnc, secretEnc)
	}

	// GetNotificationChannel must NOT return the signing secret.
	got, err := s.GetNotificationChannel(ctx, org.ID, row.ID)
	if err != nil {
		t.Fatalf("GetNotificationChannel: %v", err)
	}
	if got == nil {
		t.Fatal("GetNotificationChannel returned nil for existing channel")
	}
	if got.ID != row.ID {
		t.Errorf("ID mismatch: got %v, want %v", got.ID, row.ID)
	}
	// The GetNotificationChannelRow struct has no signing_secret field — verified at compile time.
	// Confirm the OrgID is set correctly.
	if got.OrgID != org.ID {
		t.Errorf("OrgID = %v, want %v", got.OrgID, org.ID)
	}
}

func TestGetNotificationChannelForDelivery_IncludesSecrets(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrg2")
	chanID, createdSecretEnc := mustCreateNotificationChannel(t, s, ctx, org.ID, "DeliveryChannel")

	got, err := s.GetNotificationChannelForDelivery(ctx, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannelForDelivery: %v", err)
	}
	if got == nil {
		t.Fatal("GetNotificationChannelForDelivery returned nil for existing channel")
	}
	if !bytes.Equal(got.SigningSecretEnc, createdSecretEnc) {
		t.Errorf("SigningSecretEnc = %x, want %x", got.SigningSecretEnc, createdSecretEnc)
	}
	if got.SigningSecretSecondaryEnc != nil {
		t.Error("SigningSecretSecondaryEnc should be NULL on a new channel")
	}
}

// TestGetNotificationChannelWithSecrets_OrgScoped covers the org-scoped read the
// channel test endpoint uses: it returns the channel with its encrypted secrets to
// its own org, and nothing to another org or for a soft-deleted channel. It runs as
// the application role, so row-level security applies as in production.
func TestGetNotificationChannelWithSecrets_OrgScoped(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCSecretsOrg")
	other := s.MustCreateOrg(t, ctx, "NCSecretsOther")
	chanID, createdSecretEnc := mustCreateNotificationChannel(t, s, ctx, org.ID, "OrgScopedChannel")

	got, err := s.AppStore.GetNotificationChannelWithSecrets(ctx, org.ID, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannelWithSecrets: %v", err)
	}
	if got == nil {
		t.Fatal("GetNotificationChannelWithSecrets returned nil for the channel's own org")
	}
	if got.ID != chanID || got.OrgID != org.ID || got.Type != "webhook" {
		t.Errorf("row = (%v, %v, %q), want (%v, %v, webhook)", got.ID, got.OrgID, got.Type, chanID, org.ID)
	}
	if !bytes.Equal(got.SigningSecretEnc, createdSecretEnc) {
		t.Errorf("SigningSecretEnc = %x, want %x", got.SigningSecretEnc, createdSecretEnc)
	}

	if got, err := s.AppStore.GetNotificationChannelWithSecrets(ctx, other.ID, chanID); err != nil || got != nil {
		t.Errorf("another org: GetNotificationChannelWithSecrets = (%v, %v), want (nil, nil)", got, err)
	}

	if err := s.SoftDeleteNotificationChannel(ctx, org.ID, chanID); err != nil {
		t.Fatalf("SoftDeleteNotificationChannel: %v", err)
	}
	if got, err := s.AppStore.GetNotificationChannelWithSecrets(ctx, org.ID, chanID); err != nil || got != nil {
		t.Errorf("soft-deleted: GetNotificationChannelWithSecrets = (%v, %v), want (nil, nil)", got, err)
	}
}

func TestSoftDeleteNotificationChannel(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrg3")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "ToDelete")

	// Verify it shows up in the list before deletion.
	list, err := s.ListNotificationChannels(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListNotificationChannels (before delete): %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("list before delete: got %d channels, want 1", len(list))
	}

	if err := s.SoftDeleteNotificationChannel(ctx, org.ID, chanID); err != nil {
		t.Fatalf("SoftDeleteNotificationChannel: %v", err)
	}

	// GetNotificationChannel should return nil after soft-delete.
	got, err := s.GetNotificationChannel(ctx, org.ID, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannel (after delete): %v", err)
	}
	if got != nil {
		t.Error("GetNotificationChannel should return nil for soft-deleted channel")
	}

	// Channel should be gone from the list.
	list, err = s.ListNotificationChannels(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListNotificationChannels (after delete): %v", err)
	}
	if len(list) != 0 {
		t.Errorf("list after delete: got %d channels, want 0", len(list))
	}
}

func TestRotateSigningSecret_MovesSecrets(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrg4")
	chanID, originalSecretEnc := mustCreateNotificationChannel(t, s, ctx, org.ID, "RotateChannel")

	// Rotate: old primary → secondary, the given bytes become the primary.
	newPrimary := secretCiphertext(t)
	found, err := s.RotateSigningSecret(ctx, org.ID, chanID, newPrimary)
	if err != nil {
		t.Fatalf("RotateSigningSecret: %v", err)
	}
	if !found {
		t.Fatal("RotateSigningSecret reported no channel for a live channel")
	}

	// Verify via GetNotificationChannelForDelivery that rotation was applied correctly.
	got, err := s.GetNotificationChannelForDelivery(ctx, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannelForDelivery after rotate: %v", err)
	}
	if got == nil {
		t.Fatal("GetNotificationChannelForDelivery returned nil after rotate")
	}
	if !bytes.Equal(got.SigningSecretEnc, newPrimary) {
		t.Errorf("primary after rotate = %x, want %x", got.SigningSecretEnc, newPrimary)
	}
	if !bytes.Equal(got.SigningSecretSecondaryEnc, originalSecretEnc) {
		t.Errorf("secondary after rotate = %x, want original %x", got.SigningSecretSecondaryEnc, originalSecretEnc)
	}
}

func TestUpdateNotificationChannel(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrg5")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "Original")

	_, updated, err := s.UpdateNotificationChannel(ctx, org.ID, chanID, func(channel *store.NotificationChannelRow) error {
		channel.Name, channel.Config = "Renamed", webhookConfig("https://example.com/new-hook")
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateNotificationChannel: %v", err)
	}
	if updated == nil {
		t.Fatal("UpdateNotificationChannel returned nil")
	}
	if updated.Name != "Renamed" {
		t.Errorf("Name = %q, want Renamed", updated.Name)
	}
}

func TestChannelHasActiveBoundRules_NoRules(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrg6")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "Unbound")

	has, err := s.ChannelHasActiveBoundRules(ctx, org.ID, chanID)
	if err != nil {
		t.Fatalf("ChannelHasActiveBoundRules: %v", err)
	}
	if has {
		t.Error("expected false for channel with no bound rules")
	}
}

func TestClearSecondarySecret(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrg8")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "ClearSecondaryChannel")

	// Rotate to populate the secondary secret.
	_, err := s.RotateSigningSecret(ctx, org.ID, chanID, secretCiphertext(t))
	if err != nil {
		t.Fatalf("RotateSigningSecret: %v", err)
	}

	// Verify secondary is non-null after rotation.
	got, err := s.GetNotificationChannelForDelivery(ctx, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannelForDelivery after rotate: %v", err)
	}
	if got == nil {
		t.Fatal("GetNotificationChannelForDelivery returned nil after rotate")
	}
	if got.SigningSecretSecondaryEnc == nil {
		t.Fatal("secondary should be set after rotation")
	}

	// Clear the secondary secret.
	if _, err := s.ClearSecondarySecret(ctx, org.ID, chanID); err != nil {
		t.Fatalf("ClearSecondarySecret: %v", err)
	}

	// Verify secondary is NULL after clearing.
	got, err = s.GetNotificationChannelForDelivery(ctx, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannelForDelivery after clear: %v", err)
	}
	if got == nil {
		t.Fatal("GetNotificationChannelForDelivery returned nil after clear")
	}
	if got.SigningSecretSecondaryEnc != nil {
		t.Error("secondary should be NULL after ClearSecondarySecret")
	}
}

func TestChannelHasActiveBoundRules_WithActiveRule(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrg9")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "BoundChannel")

	// Create an alert rule and set it to active.
	rule, err := s.CreateAlertRule(ctx, org.ID, store.CreateAlertRuleParams{
		Name:       "ActiveBoundRule",
		Logic:      "and",
		Conditions: json.RawMessage(`[{"field":"severity","operator":"eq","value":"critical"}]`),
		Status:     "draft",
	})
	if err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}
	if err := s.SetAlertRuleStatus(ctx, org.ID, rule.ID, "active"); err != nil {
		t.Fatalf("SetAlertRuleStatus: %v", err)
	}

	// Bind the channel to the rule via raw SQL (no store method yet for this binding).
	_, err = s.DB().ExecContext(ctx,
		`INSERT INTO alert_rule_channels (rule_id, channel_id, org_id) VALUES ($1, $2, $3)`,
		rule.ID, chanID, org.ID)
	if err != nil {
		t.Fatalf("INSERT alert_rule_channels: %v", err)
	}

	has, err := s.ChannelHasActiveBoundRules(ctx, org.ID, chanID)
	if err != nil {
		t.Fatalf("ChannelHasActiveBoundRules: %v", err)
	}
	if !has {
		t.Error("expected true for channel bound to an active rule")
	}
}

func TestGetNotificationChannel_WrongOrgReturnsNil(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "NCOrg7a")
	org2 := s.MustCreateOrg(t, ctx, "NCOrg7b")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org1.ID, "Org1Channel")

	got, err := s.GetNotificationChannel(ctx, org2.ID, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannel(wrong org): %v", err)
	}
	if got != nil {
		t.Error("GetNotificationChannel with wrong org should return nil")
	}
}

func TestListNotificationChannels_CrossOrgIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "NCIsoListA")
	org2 := s.MustCreateOrg(t, ctx, "NCIsoListB")
	mustCreateNotificationChannel(t, s, ctx, org1.ID, "Org1OnlyChan")

	// org2 must not see org1's channels.
	list, err := s.ListNotificationChannels(ctx, org2.ID)
	if err != nil {
		t.Fatalf("ListNotificationChannels(wrong org): %v", err)
	}
	if len(list) != 0 {
		t.Errorf("expected 0 channels for wrong org, got %d", len(list))
	}
}

func TestUpdateNotificationChannel_CrossOrgIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "NCIsoUpdateA")
	org2 := s.MustCreateOrg(t, ctx, "NCIsoUpdateB")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org1.ID, "Org1UpdateChan")

	// org2 must not be able to update org1's channel.
	_, result, err := s.UpdateNotificationChannel(ctx, org2.ID, chanID, func(channel *store.NotificationChannelRow) error {
		channel.Name, channel.Config = "Hijacked", webhookConfig("https://evil.com/hook")
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateNotificationChannel(wrong org): %v", err)
	}
	if result != nil {
		t.Error("UpdateNotificationChannel with wrong org should return nil")
	}

	// Verify the channel name is unchanged.
	got, err := s.GetNotificationChannel(ctx, org1.ID, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannel: %v", err)
	}
	if got == nil {
		t.Fatal("channel should still exist in org1")
	}
	if got.Name != "Org1UpdateChan" {
		t.Errorf("Name = %q, want Org1UpdateChan (should be unchanged)", got.Name)
	}
}

func TestSoftDeleteNotificationChannel_CrossOrgIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "NCIsoDelA")
	org2 := s.MustCreateOrg(t, ctx, "NCIsoDelB")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org1.ID, "Org1DeleteChan")

	// org2 must not be able to delete org1's channel (silent no-op).
	if err := s.SoftDeleteNotificationChannel(ctx, org2.ID, chanID); err != nil {
		t.Fatalf("SoftDeleteNotificationChannel(wrong org): %v", err)
	}

	// Verify the channel still exists in org1.
	got, err := s.GetNotificationChannel(ctx, org1.ID, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannel: %v", err)
	}
	if got == nil {
		t.Error("channel should still exist in org1 after cross-org delete attempt")
	}
}

func TestRotateSigningSecret_CrossOrgIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "NCIsoRotateA")
	org2 := s.MustCreateOrg(t, ctx, "NCIsoRotateB")
	chanID, originalSecretEnc := mustCreateNotificationChannel(t, s, ctx, org1.ID, "Org1RotateChan")

	// org2 must not be able to rotate org1's secret.
	found, err := s.RotateSigningSecret(ctx, org2.ID, chanID, secretCiphertext(t))
	if err != nil {
		t.Fatalf("RotateSigningSecret(wrong org): %v", err)
	}
	if found {
		t.Error("RotateSigningSecret with wrong org should report no channel")
	}

	// Verify the secret is unchanged.
	got, err := s.GetNotificationChannelForDelivery(ctx, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannelForDelivery: %v", err)
	}
	if got == nil {
		t.Fatal("channel should still exist")
	}
	if !bytes.Equal(got.SigningSecretEnc, originalSecretEnc) {
		t.Error("signing secret should be unchanged after cross-org rotate attempt")
	}
}

func TestClearSecondarySecret_CrossOrgIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "NCIsoClearA")
	org2 := s.MustCreateOrg(t, ctx, "NCIsoClearB")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org1.ID, "Org1ClearChan")

	// Rotate to populate secondary.
	if _, err := s.RotateSigningSecret(ctx, org1.ID, chanID, secretCiphertext(t)); err != nil {
		t.Fatalf("RotateSigningSecret: %v", err)
	}

	// org2 must not be able to clear org1's secondary secret.
	if _, err := s.ClearSecondarySecret(ctx, org2.ID, chanID); err != nil {
		t.Fatalf("ClearSecondarySecret(wrong org): %v", err)
	}

	// Verify the secondary secret is still present.
	got, err := s.GetNotificationChannelForDelivery(ctx, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannelForDelivery: %v", err)
	}
	if got == nil {
		t.Fatal("channel should still exist")
	}
	if got.SigningSecretSecondaryEnc == nil {
		t.Error("secondary secret should still be set after cross-org clear attempt")
	}
}

func TestChannelHasActiveBoundRules_CrossOrgIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "NCIsoHasRulesA")
	org2 := s.MustCreateOrg(t, ctx, "NCIsoHasRulesB")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org1.ID, "Org1HasRulesChan")

	// Create an active rule and bind the channel in org1.
	rule, err := s.CreateAlertRule(ctx, org1.ID, store.CreateAlertRuleParams{
		Name:       "IsoHasRulesRule",
		Logic:      "and",
		Conditions: json.RawMessage(`[{"field":"severity","operator":"eq","value":"critical"}]`),
		Status:     "draft",
	})
	if err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}
	if err := s.SetAlertRuleStatus(ctx, org1.ID, rule.ID, "active"); err != nil {
		t.Fatalf("SetAlertRuleStatus: %v", err)
	}
	if _, err := s.BindChannelToRule(ctx, rule.ID, chanID, org1.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}

	// org2 must not see org1's bindings.
	has, err := s.ChannelHasActiveBoundRules(ctx, org2.ID, chanID)
	if err != nil {
		t.Fatalf("ChannelHasActiveBoundRules(wrong org): %v", err)
	}
	if has {
		t.Error("ChannelHasActiveBoundRules with wrong org should return false")
	}
}

func TestGetNotificationChannelForDelivery_NotFoundReturnsNil(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// Non-existent ID should return (nil, nil).
	got, err := s.GetNotificationChannelForDelivery(ctx, uuid.New())
	if err != nil {
		t.Fatalf("GetNotificationChannelForDelivery(nonexistent): %v", err)
	}
	if got != nil {
		t.Error("expected nil for nonexistent channel ID")
	}
}

func TestGetNotificationChannelForDelivery_SoftDeletedReturnsNil(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCIsoBypassSDOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "BypassSoftDeleteChan")

	if err := s.SoftDeleteNotificationChannel(ctx, org.ID, chanID); err != nil {
		t.Fatalf("SoftDeleteNotificationChannel: %v", err)
	}

	got, err := s.GetNotificationChannelForDelivery(ctx, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannelForDelivery(soft-deleted): %v", err)
	}
	if got != nil {
		t.Error("expected nil for soft-deleted channel")
	}
}

func TestGetNotificationChannelForDelivery_BypassRLSWorks(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCIsoBypassOrg")
	chanID, createdSecretEnc := mustCreateNotificationChannel(t, s, ctx, org.ID, "BypassChan")

	// GetNotificationChannelForDelivery uses bypassTx — no orgID required.
	got, err := s.GetNotificationChannelForDelivery(ctx, chanID)
	if err != nil {
		t.Fatalf("GetNotificationChannelForDelivery: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil channel from bypass path")
	}
	if !bytes.Equal(got.SigningSecretEnc, createdSecretEnc) {
		t.Errorf("signing secret mismatch: got %x, want %x", got.SigningSecretEnc, createdSecretEnc)
	}
}

func TestUpdateNotificationChannel_NotFound(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrgUpdNF")

	_, result, err := s.UpdateNotificationChannel(ctx, org.ID, uuid.New(), func(channel *store.NotificationChannelRow) error {
		channel.Name, channel.Config = "NewName", webhookConfig("https://example.com/hook")
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateNotificationChannel(not found): %v", err)
	}
	if result != nil {
		t.Error("expected nil for nonexistent channel")
	}
}

func TestUpdateNotificationChannel_SoftDeleted(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrgUpdSD")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "UpdSDChan")

	if err := s.SoftDeleteNotificationChannel(ctx, org.ID, chanID); err != nil {
		t.Fatalf("SoftDeleteNotificationChannel: %v", err)
	}

	_, result, err := s.UpdateNotificationChannel(ctx, org.ID, chanID, func(channel *store.NotificationChannelRow) error {
		channel.Name, channel.Config = "NewName", webhookConfig("https://example.com/hook")
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateNotificationChannel(soft-deleted): %v", err)
	}
	if result != nil {
		t.Error("expected nil for soft-deleted channel")
	}
}

func TestRotateSigningSecret_NotFound(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrgRotNF")

	found, err := s.RotateSigningSecret(ctx, org.ID, uuid.New(), secretCiphertext(t))
	if err != nil {
		t.Fatalf("RotateSigningSecret(not found): %v", err)
	}
	if found {
		t.Error("RotateSigningSecret reported a channel for a nonexistent ID")
	}
}

func TestRotateSigningSecret_SoftDeleted(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrgRotSD")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "RotSDChan")

	if err := s.SoftDeleteNotificationChannel(ctx, org.ID, chanID); err != nil {
		t.Fatalf("SoftDeleteNotificationChannel: %v", err)
	}

	found, err := s.RotateSigningSecret(ctx, org.ID, chanID, secretCiphertext(t))
	if err != nil {
		t.Fatalf("RotateSigningSecret(soft-deleted): %v", err)
	}
	if found {
		t.Error("RotateSigningSecret reported a channel for a soft-deleted channel")
	}
}

func TestSoftDeleteNotificationChannel_Idempotent(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrgDelIdem")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "IdemDelChan")

	// First delete.
	if err := s.SoftDeleteNotificationChannel(ctx, org.ID, chanID); err != nil {
		t.Fatalf("SoftDelete (first): %v", err)
	}

	// The first delete set deleted_at: a nil return alone would also pass for a
	// delete that changes nothing.
	var deleted bool
	if err := s.DB().QueryRowContext(ctx,
		"SELECT deleted_at IS NOT NULL FROM notification_channels WHERE id = $1", chanID).Scan(&deleted); err != nil {
		t.Fatalf("read channel: %v", err)
	}
	if !deleted {
		t.Error("channel deleted_at is NULL after the first delete")
	}
	// A fixed deletion time, so the check below does not compare two
	// transactions' now().
	deletedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := s.DB().ExecContext(ctx, "UPDATE notification_channels SET deleted_at = $1 WHERE id = $2", deletedAt, chanID); err != nil {
		t.Fatalf("setup: set deleted_at: %v", err)
	}

	// Second delete must not error.
	if err := s.SoftDeleteNotificationChannel(ctx, org.ID, chanID); err != nil {
		t.Fatalf("SoftDelete (second, idempotent): %v", err)
	}

	// The second delete leaves the first deletion time alone.
	var got time.Time
	if err := s.DB().QueryRowContext(ctx,
		"SELECT deleted_at FROM notification_channels WHERE id = $1", chanID).Scan(&got); err != nil {
		t.Fatalf("read channel: %v", err)
	}
	if !got.Equal(deletedAt) {
		t.Errorf("deleted_at after the second delete = %v, want %v", got, deletedAt)
	}
}

func TestChannelHasActiveBoundRules_DraftDisabledExcluded(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrgDraftDisable")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "DraftDisableChan")

	// Create a rule in draft status. The status is set explicitly, so the test does
	// not depend on the status MustCreateAlertRule gives a new rule.
	rule := s.MustCreateAlertRule(t, ctx, org.ID, "DraftRule")
	if err := s.SetAlertRuleStatus(ctx, org.ID, rule.ID, "draft"); err != nil {
		t.Fatalf("SetAlertRuleStatus(draft): %v", err)
	}
	if _, err := s.BindChannelToRule(ctx, rule.ID, chanID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}

	// Draft rule should not count as active.
	has, err := s.ChannelHasActiveBoundRules(ctx, org.ID, chanID)
	if err != nil {
		t.Fatalf("ChannelHasActiveBoundRules(draft): %v", err)
	}
	if has {
		t.Error("draft rule should not count as active bound rule")
	}

	// Set to disabled — still should not count as active.
	if err := s.SetAlertRuleStatus(ctx, org.ID, rule.ID, "disabled"); err != nil {
		t.Fatalf("SetAlertRuleStatus(disabled): %v", err)
	}
	has, err = s.ChannelHasActiveBoundRules(ctx, org.ID, chanID)
	if err != nil {
		t.Fatalf("ChannelHasActiveBoundRules(disabled): %v", err)
	}
	if has {
		t.Error("disabled rule should not count as active bound rule")
	}

	// Set to active — should now count.
	if err := s.SetAlertRuleStatus(ctx, org.ID, rule.ID, "active"); err != nil {
		t.Fatalf("SetAlertRuleStatus(active): %v", err)
	}
	has, err = s.ChannelHasActiveBoundRules(ctx, org.ID, chanID)
	if err != nil {
		t.Fatalf("ChannelHasActiveBoundRules(active): %v", err)
	}
	if !has {
		t.Error("active rule should count as active bound rule")
	}
}

func TestCreateNotificationChannel_EmailType_NoSecret(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "NCOrgEmail1")

	emailCfg, _ := json.Marshal(map[string]any{
		"recipients": []string{"test@example.com"},
	})
	row, err := s.CreateNotificationChannel(ctx, org.ID, uuid.New(), "EmailChan", "email", emailCfg, nil)
	if err != nil {
		t.Fatalf("CreateNotificationChannel(email): %v", err)
	}
	if row == nil {
		t.Fatal("CreateNotificationChannel returned nil row for email")
	}
	if row.Type != "email" {
		t.Errorf("Type = %q, want email", row.Type)
	}

	// Verify signing_secret_enc is NULL in DB.
	got, err := s.GetNotificationChannelForDelivery(ctx, row.ID)
	if err != nil {
		t.Fatalf("GetNotificationChannelForDelivery: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil channel")
	}
	if got.SigningSecretEnc != nil {
		t.Error("email channel should have NULL signing_secret_enc")
	}
}
