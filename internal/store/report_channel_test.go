// ABOUTME: Integration tests for store/report_channel.go — report ↔ channel M:M binding ops.
// ABOUTME: Uses testutil.NewTestDB; each test runs in its own container (t.Parallel).
package store_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestBindChannelToReport(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RCOrg1")
	report := mustCreateScheduledReport(t, s, ctx, org.ID, "BindReport")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "BindChan")

	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}

	// Idempotent: second bind should not error.
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanID); err != nil {
		t.Fatalf("BindChannelToReport (idempotent): %v", err)
	}

	exists, err := s.ReportChannelBindingExists(ctx, org.ID, report.ID, chanID)
	if err != nil {
		t.Fatalf("ReportChannelBindingExists: %v", err)
	}
	if !exists {
		t.Error("expected binding to exist")
	}
}

func TestUnbindChannelFromReport(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RCOrg2")
	report := mustCreateScheduledReport(t, s, ctx, org.ID, "UnbindReport")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "UnbindChan")

	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}
	if _, err := s.UnbindChannelFromReport(ctx, org.ID, report.ID, chanID); err != nil {
		t.Fatalf("UnbindChannelFromReport: %v", err)
	}

	exists, err := s.ReportChannelBindingExists(ctx, org.ID, report.ID, chanID)
	if err != nil {
		t.Fatalf("ReportChannelBindingExists: %v", err)
	}
	if exists {
		t.Error("expected binding to not exist after unbind")
	}
}

func TestListChannelsForReport(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RCOrg3")
	report := mustCreateScheduledReport(t, s, ctx, org.ID, "ListReport")
	chanID1, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "ListChan1")
	chanID2, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "ListChan2")

	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanID1); err != nil {
		t.Fatalf("BindChannelToReport 1: %v", err)
	}
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanID2); err != nil {
		t.Fatalf("BindChannelToReport 2: %v", err)
	}

	list, err := s.ListChannelsForReport(ctx, org.ID, report.ID)
	if err != nil {
		t.Fatalf("ListChannelsForReport: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 channels, got %d", len(list))
	}
}

func TestListChannelsForReport_ExcludesDeleted(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RCOrg4")
	report := mustCreateScheduledReport(t, s, ctx, org.ID, "DelChanReport")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "DelChan")

	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}
	// Soft-delete the channel.
	if err := s.SoftDeleteNotificationChannel(ctx, org.ID, chanID); err != nil {
		t.Fatalf("SoftDeleteNotificationChannel: %v", err)
	}

	list, err := s.ListChannelsForReport(ctx, org.ID, report.ID)
	if err != nil {
		t.Fatalf("ListChannelsForReport: %v", err)
	}
	if len(list) != 0 {
		t.Errorf("expected 0 channels after soft-delete, got %d", len(list))
	}
}

func TestListActiveChannelsForDigest(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RCOrg5")
	report := mustCreateScheduledReport(t, s, ctx, org.ID, "DigestReport")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "DigestChan")

	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}

	list, err := s.ListActiveChannelsForDigest(ctx, org.ID, report.ID)
	if err != nil {
		t.Fatalf("ListActiveChannelsForDigest: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 channel, got %d", len(list))
	}
	if list[0].ID != chanID {
		t.Errorf("channel ID = %v, want %v", list[0].ID, chanID)
	}
	// Config should be valid JSON.
	if !json.Valid(list[0].Config) {
		t.Error("config is not valid JSON")
	}
}

// mustBindReportToOtherOrgChannel inserts a binding of the org's report to channelID, a
// channel of another org. The bind handler refuses a channel of another org, and the
// schema does not: the binding's foreign key names the channel by ID alone. The insert
// goes through the superuser pool, the only way a test can build the state.
func mustBindReportToOtherOrgChannel(t *testing.T, ctx context.Context, s *testutil.TestDB, orgID, reportID, channelID uuid.UUID) {
	t.Helper()
	if _, err := s.DB().ExecContext(ctx,
		`INSERT INTO report_channels (report_id, channel_id, org_id) VALUES ($1, $2, $3)`,
		reportID, channelID, orgID); err != nil {
		t.Fatalf("bind report %s to channel %s of another org: %v", reportID, channelID, err)
	}
}

// TestListChannelsForReport_LeavesOutOtherOrgChannel binds a report to a channel of its
// own org and, with a binding row the API refuses to create, to a channel of another org.
// The superuser store is not filtered by row-level security, so the call checks the
// query's own org condition: it returns only the channel of the report's org.
func TestListChannelsForReport_LeavesOutOtherOrgChannel(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RCOtherOrgChanA")
	other := s.MustCreateOrg(t, ctx, "RCOtherOrgChanB")
	report := mustCreateScheduledReport(t, s, ctx, org.ID, "OtherOrgChanReport")
	own, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "RCOtherOrgChanOwn")
	foreign, _ := mustCreateNotificationChannel(t, s, ctx, other.ID, "RCOtherOrgChanForeign")
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, own); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}
	mustBindReportToOtherOrgChannel(t, ctx, s, org.ID, report.ID, foreign)

	channels, err := s.ListChannelsForReport(ctx, org.ID, report.ID)
	if err != nil {
		t.Fatalf("ListChannelsForReport: %v", err)
	}
	if len(channels) != 1 || channels[0].ID != own {
		ids := make([]uuid.UUID, len(channels))
		for i, c := range channels {
			ids[i] = c.ID
		}
		t.Errorf("ListChannelsForReport = %v, want only the report's org's channel %s (not %s)", ids, own, foreign)
	}
}

// TestListActiveChannelsForDigest_LeavesOutOtherOrgChannel binds a report to a channel of
// its own org and, with a binding row the API refuses to create, to a channel of another
// org. The call runs with row-level security bypassed, so only the query's org condition
// keeps the other org's channel out: it returns only the channel of the report's org.
func TestListActiveChannelsForDigest_LeavesOutOtherOrgChannel(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RCDigestOtherOrgChanA")
	other := s.MustCreateOrg(t, ctx, "RCDigestOtherOrgChanB")
	report := mustCreateScheduledReport(t, s, ctx, org.ID, "DigestOtherOrgChanReport")
	own, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "RCDigestOtherOrgChanOwn")
	foreign, _ := mustCreateNotificationChannel(t, s, ctx, other.ID, "RCDigestOtherOrgChanForeign")
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, own); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}
	mustBindReportToOtherOrgChannel(t, ctx, s, org.ID, report.ID, foreign)

	channels, err := s.ListActiveChannelsForDigest(ctx, org.ID, report.ID)
	if err != nil {
		t.Fatalf("ListActiveChannelsForDigest: %v", err)
	}
	if len(channels) != 1 || channels[0].ID != own {
		ids := make([]uuid.UUID, len(channels))
		for i, c := range channels {
			ids[i] = c.ID
		}
		t.Errorf("ListActiveChannelsForDigest = %v, want only the report's org's channel %s (not %s)", ids, own, foreign)
	}
}

func TestReportChannelBindingExists_NotFound(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RCOrg6")

	exists, err := s.ReportChannelBindingExists(ctx, org.ID, uuid.New(), uuid.New())
	if err != nil {
		t.Fatalf("ReportChannelBindingExists: %v", err)
	}
	if exists {
		t.Error("expected false for nonexistent binding")
	}
}

func TestReportChannel_CrossOrgIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "RCIsoA")
	org2 := s.MustCreateOrg(t, ctx, "RCIsoB")
	report := mustCreateScheduledReport(t, s, ctx, org1.ID, "IsoReport")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org1.ID, "IsoChan")

	if _, err := s.BindChannelToReport(ctx, org1.ID, report.ID, chanID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}

	// org2 cannot see org1's report channels.
	list, err := s.ListChannelsForReport(ctx, org2.ID, report.ID)
	if err != nil {
		t.Fatalf("ListChannelsForReport(wrong org): %v", err)
	}
	if len(list) != 0 {
		t.Errorf("expected 0 channels for wrong org, got %d", len(list))
	}

	// org2 cannot check binding existence for org1's report.
	exists, err := s.ReportChannelBindingExists(ctx, org2.ID, report.ID, chanID)
	if err != nil {
		t.Fatalf("ReportChannelBindingExists(wrong org): %v", err)
	}
	if exists {
		t.Error("binding should not be visible to wrong org")
	}

	// org2 unbind is a no-op (binding unaffected).
	if unbound, err := s.UnbindChannelFromReport(ctx, org2.ID, report.ID, chanID); err != nil || unbound {
		t.Fatalf("UnbindChannelFromReport(wrong org) = (%v, %v), want (false, nil)", unbound, err)
	}
	exists, err = s.ReportChannelBindingExists(ctx, org1.ID, report.ID, chanID)
	if err != nil {
		t.Fatalf("ReportChannelBindingExists after cross-org unbind: %v", err)
	}
	if !exists {
		t.Error("binding should still exist after cross-org unbind attempt")
	}

	// org2 bind attempt — different org_id in join table, should not affect org1.
	if _, err := s.BindChannelToReport(ctx, org2.ID, report.ID, chanID); err != nil {
		t.Fatalf("BindChannelToReport(wrong org): %v", err)
	}
	// org1 should still have exactly 1 binding visible.
	list, err = s.ListChannelsForReport(ctx, org1.ID, report.ID)
	if err != nil {
		t.Fatalf("ListChannelsForReport(org1): %v", err)
	}
	if len(list) != 1 {
		t.Errorf("org1 should still see 1 channel, got %d", len(list))
	}
}

// TestListActiveChannelsForDigest_ReturnsChannel checks the digest row, and that its
// type has no signing secret fields: the digest runner does not read them, so the
// query must not select them.
func TestListActiveChannelsForDigest_ReturnsChannel(t *testing.T) {
	t.Parallel()
	assertNoSecretFields(t, generated.ListActiveChannelsForDigestRow{})
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RCSecretOrg")
	report := mustCreateScheduledReport(t, s, ctx, org.ID, "SecretReport")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "SecretChan")

	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}

	list, err := s.ListActiveChannelsForDigest(ctx, org.ID, report.ID)
	if err != nil {
		t.Fatalf("ListActiveChannelsForDigest: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 channel, got %d", len(list))
	}

	if list[0].ID != chanID {
		t.Errorf("ID = %v, want %v", list[0].ID, chanID)
	}
	if list[0].Type != "webhook" {
		t.Errorf("Type = %q, want webhook", list[0].Type)
	}
	if !strings.Contains(string(list[0].Config), "https://example.com/hook") {
		t.Errorf("Config = %s, want the channel's stored config", list[0].Config)
	}
}
