// ABOUTME: Test of a scheduled report that runs while it has no channel to send to.
// ABOUTME: Its period counts as reported, so the first digest to a channel added later is not a backlog.
package notify_test

import (
	"context"
	"maps"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestWorker_Digest_RunWithoutChannelCounts(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestNoChannelOrg")

	due := time.Now().Add(-time.Hour).Truncate(time.Second)
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name: "DigestNoChannel", ScheduledTime: "10:00:00", Timezone: "UTC", NextRunAt: due, SendOnEmpty: true, Status: "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	makeDue := func(lastRun time.Time) {
		t.Helper()
		if _, err := s.DB().ExecContext(ctx,
			`UPDATE scheduled_reports SET next_run_at = $2, last_run_at = $3 WHERE id = $1`, report.ID, due, lastRun); err != nil {
			t.Fatalf("make the report due: %v", err)
		}
	}
	seed := func(id string, modified time.Time) {
		t.Helper()
		s.SeedTestCVE(t, id, "high", &testutil.SeedCVEOpts{DateModifiedCanonical: &modified})
	}

	const day = 24 * time.Hour
	makeDue(due.Add(-2 * day))
	seed("CVE-2026-3001", due.Add(-day))
	w := newTestWorker(s, plainHTTPClient(t), digestWorkerConfig)
	w.RunDigestOnce(ctx)
	if n := len(digestPayloads(t, ctx, s.DB(), report.ID)); n != 0 {
		t.Fatalf("a report without a channel made %d deliveries, want 0", n)
	}
	ran, err := s.GetScheduledReport(ctx, org.ID, report.ID)
	if err != nil || ran == nil {
		t.Fatalf("GetScheduledReport = %v, %v", ran, err)
	}
	if !ran.LastRunAt.Time.After(due) || !ran.NextRunAt.After(due) {
		t.Errorf("last_run_at %v and next_run_at %v, want both after the run at %v", ran.LastRunAt.Time, ran.NextRunAt, due)
	}

	channelID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "DigestLateChannel")
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, channelID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}
	makeDue(ran.LastRunAt.Time)
	seed("CVE-2026-3002", ran.LastRunAt.Time.Add(time.Millisecond))
	w.RunDigestOnce(ctx)
	if got, want := digestCVECounts(t, ctx, s.DB(), report.ID), map[string]int{"CVE-2026-3002": 1}; !maps.Equal(got, want) {
		t.Errorf("digests per CVE = %v, want %v: only the change since the run without a channel", got, want)
	}
}
