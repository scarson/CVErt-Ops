// ABOUTME: Integration tests for Dispatcher.Fanout and RecoverFanout — delivery of an event's stored payload, retirement, debounce and write failure.
// ABOUTME: Uses testutil.NewTestDB; each test runs against a real Postgres testcontainer.
package notify_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/epss"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// countPendingDeliveries counts pending delivery rows for a (rule_id, channel_id) pair.
func countPendingDeliveries(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID, chanID uuid.UUID) int {
	t.Helper()
	var count int
	row := s.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM notification_deliveries WHERE rule_id=$1 AND channel_id=$2 AND status='pending'`,
		ruleID, chanID)
	if err := row.Scan(&count); err != nil {
		t.Fatalf("countPendingDeliveries: %v", err)
	}
	return count
}

// applyEPSSScore gives the CVE an EPSS score through the EPSS adapter, served a one-row
// feed by an httptest server.
func applyEPSSScore(t *testing.T, s *testutil.TestDB, ctx context.Context, cveID string, score float64) {
	t.Helper()
	var csv bytes.Buffer
	gz := gzip.NewWriter(&csv)
	fmt.Fprintf(gz, "#model_version:v2025.03.14,score_date:%s\ncve,epss,percentile\n%s,%f,0.5\n",
		time.Now().UTC().Format(time.RFC3339), cveID, score)
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip EPSS fixture: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(csv.Bytes())
	}))
	defer srv.Close()
	client := &http.Client{
		Transport: testutil.NewURLRewriteTransport("https://epss.empiricalsecurity.com", srv.URL, http.DefaultTransport),
	}
	if _, err := epss.New(client).Apply(ctx, s.DB(), nil); err != nil {
		t.Fatalf("EPSS Apply: %v", err)
	}
	row, err := s.GetCVESnapshot(ctx, cveID)
	if err != nil || row == nil {
		t.Fatalf("GetCVESnapshot(%s) = %v, %v", cveID, row, err)
	}
	if !row.EpssScore.Valid || row.EpssScore.Float64 != score {
		t.Fatalf("epss_score of %s = %+v, want %v", cveID, row.EpssScore, score)
	}
}

// TestFanout_NoChannels_RetiresPayload fans out an event of an active rule with no bound
// channel: the claim retires the payload and writes no delivery.
func TestFanout_NoChannels_RetiresPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "FanoutNoChOrg")
	rule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "FanoutNoChRule")
	const cveID = "CVE-2025-0001"
	ingestCVE(t, s, ctx, cveID, "Analyzed", 9.8, false)
	eventID, _ := mustRecordFire(t, s, ctx, org.ID, rule.ID, cveID)

	// No channels bound to this rule — Fanout must return nil and create 0 delivery rows.
	d := notify.NewDispatcher(s.Store, 0)
	err := d.Fanout(ctx, org.ID, eventID)
	if err != nil {
		t.Fatalf("Fanout with no channels: got error %v, want nil", err)
	}

	// Verify 0 delivery rows exist.
	var count int
	row := s.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM notification_deliveries WHERE rule_id=$1`,
		rule.ID)
	if err := row.Scan(&count); err != nil {
		t.Fatalf("count deliveries: %v", err)
	}
	if count != 0 {
		t.Errorf("delivery rows = %d, want 0 (no channels bound)", count)
	}
	if p := storedFanoutPayload(t, s, ctx, eventID); p != nil {
		t.Errorf("fanout_payload = %s, want null (retired: no recipient)", p)
	}
}

func TestFanout_SingleChannel_CreatesDeliveryRow(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "FanoutSingleOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "FanoutSingleChan")
	rule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "FanoutSingleRule", chanID)
	const cveID = "CVE-2025-0002"
	ingestCVE(t, s, ctx, cveID, "Analyzed", 9.8, false)
	eventID, payload := mustRecordFire(t, s, ctx, org.ID, rule.ID, cveID)

	d := notify.NewDispatcher(s.Store, 0)
	err := d.Fanout(ctx, org.ID, eventID)
	if err != nil {
		t.Fatalf("Fanout: %v", err)
	}

	count := countPendingDeliveries(t, s, ctx, rule.ID, chanID)
	if count != 1 {
		t.Errorf("pending delivery rows = %d, want 1", count)
	}

	// The batch holds exactly the event's payload, which names the CVE.
	assertBatchEntries(t, s, ctx, rule.ID, chanID, payload)
	var snap map[string]interface{}
	if err := json.Unmarshal(alertBatchEntries(t, s, ctx, rule.ID, chanID)[0], &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if snap["cve_id"] != cveID {
		t.Errorf("snapshot cve_id = %v, want %s", snap["cve_id"], cveID)
	}
	if p := storedFanoutPayload(t, s, ctx, eventID); p != nil {
		t.Errorf("fanout_payload = %s after the fan-out, want null (claimed)", p)
	}
}

func TestFanout_Debounce_AppendsToExistingRow(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "FanoutDebounceOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "FanoutDebounceChan")
	rule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "FanoutDebounceRule", chanID)
	const firstCVE, secondCVE = "CVE-2025-0010", "CVE-2025-0011"
	ingestCVE(t, s, ctx, firstCVE, "Analyzed", 9.8, false)
	ingestCVE(t, s, ctx, secondCVE, "Analyzed", 7.5, false)
	firstEvent, firstPayload := mustRecordFire(t, s, ctx, org.ID, rule.ID, firstCVE)
	secondEvent, secondPayload := mustRecordFire(t, s, ctx, org.ID, rule.ID, secondCVE)

	// Use a non-zero debounce so the row stays pending after both calls.
	d := notify.NewDispatcher(s.Store, 5)

	// First Fanout: creates a new pending row.
	if err := d.Fanout(ctx, org.ID, firstEvent); err != nil {
		t.Fatalf("Fanout (first): %v", err)
	}

	count := countPendingDeliveries(t, s, ctx, rule.ID, chanID)
	if count != 1 {
		t.Fatalf("after first Fanout: pending rows = %d, want 1", count)
	}

	// Fix the open batch's window to past values that are not a 5s window, so the
	// assertions below show that the append wrote both.
	pastWindow := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	if res, err := s.DB().ExecContext(ctx,
		`UPDATE notification_deliveries SET send_after = $1, updated_at = $1
		 WHERE rule_id=$2 AND channel_id=$3 AND status='pending'`, pastWindow, rule.ID, chanID); err != nil {
		t.Fatalf("fix the batch window: %v", err)
	} else if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("fixed the window of %d batches, want 1", n)
	}

	// Second Fanout for the same rule+channel: must debounce (append to existing row).
	if err := d.Fanout(ctx, org.ID, secondEvent); err != nil {
		t.Fatalf("Fanout (second): %v", err)
	}

	// Still only ONE delivery row.
	count = countPendingDeliveries(t, s, ctx, rule.ID, chanID)
	if count != 1 {
		t.Errorf("after second Fanout: pending rows = %d, want 1 (debounce)", count)
	}

	// The batch holds both events' payloads, one per Fanout call, in call order.
	assertBatchEntries(t, s, ctx, rule.ID, chanID, firstPayload, secondPayload)

	// The append restarted the debounce window: one upsert statement sets send_after to its
	// transaction's now() plus the 5s debounce and updated_at to the same now().
	var deliveryID uuid.UUID
	var windowIsDebounce, updatedAtWritten bool
	if err := s.DB().QueryRowContext(ctx,
		`SELECT id, send_after - updated_at = interval '5 seconds', updated_at <> $3
		 FROM notification_deliveries
		 WHERE rule_id=$1 AND channel_id=$2 AND status='pending'`,
		rule.ID, chanID, pastWindow).Scan(&deliveryID, &windowIsDebounce, &updatedAtWritten); err != nil {
		t.Fatalf("read debounce window: %v", err)
	}
	if !updatedAtWritten {
		t.Errorf("updated_at is still the fixed past value: the append did not write it")
	}
	if !windowIsDebounce {
		t.Errorf("send_after - updated_at is not the 5s debounce window")
	}

	// A batch whose window is still open is not claimable. The window is fixed far in the
	// future, so the check does not depend on how long the test takes.
	farFuture := time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC)
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE notification_deliveries SET send_after = $1 WHERE id = $2`, farFuture, deliveryID); err != nil {
		t.Fatalf("set send_after: %v", err)
	}
	claimed, err := s.ClaimPendingDeliveries(ctx, 10)
	if err != nil {
		t.Fatalf("ClaimPendingDeliveries: %v", err)
	}
	// Filter to this rule's delivery.
	claimedForRule := 0
	for _, c := range claimed {
		if c.RuleID.UUID == rule.ID {
			claimedForRule++
		}
	}
	if claimedForRule != 0 {
		t.Errorf("debounced row with an open window should not be claimable, claimed %d", claimedForRule)
	}
}

func TestFanout_MultiChannel(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "FanoutMultiOrg")
	chan1, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "FanoutMultiCh1")
	chan2, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "FanoutMultiCh2")
	rule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "FanoutMultiRule", chan1, chan2)
	const cveID = "CVE-2025-MC01"
	ingestCVE(t, s, ctx, cveID, "Analyzed", 9.8, false)
	eventID, payload := mustRecordFire(t, s, ctx, org.ID, rule.ID, cveID)

	d := notify.NewDispatcher(s.Store, 0)
	if err := d.Fanout(ctx, org.ID, eventID); err != nil {
		t.Fatalf("Fanout: %v", err)
	}

	// Each channel must get its own delivery row.
	c1 := countPendingDeliveries(t, s, ctx, rule.ID, chan1)
	c2 := countPendingDeliveries(t, s, ctx, rule.ID, chan2)
	if c1 != 1 {
		t.Errorf("channel 1 pending deliveries = %d, want 1", c1)
	}
	if c2 != 1 {
		t.Errorf("channel 2 pending deliveries = %d, want 1", c2)
	}
	// Each channel's batch holds exactly the event's payload.
	assertBatchEntries(t, s, ctx, rule.ID, chan1, payload)
	assertBatchEntries(t, s, ctx, rule.ID, chan2, payload)
}

// TestFanout_SendsStoredPayload changes the CVE after the fire is recorded and before
// its fan-out: the delivery carries the payload stored at the fire, verbatim, not the
// CVE's current row.
func TestFanout_SendsStoredPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "FanoutSnapOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "FanoutSnapChan")
	rule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "FanoutSnapRule", chanID)

	// A CVE with every snapshot field populated: the merge pipeline writes all but the
	// EPSS score, which the EPSS adapter writes.
	const cveID = "CVE-2025-90001"
	severity, description := "critical", "A critical vulnerability in example software"
	cvssV3, cvssV4, yes := 9.8, 8.5, true
	if err := merge.Ingest(ctx, s.Store, feed.CanonicalPatch{
		CVEID:              cveID,
		Status:             "Analyzed",
		Severity:           &severity,
		DescriptionPrimary: &description,
		CVSSv3Score:        &cvssV3,
		CVSSv4Score:        &cvssV4,
		ExploitAvailable:   &yes,
		InCISAKEV:          &yes,
	}, "nvd"); err != nil {
		t.Fatalf("merge.Ingest(%s): %v", cveID, err)
	}
	const epssScore = 0.97
	applyEPSSScore(t, s, ctx, cveID, epssScore)
	eventID, stored := mustRecordFire(t, s, ctx, org.ID, rule.ID, cveID)

	// The CVE changes after the fire: a new status and CVSS v3 score.
	ingestCVE(t, s, ctx, cveID, "Modified", 4.3, false)
	if changed, err := s.GetCVESnapshot(ctx, cveID); err != nil || changed == nil || changed.CvssV3Score.Float64 != 4.3 {
		t.Fatalf("GetCVESnapshot(%s) after the change = %+v, %v; want cvss_v3_score 4.3", cveID, changed, err)
	}

	d := notify.NewDispatcher(s.Store, 0)
	if err := d.Fanout(ctx, org.ID, eventID); err != nil {
		t.Fatalf("Fanout: %v", err)
	}

	// The delivery is the stored payload, verbatim.
	assertBatchEntries(t, s, ctx, rule.ID, chanID, stored)
	entries := alertBatchEntries(t, s, ctx, rule.ID, chanID)
	var snap map[string]interface{}
	if err := json.Unmarshal(entries[0], &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	// Each field is the fire-time value.
	if snap["cve_id"] != cveID {
		t.Errorf("cve_id = %v, want %s", snap["cve_id"], cveID)
	}
	if snap["severity"] != severity {
		t.Errorf("severity = %v, want %s", snap["severity"], severity)
	}
	if snap["description_primary"] != description {
		t.Errorf("description = %v", snap["description_primary"])
	}
	if v, ok := snap["cvss_v3_score"].(float64); !ok || v != cvssV3 {
		t.Errorf("cvss_v3_score = %v, want %v (the fire-time score, not the changed 4.3)", snap["cvss_v3_score"], cvssV3)
	}
	if v, ok := snap["cvss_v4_score"].(float64); !ok || v != cvssV4 {
		t.Errorf("cvss_v4_score = %v, want %v", snap["cvss_v4_score"], cvssV4)
	}
	if v, ok := snap["epss_score"].(float64); !ok || v != epssScore {
		t.Errorf("epss_score = %v, want %v", snap["epss_score"], epssScore)
	}
	if snap["exploit_available"] != true {
		t.Errorf("exploit_available = %v, want true", snap["exploit_available"])
	}
	if snap["in_cisa_kev"] != true {
		t.Errorf("in_cisa_kev = %v, want true", snap["in_cisa_kev"])
	}
	assert.Nil(t, storedFanoutPayload(t, s, ctx, eventID), "fanout_payload after the fan-out, want null (claimed)")
}

// TestRecoverFanout_ResolvedAfterScanWritesNothing resolves an owed event after the
// recovery scan returned it. RecoverFanout for it writes nothing, since its claim requires
// an open event, and leaves the payload. The evaluator's Fanout for the same event, whose
// claim does not require an open event, still writes the leftover payload.
func TestRecoverFanout_ResolvedAfterScanWritesNothing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RecoverResolvedOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "RecoverResolvedChan")
	rule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "RecoverResolvedRule", chanID)
	const cveID = "CVE-2025-0021"
	ingestCVE(t, s, ctx, cveID, "Analyzed", 9.8, false)
	eventID, payload := mustRecordFire(t, s, ctx, org.ID, rule.ID, cveID)
	ageAlertEvents(t, s, ctx, eventID)

	if orgID, ok := orphanedEvents(t, s, ctx)[eventID]; !ok || orgID != org.ID {
		t.Fatalf("owed event %s: scan returned %v with org %s, want returned with org %s", eventID, ok, orgID, org.ID)
	}
	if _, err := s.ResolveAlertEvent(ctx, rule.ID, org.ID, cveID, nil, nil); err != nil {
		t.Fatalf("ResolveAlertEvent: %v", err)
	}

	d := notify.NewDispatcher(s.Store, 0)
	if err := d.RecoverFanout(ctx, org.ID, eventID); err != nil {
		t.Fatalf("RecoverFanout: %v", err)
	}
	if n := ruleDeliveryCount(t, s, ctx, rule.ID); n != 0 {
		t.Errorf("RecoverFanout of a resolved event wrote %d deliveries, want none", n)
	}
	assertPayloadEqual(t, s, ctx, eventID, payload, "after RecoverFanout of the resolved event")

	if err := d.Fanout(ctx, org.ID, eventID); err != nil {
		t.Fatalf("Fanout: %v", err)
	}
	assertBatchEntries(t, s, ctx, rule.ID, chanID, payload)
	assert.Nil(t, storedFanoutPayload(t, s, ctx, eventID), "fanout_payload after the fan-out, want null (claimed)")
}

// TestFanout_UpsertFailureReturnsErrorAndKeepsPayload fans out to a rule with two
// channels while a test trigger refuses a delivery insert once the rule already has an
// alert delivery, so the insert for the channel written second fails after the first
// channel's row is written. Fanout returns the error, the first channel's delivery is
// rolled back with it, and the event keeps its payload. With the trigger dropped, the
// same fan-out writes both channels.
func TestFanout_UpsertFailureReturnsErrorAndKeepsPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "FanoutFailOrg")
	chanA, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "FanoutFailChanA")
	chanB, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "FanoutFailChanB")
	rule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "FanoutFailRule", chanA, chanB)
	const cveID = "CVE-2025-0022"
	ingestCVE(t, s, ctx, cveID, "Analyzed", 9.8, false)
	eventID, payload := mustRecordFire(t, s, ctx, org.ID, rule.ID, cveID)

	// The trigger refuses an insert only when the rule already has an alert delivery row,
	// which in the fan-out's transaction is the row it wrote for the other channel.
	const refusal = "test: delivery insert refused"
	drop := installTrigger(t, ctx, s, "refuse_delivery", "BEFORE INSERT", "notification_deliveries", "FOR EACH ROW",
		fmt.Sprintf(`IF EXISTS (SELECT 1 FROM notification_deliveries WHERE rule_id = NEW.rule_id AND kind = 'alert') THEN
			RAISE EXCEPTION '%s';
		END IF;
		RETURN NEW;`, refusal))

	d := notify.NewDispatcher(s.Store, 0)
	err := d.Fanout(ctx, org.ID, eventID)
	if err == nil || !strings.Contains(err.Error(), refusal) {
		t.Fatalf("Fanout with a refused delivery insert = %v, want the refusal", err)
	}
	if n := ruleDeliveryCount(t, s, ctx, rule.ID); n != 0 {
		t.Errorf("failed fan-out left %d deliveries, want none", n)
	}
	assertPayloadEqual(t, s, ctx, eventID, payload, "after the failed fan-out")

	drop()
	if err := d.Fanout(ctx, org.ID, eventID); err != nil {
		t.Fatalf("Fanout after the trigger was dropped: %v", err)
	}
	assertBatchEntries(t, s, ctx, rule.ID, chanA, payload)
	assertBatchEntries(t, s, ctx, rule.ID, chanB, payload)
	assert.Nil(t, storedFanoutPayload(t, s, ctx, eventID), "fanout_payload after the fan-out, want null (claimed)")
}
