// ABOUTME: Tests that a fired alert event stores the delivery payload of the CVE version the candidate query matched.
// ABOUTME: Covers a CVE changed after the candidate read, a nil dispatcher, and null and zero scores against the dispatcher's JSON.
package alert_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// candidateReadHookStore runs afterCandidateRead once, at the point evaluateRule has
// finished its candidate query and has not yet recorded any event: the first
// GetUnresolvedAlertEventCVEs call.
type candidateReadHookStore struct {
	store.AlertRuleStore
	afterCandidateRead func()
	once               sync.Once
}

func (s *candidateReadHookStore) GetUnresolvedAlertEventCVEs(ctx context.Context, ruleID, orgID uuid.UUID) ([]string, error) {
	s.once.Do(s.afterCandidateRead)
	return s.AlertRuleStore.GetUnresolvedAlertEventCVEs(ctx, ruleID, orgID)
}

// dispatcherSnapshotJSON returns the delivery JSON the dispatcher builds for cveID from
// the CVE's current row: GetCVESnapshot read into store.NewCVESnapshot.
func dispatcherSnapshotJSON(t *testing.T, ctx context.Context, tdb *testutil.TestDB, cveID string) string {
	t.Helper()
	row, err := tdb.GetCVESnapshot(ctx, cveID)
	if err != nil || row == nil {
		t.Fatalf("GetCVESnapshot(%s) = %v, %v", cveID, row, err)
	}
	b, err := json.Marshal(store.NewCVESnapshot(row.CveID, row.Severity, row.CvssV3Score, row.CvssV4Score,
		row.EpssScore, row.DescriptionPrimary.String, row.ExploitAvailable, row.InCisaKev))
	if err != nil {
		t.Fatalf("marshal snapshot of %s: %v", cveID, err)
	}
	return string(b)
}

// storedFanoutPayload returns the fanout_payload of the rule's one event for cveID, or
// nil when it is null.
func storedFanoutPayload(t *testing.T, ctx context.Context, tdb *testutil.TestDB, ruleID uuid.UUID, cveID string) json.RawMessage {
	t.Helper()
	var raw []byte
	if err := tdb.DB().QueryRowContext(ctx,
		`SELECT fanout_payload FROM alert_events WHERE rule_id = $1 AND cve_id = $2`, ruleID, cveID).Scan(&raw); err != nil {
		t.Fatalf("read fanout_payload of %s: %v", cveID, err)
	}
	return raw
}

// assertStoredPayload checks that the rule's event for cveID stores want.
func assertStoredPayload(t *testing.T, ctx context.Context, tdb *testutil.TestDB, ruleID uuid.UUID, cveID, want string) {
	t.Helper()
	got := storedFanoutPayload(t, ctx, tdb, ruleID, cveID)
	if got == nil {
		t.Fatalf("fanout_payload of %s is null, want %s", cveID, want)
	}
	assert.JSONEq(t, want, string(got), "fanout_payload of %s", cveID)
}

// detailedPatch is an NVD record for cveID with every snapshot field set except the EPSS
// score, which only the EPSS feed writes.
func detailedPatch(cveID string, cvssV3 float64) feed.CanonicalPatch {
	severity, description := "HIGH", "Remote code execution in the payload test component"
	cvssV4, yes := 9.1, true
	return feed.CanonicalPatch{
		CVEID:              cveID,
		Status:             "Analyzed",
		Severity:           &severity,
		DescriptionPrimary: &description,
		CVSSv3Score:        &cvssV3,
		CVSSv4Score:        &cvssV4,
		ExploitAvailable:   &yes,
		InCISAKEV:          &yes,
	}
}

// fixtureEPSSScore is the EPSS score ingestDetailedCVE gives a CVE.
const fixtureEPSSScore = 0.42

// ingestDetailedCVE ingests detailedPatch(cveID, cvssV3) through the merge pipeline,
// then gives the CVE fixtureEPSSScore through the EPSS adapter, so every snapshot field
// is set.
func ingestDetailedCVE(t *testing.T, ctx context.Context, tdb *testutil.TestDB, cveID string, cvssV3 float64) {
	t.Helper()
	if err := merge.Ingest(ctx, tdb.Store, detailedPatch(cveID, cvssV3), "nvd"); err != nil {
		t.Fatalf("merge.Ingest(%s): %v", cveID, err)
	}
	applyEPSSScore(t, ctx, tdb, cveID, fixtureEPSSScore)
	row, err := tdb.GetCVESnapshot(ctx, cveID)
	if err != nil || row == nil {
		t.Fatalf("GetCVESnapshot(%s) = %v, %v", cveID, row, err)
	}
	if !row.EpssScore.Valid || row.EpssScore.Float64 != fixtureEPSSScore {
		t.Fatalf("epss_score of %s = %+v, want %v", cveID, row.EpssScore, fixtureEPSSScore)
	}
}

// TestEvaluate_EventStoresCandidateSnapshot changes the CVE after the candidate query read
// it and before the event is recorded. The stored payload is the version the candidate
// query matched, not the CVE's row at recording time.
func TestEvaluate_EventStoresCandidateSnapshot(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID = "CVE-2099-71001"
	orgID := createTestOrg(t, tdb.DB())
	ingestDetailedCVE(t, ctx, tdb, cveID, 9.8)
	matched := dispatcherSnapshotJSON(t, ctx, tdb, cveID)
	rule := mustRule(t, ctx, tdb.Store, orgID, "and", highScoreCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	// A new CVSS v3 score; the CVE still matches.
	rules := &candidateReadHookStore{AlertRuleStore: tdb.Store, afterCandidateRead: func() {
		if err := merge.Ingest(ctx, tdb.Store, detailedPatch(cveID, 8.8), "nvd"); err != nil {
			t.Errorf("merge.Ingest(%s) after the candidate read: %v", cveID, err)
		}
	}}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	ev := alert.New(tdb.DB(), rules, alert.NewRuleCache(), log, 0)
	// A recording dispatcher: the real one would claim the payload this test reads.
	disp := newMockDispatcher(t, tdb)
	ev.SetDispatcher(disp)
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}

	changed := dispatcherSnapshotJSON(t, ctx, tdb, cveID)
	if changed == matched {
		t.Fatalf("the CVE's snapshot did not change after the candidate read: %s", changed)
	}
	assertStoredPayload(t, ctx, tdb, rule.ID, cveID, matched)
	if n := disp.fanoutsFor(rule.ID, cveID); n != 1 {
		t.Errorf("fan-outs of %s = %d, want 1", cveID, n)
	}
}

// TestEvaluate_NilDispatcherStillStoresPayload evaluates with no dispatcher: the fire's
// payload is stored for recovery.
func TestEvaluate_NilDispatcherStillStoresPayload(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID = "CVE-2099-71002"
	orgID := createTestOrg(t, tdb.DB())
	ingestDetailedCVE(t, ctx, tdb, cveID, 9.8)
	rule := mustRule(t, ctx, tdb.Store, orgID, "and", highScoreCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	if err := newTestEvaluator(t, tdb).EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}
	assertStoredPayload(t, ctx, tdb, rule.ID, cveID, dispatcherSnapshotJSON(t, ctx, tdb, cveID))
}

// TestEvaluate_NullAndZeroScoresMatchDispatcherJSON matches a CVE with no severity, a 0.0
// CVSS v3 score, no CVSS v4 or EPSS score and no description. The stored payload is the
// JSON the dispatcher builds for the same CVE: absent keys for the nulls, 0 for the zero.
func TestEvaluate_NullAndZeroScoresMatchDispatcherJSON(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID = "CVE-2099-71003"
	orgID := createTestOrg(t, tdb.DB())
	zero, inKEV := 0.0, true
	if err := merge.Ingest(ctx, tdb.Store, feed.CanonicalPatch{
		CVEID:       cveID,
		Status:      "Analyzed",
		CVSSv3Score: &zero,
		InCISAKEV:   &inKEV,
	}, "nvd"); err != nil {
		t.Fatalf("merge.Ingest(%s): %v", cveID, err)
	}
	row, err := tdb.GetCVESnapshot(ctx, cveID)
	if err != nil || row == nil {
		t.Fatalf("GetCVESnapshot(%s) = %v, %v", cveID, row, err)
	}
	if row.Severity.Valid || !row.CvssV3Score.Valid || row.CvssV3Score.Float64 != 0 ||
		row.CvssV4Score.Valid || row.EpssScore.Valid || row.DescriptionPrimary.Valid {
		t.Fatalf("fixture CVE = %+v, want null severity, CVSS v4, EPSS and description, and CVSS v3 0.0", row)
	}
	rule := mustRule(t, ctx, tdb.Store, orgID, "and", kevCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	if err := newTestEvaluator(t, tdb).EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}
	assertStoredPayload(t, ctx, tdb, rule.ID, cveID, dispatcherSnapshotJSON(t, ctx, tdb, cveID))
}
