// ABOUTME: Integration tests that a CVE falling out of a rule sends one resolution notification.
// ABOUTME: Runs the real merge pipeline, evaluator and dispatcher, and asserts on delivery rows.
package alert_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const (
	highScoreCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	noMatchReason      = "CVE no longer matches this rule's conditions"
)

// wantRetractionReason gives the reason expected for each spelling in retractedStatuses.
var wantRetractionReason = map[string]string{
	"Rejected":  "CVE was rejected by its source",
	"REJECTED":  "CVE was rejected by its source",
	"withdrawn": "CVE was withdrawn by its source",
}

// resolutionFixture is an evaluator wired to the real dispatcher, with one webhook channel.
type resolutionFixture struct {
	tdb       *testutil.TestDB
	ev        *alert.Evaluator
	orgID     uuid.UUID
	channelID uuid.UUID
}

func newResolutionFixture(t *testing.T) *resolutionFixture {
	t.Helper()
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ev.SetDispatcher(notify.NewDispatcher(tdb.Store, 300))
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID
	channelID := createWebhookChannel(t, ctx, tdb, orgID, "resolution-channel")
	return &resolutionFixture{tdb: tdb, ev: ev, orgID: orgID, channelID: channelID}
}

// createWebhookChannel creates a webhook channel for the org and returns its ID.
func createWebhookChannel(t *testing.T, ctx context.Context, tdb *testutil.TestDB, orgID uuid.UUID, name string) uuid.UUID {
	t.Helper()
	// The channel's deliveries are only queued, never sent, so any key will do.
	channelID := uuid.New()
	_, secretEnc, err := notify.NewSigningSecret([32]byte{0x01}, channelID)
	if err != nil {
		t.Fatalf("NewSigningSecret: %v", err)
	}
	channel, err := tdb.CreateNotificationChannel(ctx, orgID, channelID, name, "webhook",
		json.RawMessage(`{"url":"https://example.com/hook"}`), secretEnc)
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	return channel.ID
}

func (f *resolutionFixture) bindChannel(t *testing.T, ctx context.Context, ruleID uuid.UUID) {
	t.Helper()
	if _, err := f.tdb.BindChannelToRule(ctx, ruleID, f.channelID, f.orgID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
}

// activeBoundRule creates an active rule that delivers to the fixture's channel.
func (f *resolutionFixture) activeBoundRule(t *testing.T, ctx context.Context, conditions string) *store.AlertRuleRow {
	t.Helper()
	rule := mustRule(t, ctx, f.tdb.Store, f.orgID, "and", conditions, nil)
	f.bindChannel(t, ctx, rule.ID)
	activateRule(t, ctx, f.tdb.Store, f.orgID, rule.ID)
	return rule
}

func (f *resolutionFixture) ingestScore(t *testing.T, ctx context.Context, cveID string, score float64) {
	t.Helper()
	if err := merge.Ingest(ctx, f.tdb.Store, feed.CanonicalPatch{
		CVEID:       cveID,
		Status:      "Analyzed",
		CVSSv3Score: &score,
	}, "nvd"); err != nil {
		t.Fatalf("merge.Ingest(%s): %v", cveID, err)
	}
}

func (f *resolutionFixture) runBatch(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := f.ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}
}

func (f *resolutionFixture) runRealtime(t *testing.T, ctx context.Context, cveID string) {
	t.Helper()
	if err := f.ev.EvaluateRealtime(ctx, cveID); err != nil {
		t.Fatalf("EvaluateRealtime: %v", err)
	}
}

// resolutionNotification is one CVE in a rule's resolution deliveries.
type resolutionNotification struct {
	CVEID       string   `json:"cve_id"`
	Reason      string   `json:"reason"`
	CVSSV3Score *float64 `json:"cvss_v3_score"`
}

// resolutionsForRule returns every CVE in the rule's resolution deliveries.
func (f *resolutionFixture) resolutionsForRule(t *testing.T, ctx context.Context, ruleID uuid.UUID) []resolutionNotification {
	t.Helper()
	rows, err := f.tdb.DB().QueryContext(ctx,
		`SELECT payload FROM notification_deliveries WHERE rule_id = $1 AND kind = 'resolution'`, ruleID)
	if err != nil {
		t.Fatalf("query resolution deliveries: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var all []resolutionNotification
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatalf("scan resolution delivery: %v", err)
		}
		var items []resolutionNotification
		if err := json.Unmarshal(raw, &items); err != nil {
			t.Fatalf("unmarshal resolution payload %s: %v", raw, err)
		}
		all = append(all, items...)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate resolution deliveries: %v", err)
	}
	return all
}

// assertOneResolution checks the rule sent exactly one resolution, for cveID, with reason.
func (f *resolutionFixture) assertOneResolution(t *testing.T, ctx context.Context, ruleID uuid.UUID, cveID, reason string) resolutionNotification {
	t.Helper()
	got := f.resolutionsForRule(t, ctx, ruleID)
	if len(got) != 1 {
		t.Fatalf("resolutions = %+v, want exactly 1 for %s", got, cveID)
	}
	if got[0].CVEID != cveID {
		t.Errorf("resolution cve_id = %q, want %q", got[0].CVEID, cveID)
	}
	if got[0].Reason != reason {
		t.Errorf("resolution reason = %q, want %q", got[0].Reason, reason)
	}
	return got[0]
}

func assertCurrentScore(t *testing.T, got resolutionNotification, want float64) {
	t.Helper()
	if got.CVSSV3Score == nil || *got.CVSSV3Score != want {
		t.Errorf("resolution cvss_v3_score = %v, want %v", got.CVSSV3Score, want)
	}
}

func TestResolutionNotification_ScoreDowngrade(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()

	t.Run("Batch", func(t *testing.T) {
		const cveID = "CVE-2098-1001"
		f.ingestScore(t, ctx, cveID, 9.8)
		rule := f.activeBoundRule(t, ctx, highScoreCondition)
		f.runBatch(t, ctx)
		assertEventOpen(t, f.tdb.DB(), rule.ID, cveID)
		if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 0 {
			t.Fatalf("resolutions while the CVE matches = %+v, want none", got)
		}

		ageCorpus(t, ctx, f.tdb.DB())
		f.ingestScore(t, ctx, cveID, 4.3)
		f.runBatch(t, ctx)
		assertCurrentScore(t, f.assertOneResolution(t, ctx, rule.ID, cveID, noMatchReason), 4.3)

		// The CVE is still inside the batch path's re-scan window on this run.
		f.runBatch(t, ctx)
		f.assertOneResolution(t, ctx, rule.ID, cveID, noMatchReason)
	})

	t.Run("Realtime", func(t *testing.T) {
		const cveID = "CVE-2098-1002"
		f.ingestScore(t, ctx, cveID, 9.8)
		rule := f.activeBoundRule(t, ctx, highScoreCondition)
		f.runRealtime(t, ctx, cveID)

		f.ingestScore(t, ctx, cveID, 4.3)
		f.runRealtime(t, ctx, cveID)
		assertCurrentScore(t, f.assertOneResolution(t, ctx, rule.ID, cveID, noMatchReason), 4.3)
	})
}

func TestResolutionNotification_RetractedCVE(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()

	for i, status := range retractedStatuses {
		t.Run("Batch/"+status, func(t *testing.T) {
			cveID := fmt.Sprintf("CVE-2098-%04d", 2000+i)
			ingestCritical(t, ctx, f.tdb, cveID)
			rule := f.activeBoundRule(t, ctx, criticalSeverityCondition)
			f.runBatch(t, ctx)
			assertEventOpen(t, f.tdb.DB(), rule.ID, cveID)

			ageCorpus(t, ctx, f.tdb.DB())
			ingestRetraction(t, ctx, f.tdb, cveID, status)
			f.runBatch(t, ctx)
			f.assertOneResolution(t, ctx, rule.ID, cveID, wantRetractionReason[status])
		})

		t.Run("Realtime/"+status, func(t *testing.T) {
			cveID := fmt.Sprintf("CVE-2098-%04d", 3000+i)
			ingestCritical(t, ctx, f.tdb, cveID)
			rule := f.activeBoundRule(t, ctx, criticalSeverityCondition)
			f.runRealtime(t, ctx, cveID)

			ingestRetraction(t, ctx, f.tdb, cveID, status)
			f.runRealtime(t, ctx, cveID)
			f.assertOneResolution(t, ctx, rule.ID, cveID, wantRetractionReason[status])
		})

		t.Run("EPSSOnly/"+status, func(t *testing.T) {
			cveID := fmt.Sprintf("CVE-2098-%04d", 4000+i)
			ruleID := openEPSSOnlyEvent(t, ctx, f.tdb, f.ev, f.orgID, cveID)
			f.bindChannel(t, ctx, ruleID)

			ageCorpus(t, ctx, f.tdb.DB())
			ingestRetraction(t, ctx, f.tdb, cveID, status)
			if err := f.ev.EvaluateEPSS(ctx); err != nil {
				t.Fatalf("EvaluateEPSS: %v", err)
			}
			f.assertOneResolution(t, ctx, ruleID, cveID, wantRetractionReason[status])
		})
	}
}

// TestResolutionNotification_OncePerCVE covers a CVE with one alert_events row per
// material_hash, and a CVE that the realtime and batch paths both evaluate.
func TestResolutionNotification_OncePerCVE(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()

	t.Run("SeveralEvents", func(t *testing.T) {
		const cveID = "CVE-2098-5001"
		f.ingestScore(t, ctx, cveID, 9.8)
		rule := f.activeBoundRule(t, ctx, highScoreCondition)
		f.runBatch(t, ctx)
		f.ingestScore(t, ctx, cveID, 9.9)
		f.runBatch(t, ctx)
		if n := countAlertEvents(t, f.tdb.DB(), rule.ID, cveID); n != 2 {
			t.Fatalf("alert events before downgrade = %d, want 2", n)
		}

		ageCorpus(t, ctx, f.tdb.DB())
		f.ingestScore(t, ctx, cveID, 4.3)
		f.runBatch(t, ctx)
		f.assertOneResolution(t, ctx, rule.ID, cveID, noMatchReason)
	})

	t.Run("RealtimeThenBatch", func(t *testing.T) {
		const cveID = "CVE-2098-5002"
		f.ingestScore(t, ctx, cveID, 9.8)
		rule := f.activeBoundRule(t, ctx, highScoreCondition)
		f.runRealtime(t, ctx, cveID)

		f.ingestScore(t, ctx, cveID, 4.3)
		f.runRealtime(t, ctx, cveID)
		f.runBatch(t, ctx)
		f.assertOneResolution(t, ctx, rule.ID, cveID, noMatchReason)
	})
}

// TestResolutionNotification_ReopenedEventResolvesAgain covers a score that drops, returns
// and drops again: each drop is its own transition, so each one notifies.
func TestResolutionNotification_ReopenedEventResolvesAgain(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()

	const cveID = "CVE-2098-5101"
	f.ingestScore(t, ctx, cveID, 9.8)
	rule := f.activeBoundRule(t, ctx, highScoreCondition)
	f.runRealtime(t, ctx, cveID)

	f.ingestScore(t, ctx, cveID, 4.3)
	f.runRealtime(t, ctx, cveID)
	f.ingestScore(t, ctx, cveID, 9.8)
	f.runRealtime(t, ctx, cveID)
	if !getMatchState(t, f.tdb.DB(), rule.ID, cveID) {
		t.Fatal("last_match_state after the score returned = false, want true")
	}

	f.ingestScore(t, ctx, cveID, 4.3)
	f.runRealtime(t, ctx, cveID)
	if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 2 {
		t.Errorf("resolutions = %+v, want one per drop (2)", got)
	}
}

// TestResolutionNotification_ActivationBaselineStaysQuiet covers a CVE recorded by the
// activation scan: channels never heard about it, so they hear nothing when it resolves.
func TestResolutionNotification_ActivationBaselineStaysQuiet(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()

	const cveID = "CVE-2098-6001"
	f.ingestScore(t, ctx, cveID, 9.8)
	rule := mustRule(t, ctx, f.tdb.Store, f.orgID, "and", highScoreCondition, nil)
	f.bindChannel(t, ctx, rule.ID)
	if err := f.tdb.SetAlertRuleStatus(ctx, f.orgID, rule.ID, "activating"); err != nil {
		t.Fatalf("SetAlertRuleStatus: %v", err)
	}
	if err := f.ev.EvaluateActivation(ctx, rule.ID, f.orgID); err != nil {
		t.Fatalf("EvaluateActivation: %v", err)
	}
	assertEventOpen(t, f.tdb.DB(), rule.ID, cveID)

	ageCorpus(t, ctx, f.tdb.DB())
	f.ingestScore(t, ctx, cveID, 4.3)
	f.runBatch(t, ctx)

	if getMatchState(t, f.tdb.DB(), rule.ID, cveID) {
		t.Error("last_match_state after downgrade = true, want false")
	}
	if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 0 {
		t.Errorf("resolutions for an activation baseline = %+v, want none", got)
	}
}

// resolveFailingStore uses the real store but fails ResolveAlertEvent while
// failuresLeft > 0, as a database failure during the resolve would. When cveID is set,
// only resolves of that CVE fail. It returns the open events in ascending CVE order, so a
// test knows which resolves the evaluator attempts before and after the failing one.
type resolveFailingStore struct {
	store.AlertRuleStore
	cveID        string
	failuresLeft atomic.Int32
}

func (s *resolveFailingStore) GetOpenAlertEvents(ctx context.Context, ruleID, orgID uuid.UUID, cveIDs []string) ([]store.AlertEventMatch, error) {
	open, err := s.AlertRuleStore.GetOpenAlertEvents(ctx, ruleID, orgID, cveIDs)
	slices.SortFunc(open, func(a, b store.AlertEventMatch) int { return strings.Compare(a.CVEID, b.CVEID) })
	return open, err
}

func (s *resolveFailingStore) ResolveAlertEvent(ctx context.Context, ruleID, orgID uuid.UUID, cveID string, delivery *store.ResolutionDelivery, recheck *store.AlertRecheck) (bool, error) {
	if (s.cveID == "" || s.cveID == cveID) && s.failuresLeft.Add(-1) >= 0 {
		return false, errors.New("simulated resolve failure")
	}
	return s.AlertRuleStore.ResolveAlertEvent(ctx, ruleID, orgID, cveID, delivery, recheck)
}

// TestResolutionNotification_ResolveErrorDoesNotStopTheRule fails the resolve of one CVE
// on the batch path, with the rule's candidates split into chunks of two. The rule's other
// resolution in that chunk and its fire in the next chunk still happen in the same run.
// The run records the error and holds the cursor, and the next run resolves the CVE. The
// store double lists the unresolved CVEs in ascending order, so the failing resolve comes
// before the other one.
func TestResolutionNotification_ResolveErrorDoesNotStopTheRule(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()

	const (
		failingCVE = "CVE-2098-8101" // stops matching; its resolve fails once, and is attempted first
		droppedCVE = "CVE-2098-8102" // stops matching in the same chunk; resolved after the failure
		newCVE     = "CVE-2098-8103" // starts matching, in the second chunk
	)
	f.ingestScore(t, ctx, failingCVE, 9.8)
	f.ingestScore(t, ctx, droppedCVE, 9.8)
	rule := f.activeBoundRule(t, ctx, highScoreCondition)
	f.runBatch(t, ctx)
	f.ingestScore(t, ctx, failingCVE, 4.3)
	f.ingestScore(t, ctx, droppedCVE, 4.3)
	f.ingestScore(t, ctx, newCVE, 9.8)
	heldSince := getCursorSince(t, db, "alert:batch")

	st := &resolveFailingStore{AlertRuleStore: f.tdb.Store, cveID: failingCVE}
	st.failuresLeft.Store(1)
	ev, logBuf := f.evaluatorOver(st)
	ev.SetChunkSize(2)

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch with the failing resolve: %v", err)
	}
	if s := getLatestRunStatus(t, db, rule.ID); s != "error" {
		t.Errorf("run status after the failed resolve = %q, want error", s)
	}
	if !strings.Contains(logBuf.String(), "simulated resolve failure") {
		t.Errorf("want the resolve failure logged, got log %q", logBuf.String())
	}
	if got := getCursorSince(t, db, "alert:batch"); !got.Equal(heldSince) {
		t.Errorf("cursor since = %v after the failed resolve, want it held at %v", got, heldSince)
	}
	if n := getCursorHeldRuns(t, db, "alert:batch"); n != 1 {
		t.Errorf("held_runs = %d after the failed resolve, want 1", n)
	}
	if !getMatchState(t, db, rule.ID, failingCVE) {
		t.Errorf("%s resolved although its resolve failed", failingCVE)
	}
	if getMatchState(t, db, rule.ID, droppedCVE) {
		t.Errorf("%s still open: a failed resolve of another CVE stopped its resolution", droppedCVE)
	}
	if open, suppressed := eventStates(t, db, rule.ID, newCVE); open != 1 || suppressed != 0 {
		t.Errorf("%s in the next chunk: open=%d suppressed=%d, want 1 and 0", newCVE, open, suppressed)
	}
	alerts := queuedCVEs(t, db, rule.ID, "alert")
	slices.Sort(alerts)
	if want := []string{failingCVE, droppedCVE, newCVE}; !slices.Equal(alerts, want) {
		t.Errorf("alert deliveries %v, want %v (the next chunk's fire fanned out in the same run)", alerts, want)
	}
	if _, matches := latestRunCounts(t, db, rule.ID); matches != 1 {
		t.Errorf("matches_found = %d, want 1", matches)
	}
	f.assertOneResolution(t, ctx, rule.ID, droppedCVE, noMatchReason)

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch after the failure: %v", err)
	}
	if getMatchState(t, db, rule.ID, failingCVE) {
		t.Errorf("%s still open after the run that followed the failure", failingCVE)
	}
	if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 2 {
		t.Errorf("resolutions = %+v, want one each for %s and %s", got, droppedCVE, failingCVE)
	}
	if n := getCursorHeldRuns(t, db, "alert:batch"); n != 0 {
		t.Errorf("held_runs = %d after a successful run, want 0", n)
	}
}

// TestResolutionNotification_RecordErrorAfterResolveErrorStopsTheRule runs the batch path
// with one candidate per chunk: a resolve fails in chunk one and recording a fire fails in
// chunk two. The resolve failure lets the rule go on, the record failure stops it, so
// chunk three is not evaluated. The run reports both errors, counts the candidates and
// matches of the two evaluated chunks, and holds the cursor.
func TestResolutionNotification_RecordErrorAfterResolveErrorStopsTheRule(t *testing.T) {
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()

	const (
		resolveFailsCVE = "CVE-2098-8301" // chunk one: stops matching; its resolve fails
		recordFailsCVE  = "CVE-2098-8302" // chunk two: starts matching; recording it fails
		unreachedCVE    = "CVE-2098-8303" // chunk three: starts matching; not evaluated
	)
	f.ingestScore(t, ctx, resolveFailsCVE, 9.8)
	rule := f.activeBoundRule(t, ctx, highScoreCondition)
	f.runBatch(t, ctx)
	f.ingestScore(t, ctx, resolveFailsCVE, 4.3)
	f.ingestScore(t, ctx, recordFailsCVE, 9.8)
	f.ingestScore(t, ctx, unreachedCVE, 9.8)
	heldSince := getCursorSince(t, db, "alert:batch")

	resolveFailing := &resolveFailingStore{AlertRuleStore: f.tdb.Store, cveID: resolveFailsCVE}
	resolveFailing.failuresLeft.Store(1)
	st := &eventRecordFailingStore{AlertRuleStore: resolveFailing, ruleID: rule.ID, failuresLeft: 1}
	ev, logBuf := f.evaluatorOver(st)
	ev.SetChunkSize(1)
	// AlertMatchesTotal is a process-wide counter, so this test must not call t.Parallel().
	matchesBefore := promtestutil.ToFloat64(metrics.AlertMatchesTotal.WithLabelValues("batch"))

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}

	var status, errMsg string
	if err := db.QueryRowContext(ctx,
		`SELECT status, COALESCE(error_message, '') FROM alert_rule_runs WHERE rule_id = $1 ORDER BY started_at DESC LIMIT 1`,
		rule.ID).Scan(&status, &errMsg); err != nil {
		t.Fatalf("read run: %v", err)
	}
	if status != "error" {
		t.Errorf("run status = %q, want error", status)
	}
	for _, want := range []string{"simulated resolve failure", "simulated record failure"} {
		if !strings.Contains(errMsg, want) {
			t.Errorf("run error_message %q does not contain %q", errMsg, want)
		}
		if !strings.Contains(logBuf.String(), want) {
			t.Errorf("error log %q does not contain %q", logBuf.String(), want)
		}
	}
	if candidates, matches := latestRunCounts(t, db, rule.ID); candidates != 2 || matches != 1 {
		t.Errorf("run candidates_evaluated %d, matches_found %d; want 2 and 1 (chunks one and two)", candidates, matches)
	}
	if got := promtestutil.ToFloat64(metrics.AlertMatchesTotal.WithLabelValues("batch")) - matchesBefore; got != 1 {
		t.Errorf("AlertMatchesTotal{batch} rose by %v, want 1", got)
	}
	if !getMatchState(t, db, rule.ID, resolveFailsCVE) {
		t.Errorf("%s resolved although its resolve failed", resolveFailsCVE)
	}
	for _, cve := range []string{recordFailsCVE, unreachedCVE} {
		if n := countAlertEvents(t, db, rule.ID, cve); n != 0 {
			t.Errorf("%s has %d events, want none", cve, n)
		}
	}
	if got := getCursorSince(t, db, "alert:batch"); !got.Equal(heldSince) {
		t.Errorf("cursor since = %v, want it held at %v", got, heldSince)
	}
	if n := getCursorHeldRuns(t, db, "alert:batch"); n != 1 {
		t.Errorf("held_runs = %d, want 1", n)
	}
}

// reopenAfterResolveStore uses the real store and runs reopen once, right after the
// first ResolveAlertEvent call returns, as another evaluator reopening the CVE would. It
// counts ResolveAlertEvent calls.
type reopenAfterResolveStore struct {
	store.AlertRuleStore
	reopen   func()
	once     sync.Once
	resolves atomic.Int32
}

func (s *reopenAfterResolveStore) ResolveAlertEvent(ctx context.Context, ruleID, orgID uuid.UUID, cveID string, delivery *store.ResolutionDelivery, recheck *store.AlertRecheck) (bool, error) {
	notify, err := s.AlertRuleStore.ResolveAlertEvent(ctx, ruleID, orgID, cveID, delivery, recheck)
	s.resolves.Add(1)
	s.once.Do(s.reopen)
	return notify, err
}

// TestResolutionNotification_CVEWithTwoOpenEventsResolvesOnce resolves a CVE with open
// events at two material hashes. One resolve closes both, so the evaluation resolves the
// CVE once: when another evaluator reopens one of the events right after that resolve,
// the reopened event stays open and one resolution is sent.
func TestResolutionNotification_CVEWithTwoOpenEventsResolvesOnce(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()

	const cveID = "CVE-2098-8201"
	f.ingestScore(t, ctx, cveID, 9.8)
	rule := f.activeBoundRule(t, ctx, highScoreCondition)
	f.runRealtime(t, ctx, cveID)
	f.ingestScore(t, ctx, cveID, 9.9)
	f.runRealtime(t, ctx, cveID)
	if n := countAlertEvents(t, db, rule.ID, cveID); n != 2 {
		t.Fatalf("alert events before the downgrade = %d, want 2", n)
	}
	var reopenedHash string
	if err := db.QueryRowContext(ctx, `SELECT material_hash FROM cves WHERE cve_id = $1`, cveID).Scan(&reopenedHash); err != nil {
		t.Fatalf("read material_hash: %v", err)
	}

	f.ingestScore(t, ctx, cveID, 4.3)
	st := &reopenAfterResolveStore{AlertRuleStore: f.tdb.Store, reopen: func() {
		if id, _, err := f.tdb.RecordAlertEvent(ctx, f.orgID, rule.ID, cveID, reopenedHash, testutil.FirePayload(cveID), nil); err != nil || id == uuid.Nil {
			t.Errorf("reopen: id %v, err %v; want the event reopened", id, err)
		}
	}}
	ev, logBuf := f.evaluatorOver(st)
	if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
		t.Fatalf("EvaluateRealtime: %v", err)
	}
	assertNoErrorLog(t, logBuf)

	var open bool
	if err := db.QueryRowContext(ctx,
		`SELECT last_match_state FROM alert_events WHERE rule_id = $1 AND cve_id = $2 AND material_hash = $3`,
		rule.ID, cveID, reopenedHash).Scan(&open); err != nil {
		t.Fatalf("read reopened event: %v", err)
	}
	if !open {
		t.Error("the event reopened after the resolve was closed again by the same evaluation")
	}
	if n := st.resolves.Load(); n != 1 {
		t.Errorf("ResolveAlertEvent calls = %d, want 1 for the CVE", n)
	}
	if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 1 {
		t.Errorf("resolutions = %+v, want 1", got)
	}
}

// setBatchCursor stores the batch path's cursor at since, with no held runs.
func setBatchCursor(t *testing.T, ctx context.Context, db *sql.DB, since time.Time) {
	t.Helper()
	raw, err := json.Marshal(map[string]time.Time{"since": since})
	if err != nil {
		t.Fatalf("marshal cursor: %v", err)
	}
	res, err := db.ExecContext(ctx,
		`UPDATE feed_sync_state SET cursor_json = $1 WHERE feed_name = 'alert:batch'`, raw)
	if err != nil {
		t.Fatalf("set batch cursor: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("set batch cursor: updated %d rows, err %v; want 1 (the batch cursor row)", n, err)
	}
}

// TestResolutionNotification_ResolveErrorHoldsCursor fails a resolve on the batch path.
// The rule's evaluation fails, so the run holds the cursor and the next run resolves the
// event. The CVE changed after the cursor but outside the window each run re-scans
// behind it, so a run that advanced the cursor would never select the CVE again.
func TestResolutionNotification_ResolveErrorHoldsCursor(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()

	const cveID = "CVE-2098-8001"
	f.ingestScore(t, ctx, cveID, 9.8)
	rule := f.activeBoundRule(t, ctx, highScoreCondition)
	f.runBatch(t, ctx)
	assertEventOpen(t, db, rule.ID, cveID)

	f.ingestScore(t, ctx, cveID, 4.3)
	setBatchCursor(t, ctx, db, time.Now().Add(-time.Hour))
	backdateModified(t, db, cveID, 30*time.Minute)
	heldSince := getCursorSince(t, db, "alert:batch")

	st := &resolveFailingStore{AlertRuleStore: f.tdb.Store}
	st.failuresLeft.Store(1)
	ev, logBuf := newLoggedEvaluator(f.tdb, st)
	ev.SetDispatcher(notify.NewDispatcher(f.tdb.Store, 300))

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch with the failing resolve: %v", err)
	}
	if s := getLatestRunStatus(t, db, rule.ID); s != "error" {
		t.Errorf("run status after the failed resolve = %q, want error", s)
	}
	if !strings.Contains(logBuf.String(), "simulated resolve failure") {
		t.Errorf("want the resolve failure logged, got log %q", logBuf.String())
	}
	if got := getCursorSince(t, db, "alert:batch"); !got.Equal(heldSince) {
		t.Errorf("cursor since = %v after the failed resolve, want it held at %v", got, heldSince)
	}
	if n := getCursorHeldRuns(t, db, "alert:batch"); n != 1 {
		t.Errorf("held_runs = %d after the failed resolve, want 1", n)
	}
	if !getMatchState(t, db, rule.ID, cveID) {
		t.Error("event resolved although the resolve failed")
	}
	if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 0 {
		t.Errorf("resolutions after the failed resolve = %+v, want none", got)
	}

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch after the failure: %v", err)
	}
	if getMatchState(t, db, rule.ID, cveID) {
		t.Error("event still open after the run that followed the failure")
	}
	f.assertOneResolution(t, ctx, rule.ID, cveID, noMatchReason)
	if n := getCursorHeldRuns(t, db, "alert:batch"); n != 0 {
		t.Errorf("held_runs = %d after a successful run, want 0", n)
	}
	if got := getCursorSince(t, db, "alert:batch"); !got.After(heldSince) {
		t.Errorf("cursor since = %v after a successful run, want it advanced past %v", got, heldSince)
	}
}

// unreadableCVEDispatcher is the real dispatcher, except that ResolutionDelivery fails
// while failuresLeft > 0, as a failed read of the CVE would.
type unreadableCVEDispatcher struct {
	*notify.Dispatcher
	failuresLeft atomic.Int32
}

func (d *unreadableCVEDispatcher) ResolutionDelivery(ctx context.Context, cveID string) (*store.ResolutionDelivery, error) {
	if d.failuresLeft.Add(-1) >= 0 {
		return nil, errors.New("simulated CVE read failure")
	}
	return d.Dispatcher.ResolutionDelivery(ctx, cveID)
}

// TestResolutionNotification_UnreadableCVEKeepsEventOpen fails the read of the CVE a
// resolution describes. The event stays open, the run records the error, and nothing is
// sent. The next batch run sends the resolution with the CVE's own reason.
func TestResolutionNotification_UnreadableCVEKeepsEventOpen(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()
	ev, logBuf := newLoggedEvaluator(f.tdb, f.tdb.Store)
	disp := &unreadableCVEDispatcher{Dispatcher: notify.NewDispatcher(f.tdb.Store, 300)}
	disp.failuresLeft.Store(1)
	ev.SetDispatcher(disp)

	const cveID = "CVE-2098-7003"
	ingestCritical(t, ctx, f.tdb, cveID)
	rule := f.activeBoundRule(t, ctx, criticalSeverityCondition)
	f.runRealtime(t, ctx, cveID)
	assertEventOpen(t, db, rule.ID, cveID)

	ingestRetraction(t, ctx, f.tdb, cveID, "Rejected")
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch with the failed read: %v", err)
	}
	assertOneErrorLine(t, logBuf, "evaluate rule batch", rule.ID, "resolve alert event "+cveID, "simulated CVE read failure")
	if s := getLatestRunStatus(t, db, rule.ID); s != "error" {
		t.Errorf("run status after the failed read = %q, want error", s)
	}
	if !getMatchState(t, db, rule.ID, cveID) {
		t.Error("event resolved although its resolution could not be built")
	}
	if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 0 {
		t.Errorf("resolutions after the failed read = %+v, want none", got)
	}

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch after the failed read: %v", err)
	}
	if getMatchState(t, db, rule.ID, cveID) {
		t.Error("event still open after the run that followed the failed read")
	}
	f.assertOneResolution(t, ctx, rule.ID, cveID, "CVE was rejected by its source")
}

// refuseSecondResolutionDelivery makes the database refuse a resolution delivery of a rule
// that already has one, so a resolution to two channels fails after its first delivery was
// written. It returns the function that lifts the refusal; the test's cleanup lifts it too.
func refuseSecondResolutionDelivery(t *testing.T, ctx context.Context, db *sql.DB) (lift func()) {
	t.Helper()
	for _, ddl := range []string{
		`CREATE FUNCTION test_refuse_resolution() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF EXISTS (SELECT 1 FROM notification_deliveries
			           WHERE rule_id = NEW.rule_id AND kind = 'resolution') THEN
				RAISE EXCEPTION 'test refuses the resolution delivery';
			END IF;
			RETURN NEW;
		END
		$$`,
		`CREATE TRIGGER test_refuse_resolution BEFORE INSERT ON notification_deliveries
		FOR EACH ROW WHEN (NEW.kind = 'resolution') EXECUTE FUNCTION test_refuse_resolution()`,
	} {
		if _, err := db.ExecContext(ctx, ddl); err != nil {
			t.Fatalf("create refusal trigger: %v", err)
		}
	}
	lift = sync.OnceFunc(func() {
		if _, err := db.ExecContext(context.Background(), `DROP FUNCTION test_refuse_resolution() CASCADE`); err != nil {
			t.Errorf("drop refusal trigger: %v", err)
		}
	})
	t.Cleanup(lift)
	return lift
}

// TestResolutionNotification_FailedDeliveryKeepsEventOpen makes the second of a rule's two
// resolution deliveries fail in the database. The event stays open and neither channel has
// a delivery, so the resolution is still to be sent. Once the database accepts it, a batch
// run resolves the event and each channel gets the resolution once: on the batch path the
// failed run held its cursor, and a CVE whose realtime evaluation failed is a candidate of
// the next batch run.
func TestResolutionNotification_FailedDeliveryKeepsEventOpen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for _, tc := range []struct {
		name  string
		cveID string
		log   string
		run   func(t *testing.T, ev *alert.Evaluator, cveID string)
	}{
		{"Batch", "CVE-2098-7001", "evaluate rule batch", func(t *testing.T, ev *alert.Evaluator, _ string) {
			if err := ev.EvaluateBatch(ctx); err != nil {
				t.Fatalf("EvaluateBatch with the refused delivery: %v", err)
			}
		}},
		{"Realtime", "CVE-2098-7002", "evaluate rule realtime", func(t *testing.T, ev *alert.Evaluator, cveID string) {
			if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
				t.Fatalf("EvaluateRealtime with the refused delivery: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newResolutionFixture(t)
			db := f.tdb.DB()
			f.ingestScore(t, ctx, tc.cveID, 9.8)
			rule := f.activeBoundRule(t, ctx, highScoreCondition)
			second := createWebhookChannel(t, ctx, f.tdb, f.orgID, "resolution-channel-2")
			if _, err := f.tdb.BindChannelToRule(ctx, rule.ID, second, f.orgID); err != nil {
				t.Fatalf("BindChannelToRule: %v", err)
			}
			f.runBatch(t, ctx)
			assertEventOpen(t, db, rule.ID, tc.cveID)

			f.ingestScore(t, ctx, tc.cveID, 4.3)
			ev, logBuf := f.evaluatorOver(f.tdb.Store)
			lift := refuseSecondResolutionDelivery(t, ctx, db)
			tc.run(t, ev, tc.cveID)

			if s := getLatestRunStatus(t, db, rule.ID); s != "error" {
				t.Errorf("run status after the refused delivery = %q, want error", s)
			}
			if !getMatchState(t, db, rule.ID, tc.cveID) {
				t.Error("event resolved although its resolution was not enqueued")
			}
			if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 0 {
				t.Errorf("resolutions after the refused delivery = %+v, want none on either channel", got)
			}

			assertOneErrorLine(t, logBuf, tc.log, rule.ID, "resolve alert event "+tc.cveID, "test refuses the resolution delivery")

			lift()
			logBuf.Reset()
			for range 2 {
				if err := ev.EvaluateBatch(ctx); err != nil {
					t.Fatalf("EvaluateBatch after the refusal: %v", err)
				}
			}
			assertNoErrorLog(t, logBuf)
			if getMatchState(t, db, rule.ID, tc.cveID) {
				t.Error("event still open after the batch run that followed the refusal")
			}
			for _, ch := range []uuid.UUID{f.channelID, second} {
				var entries int
				if err := db.QueryRowContext(ctx, `
					SELECT COALESCE(sum(jsonb_array_length(payload)), 0) FROM notification_deliveries
					WHERE rule_id = $1 AND channel_id = $2 AND kind = 'resolution'`, rule.ID, ch).Scan(&entries); err != nil {
					t.Fatalf("count resolution entries: %v", err)
				}
				if entries != 1 {
					t.Errorf("channel %s has %d resolution entries, want 1", ch, entries)
				}
			}
		})
	}
}

// lostCommitAnswerStore uses the real store but reports an error for the first
// ResolveAlertEvent although it committed, as a connection lost before the answer to the
// COMMIT would.
type lostCommitAnswerStore struct {
	store.AlertRuleStore
	resolves atomic.Int32
}

func (s *lostCommitAnswerStore) ResolveAlertEvent(ctx context.Context, ruleID, orgID uuid.UUID, cveID string, delivery *store.ResolutionDelivery, recheck *store.AlertRecheck) (bool, error) {
	notified, err := s.AlertRuleStore.ResolveAlertEvent(ctx, ruleID, orgID, cveID, delivery, recheck)
	if s.resolves.Add(1) == 1 && err == nil {
		return false, errors.New("simulated lost commit answer")
	}
	return notified, err
}

// TestResolutionNotification_LostCommitAnswerSendsOnce commits a resolve whose caller gets
// an error. The run records the error and holds its cursor, so the next run evaluates the
// CVE again. That run finds no open event, and the resolution is not sent a second time.
func TestResolutionNotification_LostCommitAnswerSendsOnce(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()

	const cveID = "CVE-2098-7004"
	f.ingestScore(t, ctx, cveID, 9.8)
	rule := f.activeBoundRule(t, ctx, highScoreCondition)
	f.runBatch(t, ctx)
	assertEventOpen(t, db, rule.ID, cveID)
	f.ingestScore(t, ctx, cveID, 4.3)

	ev, logBuf := f.evaluatorOver(&lostCommitAnswerStore{AlertRuleStore: f.tdb.Store})
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch with the lost answer: %v", err)
	}
	assertOneErrorLine(t, logBuf, "evaluate rule batch", rule.ID, "resolve alert event "+cveID, "simulated lost commit answer")
	if n := getCursorHeldRuns(t, db, "alert:batch"); n != 1 {
		t.Errorf("held_runs = %d after the lost answer, want 1", n)
	}
	if getMatchState(t, db, rule.ID, cveID) {
		t.Error("event open although its resolve committed")
	}

	logBuf.Reset()
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch after the lost answer: %v", err)
	}
	assertNoErrorLog(t, logBuf)
	if s := getLatestRunStatus(t, db, rule.ID); s != "complete" {
		t.Errorf("run status after the lost answer = %q, want complete", s)
	}
	f.assertOneResolution(t, ctx, rule.ID, cveID, noMatchReason)
}
