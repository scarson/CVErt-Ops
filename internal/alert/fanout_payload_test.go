// ABOUTME: Tests that a fired alert event stores the delivery payload of the CVE version it was judged on, and its fan-out sends it.
// ABOUTME: Covers a CVE changed after the candidate read or before the fan-out, stale and real resolves, a nil dispatcher, and null and zero scores.
package alert_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// holdPoint is a place where a test double stops until the test releases it.
type holdPoint struct {
	reached     chan struct{}
	released    chan struct{}
	reachOnce   sync.Once
	releaseOnce sync.Once
}

func newHoldPoint() *holdPoint {
	return &holdPoint{reached: make(chan struct{}), released: make(chan struct{})}
}

// hold reports that the hold point was reached and waits until it is released. After
// the release it returns at once.
func (h *holdPoint) hold() {
	h.reachOnce.Do(func() { close(h.reached) })
	<-h.released
}

// release lets every holder go on. It may be called more than once.
func (h *holdPoint) release() {
	h.releaseOnce.Do(func() { close(h.released) })
}

// heldCallTimeout bounds each wait for a call running in its own goroutine.
const heldCallTimeout = 30 * time.Second

// asyncCall is a call running in its own goroutine.
type asyncCall struct {
	done chan struct{}
	err  error
}

// startCall runs call in its own goroutine with a context of its own. The test's cleanup
// releases holds, where the call may be stopped, cancels the call's context, so that a
// call stuck in the database returns, and waits for the call to return. The call
// therefore never outlives the test's database handles.
func startCall(t *testing.T, call func(ctx context.Context) error, holds ...*holdPoint) *asyncCall {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	c := &asyncCall{done: make(chan struct{})}
	go func() {
		defer close(c.done)
		c.err = call(ctx)
	}()
	t.Cleanup(func() {
		for _, h := range holds {
			h.release()
		}
		cancel()
		<-c.done
	})
	return c
}

// wait returns the call's error once it has returned.
func (c *asyncCall) wait(t *testing.T) error {
	t.Helper()
	select {
	case <-c.done:
		return c.err
	case <-time.After(heldCallTimeout):
		t.Fatalf("call did not return within %v", heldCallTimeout)
		return nil
	}
}

// waitReached returns once h is reached, and fails the test if c returns first.
func waitReached(t *testing.T, h *holdPoint, c *asyncCall, what string) {
	t.Helper()
	select {
	case <-h.reached:
	case <-c.done:
		t.Fatalf("call returned (err %v) before it reached %s", c.err, what)
	case <-time.After(heldCallTimeout):
		t.Fatalf("call did not reach %s within %v", what, heldCallTimeout)
	}
}

// pausingDispatcher is the real dispatcher with pause run in Fanout before it delegates:
// after the fire has committed, and before its fan-out claims the payload. It records
// the event ID of each Fanout call.
type pausingDispatcher struct {
	*notify.Dispatcher
	pause func(orgID, eventID uuid.UUID)

	mu     sync.Mutex
	events []uuid.UUID
}

func (d *pausingDispatcher) Fanout(ctx context.Context, orgID, eventID uuid.UUID) error {
	d.mu.Lock()
	d.events = append(d.events, eventID)
	d.mu.Unlock()
	if d.pause != nil {
		d.pause(orgID, eventID)
	}
	return d.Dispatcher.Fanout(ctx, orgID, eventID)
}

// fanouts returns the event IDs Fanout was called with, in call order.
func (d *pausingDispatcher) fanouts() []uuid.UUID {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.events)
}

// ruleAlertBatches returns the entries of each of the rule's alert deliveries, in every
// status, oldest first.
func ruleAlertBatches(t *testing.T, db *sql.DB, ruleID uuid.UUID) [][]json.RawMessage {
	t.Helper()
	rows, err := db.QueryContext(context.Background(),
		`SELECT payload FROM notification_deliveries WHERE rule_id = $1 AND kind = 'alert' ORDER BY created_at, id`, ruleID)
	if err != nil {
		t.Fatalf("read alert deliveries: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var batches [][]json.RawMessage
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatalf("scan alert delivery: %v", err)
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(raw, &entries); err != nil {
			t.Fatalf("decode alert delivery payload %s: %v", raw, err)
		}
		batches = append(batches, entries)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read alert deliveries: %v", err)
	}
	return batches
}

// assertOneAlertBatch checks that the rule has exactly one alert delivery and that its
// entries are want, in order, compared as JSON.
func assertOneAlertBatch(t *testing.T, db *sql.DB, ruleID uuid.UUID, want ...json.RawMessage) {
	t.Helper()
	batches := ruleAlertBatches(t, db, ruleID)
	if len(batches) != 1 {
		t.Errorf("rule %s has %d alert deliveries %s, want one", ruleID, len(batches), batches)
		return
	}
	if len(batches[0]) != len(want) {
		t.Errorf("rule %s's alert delivery has entries %s, want %s", ruleID, batches[0], want)
		return
	}
	for i := range want {
		assert.JSONEq(t, string(want[i]), string(batches[0][i]), "rule %s's alert delivery entry %d", ruleID, i)
	}
}

// assertNoRuleDeliveries checks that the rule has no delivery of any kind or status.
func assertNoRuleDeliveries(t *testing.T, db *sql.DB, ruleID uuid.UUID, msg string) {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(),
		`SELECT count(*) FROM notification_deliveries WHERE rule_id = $1`, ruleID).Scan(&n); err != nil {
		t.Fatalf("count deliveries: %v", err)
	}
	if n != 0 {
		t.Errorf("%s: rule %s has %d deliveries, want none", msg, ruleID, n)
	}
}

// candidateReadHookStore runs afterCandidateRead once, at the point evaluateRule has
// finished its candidate query and has not yet recorded any event: the first
// GetOpenAlertEvents call.
type candidateReadHookStore struct {
	store.AlertRuleStore
	afterCandidateRead func()
	once               sync.Once
}

func (s *candidateReadHookStore) GetOpenAlertEvents(ctx context.Context, ruleID, orgID uuid.UUID, cveIDs []string) ([]store.AlertEventMatch, error) {
	s.once.Do(s.afterCandidateRead)
	return s.AlertRuleStore.GetOpenAlertEvents(ctx, ruleID, orgID, cveIDs)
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

// TestEvaluate_EventStoresJudgedSnapshot changes the CVE after the candidate query read it
// and before the event is recorded, so that it still matches. The event is of the version
// that the rule was matched against as the event was written: its material_hash and its
// payload are both that version's.
func TestEvaluate_EventStoresJudgedSnapshot(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID = "CVE-2099-71001"
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID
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
	assertStoredPayload(t, ctx, tdb, rule.ID, cveID, changed)
	var hash, current string
	if err := tdb.DB().QueryRowContext(ctx, `
		SELECT ae.material_hash, c.material_hash FROM alert_events ae JOIN cves c ON c.cve_id = ae.cve_id
		WHERE ae.rule_id = $1 AND ae.cve_id = $2`, rule.ID, cveID).Scan(&hash, &current); err != nil {
		t.Fatalf("read the event's hash: %v", err)
	}
	if hash != current {
		t.Errorf("event recorded at hash %s, want the CVE's current %s", hash, current)
	}
	if n := disp.fanoutsFor(rule.ID, cveID); n != 1 {
		t.Errorf("fan-outs of %s = %d, want 1", cveID, n)
	}
}

// TestEvaluate_NilDispatcherStillStoresPayload evaluates with no dispatcher: the fire's
// payload is stored for recovery.
func TestEvaluate_NilDispatcherStillStoresPayload(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID = "CVE-2099-71002"
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID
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
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID = "CVE-2099-71003"
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID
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

// heldFanout returns the real dispatcher, with no debounce, held at a new hold point in
// each Fanout call before it delegates, and that hold point.
func heldFanout(tdb *testutil.TestDB) (*pausingDispatcher, *holdPoint) {
	held := newHoldPoint()
	return &pausingDispatcher{
		Dispatcher: notify.NewDispatcher(tdb.Store, 0),
		pause:      func(uuid.UUID, uuid.UUID) { held.hold() },
	}, held
}

// TestEvaluate_FanoutSendsStoredSnapshot holds the evaluator's fan-out after the fire has
// committed, and changes the CVE's CVSS v3 score through the merge pipeline before
// releasing it. The delivery carries the payload the event stored at the fire, with the
// fire-time score, and the fan-out claims it.
func TestEvaluate_FanoutSendsStoredSnapshot(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()
	const cveID = "CVE-2099-71004"
	ingestDetailedCVE(t, ctx, f.tdb, cveID, 9.8)
	matched := dispatcherSnapshotJSON(t, ctx, f.tdb, cveID)
	rule := f.activeBoundRule(t, ctx, highScoreCondition)

	disp, held := heldFanout(f.tdb)
	ev, logBuf := newLoggedEvaluator(f.tdb, f.tdb.Store)
	ev.SetDispatcher(disp)
	run := startCall(t, func(ctx context.Context) error { return ev.EvaluateRealtime(ctx, cveID) }, held)
	waitReached(t, held, run, "the fan-out")

	eventID, _, _ := eventFireState(t, db, rule.ID, cveID)
	if got := disp.fanouts(); !slices.Equal(got, []uuid.UUID{eventID}) {
		t.Fatalf("Fanout calls %v, want one for event %s", got, eventID)
	}
	stored := storedFanoutPayload(t, ctx, f.tdb, rule.ID, cveID)
	if stored == nil {
		t.Fatalf("fanout_payload of %s is null before its fan-out", cveID)
	}
	assert.JSONEq(t, matched, string(stored), "stored payload before the fan-out")

	// A new CVSS v3 score; the CVE still matches.
	if err := merge.Ingest(ctx, f.tdb.Store, detailedPatch(cveID, 8.8), "nvd"); err != nil {
		t.Fatalf("merge.Ingest(%s) before the fan-out: %v", cveID, err)
	}
	if changed := dispatcherSnapshotJSON(t, ctx, f.tdb, cveID); changed == matched {
		t.Fatalf("the CVE's snapshot did not change before the fan-out: %s", changed)
	}

	held.release()
	if err := run.wait(t); err != nil {
		t.Fatalf("EvaluateRealtime: %v", err)
	}
	assertNoErrorLog(t, logBuf)
	assertOneAlertBatch(t, db, rule.ID, stored)
	if p := storedFanoutPayload(t, ctx, f.tdb, rule.ID, cveID); p != nil {
		t.Errorf("fanout_payload of %s after its fan-out = %s, want null (claimed)", cveID, p)
	}
}

// TestEvaluate_ResolvesBeforeFanoutDoNotLoseFire has two evaluations of a CVE's end of match
// reach an event between its fire and its fan-out. Evaluator A reads the candidates while the
// CVE does not match, and is held. The CVE changes to match, and evaluator B records a fire
// with its payload and is held in its fan-out. A resumes: its observation is out of date, so
// it leaves B's event open. The CVE then does stop matching, and the event is resolved, which
// leaves the payload. The CVE changes again, matching at a new score. B's fan-out then
// enqueues B's alert with the payload B fired with, and claims it.
func TestEvaluate_ResolvesBeforeFanoutDoNotLoseFire(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()
	const cveID = "CVE-2099-71005"
	f.ingestScore(t, ctx, cveID, 4.0)
	rule := f.activeBoundRule(t, ctx, highScoreCondition)

	// Evaluator A reads the candidates, which do not match, and is held before it lists
	// the rule's open events.
	aHeld := newHoldPoint()
	evA, logA := newLoggedEvaluator(f.tdb, &candidateReadHookStore{AlertRuleStore: f.tdb.Store, afterCandidateRead: aHeld.hold})
	runA := startCall(t, func(ctx context.Context) error { return evA.EvaluateRealtime(ctx, cveID) }, aHeld)
	waitReached(t, aHeld, runA, "evaluator A's read of the open events")

	// The CVE changes to match. Evaluator B records the fire and is held in its fan-out.
	f.ingestScore(t, ctx, cveID, 9.8)
	fired := dispatcherSnapshotJSON(t, ctx, f.tdb, cveID)
	dispB, bHeld := heldFanout(f.tdb)
	evB, logB := newLoggedEvaluator(f.tdb, f.tdb.Store)
	evB.SetDispatcher(dispB)
	runB := startCall(t, func(ctx context.Context) error { return evB.EvaluateRealtime(ctx, cveID) }, bHeld)
	waitReached(t, bHeld, runB, "evaluator B's fan-out")
	eventID, _, _ := eventFireState(t, db, rule.ID, cveID)
	if got := dispB.fanouts(); !slices.Equal(got, []uuid.UUID{eventID}) {
		t.Fatalf("evaluator B's Fanout calls %v, want one for event %s", got, eventID)
	}
	assertStoredPayload(t, ctx, f.tdb, rule.ID, cveID, fired)

	// A resumes and leaves B's event as it is.
	aHeld.release()
	if err := runA.wait(t); err != nil {
		t.Fatalf("evaluator A's EvaluateRealtime: %v", err)
	}
	if open, _ := eventStates(t, db, rule.ID, cveID); open != 1 {
		t.Fatalf("%d open events after evaluator A, want B's event open: the CVE matches", open)
	}
	assertStoredPayload(t, ctx, f.tdb, rule.ID, cveID, fired)

	// The CVE stops matching. The resolve leaves the payload.
	f.ingestScore(t, ctx, cveID, 4.0)
	f.runRealtime(t, ctx, cveID)
	if open, _ := eventStates(t, db, rule.ID, cveID); open != 0 {
		t.Fatalf("%d open events after the CVE stopped matching, want 0", open)
	}
	assertStoredPayload(t, ctx, f.tdb, rule.ID, cveID, fired)

	// Before B's fan-out runs, the CVE changes again: it matches, at a new score.
	f.ingestScore(t, ctx, cveID, 9.5)
	if current := dispatcherSnapshotJSON(t, ctx, f.tdb, cveID); current == fired {
		t.Fatalf("the CVE's snapshot did not change before B's fan-out: %s", current)
	}

	bHeld.release()
	if err := runB.wait(t); err != nil {
		t.Fatalf("evaluator B's EvaluateRealtime: %v", err)
	}
	assertNoErrorLog(t, logA)
	assertNoErrorLog(t, logB)
	assertOneAlertBatch(t, db, rule.ID, json.RawMessage(fired))
	if p := storedFanoutPayload(t, ctx, f.tdb, rule.ID, cveID); p != nil {
		t.Errorf("fanout_payload of %s after B's fan-out = %s, want null (claimed)", cveID, p)
	}
}
