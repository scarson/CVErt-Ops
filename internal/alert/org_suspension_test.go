// ABOUTME: Tests that a suspended org's rules are still evaluated on the realtime, batch and EPSS paths, with fires and
// ABOUTME: resolutions recorded but not delivered, decided by the suspension when each event is written, and delivered again after unsuspend.
package alert_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// setSuspended sets or clears organizations.suspended_at for orgID.
func setSuspended(t *testing.T, db *sql.DB, orgID uuid.UUID, suspended bool) {
	t.Helper()
	query := `UPDATE organizations SET suspended_at = now() WHERE id = $1`
	if !suspended {
		query = `UPDATE organizations SET suspended_at = NULL WHERE id = $1`
	}
	if _, err := db.ExecContext(context.Background(), query, orgID); err != nil {
		t.Fatalf("set suspended=%v: %v", suspended, err)
	}
}

// agedFireTime is a fire time well before orphan recovery's bound (the database's now()
// minus five minutes), set on events a recovery pass must not skip for their age.
var agedFireTime = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

// ageAlertEvents sets first_fired_at and last_fired_at of the rule's events for cveIDs
// to agedFireTime, so recovery treats them as past its bound.
func ageAlertEvents(t *testing.T, db *sql.DB, ruleID uuid.UUID, cveIDs ...string) {
	t.Helper()
	res, err := db.ExecContext(context.Background(),
		`UPDATE alert_events SET first_fired_at = $1, last_fired_at = $1 WHERE rule_id = $2 AND cve_id = ANY($3::text[])`,
		agedFireTime, ruleID, pq.Array(cveIDs))
	if err != nil {
		t.Fatalf("age alert events: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != int64(len(cveIDs)) {
		t.Fatalf("aged %d alert events (%v), want %d", n, err, len(cveIDs))
	}
}

// runRecoveryPass runs one orphan recovery pass of a notification worker over tdb's store,
// with the real dispatcher and debounceSeconds.
func runRecoveryPass(ctx context.Context, tdb *testutil.TestDB, debounceSeconds int) {
	w := notify.NewWorker(tdb.Store, nil, notify.WorkerConfig{MaxConcurrentPerOrg: 1}, notify.FixedSMTP(notify.SmtpConfig{}), "", nil)
	w.SetDispatcher(notify.NewDispatcher(tdb.Store, debounceSeconds))
	w.RunRecoveryOnce(ctx)
}

// eventStates returns how many of the rule's events for cveID are open, and how many
// have delivery suppressed.
func eventStates(t *testing.T, db *sql.DB, ruleID uuid.UUID, cveID string) (open, suppressed int) {
	t.Helper()
	if err := db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FILTER (WHERE last_match_state), COUNT(*) FILTER (WHERE suppress_delivery)
		 FROM alert_events WHERE rule_id = $1 AND cve_id = $2`, ruleID, cveID).Scan(&open, &suppressed); err != nil {
		t.Fatalf("read event states: %v", err)
	}
	return open, suppressed
}

// eventFireState returns the ID, times_fired and feed_seq of the rule's one event for cveID.
func eventFireState(t *testing.T, db *sql.DB, ruleID uuid.UUID, cveID string) (id uuid.UUID, timesFired int, feedSeq int64) {
	t.Helper()
	if err := db.QueryRowContext(context.Background(),
		`SELECT id, times_fired, feed_seq FROM alert_events WHERE rule_id = $1 AND cve_id = $2`, ruleID, cveID).
		Scan(&id, &timesFired, &feedSeq); err != nil {
		t.Fatalf("read event fire state: %v", err)
	}
	return id, timesFired, feedSeq
}

// queuedCVEs returns the CVE IDs in the rule's deliveries of kind ("alert" or "resolution"),
// one entry per queued snapshot.
func queuedCVEs(t *testing.T, db *sql.DB, ruleID uuid.UUID, kind string) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(),
		`SELECT payload FROM notification_deliveries WHERE rule_id = $1 AND kind = $2`, ruleID, kind)
	if err != nil {
		t.Fatalf("query deliveries: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var ids []string
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatalf("scan delivery: %v", err)
		}
		var items []struct {
			CVEID string `json:"cve_id"`
		}
		if err := json.Unmarshal(raw, &items); err != nil {
			t.Fatalf("unmarshal delivery payload %s: %v", raw, err)
		}
		for _, it := range items {
			ids = append(ids, it.CVEID)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate deliveries: %v", err)
	}
	return ids
}

func TestSuspendedOrg_RealtimeRecordsWithoutDelivery(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()
	rule := f.activeBoundRule(t, ctx, highScoreCondition)

	// Before suspension: a fire queues an alert delivery.
	const pre = "CVE-2026-91001"
	f.ingestScore(t, ctx, pre, 9.0)
	f.runRealtime(t, ctx, pre)
	if got := queuedCVEs(t, db, rule.ID, "alert"); !slices.Equal(got, []string{pre}) {
		t.Fatalf("before suspension: alert deliveries %v, want [%s]", got, pre)
	}

	setSuspended(t, db, f.orgID, true)

	// A fire while suspended is recorded, open and suppressed, and queues nothing.
	const during = "CVE-2026-91002"
	f.ingestScore(t, ctx, during, 9.0)
	f.runRealtime(t, ctx, during)
	if open, suppressed := eventStates(t, db, rule.ID, during); open != 1 || suppressed != 1 {
		t.Fatalf("fire while suspended: open=%d suppressed=%d, want 1 and 1", open, suppressed)
	}

	// A resolution while suspended is recorded and queues no resolution notification,
	// for an event from before the suspension and for one from during it.
	f.ingestScore(t, ctx, pre, 4.0)
	f.runRealtime(t, ctx, pre)
	f.ingestScore(t, ctx, during, 4.0)
	f.runRealtime(t, ctx, during)
	for _, cve := range []string{pre, during} {
		if open, _ := eventStates(t, db, rule.ID, cve); open != 0 {
			t.Errorf("%s after it stopped matching while suspended: %d open events, want 0", cve, open)
		}
	}

	// A CVE that matches again at the same material hash while suspended reopens its
	// event, still suppressed, and moves it to a new feed position.
	idBefore, timesBefore, seqBefore := eventFireState(t, db, rule.ID, during)
	f.ingestScore(t, ctx, during, 9.0)
	f.runRealtime(t, ctx, during)
	if open, suppressed := eventStates(t, db, rule.ID, during); open != 1 || suppressed != 1 {
		t.Fatalf("reopen while suspended: open=%d suppressed=%d, want 1 and 1 (one event)", open, suppressed)
	}
	idAfter, timesAfter, seqAfter := eventFireState(t, db, rule.ID, during)
	if idAfter != idBefore || timesAfter != timesBefore+1 || seqAfter <= seqBefore {
		t.Errorf("reopen while suspended: id %v->%v times_fired %d->%d feed_seq %d->%d, want same id, +1, advanced",
			idBefore, idAfter, timesBefore, timesAfter, seqBefore, seqAfter)
	}

	if got := queuedCVEs(t, db, rule.ID, "alert"); !slices.Equal(got, []string{pre}) {
		t.Errorf("alert deliveries after the suspension period: %v, want only [%s] from before it", got, pre)
	}
	if got := queuedCVEs(t, db, rule.ID, "resolution"); len(got) != 0 {
		t.Errorf("resolution deliveries queued while suspended: %v, want none", got)
	}

	setSuspended(t, db, f.orgID, false)

	// An event recorded while suspended keeps delivery suppressed: its resolution after
	// unsuspend sends nothing.
	f.ingestScore(t, ctx, during, 4.0)
	f.runRealtime(t, ctx, during)
	if open, _ := eventStates(t, db, rule.ID, during); open != 0 {
		t.Errorf("suspended-era event after it stopped matching: %d open, want 0", open)
	}
	if got := queuedCVEs(t, db, rule.ID, "resolution"); len(got) != 0 {
		t.Errorf("resolution of a suspended-era event queued %v, want none", got)
	}

	// The same rule delivers again: a new fire, and a fire of the pre-suspension CVE.
	const after = "CVE-2026-91003"
	f.ingestScore(t, ctx, after, 9.0)
	f.runRealtime(t, ctx, after)
	f.ingestScore(t, ctx, pre, 9.9)
	f.runRealtime(t, ctx, pre)
	got := queuedCVEs(t, db, rule.ID, "alert")
	slices.Sort(got)
	if want := []string{pre, pre, after}; !slices.Equal(got, want) {
		t.Errorf("alert deliveries after unsuspend: %v, want %v", got, want)
	}
	if open, suppressed := eventStates(t, db, rule.ID, after); open != 1 || suppressed != 0 {
		t.Errorf("fire after unsuspend: open=%d suppressed=%d, want 1 and 0", open, suppressed)
	}
}

func TestSuspendedOrg_BatchRecordsWithoutDelivery(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()
	rule := f.activeBoundRule(t, ctx, highScoreCondition)

	setSuspended(t, db, f.orgID, true)
	const during = "CVE-2026-92001"
	f.ingestScore(t, ctx, during, 9.0)
	f.runBatch(t, ctx)
	if open, suppressed := eventStates(t, db, rule.ID, during); open != 1 || suppressed != 1 {
		t.Fatalf("batch fire while suspended: open=%d suppressed=%d, want 1 and 1", open, suppressed)
	}
	if got := queuedCVEs(t, db, rule.ID, "alert"); len(got) != 0 {
		t.Fatalf("batch while suspended queued alert deliveries %v, want none", got)
	}

	setSuspended(t, db, f.orgID, false)
	const after = "CVE-2026-92002"
	f.ingestScore(t, ctx, after, 9.0)
	f.runBatch(t, ctx)
	if got := queuedCVEs(t, db, rule.ID, "alert"); !slices.Equal(got, []string{after}) {
		t.Errorf("batch after unsuspend: alert deliveries %v, want [%s]", got, after)
	}
}

func TestSuspendedOrg_EPSSRecordsWithoutDelivery(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()
	rule := f.activeBoundEPSSRule(t, ctx)

	setSuspended(t, db, f.orgID, true)
	const during = "CVE-2026-93001"
	f.ingestEPSS(t, ctx, during, 0.95)
	if err := f.ev.EvaluateEPSS(ctx); err != nil {
		t.Fatalf("EvaluateEPSS: %v", err)
	}
	if open, suppressed := eventStates(t, db, rule.ID, during); open != 1 || suppressed != 1 {
		t.Fatalf("EPSS fire while suspended: open=%d suppressed=%d, want 1 and 1", open, suppressed)
	}
	if got := queuedCVEs(t, db, rule.ID, "alert"); len(got) != 0 {
		t.Fatalf("EPSS while suspended queued alert deliveries %v, want none", got)
	}

	// After unsuspend, the same rule delivers a new EPSS match.
	setSuspended(t, db, f.orgID, false)
	const after = "CVE-2026-93002"
	f.ingestEPSS(t, ctx, after, 0.97)
	if err := f.ev.EvaluateEPSS(ctx); err != nil {
		t.Fatalf("EvaluateEPSS after unsuspend: %v", err)
	}
	if got := queuedCVEs(t, db, rule.ID, "alert"); !slices.Equal(got, []string{after}) {
		t.Errorf("EPSS after unsuspend: alert deliveries %v, want [%s]", got, after)
	}
}

// activeBoundEPSSRule creates an active EPSS-only rule (score at least 0.9) that delivers
// to the fixture's channel.
func (f *resolutionFixture) activeBoundEPSSRule(t *testing.T, ctx context.Context) *store.AlertRuleRow {
	t.Helper()
	rule := mustEPSSRule(t, ctx, f.tdb.Store, f.orgID, "and", `[{"field":"epss_score","operator":"gte","value":0.9}]`, true)
	f.bindChannel(t, ctx, rule.ID)
	activateRule(t, ctx, f.tdb.Store, f.orgID, rule.ID)
	return rule
}

// ingestEPSS adds the CVE through the merge pipeline and writes its EPSS score with the
// EPSS adapter's per-CVE update statement.
func (f *resolutionFixture) ingestEPSS(t *testing.T, ctx context.Context, cveID string, score float64) {
	t.Helper()
	if err := merge.Ingest(ctx, f.tdb.Store, feed.CanonicalPatch{CVEID: cveID, Status: "Analyzed"}, "nvd"); err != nil {
		t.Fatalf("merge.Ingest(%s): %v", cveID, err)
	}
	if err := generated.New(f.tdb.DB()).UpdateCVEEPSS(ctx, generated.UpdateCVEEPSSParams{
		CveID:     cveID,
		EpssScore: sql.NullFloat64{Float64: score, Valid: true},
	}); err != nil {
		t.Fatalf("UpdateCVEEPSS(%s): %v", cveID, err)
	}
}

// staleHintStore uses the real store, and runs afterLoad each time the active rules
// have been listed, so the org suspension each rule was loaded with can be out of date
// by the time the rule's events are written.
type staleHintStore struct {
	store.AlertRuleStore
	afterLoad func()
}

func (s *staleHintStore) ListActiveRulesForEvaluation(ctx context.Context) ([]store.ActiveRuleRow, error) {
	rules, err := s.AlertRuleStore.ListActiveRulesForEvaluation(ctx)
	if err == nil {
		s.afterLoad()
	}
	return rules, err
}

func (s *staleHintStore) ListActiveRulesForEPSS(ctx context.Context) ([]store.ActiveRuleRow, error) {
	rules, err := s.AlertRuleStore.ListActiveRulesForEPSS(ctx)
	if err == nil {
		s.afterLoad()
	}
	return rules, err
}

// evaluatorOver returns an evaluator over st with the real dispatcher, like the fixture's,
// and the buffer its error log is written to.
func (f *resolutionFixture) evaluatorOver(st store.AlertRuleStore) (*alert.Evaluator, *bytes.Buffer) {
	ev, logBuf := newLoggedEvaluator(f.tdb, st)
	ev.SetDispatcher(notify.NewDispatcher(f.tdb.Store, 300))
	return ev, logBuf
}

// staleHintEvaluator returns an evaluator that suspends the fixture's org (or unsuspends
// it, when suspend is false) right after it lists the active rules, and the buffer its
// error log is written to.
func (f *resolutionFixture) staleHintEvaluator(t *testing.T, suspend bool) (*alert.Evaluator, *bytes.Buffer) {
	t.Helper()
	return f.evaluatorOver(&staleHintStore{AlertRuleStore: f.tdb.Store, afterLoad: func() {
		setSuspended(t, f.tdb.DB(), f.orgID, suspend)
	}})
}

// assertNoErrorLog fails the test if the evaluator logged an error.
func assertNoErrorLog(t *testing.T, logBuf *bytes.Buffer) {
	t.Helper()
	if logBuf.Len() != 0 {
		t.Errorf("evaluator logged errors: %s", logBuf.String())
	}
}

// TestStaleSuspensionHint_Fire changes the org's suspension after each path has loaded
// its rules and before it records their matches. A fire follows the org's suspension
// when it is recorded, not when the rules were loaded.
func TestStaleSuspensionHint_Fire(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	paths := []struct {
		name string
		// fire makes cveID match the path's rule and runs the path with ev.
		fire func(t *testing.T, f *resolutionFixture, ev *alert.Evaluator, cveID string)
		// rule creates the path's active rule, bound to the fixture's channel.
		rule func(t *testing.T, f *resolutionFixture) *store.AlertRuleRow
	}{
		{"Realtime", func(t *testing.T, f *resolutionFixture, ev *alert.Evaluator, cveID string) {
			f.ingestScore(t, ctx, cveID, 9.0)
			if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
				t.Fatalf("EvaluateRealtime: %v", err)
			}
		}, func(t *testing.T, f *resolutionFixture) *store.AlertRuleRow {
			return f.activeBoundRule(t, ctx, highScoreCondition)
		}},
		{"Batch", func(t *testing.T, f *resolutionFixture, ev *alert.Evaluator, cveID string) {
			f.ingestScore(t, ctx, cveID, 9.0)
			if err := ev.EvaluateBatch(ctx); err != nil {
				t.Fatalf("EvaluateBatch: %v", err)
			}
		}, func(t *testing.T, f *resolutionFixture) *store.AlertRuleRow {
			return f.activeBoundRule(t, ctx, highScoreCondition)
		}},
		{"EPSS", func(t *testing.T, f *resolutionFixture, ev *alert.Evaluator, cveID string) {
			f.ingestEPSS(t, ctx, cveID, 0.95)
			if err := ev.EvaluateEPSS(ctx); err != nil {
				t.Fatalf("EvaluateEPSS: %v", err)
			}
		}, func(t *testing.T, f *resolutionFixture) *store.AlertRuleRow {
			return f.activeBoundEPSSRule(t, ctx)
		}},
	}
	for _, p := range paths {
		t.Run(p.name+"/SuspendedAfterLoad", func(t *testing.T) {
			f := newResolutionFixture(t)
			db := f.tdb.DB()
			rule := p.rule(t, f)
			const cveID = "CVE-2026-94001"

			ev, logBuf := f.staleHintEvaluator(t, true)
			p.fire(t, f, ev, cveID)
			assertNoErrorLog(t, logBuf)
			if open, suppressed := eventStates(t, db, rule.ID, cveID); open != 1 || suppressed != 1 {
				t.Errorf("fire after a suspend: open=%d suppressed=%d, want 1 and 1", open, suppressed)
			}
			if got := queuedCVEs(t, db, rule.ID, "alert"); len(got) != 0 {
				t.Errorf("fire after a suspend queued alert deliveries %v, want none", got)
			}
		})
		t.Run(p.name+"/UnsuspendedAfterLoad", func(t *testing.T) {
			f := newResolutionFixture(t)
			db := f.tdb.DB()
			rule := p.rule(t, f)
			setSuspended(t, db, f.orgID, true)
			const cveID = "CVE-2026-94002"

			ev, logBuf := f.staleHintEvaluator(t, false)
			p.fire(t, f, ev, cveID)
			assertNoErrorLog(t, logBuf)
			if open, suppressed := eventStates(t, db, rule.ID, cveID); open != 1 || suppressed != 0 {
				t.Errorf("fire after an unsuspend: open=%d suppressed=%d, want 1 and 0", open, suppressed)
			}
			if got := queuedCVEs(t, db, rule.ID, "alert"); !slices.Equal(got, []string{cveID}) {
				t.Errorf("fire after an unsuspend: alert deliveries %v, want [%s]", got, cveID)
			}
		})
	}
}

// TestStaleSuspensionHint_Resolution changes the org's suspension after the realtime
// path has loaded its rules and before it resolves a delivered event. The resolution is
// sent exactly when the org is not suspended when the event is resolved.
func TestStaleSuspensionHint_Resolution(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		name            string
		suspendAtLoad   bool
		suspendAtWrite  bool
		wantResolutions []string
	}{
		{"SuspendedAfterLoad", false, true, nil},
		{"UnsuspendedAfterLoad", true, false, []string{"CVE-2026-94101"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newResolutionFixture(t)
			db := f.tdb.DB()
			rule := f.activeBoundRule(t, ctx, highScoreCondition)
			const cveID = "CVE-2026-94101"

			f.ingestScore(t, ctx, cveID, 9.0)
			f.runRealtime(t, ctx, cveID)
			if open, suppressed := eventStates(t, db, rule.ID, cveID); open != 1 || suppressed != 0 {
				t.Fatalf("fire while active: open=%d suppressed=%d, want 1 and 0", open, suppressed)
			}

			setSuspended(t, db, f.orgID, tc.suspendAtLoad)
			f.ingestScore(t, ctx, cveID, 4.0)
			ev, logBuf := f.staleHintEvaluator(t, tc.suspendAtWrite)
			if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
				t.Fatalf("EvaluateRealtime: %v", err)
			}
			assertNoErrorLog(t, logBuf)
			if open, _ := eventStates(t, db, rule.ID, cveID); open != 0 {
				t.Fatalf("event after the CVE stopped matching: %d open, want 0", open)
			}
			if got := queuedCVEs(t, db, rule.ID, "resolution"); !slices.Equal(got, tc.wantResolutions) {
				t.Errorf("resolution deliveries %v, want %v", got, tc.wantResolutions)
			}
		})
	}
}

// pageCall is what one RecordSuspendedOrgAlertEvents call returned.
type pageCall struct {
	ruleID       uuid.UUID
	written      int64
	orgSuspended bool
}

// fallbackStore is a staleHintStore that also records each suspended-org page write and
// each CVE whose RecordAlertEvent returned an event ID, and runs afterFirstFire once,
// after the first such call.
type fallbackStore struct {
	staleHintStore
	afterFirstFire func()

	mu    sync.Mutex
	pages []pageCall
	fired []string
}

func (s *fallbackStore) RecordSuspendedOrgAlertEvents(ctx context.Context, orgID, ruleID uuid.UUID, matches []store.AlertEventMatch, recheck *store.AlertRecheck) (int64, bool, error) {
	written, suspended, err := s.AlertRuleStore.RecordSuspendedOrgAlertEvents(ctx, orgID, ruleID, matches, recheck)
	if err == nil {
		s.mu.Lock()
		s.pages = append(s.pages, pageCall{ruleID: ruleID, written: written, orgSuspended: suspended})
		s.mu.Unlock()
	}
	return written, suspended, err
}

func (s *fallbackStore) RecordAlertEvent(ctx context.Context, orgID, ruleID uuid.UUID, cveID, materialHash string, payload json.RawMessage, recheck *store.AlertRecheck) (uuid.UUID, bool, error) {
	id, suppressed, err := s.AlertRuleStore.RecordAlertEvent(ctx, orgID, ruleID, cveID, materialHash, payload, recheck)
	if err != nil || id == uuid.Nil {
		return id, suppressed, err
	}
	s.mu.Lock()
	s.fired = append(s.fired, cveID)
	first := len(s.fired) == 1
	s.mu.Unlock()
	if first && s.afterFirstFire != nil {
		s.afterFirstFire()
	}
	return id, suppressed, err
}

// newFallbackStore returns a fallbackStore over the fixture's store that unsuspends the
// fixture's org right after the active rules are listed.
func (f *resolutionFixture) newFallbackStore(t *testing.T) *fallbackStore {
	t.Helper()
	return &fallbackStore{staleHintStore: staleHintStore{AlertRuleStore: f.tdb.Store, afterLoad: func() {
		setSuspended(t, f.tdb.DB(), f.orgID, false)
	}}}
}

// TestStaleSuspensionHint_FallbackRecordsEachMatch loads the rules of a suspended org,
// then unsuspends it before the batch path records their matches. The suspended-org page
// write finds the org active and writes nothing, and the matches are recorded one by one
// as for an org that was never suspended: an already-open event is left as it is, a
// resolved event and a new key fire once each and are fanned out. The run counts every
// matched candidate, and resolution detection still runs, also for a rule with no matches.
func TestStaleSuspensionHint_FallbackRecordsEachMatch(t *testing.T) {
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()
	rule := f.activeBoundRule(t, ctx, highScoreCondition)
	lowRule := f.activeBoundRule(t, ctx, `[{"field":"cvss_v3_score","operator":"lte","value":3.0}]`)

	const (
		openCVE     = "CVE-2026-94201" // open event at the matched hash
		resolvedCVE = "CVE-2026-94202" // resolved event at the matched hash
		newCVE      = "CVE-2026-94203" // no event yet
		droppedCVE  = "CVE-2026-94204" // open event; stops matching rule
		lowCVE      = "CVE-2026-94205" // open event for lowRule; stops matching it
	)
	for _, cve := range []string{openCVE, resolvedCVE, droppedCVE} {
		f.ingestScore(t, ctx, cve, 9.0)
	}
	f.ingestScore(t, ctx, lowCVE, 2.0)
	f.runBatch(t, ctx)
	if _, err := f.tdb.ResolveAlertEvent(ctx, rule.ID, f.orgID, resolvedCVE, nil, nil); err != nil {
		t.Fatalf("ResolveAlertEvent: %v", err)
	}
	f.ingestScore(t, ctx, newCVE, 9.0)
	f.ingestScore(t, ctx, droppedCVE, 4.0)
	f.ingestScore(t, ctx, lowCVE, 5.0)
	// The next run scans every CVE.
	if _, err := db.ExecContext(ctx, `DELETE FROM feed_sync_state WHERE feed_name = 'alert:batch'`); err != nil {
		t.Fatalf("clear batch cursor: %v", err)
	}
	openID, openTimes, openSeq := eventFireState(t, db, rule.ID, openCVE)
	_, resolvedTimes, _ := eventFireState(t, db, rule.ID, resolvedCVE)

	setSuspended(t, db, f.orgID, true)
	st := f.newFallbackStore(t)
	ev, logBuf := f.evaluatorOver(st)
	// AlertMatchesTotal is a process-wide counter, so this test must not call t.Parallel().
	matchesBefore := promtestutil.ToFloat64(metrics.AlertMatchesTotal.WithLabelValues("batch"))
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}
	assertNoErrorLog(t, logBuf)

	if want := []pageCall{{ruleID: rule.ID}}; !slices.Equal(st.pages, want) {
		t.Errorf("suspended-org page writes %+v, want %+v (nothing written, org reported active)", st.pages, want)
	}
	if id, times, seq := eventFireState(t, db, rule.ID, openCVE); id != openID || times != openTimes || seq != openSeq {
		t.Errorf("already-open event: id %v times_fired %d feed_seq %d, want it unchanged (%v, %d, %d)",
			id, times, seq, openID, openTimes, openSeq)
	}
	if _, times, _ := eventFireState(t, db, rule.ID, resolvedCVE); times != resolvedTimes+1 {
		t.Errorf("resolved event: times_fired %d, want %d", times, resolvedTimes+1)
	}
	for _, cve := range []string{resolvedCVE, newCVE} {
		if open, suppressed := eventStates(t, db, rule.ID, cve); open != 1 || suppressed != 0 {
			t.Errorf("%s: open=%d suppressed=%d, want 1 and 0", cve, open, suppressed)
		}
	}
	alerts := queuedCVEs(t, db, rule.ID, "alert")
	slices.Sort(alerts)
	// The first run fanned out openCVE, resolvedCVE and droppedCVE; this one resolvedCVE and newCVE.
	if want := []string{openCVE, resolvedCVE, resolvedCVE, newCVE, droppedCVE}; !slices.Equal(alerts, want) {
		t.Errorf("alert deliveries %v, want %v", alerts, want)
	}
	if _, n := latestRunCounts(t, db, rule.ID); n != 3 {
		t.Errorf("matches_found = %d, want 3 (every matched candidate)", n)
	}
	if got := promtestutil.ToFloat64(metrics.AlertMatchesTotal.WithLabelValues("batch")) - matchesBefore; got != 3 {
		t.Errorf("AlertMatchesTotal{batch} rose by %v, want 3", got)
	}
	if got := queuedCVEs(t, db, rule.ID, "resolution"); !slices.Equal(got, []string{droppedCVE}) {
		t.Errorf("rule's resolution deliveries %v, want [%s]", got, droppedCVE)
	}
	if got := queuedCVEs(t, db, lowRule.ID, "resolution"); !slices.Equal(got, []string{lowCVE}) {
		t.Errorf("resolution deliveries of the rule with no matches %v, want [%s]", got, lowCVE)
	}
}

// TestStaleSuspensionHint_SuspendedDuringFallback loads the rules of a suspended org,
// unsuspends it before the batch path records two new matches, and suspends it again
// after the first is recorded, before its fan-out. Each fire follows the suspension when
// it is written: the first is recorded with delivery enabled and keeps its payload, since
// its fan-out finds the org suspended and claims nothing; the second is recorded with
// delivery suppressed and no payload. After unsuspend, one recovery pass delivers
// exactly the first fire.
func TestStaleSuspensionHint_SuspendedDuringFallback(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()
	rule := f.activeBoundRule(t, ctx, highScoreCondition)
	cves := []string{"CVE-2026-94301", "CVE-2026-94302"}
	for _, cve := range cves {
		f.ingestScore(t, ctx, cve, 9.0)
	}

	setSuspended(t, db, f.orgID, true)
	st := f.newFallbackStore(t)
	st.afterFirstFire = func() { setSuspended(t, db, f.orgID, true) }
	ev, logBuf := f.evaluatorOver(st)
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}
	assertNoErrorLog(t, logBuf)

	// Candidate order is not fixed, so the CVE recorded first is the one observed.
	if len(st.fired) != 2 {
		t.Fatalf("fires recorded = %v, want both new CVEs", st.fired)
	}
	first, second := st.fired[0], st.fired[1]
	if open, suppressed := eventStates(t, db, rule.ID, first); open != 1 || suppressed != 0 {
		t.Errorf("fire before the suspend (%s): open=%d suppressed=%d, want 1 and 0", first, open, suppressed)
	}
	if open, suppressed := eventStates(t, db, rule.ID, second); open != 1 || suppressed != 1 {
		t.Errorf("fire after the suspend (%s): open=%d suppressed=%d, want 1 and 1", second, open, suppressed)
	}
	if storedFanoutPayload(t, ctx, f.tdb, rule.ID, first) == nil {
		t.Errorf("fire before the suspend (%s): fanout_payload is null, want it kept for after unsuspend", first)
	}
	if p := storedFanoutPayload(t, ctx, f.tdb, rule.ID, second); p != nil {
		t.Errorf("fire after the suspend (%s): fanout_payload %s, want null (suppressed)", second, p)
	}
	if got := queuedCVEs(t, db, rule.ID, "alert"); len(got) != 0 {
		t.Errorf("alert deliveries while suspended %v, want none (the fan-out found the org suspended)", got)
	}

	// After unsuspend, both events are aged past the recovery bound, so the second is
	// left out for having no payload, not for its age.
	setSuspended(t, db, f.orgID, false)
	ageAlertEvents(t, db, rule.ID, first, second)
	runRecoveryPass(ctx, f.tdb, 300)

	if got := queuedCVEs(t, db, rule.ID, "alert"); !slices.Equal(got, []string{first}) {
		t.Errorf("alert deliveries after recovery %v, want only [%s]", got, first)
	}
	if p := storedFanoutPayload(t, ctx, f.tdb, rule.ID, first); p != nil {
		t.Errorf("fire before the suspend (%s): fanout_payload %s after recovery, want null (claimed)", first, p)
	}
}
