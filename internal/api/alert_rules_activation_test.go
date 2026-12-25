// ABOUTME: Tests alert rule PATCHes made while the rule's activation job runs.
// ABOUTME: Runs the jobs the PATCHes enqueue, in order, against real Postgres.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// firstPageHookStore runs beforeFirstPage once, before the first page of an activation
// scan's events is written. An error from it fails the scan.
type firstPageHookStore struct {
	store.AlertRuleStore
	beforeFirstPage func() error
}

func (s *firstPageHookStore) RecordActivationAlertEvents(ctx context.Context, orgID, ruleID uuid.UUID, matches []store.AlertEventMatch) (int64, error) {
	if hook := s.beforeFirstPage; hook != nil {
		s.beforeFirstPage = nil
		if err := hook(); err != nil {
			return 0, err
		}
	}
	return s.AlertRuleStore.RecordActivationAlertEvents(ctx, orgID, ruleID, matches)
}

// activationFixture is an org with a high-scoring and a low-scoring CVE and an activating
// rule for high scores whose activation job is pending.
type activationFixture struct {
	db     *testutil.TestDB
	ruleID uuid.UUID
	patch  func(body string)
}

const (
	activationHighCVE = "CVE-2098-7201"
	activationLowCVE  = "CVE-2098-7202"
	lowScoresPatch    = `{"conditions": [{"field": "cvss_v3_score", "operator": "lte", "value": 4.0}]}`
)

func newActivationFixture(t *testing.T, ctx context.Context) *activationFixture {
	t.Helper()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	reg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	high, low := 9.0, 3.0
	db.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{
		{ID: activationHighCVE, Status: "Analyzed", Description: "high score", CVSSv3: &high},
		{ID: activationLowCVE, Status: "Analyzed", Description: "low score", CVSSv3: &low},
	})

	createResp := doCreateAlertRule(t, ctx, ts, token, reg.OrgID, `{
  "name": "Edited while activating",
  "logic": "and",
  "conditions": [{"field": "cvss_v3_score", "operator": "gte", "value": 7.0}],
  "watchlist_ids": [],
  "enabled": true
}`)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusAccepted {
		t.Fatalf("create: got %d, want 202", createResp.StatusCode)
	}
	var created struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return &activationFixture{db: db, ruleID: created.ID, patch: func(body string) {
		t.Helper()
		resp := doPatchAlertRule(t, ctx, ts, token, reg.OrgID, created.ID.String(), body)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PATCH %s: got %d, want 200", body, resp.StatusCode)
		}
	}}
}

// runJobs claims and runs activation jobs until none can be claimed, recording each
// outcome as the worker pool does, and returns how many ran. duringFirst runs inside the
// first job's scan and beforeOutcome after that scan, before its outcome is recorded.
func (f *activationFixture) runJobs(t *testing.T, ctx context.Context, duringFirst func() error, beforeOutcome func()) int {
	t.Helper()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	st := &firstPageHookStore{AlertRuleStore: f.db.AppStore, beforeFirstPage: duringFirst}
	ev := alert.New(f.db.AppStore.DB(), st, alert.NewRuleCache(), log, 0)
	const maxJobs = 5
	for n := range maxJobs {
		job, err := f.db.AppStore.ClaimJob(ctx, "alert_activation", "worker-1")
		if err != nil {
			t.Fatalf("ClaimJob: %v", err)
		}
		if job == nil {
			return n
		}
		var p struct {
			RuleID uuid.UUID `json:"rule_id"`
			OrgID  uuid.UUID `json:"org_id"`
		}
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			t.Fatalf("activation payload: %v", err)
		}
		scanErr := ev.EvaluateActivation(ctx, p.RuleID, p.OrgID)
		if n == 0 && beforeOutcome != nil {
			beforeOutcome()
		}
		if scanErr != nil {
			err = f.db.AppStore.FailJob(ctx, job, scanErr.Error())
		} else {
			err = f.db.AppStore.CompleteJob(ctx, job)
		}
		if err != nil {
			t.Fatalf("record job outcome: %v", err)
		}
	}
	t.Fatalf("%d activation jobs ran and one more may be waiting", maxJobs)
	return maxJobs
}

// assertRule checks the rule's status, how many scans ran, and whether the low-scoring CVE
// has an event recorded with delivery suppressed.
func (f *activationFixture) assertRule(t *testing.T, ctx context.Context, wantStatus string, wantScans int, wantLowScoreEvent bool) {
	t.Helper()
	var status string
	var scans, lowScoreEvents int
	if err := f.db.DB().QueryRowContext(ctx, `
		SELECT status,
		       (SELECT count(*) FROM alert_rule_runs WHERE rule_id = r.id AND path = 'activation'),
		       (SELECT count(*) FROM alert_events WHERE rule_id = r.id AND cve_id = $2 AND suppress_delivery)
		FROM alert_rules r WHERE id = $1`, f.ruleID, activationLowCVE).Scan(&status, &scans, &lowScoreEvents); err != nil {
		t.Fatalf("read rule: %v", err)
	}
	if status != wantStatus {
		t.Errorf("rule status = %q, want %q", status, wantStatus)
	}
	if scans != wantScans {
		t.Errorf("%d activation scans ran, want %d", scans, wantScans)
	}
	if (lowScoreEvents == 1) != wantLowScoreEvent {
		t.Errorf("%d suppressed events for %s, want one: %v", lowScoreEvents, activationLowCVE, wantLowScoreEvent)
	}
}

// redefine changes the rule's conditions while it is activating, in the three PATCHes the
// API requires for it.
func (f *activationFixture) redefine() {
	f.patch(`{"enabled": false}`)
	f.patch(lowScoresPatch)
	f.patch(`{"enabled": true}`)
}

// TestAlertRule_RedefinedDuringActivationIsScannedAgain checks that a rule whose conditions
// change while its activation job runs is scanned with them before it becomes active,
// whether the running scan finishes or fails on the job's last attempt.
func TestAlertRule_RedefinedDuringActivationIsScannedAgain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("scan finishes", func(t *testing.T) {
		t.Parallel()
		f := newActivationFixture(t, ctx)
		f.runJobs(t, ctx, func() error { f.redefine(); return nil }, nil)
		f.assertRule(t, ctx, "active", 2, true)
	})

	t.Run("scan fails on the last attempt", func(t *testing.T) {
		t.Parallel()
		f := newActivationFixture(t, ctx)
		if _, err := f.db.DB().ExecContext(ctx, `UPDATE job_queue SET attempts = max_attempts - 1 WHERE queue = 'alert_activation'`); err != nil {
			t.Fatalf("use up the job's other attempts: %v", err)
		}
		f.runJobs(t, ctx, func() error { f.redefine(); return errors.New("simulated page failure") }, nil)
		f.assertRule(t, ctx, "active", 2, true)
	})
}

// TestAlertRule_RenamedDuringActivationIsScannedOnce checks that a rename of an activating
// rule, which enqueues its activation again, does not cost a second corpus scan.
func TestAlertRule_RenamedDuringActivationIsScannedOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newActivationFixture(t, ctx)
	if n := f.runJobs(t, ctx, func() error { f.patch(`{"name": "Renamed while activating"}`); return nil }, nil); n != 2 {
		t.Errorf("%d job runs, want 2: the scan and the one the rename asked for", n)
	}
	f.assertRule(t, ctx, "active", 1, false)
}

// TestAlertRule_DisabledDuringActivationStaysDisabled checks that a rule disabled while its
// activation job runs stays disabled and is not scanned again.
func TestAlertRule_DisabledDuringActivationStaysDisabled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newActivationFixture(t, ctx)
	f.runJobs(t, ctx, func() error { f.patch(`{"enabled": false}`); return nil }, nil)
	f.assertRule(t, ctx, "disabled", 1, false)
}

// TestAlertRule_ActivatedBetweenScanAndJobOutcome checks that an activation requested after
// the running job has decided the rule's status, and before the job's outcome is recorded,
// is not lost.
func TestAlertRule_ActivatedBetweenScanAndJobOutcome(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("rule disabled during the scan", func(t *testing.T) {
		t.Parallel()
		f := newActivationFixture(t, ctx)
		f.runJobs(t, ctx,
			func() error { f.patch(`{"enabled": false}`); return nil },
			func() { f.patch(lowScoresPatch); f.patch(`{"enabled": true}`) })
		f.assertRule(t, ctx, "active", 2, true)
	})

	t.Run("conditions of the active rule", func(t *testing.T) {
		t.Parallel()
		f := newActivationFixture(t, ctx)
		f.runJobs(t, ctx, nil, func() { f.patch(lowScoresPatch) })
		f.assertRule(t, ctx, "active", 2, true)
	})
}

// TestAlertRule_ActivationSweepWaitsForSecondRun checks the zombie sweep between a finished
// job run and the next one that an edit asked for: the rule waits for that run.
func TestAlertRule_ActivationSweepWaitsForSecondRun(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newActivationFixture(t, ctx)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	st := &firstPageHookStore{AlertRuleStore: f.db.AppStore, beforeFirstPage: func() error { f.redefine(); return nil }}
	ev := alert.New(f.db.AppStore.DB(), st, alert.NewRuleCache(), log, 0)

	job, err := f.db.AppStore.ClaimJob(ctx, "alert_activation", "worker-1")
	if err != nil || job == nil {
		t.Fatalf("ClaimJob = %+v, %v; want the activation job", job, err)
	}
	var orgID uuid.UUID
	if err := f.db.DB().QueryRowContext(ctx, `SELECT org_id FROM alert_rules WHERE id = $1`, f.ruleID).Scan(&orgID); err != nil {
		t.Fatalf("read org: %v", err)
	}
	if err := ev.EvaluateActivation(ctx, f.ruleID, orgID); err != nil {
		t.Fatalf("EvaluateActivation: %v", err)
	}
	if err := f.db.AppStore.CompleteJob(ctx, job); err != nil {
		t.Fatalf("CompleteJob: %v", err)
	}
	if err := ev.SweepZombieActivations(ctx); err != nil {
		t.Fatalf("SweepZombieActivations: %v", err)
	}
	f.assertRule(t, ctx, "activating", 1, false)
	if n := f.runJobs(t, ctx, nil, nil); n != 1 {
		t.Errorf("%d jobs ran after the sweep, want 1", n)
	}
	f.assertRule(t, ctx, "active", 2, true)
}

// TestAlertRule_FailedActivationIsRetried runs an activation job whose scans fail. The rule
// stays activating while the job has attempts left, so a later attempt can activate it, and
// becomes 'error' in the sweep once the job is dead. Saving the rule before the sweep, even
// to rename it, gives it another job.
func TestAlertRule_FailedActivationIsRetried(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const maxAttempts = 3
	failedScan := func(t *testing.T, f *activationFixture) {
		t.Helper()
		if n := f.runJobs(t, ctx, func() error { return errors.New("simulated page failure") }, nil); n != 1 {
			t.Fatalf("%d jobs ran, want 1", n)
		}
		// End the job's backoff.
		if _, err := f.db.DB().ExecContext(ctx, `UPDATE job_queue SET run_after = now() WHERE queue = 'alert_activation' AND status = 'pending'`); err != nil {
			t.Fatalf("end the job's backoff: %v", err)
		}
	}

	t.Run("last attempt succeeds", func(t *testing.T) {
		t.Parallel()
		f := newActivationFixture(t, ctx)
		for n := 1; n < maxAttempts; n++ {
			failedScan(t, f)
			f.assertRule(t, ctx, "activating", n, false)
		}
		if n := f.runJobs(t, ctx, nil, nil); n != 1 {
			t.Fatalf("%d jobs ran, want 1", n)
		}
		f.assertRule(t, ctx, "active", maxAttempts, false)
	})

	t.Run("renamed after the last attempt", func(t *testing.T) {
		t.Parallel()
		f := newActivationFixture(t, ctx)
		for range maxAttempts {
			failedScan(t, f)
		}
		f.patch(`{"name": "Saved with another job"}`)
		if n := f.runJobs(t, ctx, nil, nil); n != 1 {
			t.Fatalf("%d jobs ran, want 1", n)
		}
		f.assertRule(t, ctx, "active", maxAttempts+1, false)
	})

	t.Run("every attempt fails", func(t *testing.T) {
		t.Parallel()
		f := newActivationFixture(t, ctx)
		for range maxAttempts {
			failedScan(t, f)
		}
		f.assertRule(t, ctx, "activating", maxAttempts, false)
		if n := f.runJobs(t, ctx, nil, nil); n != 0 {
			t.Fatalf("%d jobs ran after the last attempt, want 0", n)
		}
		log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
		if err := alert.New(f.db.AppStore.DB(), f.db.AppStore, alert.NewRuleCache(), log, 0).SweepZombieActivations(ctx); err != nil {
			t.Fatalf("SweepZombieActivations: %v", err)
		}
		f.assertRule(t, ctx, "error", maxAttempts, false)
	})
}

// TestAlertRule_ActivationNotEnqueued has the database refuse activation jobs. A create and
// a PATCH that would activate a rule answer 500, store nothing and write no audit entry.
func TestAlertRule_ActivationNotEnqueued(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	_, ts, auditWriter := newAuditServer(t, db)
	reg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")
	const conditions = `"logic": "and", "conditions": [{"field": "cvss_v3_score", "operator": "gte", "value": 7.0}], "watchlist_ids": []`

	create := func(body string, wantStatus int) (ruleID string) {
		t.Helper()
		resp := doCreateAlertRule(t, ctx, ts, token, reg.OrgID, body)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != wantStatus {
			t.Fatalf("create %s: got %d, want %d", body, resp.StatusCode, wantStatus)
		}
		var created struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return created.ID
	}
	draftID := create(`{"name": "draft", "enabled": false, `+conditions+`}`, http.StatusCreated)
	if _, err := db.DB().ExecContext(ctx, `ALTER TABLE job_queue ADD CONSTRAINT refuse_jobs CHECK (false) NOT VALID`); err != nil {
		t.Fatalf("refuse jobs: %v", err)
	}

	create(`{"name": "refused", "enabled": true, `+conditions+`}`, http.StatusInternalServerError)
	patchResp := doPatchAlertRule(t, ctx, ts, token, reg.OrgID, draftID, `{"name": "renamed", "enabled": true}`)
	defer patchResp.Body.Close() //nolint:errcheck,gosec // G104
	if patchResp.StatusCode != http.StatusInternalServerError {
		t.Errorf("PATCH: got %d, want 500", patchResp.StatusCode)
	}

	auditWriter.Flush()
	var rules, auditActions string
	if err := db.DB().QueryRowContext(ctx, `
		SELECT (SELECT string_agg(name || ' ' || status, ', ') FROM alert_rules),
		       (SELECT string_agg(action, ', ') FROM audit_log WHERE entity_type = 'alert_rule')`).Scan(&rules, &auditActions); err != nil {
		t.Fatalf("read rules and audit entries: %v", err)
	}
	if rules != "draft draft" {
		t.Errorf("rules = %q, want the draft alone, unchanged", rules)
	}
	if auditActions != "create" {
		t.Errorf("audited actions = %q, want the draft's create alone", auditActions)
	}
}
