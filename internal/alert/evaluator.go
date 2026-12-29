// ABOUTME: Alert evaluator implementing realtime, batch, EPSS, and activation evaluation paths.
// ABOUTME: Writes alert_events; manages alert_rule_runs and rule status transitions.
package alert

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	sq "github.com/Masterminds/squirrel"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/lib/pq"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/worker"
)

const (
	batchFeedName   = "alert:batch"
	epssFeedName    = "alert:epss"
	activationBatch = 1000
	candidateCap    = 5000
)

// cveSummary is a lightweight CVE record produced by the candidate query.
type cveSummary struct {
	CVEID        string
	MaterialHash string
	// Description is matched as stored: regex PostFilters ignore case unless
	// their pattern turns that off (dsl.compileRegex).
	Description string
	// HoldsVersions is dsl.CompiledRule.HoldsVersions's answer: the rule's watchlists hold an
	// item with a version, so confirmVersions decides whether the CVE matches.
	HoldsVersions bool
}

// summary returns c, for code that takes any candidate type a cveSummary is embedded in.
func (c cveSummary) summary() cveSummary { return c }

// PostFilterField implements dsl.PostFilterTarget for cveSummary.
func (c cveSummary) PostFilterField(field string) string {
	if field == "cve_id" {
		return c.CVEID
	}
	return c.Description
}

// matchedCVE is a candidate of the evaluation path: a cveSummary and the delivery payload
// of the CVE version the candidate query read, which RecordAlertEvent stores for the
// fire's fan-out when it judges the match again (see recheckOf).
type matchedCVE struct {
	cveSummary
	Payload json.RawMessage
}

// Dispatcher triggers notification delivery for a newly fired alert event and builds the
// delivery for a CVE that stopped matching a rule. Fanout enqueues the payload stored on
// the event when it fired. ResolutionDelivery only reads: the evaluator passes its result
// to ResolveAlertEvent, which enqueues it with the resolve. A nil dispatcher disables
// delivery (tests, startup): a fired event then keeps its payload for orphan recovery, and
// a resolution tells nobody.
type Dispatcher interface {
	Fanout(ctx context.Context, orgID, eventID uuid.UUID) error
	ResolutionDelivery(ctx context.Context, cveID string) (*store.ResolutionDelivery, error)
}

// Evaluator runs alert DSL rules against the CVE corpus across three evaluation paths.
type Evaluator struct {
	db                     *sql.DB // stdlib-wrapped pool; squirrel/pq.Array compatible
	rules                  store.AlertRuleStore
	cache                  *RuleCache
	log                    *slog.Logger
	dispatcher             Dispatcher       // nil = delivery disabled
	longStatementTimeoutMS int              // overrides connection-level statement_timeout for activation scans
	now                    func() time.Time // the clock of a dry-run's look-back window and of an activation's passes over changed CVEs
	dryRunTimeoutMS        int              // statement timeout of the dry-run transaction
	chunkSize              int              // candidates per evaluateRule call on the batch and EPSS paths and for the changes of an activation
	runSlice               time.Duration    // how long a batch or EPSS run starts chunks (see evalRunSlice)
	maxCandidates          int              // the candidate cap: a query matching more rows than this fails closed
}

// New creates an Evaluator. db must be the stdlib-wrapped pool from the same store used by rules.
// longTimeoutMS overrides the per-connection statement_timeout for long-running
// operations (activation scans). Pass 0 to use the connection default.
func New(db *sql.DB, rules store.AlertRuleStore, cache *RuleCache, log *slog.Logger, longTimeoutMS int) *Evaluator {
	return &Evaluator{
		db:                     db,
		rules:                  rules,
		cache:                  cache,
		log:                    log,
		longStatementTimeoutMS: longTimeoutMS,
		now:                    time.Now,
		dryRunTimeoutMS:        dryRunStatementTimeoutMS,
		chunkSize:              candidateCap,
		runSlice:               evalRunSlice,
		maxCandidates:          candidateCap,
	}
}

// SetDispatcher injects the notification dispatcher.
func (e *Evaluator) SetDispatcher(d Dispatcher) {
	e.dispatcher = d
}

// DryRunOptions selects the optional parts of a dry-run.
type DryRunOptions struct {
	// LookbackDays is the length in days of the look-back window that ends now; 0
	// requests no look-back.
	LookbackDays int
}

// DryRunResult holds the output of a dry-run evaluation. No alert_events are written.
type DryRunResult struct {
	MatchCount          int
	CandidatesEvaluated int
	Partial             bool
	SampleCVEs          []string        // up to dryRunSampleLimit matching CVE IDs
	Lookback            *LookbackResult // nil when no look-back was requested
}

// ──────────────────────────────────────────────────────────────────────────────
// Public evaluation paths
// ──────────────────────────────────────────────────────────────────────────────

// EvaluateRealtime evaluates all active non-EPSS-only rules against a single CVE.
// Writes a run row only on match or error (per alert_rule_runs write policy).
func (e *Evaluator) EvaluateRealtime(ctx context.Context, cveID string) error {
	start := time.Now()
	rules, err := e.rules.ListActiveRulesForEvaluation(ctx)
	if err != nil {
		return fmt.Errorf("list rules for realtime: %w", err)
	}
	candidateIDs := []string{cveID}
	var totalMatches int
	for i := range rules {
		rule := &rules[i]
		compiled, compErr := e.loadAndCompileRule(&rule.AlertRuleRow)
		if compErr != nil {
			e.failUncompilableRule(ctx, &rule.AlertRuleRow, "realtime", compErr)
			continue
		}
		matchCount, partial, candidatesEval, evalErr := e.evaluateRule(ctx, &rule.AlertRuleRow, compiled, candidateIDs, recordingFor(rule.OrgSuspended), 0)
		if errors.Is(evalErr, store.ErrAlertRuleChanged) {
			e.logRuleChanged(&rule.AlertRuleRow)
			evalErr = nil
		}
		if evalErr != nil {
			e.log.Error("evaluate rule realtime", "rule_id", rule.ID, "cve_id", cveID, "err", evalErr)
			e.stopRefusedRule(ctx, &rule.AlertRuleRow, evalErr)
		}
		totalMatches += matchCount
		// Realtime: only write a run row if there was a match, partial, or error.
		if matchCount > 0 || partial || evalErr != nil {
			e.recordRun(ctx, rule, "realtime", candidatesEval, matchCount, partial, evalErr)
		}
	}
	metrics.AlertRulesEvaluatedTotal.WithLabelValues("realtime").Add(float64(len(rules)))
	metrics.AlertMatchesTotal.WithLabelValues("realtime").Add(float64(totalMatches))
	metrics.AlertEvaluationDuration.WithLabelValues("realtime").Observe(time.Since(start).Seconds())
	return nil
}

// EvaluateBatch evaluates all active non-EPSS-only rules against CVEs modified since the
// last batch cursor. Advances the cursor only after all rules have been attempted, which can
// take several runs: until then it returns a worker.ContinueWith error, so that the job runs
// again (see evaluateBatchPath).
func (e *Evaluator) EvaluateBatch(ctx context.Context) error {
	return e.evaluateBatchPath(ctx, batchConfig{
		feedName:      batchFeedName,
		metricsLabel:  "batch",
		getCandidates: e.getCVEsModifiedSince,
		listRules:     e.rules.ListActiveRulesForEvaluation,
		maxHeldRuns:   batchMaxHeldRuns,
	})
}

// EvaluateEPSS evaluates all active rules with EPSS conditions against CVEs whose EPSS
// score has been updated since the last EPSS cursor. It continues in further runs as
// EvaluateBatch does.
func (e *Evaluator) EvaluateEPSS(ctx context.Context) error {
	return e.evaluateBatchPath(ctx, batchConfig{
		feedName:      epssFeedName,
		metricsLabel:  "epss",
		getCandidates: e.getCVEsEPSSUpdatedSince,
		listRules:     e.rules.ListActiveRulesForEPSS,
		maxHeldRuns:   epssMaxHeldRuns,
	})
}

const candidatePageSize = 1000

// cursorRescanWindow is how far behind the stored cursor each batch/EPSS run starts its
// candidate scan. The cursor is the evaluator's Go clock at the start of the previous run,
// while the timestamps it is compared with come from other clocks and are taken before
// their writer commits: date_epss_updated is Postgres now() (transaction start), and
// date_modified_canonical is the merge worker's Go clock, read before its upsert. A row
// stamped before the cursor but committed after the previous run's scan would otherwise
// never be evaluated. Re-evaluating a CVE is idempotent: recording a match leaves an open
// event unchanged and inserts or reopens otherwise, resolves apply only to open events,
// and fan-out runs only for events that a run inserted, reopened or resolved.
//
// The window must exceed clock skew between the app and database hosts plus the longest
// gap between a writer taking its timestamp and committing. Both are normally well under
// a second; two minutes leaves a wide margin while at most doubling the candidate set of
// a batch run, which is scheduled every two minutes.
const cursorRescanWindow = 2 * time.Minute

// A pass (see evalPass) in which any rule fails to evaluate (an error, a partial candidate
// set, or a chunk that used up the job's time) keeps the cursor where it was, so the next
// pass re-evaluates the same CVEs for every rule. Re-evaluation is idempotent (see
// cursorRescanWindow). The cursor is held for at most this many consecutive passes, so a
// rule that fails in every pass cannot stall the cursor and grow every rule's candidate set
// without bound; the pass after the last held one advances the cursor and logs the rules
// whose CVEs were not evaluated. A pass normally takes one run. The batch job runs every 2
// minutes (about an hour of retries) and the EPSS job daily (three days).
const (
	batchMaxHeldRuns = 30
	epssMaxHeldRuns  = 3
)

// An activation scan ends with passes over the CVEs that changed since its rule was saved
// (see evaluateChangedCVEs). A pass that took at most activationPassLimit is the last. The
// next batch and EPSS runs start cursorRescanWindow behind a cursor that can be as recent
// as the end of the activation, so they select a change that the last pass did not see if
// it was stamped less than cursorRescanWindow before that end. The pass takes half of that
// at most, which leaves the other half for clock skew and for the gap between a writer's
// timestamp and its commit.
//
// A pass reads the changes of the pass before it and of the window, so passes get shorter
// unless CVEs change about as fast as they are evaluated. After activationMaxPasses the
// scan fails, and the job's next attempt starts again.
const (
	activationPassLimit = cursorRescanWindow / 2
	activationMaxPasses = 5
)

// evalRunSlice is how long a batch or EPSS run starts chunks. A run that has worked this
// long stores where the pass stands and lets the job continue in another run, which starts
// at once. It is below the default shutdown timeout, so a process that stops lets the run
// finish, and one that is killed repeats at most this much. It also leaves a run's last
// chunk more than nine of the ten minutes that a job may run.
const evalRunSlice = 30 * time.Second

// batchConfig parameterizes the shared batch/EPSS evaluation loop.
type batchConfig struct {
	feedName      string
	metricsLabel  string
	getCandidates func(ctx context.Context, since, until time.Time, pageSize int) ([]string, error)
	listRules     func(ctx context.Context) ([]store.ActiveRuleRow, error)
	maxHeldRuns   int
}

// evalCursor is the batch/EPSS cursor stored in feed_sync_state.cursor_json. HeldRuns
// counts consecutive passes that kept Since because a rule failed to evaluate. Pass is the
// pass under way, nil between passes.
type evalCursor struct {
	Since    time.Time `json:"since"`
	HeldRuns int       `json:"held_runs,omitempty"`
	Pass     *evalPass `json:"pass,omitempty"`
}

// evalPass is one evaluation of every rule against the CVEs that changed since the cursor,
// in as many runs as it takes. It says where the next run starts. The rules are taken in ID
// order and each rule's candidates in cve_id order, so a run goes on after the last chunk
// that was evaluated, whatever was added to or left the lists meanwhile. What the pass
// misses because it changed after Start is a candidate of the next pass, whose cursor is
// Start: a CVE that changed again, a watchlist item, and a CVE of a rule that became active,
// whose activation scan evaluated the changes before that.
type evalPass struct {
	Start       time.Time   `json:"start"`                  // the evaluator's clock when the pass began
	RuleID      uuid.UUID   `json:"rule_id"`                // the rules before this one are done
	AfterCVE    string      `json:"after_cve,omitempty"`    // RuleID's candidates up to this one are done
	FailedRules []uuid.UUID `json:"failed_rules,omitempty"` // the rules of the pass that failed to evaluate
}

// evaluateBatchPath implements the shared evaluation loop for both EvaluateBatch and
// EvaluateEPSS. Reads cursor, fetches paginated candidates, runs all rules against them in
// chunks, records metrics, then advances the cursor only after every rule was attempted and
// evaluated (see batchMaxHeldRuns).
//
// A run that has worked for the run slice stores its position in the cursor and returns
// worker.ContinueWith. Each run finishes at least one rule or evaluates one chunk, or counts the
// rule as failed and goes on with the next one, so a pass always ends. The position and the outcome
// are stored on the worker's outcome context: at the job's time limit the job's own context
// can store nothing. That limit ends a chunk only if the chunk itself took nearly all of the
// job's time, so its rule counts as failed. A cancelled context says nothing about the rule:
// the next run evaluates the rule from where this one began, and no pass is held for it.
func (e *Evaluator) evaluateBatchPath(ctx context.Context, cfg batchConfig) error {
	start := time.Now()
	cursor, err := e.readCursor(ctx, cfg.feedName)
	if err != nil {
		return fmt.Errorf("read %s cursor: %w", cfg.feedName, err)
	}
	pass := cursor.Pass
	if pass == nil {
		pass = &evalPass{Start: start.UTC()}
	}

	// A zero cursor means no previous run: scan everything.
	since := cursor.Since
	if !since.IsZero() {
		since = since.Add(-cursorRescanWindow)
	}

	rules, err := cfg.listRules(ctx)
	if err != nil {
		return fmt.Errorf("list rules for %s: %w", cfg.feedName, err)
	}

	// Collect all candidate IDs across pages before evaluating rules.
	// This avoids creating duplicate rule run records per page.
	// The scan reads changes stamped up to cursorRescanWindow after the pass began, so a
	// stamping clock that runs ahead of this one by less than the window delays nothing.
	// Later changes are left to the next pass, whose scan starts before this one began (see
	// changeScan).
	until := pass.Start.Add(cursorRescanWindow)
	allCandidateIDs, err := cfg.getCandidates(ctx, since, until, candidatePageSize)
	if err != nil {
		return fmt.Errorf("get %s candidates: %w", cfg.feedName, err)
	}
	// The database's collation can order the IDs otherwise than AfterCVE is compared.
	slices.Sort(allCandidateIDs)

	// What an EPSS-only rule with watchlists evaluates. A first scan has every CVE already.
	listBoundIDs := allCandidateIDs
	if !since.IsZero() && slices.ContainsFunc(rules, func(r store.ActiveRuleRow) bool { return readsListOnEPSSPath(&r.AlertRuleRow) }) {
		modified, err := e.getCVEsModifiedSince(ctx, since, until, candidatePageSize)
		if err != nil {
			return fmt.Errorf("get modified candidates for %s: %w", cfg.feedName, err)
		}
		listBoundIDs = mergeIDs(allCandidateIDs, modified)
	}

	listChanges, err := e.getListChangesSince(ctx, since)
	if err != nil {
		return fmt.Errorf("get changed watchlists for %s: %w", cfg.feedName, err)
	}

	// Short-circuit if no candidates — still write cursor to advance past this window.
	if cursor.Pass == nil && len(listBoundIDs) == 0 && len(listChanges.changed) == 0 {
		return e.writeCursor(ctx, cfg.feedName, evalCursor{Since: pass.Start})
	}

	var totalMatches, evaluatedRules int
	progressed := false // whether this run finished a rule or a chunk, or tried to
	sliceUsed := func() bool { return progressed && time.Since(start) >= e.runSlice }
	// stop stores that the pass goes on with the rule's candidates after afterCVE.
	stop := func(ruleID uuid.UUID, afterCVE string) error {
		pass.RuleID, pass.AfterCVE = ruleID, afterCVE
		outcomeCtx, cancelOutcome := worker.OutcomeContext(ctx)
		defer cancelOutcome()
		return e.writeCursor(outcomeCtx, cfg.feedName, evalCursor{Since: cursor.Since, HeldRuns: cursor.HeldRuns, Pass: pass})
	}
	defer func() {
		metrics.AlertRulesEvaluatedTotal.WithLabelValues(cfg.metricsLabel).Add(float64(evaluatedRules))
		metrics.AlertMatchesTotal.WithLabelValues(cfg.metricsLabel).Add(float64(totalMatches))
		metrics.AlertEvaluationDuration.WithLabelValues(cfg.metricsLabel).Observe(time.Since(start).Seconds())
	}()

	for i := range rules {
		rule := &rules[i]
		position := bytes.Compare(rule.ID[:], pass.RuleID[:])
		if position < 0 {
			continue
		}
		afterCVE := ""
		if position == 0 {
			afterCVE = pass.AfterCVE
		}
		var ruleCandidateIDs []string
		unfinished := ctx.Err() != nil || sliceUsed()
		if !unfinished {
			changeSet := allCandidateIDs
			if readsListOnEPSSPath(&rule.AlertRuleRow) {
				changeSet = listBoundIDs
			}
			ruleCandidateIDs, err = e.candidatesForRule(ctx, &rule.AlertRuleRow, changeSet, listChanges)
			// At the job's time limit the rule gets its turn in the next run, unless this
			// run did nothing else.
			unfinished = ctx.Err() != nil && (progressed || errors.Is(ctx.Err(), context.Canceled))
			if err != nil && !unfinished {
				e.log.Error("get candidates of rule "+cfg.metricsLabel, "rule_id", rule.ID, "err", err)
				if !slices.Contains(pass.FailedRules, rule.ID) {
					pass.FailedRules = append(pass.FailedRules, rule.ID)
				}
				progressed = true
				continue
			}
			// Reading the candidates can use up the slice too.
			unfinished = unfinished || sliceUsed()
		}
		if unfinished {
			if err := stop(rule.ID, afterCVE); err != nil {
				return err
			}
			if errors.Is(ctx.Err(), context.Canceled) {
				return ctx.Err()
			}
			return e.continueBatchPath(cfg)
		}
		progressed = true
		evaluatedRules++
		ruleCandidateIDs = ruleCandidateIDs[candidatesUpTo(ruleCandidateIDs, afterCVE):]
		if len(ruleCandidateIDs) == 0 {
			continue
		}
		compiled, compErr := e.loadAndCompileRule(&rule.AlertRuleRow)
		if compErr != nil {
			e.failUncompilableRule(ctx, &rule.AlertRuleRow, cfg.metricsLabel, compErr)
			continue
		}
		result, evalErr := e.evaluateRuleInChunks(ctx, &rule.AlertRuleRow, compiled, ruleCandidateIDs, recordingFor(rule.OrgSuspended), sliceUsed)
		if evalErr != nil {
			e.log.Error("evaluate rule "+cfg.metricsLabel, "rule_id", rule.ID, "err", evalErr)
		}
		cancelled := evalErr != nil && errors.Is(ctx.Err(), context.Canceled)
		// The next run would not evaluate a stopped rule, so it does not hold the cursor.
		stopped := e.stopRefusedRule(ctx, &rule.AlertRuleRow, evalErr)
		if stopped {
			pass.FailedRules = slices.DeleteFunc(pass.FailedRules, func(id uuid.UUID) bool { return id == rule.ID })
		} else if (evalErr != nil || result.partial) && !cancelled && !slices.Contains(pass.FailedRules, rule.ID) {
			pass.FailedRules = append(pass.FailedRules, rule.ID)
		}
		totalMatches += result.matches
		e.recordEndedRun(ctx, rule, cfg.metricsLabel, result, evalErr)

		if cancelled || result.stoppedAfter != "" {
			if result.stoppedAfter != "" {
				afterCVE = result.stoppedAfter
			}
			if err := stop(rule.ID, afterCVE); err != nil {
				return err
			}
			if cancelled {
				return ctx.Err()
			}
			return e.continueBatchPath(cfg)
		}
	}

	outcomeCtx, cancelOutcome := worker.OutcomeContext(ctx)
	defer cancelOutcome()
	if len(pass.FailedRules) > 0 {
		if cursor.HeldRuns < cfg.maxHeldRuns {
			held := evalCursor{Since: cursor.Since, HeldRuns: cursor.HeldRuns + 1}
			e.log.Warn("holding "+cfg.metricsLabel+" cursor: rules failed to evaluate",
				"rule_ids", pass.FailedRules, "held_runs", held.HeldRuns, "max_held_runs", cfg.maxHeldRuns)
			return e.writeCursor(outcomeCtx, cfg.feedName, held)
		}
		e.log.Error("advancing "+cfg.metricsLabel+" cursor past CVEs that failing rules did not evaluate",
			"rule_ids", pass.FailedRules, "since", cursor.Since, "held_runs", cursor.HeldRuns)
	}

	// Cursor is written only after every rule was attempted.
	return e.writeCursor(outcomeCtx, cfg.feedName, evalCursor{Since: pass.Start})
}

// continueBatchPath returns the error that has the path's job run again at once. The position
// is in the cursor, so the payload only names the path, as the scheduler's does.
func (e *Evaluator) continueBatchPath(cfg batchConfig) error {
	payload, err := json.Marshal(map[string]string{"feed_name": cfg.feedName})
	if err != nil {
		return err
	}
	e.log.Info(cfg.metricsLabel + " evaluation continues in another run")
	return worker.ContinueWith(payload)
}

// candidatesUpTo returns how many of the sorted ids are at or before last.
func candidatesUpTo(ids []string, last string) int {
	n, found := slices.BinarySearch(ids, last)
	if found {
		n++
	}
	return n
}

// recordEndedRun is recordRun on a context that outlives the job's, for a rule whose
// evaluation may have ended at the job's time limit.
func (e *Evaluator) recordEndedRun(ctx context.Context, rule *store.ActiveRuleRow, path string, result chunksResult, evalErr error) {
	outcomeCtx, cancelOutcome := worker.OutcomeContext(ctx)
	defer cancelOutcome()
	e.recordRun(outcomeCtx, rule, path, result.candidates, result.matches, result.partial, evalErr)
}

// EvaluateActivation runs the activation scan of an activating rule. Iterates the full
// CVE corpus in 1,000-row keyset pages, writes each page's events with
// suppress_delivery=true in one statement, evaluates the CVEs that changed since the rule
// was saved (evaluateChangedCVEs), then transitions the rule to 'active'. Called by the
// worker processing 'alert_activation' jobs.
//
// A rule in any other status is not scanned: another run activated it, or the user disabled
// it. The user can disable the rule, change its definition and enable it again during the
// scan. The scan then leaves the status alone, whether it finished or failed: enabling the
// rule had its job run again (store.EnqueueJobOrRerun), and that run scans the rule as it
// is then.
//
// A scan that fails returns its error and leaves the rule 'activating': the job's next
// attempt scans from the start, and recording a match again leaves its open event
// unchanged. When the job is 'dead', SweepZombieActivations moves the rule to 'error'. A
// failing scan does not do so on the last attempt itself: the handler is not told which
// attempt it runs, and an attempt that is the last by number is followed by a full set of
// attempts if the rule was enabled again during it, which only the statement that ends the
// job decides (store.FailJob). A rule that does not compile, or whose query the
// database refuses, becomes 'error' at once, since another attempt would not change that.
func (e *Evaluator) EvaluateActivation(ctx context.Context, ruleID, orgID uuid.UUID) error {
	rule, err := e.rules.GetAlertRule(ctx, orgID, ruleID)
	if err != nil {
		return fmt.Errorf("get rule %s: %w", ruleID, err)
	}
	if rule == nil {
		return fmt.Errorf("rule %s not found", ruleID)
	}
	if rule.Status != "activating" {
		e.log.Info("activation scan not needed: rule is not activating", "rule_id", ruleID, "status", rule.Status)
		return nil
	}

	compiled, err := e.loadAndCompileRule(rule)
	if err != nil {
		outcomeCtx, cancelOutcome := worker.OutcomeContext(ctx)
		defer cancelOutcome()
		if _, finishErr := e.rules.SetAlertRuleStatusIfUnchanged(outcomeCtx, rule, "error"); finishErr != nil {
			e.log.Error("set uncompilable rule to error", "rule_id", ruleID, "err", finishErr)
		}
		return fmt.Errorf("compile rule %s: %w", ruleID, err)
	}

	run, err := e.rules.InsertAlertRuleRun(ctx, ruleID, orgID, "activation")
	if err != nil {
		return fmt.Errorf("insert run for activation %s: %w", ruleID, err)
	}

	var totalMatches, totalCandidates int
	var runErr error
	var lastID string

	for {
		batch, batchErr := e.getCVEsBatch(ctx, lastID, activationBatch)
		if batchErr != nil {
			runErr = batchErr
			break
		}
		if len(batch) == 0 {
			break
		}

		matchCount, _, candidatesEval, evalErr := e.evaluateRule(ctx, rule, compiled, batch, recordActivation, e.longStatementTimeoutMS)
		totalCandidates += candidatesEval
		totalMatches += matchCount
		if evalErr != nil {
			runErr = evalErr
			break
		}
		lastID = batch[len(batch)-1]
	}

	// The run row counts the corpus scan alone: the changed CVEs were counted there, unless
	// they are new to the corpus.
	if runErr == nil {
		runErr = e.evaluateChangedCVEs(ctx, rule, compiled)
	}

	// The job's context may have expired: a scan can run to the job's time limit.
	outcomeCtx, cancelOutcome := worker.OutcomeContext(ctx)
	defer cancelOutcome()
	e.completeRun(outcomeCtx, run.ID, ruleID, "activation", totalCandidates, totalMatches, false, runErr)

	if runErr != nil {
		e.stopRefusedRule(outcomeCtx, rule, runErr)
		return fmt.Errorf("activation scan for %s: %w", ruleID, runErr)
	}
	updated, err := e.rules.SetAlertRuleStatusIfUnchanged(outcomeCtx, rule, "active")
	if err != nil {
		return fmt.Errorf("set rule %s active: %w", ruleID, err)
	}
	if !updated {
		e.log.Info("activation scan complete but the rule's status or definition changed during it", "rule_id", ruleID)
	}
	return nil
}

// evaluateChangedCVEs brings the baseline of an activating rule up to date after the scan of
// the corpus. Until the rule is active, the realtime, batch and EPSS paths do not evaluate
// it, and the batch and EPSS cursors pass the changes made meanwhile. So a CVE that changed
// after the scan read its page would keep an event it no longer matches, or have none, until
// its next change. The changes are those the paths that evaluate the rule select (changeScan,
// watchlistChangeOf), from cursorRescanWindow before the rule was saved: that
// includes the changes made while the job waited or between its attempts.
//
// The matches are recorded as the scan records them, with delivery suppressed: whether a CVE
// changed before or after the scan reached it is chance, and only changes after the rule is
// active send alerts (PLAN §10.3). For the same reason the end of such a match is not sent
// (store.ResolveAlertEvent). The end of an alert that was sent, before the rule was edited
// or disabled, is.
//
// The CVEs are evaluated in the largest chunks that cannot exceed the candidate cap (see
// evaluateRuleInChunks).
func (e *Evaluator) evaluateChangedCVEs(ctx context.Context, rule *store.AlertRuleRow, compiled *dsl.CompiledRule) error {
	var scans []changeScan
	if !rule.IsEpssOnly || readsListOnEPSSPath(rule) {
		scans = append(scans, modifiedScan, matchInputsScan)
	}
	if rule.HasEpssCondition {
		scans = append(scans, epssScan, retractedScan)
	}

	since := rule.UpdatedAt.Add(-cursorRescanWindow)
	for range activationMaxPasses {
		start := e.now()
		changed, err := e.changedCVEs(ctx, since, start.Add(cursorRescanWindow), candidatePageSize, scans...)
		if err != nil {
			return fmt.Errorf("get changed CVEs: %w", err)
		}
		if len(rule.WatchlistIds) > 0 {
			listChanges, err := e.getListChangesSince(ctx, since)
			if err != nil {
				return fmt.Errorf("get changed watchlists: %w", err)
			}
			if changed, err = e.candidatesForRule(ctx, rule, changed, listChanges); err != nil {
				return err
			}
		}
		for chunk := range slices.Chunk(changed, e.chunkSize) {
			_, _, _, err := e.evaluateRule(ctx, rule, compiled, chunk, recordActivationChanges, e.longStatementTimeoutMS)
			if errors.Is(err, store.ErrAlertRuleChanged) {
				return nil // The caller finds the rule changed when it sets its status.
			}
			if err != nil {
				return fmt.Errorf("evaluate changed CVEs: %w", err)
			}
		}
		if e.now().Sub(start) <= activationPassLimit {
			return nil
		}
		since = start.Add(-cursorRescanWindow)
	}
	return fmt.Errorf("changed CVEs: %d passes over them each took longer than %s", activationMaxPasses, activationPassLimit)
}

// SweepZombieActivations moves to 'error' every rule left in 'activating' with no
// activation job that could still finish it: no pending or running alert_activation
// job holds the rule's lock key. The store saves an activating rule and its job in one
// transaction, so such a rule's job has ended. The sweep does not change job rows: the
// worker pool's stale recovery re-queues a job whose worker stopped responding until its
// attempts are used up, then marks it 'dead', and the next sweep finds the rule. Users
// retry by PATCHing the rule, which enqueues a new job.
func (e *Evaluator) SweepZombieActivations(ctx context.Context) error {
	type zombie struct {
		ruleID uuid.UUID
		orgID  uuid.UUID
	}
	var zombies []zombie
	err := e.bypassTx(ctx, 0, func(tx *sql.Tx) error {
		// The rules are locked first, in a statement of their own. A save of a rule that
		// commits while the sweep waits for its lock may have enqueued its job, which only a
		// statement started after that commit sees.
		ruleIDs, err := lockActivatingRules(ctx, tx)
		if err != nil {
			return fmt.Errorf("lock activating rules: %w", err)
		}
		rows, err := tx.QueryContext(ctx, `
			UPDATE alert_rules r SET status = 'error', updated_at = now()
			WHERE r.id = ANY($1)
			  AND NOT EXISTS (
			      SELECT 1 FROM job_queue jq
			      WHERE jq.lock_key = $3 || r.id::text
			        AND jq.queue    = $2
			        AND jq.status   IN ('pending', 'running')
			  )
			RETURNING r.id, r.org_id
		`, pq.Array(ruleIDs), store.ActivationQueue, store.ActivationLockKeyPrefix)
		if err != nil {
			return fmt.Errorf("set zombie rules to error: %w", err)
		}
		defer rows.Close() //nolint:errcheck
		for rows.Next() {
			var z zombie
			if err := rows.Scan(&z.ruleID, &z.orgID); err != nil {
				return fmt.Errorf("scan zombie rule: %w", err)
			}
			zombies = append(zombies, z)
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("sweep zombie activating rules: %w", err)
	}

	for _, z := range zombies {
		e.log.Warn("rule stuck in activating with no pending or running activation job; status set to error",
			"rule_id", z.ruleID, "org_id", z.orgID)
	}
	return nil
}

// lockActivatingRules locks every activating rule until tx ends, and returns their IDs. The
// lock holds up a resolve of the rules' events (store.AlertRecheck), but no page of matches.
func lockActivatingRules(ctx context.Context, tx *sql.Tx) ([]uuid.UUID, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id FROM alert_rules
		WHERE status     = 'activating'
		  AND deleted_at IS NULL
		ORDER BY id
		FOR NO KEY UPDATE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// DryRun evaluates a saved rule as DryRunRule does. Returns nil result (with no
// error) if the rule is not found.
func (e *Evaluator) DryRun(ctx context.Context, ruleID, orgID uuid.UUID, opts DryRunOptions) (*DryRunResult, error) {
	rule, err := e.rules.GetAlertRule(ctx, orgID, ruleID)
	if err != nil {
		return nil, fmt.Errorf("get rule: %w", err)
	}
	if rule == nil {
		return nil, nil
	}

	compiled, err := e.loadAndCompileRule(rule)
	if err != nil {
		return nil, fmt.Errorf("compile rule: %w", err)
	}
	return e.DryRunRule(ctx, compiled, orgID, opts)
}

// DryRunRule evaluates a compiled rule against the full CVE corpus, and over the
// look-back window when opts asks for one, without writing any rows. compiled may be
// an unsaved rule, with no rule ID; it is not added to the rule cache. Both queries run
// in one dry-run transaction for orgID (dryRunTx): read-only, without RLS bypass, under
// the dry-run statement timeout. A statement timeout returns an error wrapping
// ErrDryRunTimeLimit.
//
// The look-back query runs even when the whole-corpus query exceeds the candidate cap:
// its window narrows the candidates, so it may stay under the cap. The look-back window
// ends at the evaluator's clock, read once before either query, so it ends at the time
// of the request and not after the whole-corpus query.
func (e *Evaluator) DryRunRule(ctx context.Context, compiled *dsl.CompiledRule, orgID uuid.UUID, opts DryRunOptions) (*DryRunResult, error) {
	if opts.LookbackDays < 0 {
		return nil, fmt.Errorf("dry-run look-back of %d days: must not be negative", opts.LookbackDays)
	}
	var now time.Time
	if opts.LookbackDays > 0 {
		now = e.now()
	}
	var result *DryRunResult
	if err := e.dryRunTx(ctx, orgID, e.dryRunTimeoutMS, func(tx *sql.Tx) error {
		var err error
		if result, err = e.dryRunCorpus(ctx, tx, compiled, orgID); err != nil {
			return err
		}
		if opts.LookbackDays > 0 {
			result.Lookback, err = e.dryRunLookback(ctx, tx, compiled, orgID, opts.LookbackDays, now)
		}
		return err
	}); err != nil {
		return nil, fmt.Errorf("dry-run: %w", err)
	}
	return result, nil
}

// dryRunCorpus evaluates compiled against the full CVE corpus in tx. Over the
// candidate cap it reports partial with no matches (fail closed).
func (e *Evaluator) dryRunCorpus(ctx context.Context, tx *sql.Tx, compiled *dsl.CompiledRule, orgID uuid.UUID) (*DryRunResult, error) {
	candidates, partial, err := e.queryCandidates(ctx, tx, compiled, nil, orgID, candidatePathDryRun)
	if err != nil {
		return nil, err
	}
	if partial {
		return &DryRunResult{Partial: true, CandidatesEvaluated: e.maxCandidates + 1}, nil
	}

	matched, err := confirmVersions(ctx, tx, compiled, dsl.ApplyPostFilters(candidates, compiled.PostFilters, compiled.Logic))
	if err != nil {
		return nil, err
	}

	sample := make([]string, 0, dryRunSampleLimit)
	for _, m := range matched[:min(len(matched), dryRunSampleLimit)] {
		sample = append(sample, m.CVEID)
	}

	return &DryRunResult{
		MatchCount:          len(matched),
		CandidatesEvaluated: len(candidates),
		Partial:             false,
		SampleCVEs:          sample,
	}, nil
}

// ──────────────────────────────────────────────────────────────────────────────
// Core evaluation logic
// ──────────────────────────────────────────────────────────────────────────────

// eventRecording selects how evaluateRule records a rule's matches and whether it
// detects resolutions.
type eventRecording int

const (
	// recordEachMatch records each match with RecordAlertEvent, which decides delivery by
	// the org's suspension when the event is written, and fans out each fire recorded
	// with delivery enabled. Resolutions are detected.
	recordEachMatch eventRecording = iota
	// recordSuspendedOrg is for a rule whose org was suspended when the rules were
	// loaded. The matches are written as one page while the org is still suspended at
	// the write (RecordSuspendedOrgAlertEvents); otherwise each is recorded as in
	// recordEachMatch. Resolutions are detected.
	recordSuspendedOrg
	// recordActivation writes the matches as one page of the activation baseline, with
	// delivery suppressed whatever the org's suspension. Resolutions are not detected.
	recordActivation
	// recordActivationChanges is recordActivation for the CVEs that changed since the rule
	// was saved. Resolutions are detected: an event the scan recorded is closed if its CVE
	// no longer matches.
	recordActivationChanges
)

// recordingFor returns the recording of a live path's rule, given whether its org was
// suspended when the rules were loaded.
func recordingFor(orgSuspended bool) eventRecording {
	if orgSuspended {
		return recordSuspendedOrg
	}
	return recordEachMatch
}

// evaluateRule runs the DSL query against candidateIDs, applies PostFilters, records
// alert_events as recording selects, and detects resolutions unless recording is
// recordActivation. A match whose event is already open is not written again. The store
// judges each fire and each resolution again in the transaction that writes it (recheckOf),
// so that an evaluation whose reading is out of date overwrites nothing; if the rule itself
// changed, the evaluation ends with store.ErrAlertRuleChanged. Whether a fire or a
// resolution is fanned out follows the org's suspension when its event is written, which the
// store reads in the writing transaction.
// A failed resolve, which leaves the event open and its resolution unsent, is returned as
// an evaluation error (a resolveError) after the other resolves, so the batch and EPSS
// paths hold their cursor and evaluate the CVE again. The realtime path has no cursor: the
// change it evaluated is a candidate of the next batch run.
// statementTimeoutMS overrides the connection-level statement_timeout when > 0.
// Returns (matchCount, partial, candidatesEval, err); matchCount is the number of matched
// candidates, whichever events were written.
func (e *Evaluator) evaluateRule(
	ctx context.Context,
	rule *store.AlertRuleRow,
	compiled *dsl.CompiledRule,
	candidateIDs []string,
	recording eventRecording,
	statementTimeoutMS int,
) (int, bool, int, error) {
	var matched []matchedCVE
	var partial bool
	// One snapshot, because the decision about versions takes several statements
	// (store.VersionMismatches).
	if err := e.bypassSnapshotTx(ctx, statementTimeoutMS, func(tx *sql.Tx) error {
		var err error
		matched, partial, err = e.matchCandidates(ctx, tx, compiled, candidateIDs, rule.OrgID)
		return err
	}); err != nil {
		return 0, false, len(candidateIDs), fmt.Errorf("query candidates: %w", err)
	}
	if partial {
		return 0, true, len(candidateIDs), nil
	}

	// The candidates' open events, read after the candidates, so that an event that a
	// newer evaluation closed is not taken to be open.
	detectResolutions := recording != recordActivation
	var open []store.AlertEventMatch
	if detectResolutions {
		var openErr error
		open, openErr = e.rules.GetOpenAlertEvents(ctx, rule.ID, rule.OrgID, candidateIDs)
		if openErr != nil {
			return len(matched), false, len(candidateIDs), fmt.Errorf("get open events: %w", openErr)
		}
	}
	type eventKey struct{ cveID, materialHash string }
	isOpen := make(map[eventKey]bool, len(open))
	for _, ev := range open {
		isOpen[eventKey{ev.CVEID, ev.MaterialHash}] = true
	}

	// Record alert_events for matches that are new or have returned after resolving.
	toRecord := make([]matchedCVE, 0, len(matched))
	matchedIDs := make(map[string]bool, len(matched))
	for _, m := range matched {
		matchedIDs[m.CVEID] = true
		if !isOpen[eventKey{m.CVEID, m.MaterialHash}] {
			toRecord = append(toRecord, m)
		}
	}
	recheck := e.recheckOf(rule, compiled)
	if err := e.recordMatches(ctx, rule, toRecord, recording, recheck); err != nil {
		return len(matched), false, len(candidateIDs), err
	}

	// Resolve CVEs that have an open event but do not match. A CVE is resolved at most once
	// per evaluation, however many open events it has: one resolve closes them all, and a
	// second could close an event that another evaluator reopened after the first. A failed
	// resolve does not stop the others; the failures are returned together once all were
	// attempted.
	var resolveErrs []error
	attempted := make(map[string]bool)
	for _, ev := range open {
		if matchedIDs[ev.CVEID] || attempted[ev.CVEID] {
			continue
		}
		attempted[ev.CVEID] = true
		err := e.resolveMatch(ctx, rule, ev.CVEID, recheck)
		if errors.Is(err, store.ErrAlertRuleChanged) {
			return len(matched), false, len(candidateIDs), err
		}
		if err != nil {
			resolveErrs = append(resolveErrs, fmt.Errorf("resolve alert event %s: %w", ev.CVEID, err))
		}
	}
	if len(resolveErrs) > 0 {
		return len(matched), false, len(candidateIDs), &resolveError{err: errors.Join(resolveErrs...)}
	}

	return len(matched), false, len(candidateIDs), nil
}

// matchCandidates returns the CVEs among candidateIDs that the rule matches in tx: its
// candidate query, then its PostFilters and the versions of its watchlist items. partial is as in queryCandidates.
func (e *Evaluator) matchCandidates(ctx context.Context, tx *sql.Tx, compiled *dsl.CompiledRule, candidateIDs []string, orgID uuid.UUID) ([]matchedCVE, bool, error) {
	return e.matchCandidatesWith(ctx, tx, compiled, candidateIDs, orgID, confirmVersions[matchedCVE])
}

// matchCandidatesWith is matchCandidates with confirm in place of confirmVersions.
func (e *Evaluator) matchCandidatesWith(ctx context.Context, tx *sql.Tx, compiled *dsl.CompiledRule, candidateIDs []string, orgID uuid.UUID,
	confirm func(context.Context, *sql.Tx, *dsl.CompiledRule, []matchedCVE) ([]matchedCVE, error)) ([]matchedCVE, bool, error) {
	candidates, partial, err := e.queryEvaluationCandidates(ctx, tx, compiled, candidateIDs, orgID)
	if err != nil || partial {
		return nil, partial, err
	}
	matched, err := confirm(ctx, tx, compiled, dsl.ApplyPostFilters(candidates, compiled.PostFilters, compiled.Logic))
	return matched, false, err
}

// confirmVersions returns the candidates that match the rule's watchlists. The candidate query
// also selects each CVE that names the package of an item with a version, because SQL cannot
// order versions. store.VersionMismatches, reading in tx, tells those that do not match.
func confirmVersions[T interface{ summary() cveSummary }](ctx context.Context, tx *sql.Tx, compiled *dsl.CompiledRule, candidates []T) ([]T, error) {
	// Every row of one statement has the same answer.
	if len(candidates) == 0 || !candidates[0].summary().HoldsVersions {
		return candidates, nil
	}
	ids := make([]string, len(candidates))
	for i, c := range candidates {
		ids[i] = c.summary().CVEID
	}
	mismatches, err := store.VersionMismatches(ctx, tx, compiled, ids)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(candidates, func(c T) bool { return mismatches[c.summary().CVEID] }), nil
}

// confirmAndNameVersions is confirmVersions for few candidates, and names in their payloads the
// packages with a version that match them.
func confirmAndNameVersions(ctx context.Context, tx *sql.Tx, compiled *dsl.CompiledRule, candidates []matchedCVE) ([]matchedCVE, error) {
	if len(candidates) == 0 || !candidates[0].HoldsVersions {
		return candidates, nil
	}
	ids := make([]string, len(candidates))
	for i, c := range candidates {
		ids[i] = c.CVEID
	}
	named, mismatches, err := store.NamedVersionMatches(ctx, tx, compiled, ids)
	if err != nil {
		return nil, err
	}
	matched := slices.DeleteFunc(candidates, func(c matchedCVE) bool { return mismatches[c.CVEID] })
	for i, c := range matched {
		packages, ok := named[c.CVEID]
		if !ok {
			continue
		}
		var snap store.CVESnapshot
		if err := json.Unmarshal(c.Payload, &snap); err != nil {
			return nil, fmt.Errorf("read payload of %s: %w", c.CVEID, err)
		}
		snap.MatchedPackages = packages
		if matched[i].Payload, err = json.Marshal(snap); err != nil {
			return nil, fmt.Errorf("marshal payload of %s: %w", c.CVEID, err)
		}
	}
	return matched, nil
}

// recheckOf returns the recheck with which the store judges the rule's matches again in the
// transaction that writes their events.
func (e *Evaluator) recheckOf(rule *store.AlertRuleRow, compiled *dsl.CompiledRule) *store.AlertRecheck {
	return &store.AlertRecheck{
		Rule: rule,
		Match: func(ctx context.Context, tx *sql.Tx, cveIDs []string, namePackages bool) ([]store.AlertEventMatch, error) {
			confirm := confirmVersions[matchedCVE]
			if namePackages {
				confirm = confirmAndNameVersions
			}
			matched, partial, err := e.matchCandidatesWith(ctx, tx, compiled, cveIDs, rule.OrgID, confirm)
			if err != nil {
				return nil, err
			}
			if partial {
				return nil, fmt.Errorf("%d CVEs exceed the candidate cap", len(cveIDs))
			}
			return alertEventMatches(matched), nil
		},
	}
}

// resolveMatch resolves the rule's open events for a CVE that stopped matching, and
// enqueues the resolution to the rule's channels with the resolve. The events stay open if
// recheck finds that the CVE matches. On an error the events stay open and nothing was
// enqueued.
func (e *Evaluator) resolveMatch(ctx context.Context, rule *store.AlertRuleRow, cveID string, recheck *store.AlertRecheck) error {
	var delivery *store.ResolutionDelivery
	if e.dispatcher != nil {
		var err error
		if delivery, err = e.dispatcher.ResolutionDelivery(ctx, cveID); err != nil {
			return err
		}
	}
	_, err := e.rules.ResolveAlertEvent(ctx, rule.ID, rule.OrgID, cveID, delivery, recheck)
	return err
}

// resolveError is an evaluateRule error from resolving events. The chunk's matches were
// all recorded and every resolve was attempted, so evaluateRuleInChunks goes on to the
// next chunk and returns the error at the end.
type resolveError struct {
	err error
}

func (e *resolveError) Error() string { return e.err.Error() }
func (e *resolveError) Unwrap() error { return e.err }

// recordMatches records a rule's matched candidates as recording selects. recheck judges
// them again as they are written, which leaves out a CVE that changed or was renamed since
// the candidate query and no longer matches. A per-match fire stores the payload of the
// CVE version it was judged on, unless the fire is suppressed; a page fire stores none.
//
// The activation baseline is not judged again. The CVEs that change while the scan runs are
// evaluated after it (evaluateChangedCVEs), and those that change after that by the live
// paths once the rule is active, which resolve a baseline event without sending anything.
func (e *Evaluator) recordMatches(ctx context.Context, rule *store.AlertRuleRow, matched []matchedCVE, recording eventRecording, recheck *store.AlertRecheck) error {
	switch recording {
	case recordActivation, recordActivationChanges:
		// The activation baseline is never fanned out, so the page is written in one statement.
		if _, err := e.rules.RecordActivationAlertEvents(ctx, rule.OrgID, rule.ID, alertEventMatches(matched)); err != nil {
			return fmt.Errorf("record alert events: %w", err)
		}
		return nil
	case recordSuspendedOrg:
		if len(matched) == 0 {
			return nil
		}
		// While the org is still suspended no fire is fanned out, so the page is written
		// in one statement.
		_, stillSuspended, err := e.rules.RecordSuspendedOrgAlertEvents(ctx, rule.OrgID, rule.ID, alertEventMatches(matched), recheck)
		if err != nil {
			return fmt.Errorf("record alert events: %w", err)
		}
		if stillSuspended {
			return nil
		}
		// The org is no longer suspended and the page wrote nothing, so each match is
		// recorded below as for an org that was active when the rules were loaded.
	}
	for _, m := range matched {
		// Inserts a new event or reopens a resolved one; uuid.Nil means the event is
		// already open or the CVE no longer matches, so the rule does not fire. suppressed
		// means the org was suspended when the fire was recorded, so it is not delivered.
		eventID, suppressed, err := e.rules.RecordAlertEvent(ctx, rule.OrgID, rule.ID, m.CVEID, m.MaterialHash, m.Payload, recheck)
		if err != nil {
			return fmt.Errorf("record alert event %s: %w", m.CVEID, err)
		}
		if e.dispatcher != nil && eventID != uuid.Nil && !suppressed {
			if fErr := e.dispatcher.Fanout(ctx, rule.OrgID, eventID); fErr != nil {
				e.log.Error("fanout notification", "rule_id", rule.ID, "cve_id", m.CVEID, "event_id", eventID, "err", fErr)
				// Do not return: alert_event is committed and keeps its payload for
				// recovery; log and continue.
			}
		}
	}
	return nil
}

// alertEventMatches returns the matched candidates as a page for the store's page writers.
func alertEventMatches(matched []matchedCVE) []store.AlertEventMatch {
	page := make([]store.AlertEventMatch, len(matched))
	for i, m := range matched {
		page[i] = store.AlertEventMatch{CVEID: m.CVEID, MaterialHash: m.MaterialHash, Payload: m.Payload}
	}
	return page
}

// evaluateRuleInChunks runs evaluateRule over candidateIDs in chunks of at most
// e.chunkSize IDs, which New sets to the candidate cap. A rule that hit the cap on the
// whole change set would return a partial candidate set on every run, which holds the
// batch or EPSS cursor for batchMaxHeldRuns or epssMaxHeldRuns runs and then passes the
// CVEs that were not evaluated. The candidate query returns at most
// one row per candidate ID (the only join is the 1:1 cve_search_index), so no chunk can
// exceed the cap. Resolution detection stays correct per chunk because chunks are
// disjoint. A chunk whose only failures were resolves (a resolveError) does not stop the
// later chunks: a later chunk's fire is recorded in this run, since holding the cursor
// would not bring it back if the CVE stopped matching before the next run. The resolve
// failures are returned together at the end. Any other error, or a partial chunk, stops
// the rule. recording is passed to each chunk's evaluateRule.
//
// stop is asked after each chunk whether to leave the rest of the candidates to another run.
//
// If the rule changed since it was listed, the evaluation of its former definition ends
// there, and that is no failure (see store.ErrAlertRuleChanged).
func (e *Evaluator) evaluateRuleInChunks(
	ctx context.Context,
	rule *store.AlertRuleRow,
	compiled *dsl.CompiledRule,
	candidateIDs []string,
	recording eventRecording,
	stop func() bool,
) (chunksResult, error) {
	var result chunksResult
	var resolveErrs []error
	for start := 0; start < len(candidateIDs); start += e.chunkSize {
		end := min(start+e.chunkSize, len(candidateIDs))
		matchCount, partial, candidatesEval, err := e.evaluateRule(ctx, rule, compiled, candidateIDs[start:end], recording, 0)
		result.matches += matchCount
		result.candidates += candidatesEval
		if errors.Is(err, store.ErrAlertRuleChanged) {
			e.logRuleChanged(rule)
			break
		}
		var resErr *resolveError
		if errors.As(err, &resErr) {
			resolveErrs = append(resolveErrs, err)
		} else if err != nil || partial {
			result.partial = partial
			return result, errors.Join(append(resolveErrs, err)...)
		}
		if stop() && end < len(candidateIDs) {
			result.stoppedAfter = candidateIDs[end-1]
			break
		}
	}
	return result, errors.Join(resolveErrs...)
}

// logRuleChanged reports that an evaluation of a rule ended because the rule changed.
func (e *Evaluator) logRuleChanged(rule *store.AlertRuleRow) {
	e.log.Info("the rule's status or definition changed during its evaluation", "rule_id", rule.ID)
}

// chunksResult is what evaluateRuleInChunks did, summed over the evaluated chunks.
type chunksResult struct {
	matches      int
	candidates   int
	partial      bool
	stoppedAfter string // the last candidate evaluated, if candidates are left for another run
}

// queryCandidates runs the compiled DSL query against CVEs. If candidateIDs is
// non-nil, only those CVE IDs are considered; otherwise all CVEs are scanned.
// Returns (candidates, partial, error). partial=true means > e.maxCandidates
// rows matched, which triggers fail-closed behavior. The query runs under
// dsl.RuleQuerySettings, which last until tx ends. orgID and path attribute a
// candidate-cap warning (see candidateQuerySource).
func (e *Evaluator) queryCandidates(
	ctx context.Context,
	tx *sql.Tx,
	compiled *dsl.CompiledRule,
	candidateIDs []string,
	orgID uuid.UUID,
	path string,
) ([]cveSummary, bool, error) {
	query, args, err := candidateSelect(compiled, candidateIDs, candidateColumns, e.maxCandidates)
	if err != nil {
		return nil, false, err
	}
	source := candidateQuerySource{ruleID: compiled.RuleID, orgID: orgID, path: path}
	return runCandidateQuery(ctx, tx, e.log, source, e.maxCandidates, query, args, func(rows *sql.Rows) (cveSummary, error) {
		var s cveSummary
		err := rows.Scan(&s.CVEID, &s.MaterialHash, &s.Description, &s.HoldsVersions)
		return s, err
	})
}

// queryEvaluationCandidates runs the compiled DSL query against CVEs for an evaluation,
// as queryCandidates does, selecting evaluationColumns. Each candidate carries the
// delivery payload of the CVE version this statement read, so a fire is delivered with
// the content it matched, whatever changes after the read.
func (e *Evaluator) queryEvaluationCandidates(
	ctx context.Context,
	tx *sql.Tx,
	compiled *dsl.CompiledRule,
	candidateIDs []string,
	orgID uuid.UUID,
) ([]matchedCVE, bool, error) {
	query, args, err := candidateSelect(compiled, candidateIDs, evaluationColumns, e.maxCandidates)
	if err != nil {
		return nil, false, err
	}
	source := candidateQuerySource{ruleID: compiled.RuleID, orgID: orgID, path: candidatePathEvaluate}
	return runCandidateQuery(ctx, tx, e.log, source, e.maxCandidates, query, args, func(rows *sql.Rows) (matchedCVE, error) {
		var m matchedCVE
		var severity sql.NullString
		var cvssV3, cvssV4, epss sql.NullFloat64
		var exploitAvailable, inCISAKEV bool
		if err := rows.Scan(&m.CVEID, &m.MaterialHash, &m.Description,
			&severity, &cvssV3, &cvssV4, &epss, &exploitAvailable, &inCISAKEV, &m.HoldsVersions); err != nil {
			return m, err
		}
		payload, err := json.Marshal(store.NewCVESnapshot(m.CVEID, severity, cvssV3, cvssV4, epss,
			m.Description, exploitAvailable, inCISAKEV))
		if err != nil {
			return m, fmt.Errorf("marshal payload of %s: %w", m.CVEID, err)
		}
		m.Payload = payload
		return m, nil
	})
}

// Paths of the candidate queries, as a candidate-cap warning names them.
const (
	candidatePathEvaluate       = "evaluate"         // realtime, batch, EPSS and activation evaluation
	candidatePathDryRun         = "dry_run"          // a dry-run's whole-corpus query
	candidatePathDryRunLookback = "dry_run_lookback" // a dry-run's look-back query
)

// candidateQuerySource names the rule, org and path of a candidate query. A dry-run
// of an unsaved rule has the nil rule ID, so the org and path attribute its warning.
type candidateQuerySource struct {
	ruleID uuid.UUID
	orgID  uuid.UUID
	path   string
}

// ErrQueryRefused is returned, wrapped, when the database refuses a rule's query because the
// rule's values pass a limit of PostgreSQL's. The query fails again however often it runs.
var ErrQueryRefused = errors.New("the database refuses the rule's query")

// asQueryRefused returns err wrapped in ErrQueryRefused when it is one of PostgreSQL's limits on
// a statement and its values: 54000 (program_limit_exceeded) or 54001
// (statement_too_complex). Any other err is returned as it is.
func asQueryRefused(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "54000" || pgErr.Code == "54001") {
		return fmt.Errorf("%w: %w", ErrQueryRefused, err)
	}
	return err
}

// runCandidateQuery runs a candidate statement built by candidateSelect in tx under
// dsl.RuleQuerySettings, which last until tx ends, and scans each row with scan.
// Returns (candidates, partial, error). partial=true means > maxCandidates rows
// matched, which triggers fail-closed behavior: no candidates are returned, and a
// warning names source.
func runCandidateQuery[T any](
	ctx context.Context,
	tx *sql.Tx,
	log *slog.Logger,
	source candidateQuerySource,
	maxCandidates int,
	query string,
	args []any,
	scan func(*sql.Rows) (T, error),
) ([]T, bool, error) {
	if err := dsl.PrepareRuleQueryTx(ctx, tx); err != nil {
		return nil, false, err
	}

	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, fmt.Errorf("execute candidate query: %w", asQueryRefused(err))
	}
	defer rows.Close() //nolint:errcheck

	var candidates []T
	for rows.Next() {
		c, err := scan(rows)
		if err != nil {
			return nil, false, fmt.Errorf("scan candidate: %w", err)
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate candidates: %w", asQueryRefused(err))
	}
	if len(candidates) > maxCandidates {
		metrics.AlertCandidateCapExceededTotal.Inc()
		log.Warn("alert rule candidate query exceeded the candidate cap; the run matches nothing",
			"rule_id", source.ruleID, "org_id", source.orgID, "path", source.path, "cap", maxCandidates)
		return nil, true, nil
	}
	return candidates, false, nil
}

// candidateColumns are the columns of a candidate row, in the order queryCandidates
// scans them into a cveSummary.
var candidateColumns = []string{
	"cves.cve_id",
	"COALESCE(cves.material_hash, '')",
	"COALESCE(cves.description_primary, '')",
}

// evaluationColumns are the columns of an evaluation candidate row, in the order
// queryEvaluationCandidates scans them: candidateColumns, then the delivery payload's
// other fields, the columns GetCVESnapshot reads apart from cve_id, description_primary
// and status.
var evaluationColumns = slices.Concat(candidateColumns, []string{
	"cves.severity",
	"cves.cvss_v3_score",
	"cves.cvss_v4_score",
	"cves.epss_score",
	"cves.exploit_available",
	"cves.in_cisa_kev",
})

// candidateSelect builds a candidate statement selecting columns and then
// compiled.HoldsVersions: the rule's WHERE
// predicate for candidateIDs, the rejected/withdrawn filter, the outer filter on
// candidateIDs when there are any, the predicates in narrowing, and a LIMIT one past
// maxCandidates.
func candidateSelect(compiled *dsl.CompiledRule, candidateIDs []string, columns []string, maxCandidates int, narrowing ...sq.Sqlizer) (string, []any, error) {
	psql := sq.StatementBuilder.PlaceholderFormat(sq.Dollar)
	combined := sq.And{
		compiled.Where(candidateIDs),
		// COALESCE keeps CVEs with no status: NULL NOT IN (...) is NULL, which drops the row.
		sq.Expr("COALESCE(lower(cves.status), '') NOT IN ('rejected', 'withdrawn')"),
	}
	if len(candidateIDs) > 0 {
		combined = append(combined, sq.Expr("cves.cve_id = ANY(?)", pq.Array(candidateIDs)))
	}
	combined = append(combined, narrowing...)
	sb := psql.
		Select(columns...).
		Column(compiled.HoldsVersions()).
		From("cves")
	for _, j := range compiled.Joins {
		sb = sb.Join(j)
	}
	query, args, err := sb.
		Where(combined).
		Limit(uint64(maxCandidates + 1)). //nolint:gosec // G115: positive; New sets it from a constant, not user input
		ToSql()
	if err != nil {
		return "", nil, fmt.Errorf("build candidate query: %w", err)
	}
	return query, args, nil
}

// failUncompilableRule logs a rule whose stored conditions do not compile and marks it
// status=error, so it fails closed visibly instead of being skipped on every run
// (PLAN §10.5). A rule repaired or disabled since it was listed keeps its status.
// Re-enabling the rule runs a new activation scan.
func (e *Evaluator) failUncompilableRule(ctx context.Context, rule *store.AlertRuleRow, path string, compErr error) {
	e.log.Error("compile rule for "+path, "rule_id", rule.ID, "err", compErr)
	if _, err := e.rules.SetAlertRuleStatusIfUnchanged(ctx, rule, "error"); err != nil {
		e.log.Error("set uncompilable rule to error", "rule_id", rule.ID, "err", err)
	}
}

// stopRefusedRule marks rule status=error, as failUncompilableRule does, when err says that the
// database refused its query, and reports whether it did. The rule is then not evaluated again
// until it is changed or enabled. The status is written on a context that outlives the job's.
func (e *Evaluator) stopRefusedRule(ctx context.Context, rule *store.AlertRuleRow, err error) bool {
	if !errors.Is(err, ErrQueryRefused) {
		return false
	}
	outcomeCtx, cancelOutcome := worker.OutcomeContext(ctx)
	defer cancelOutcome()
	if _, err := e.rules.SetAlertRuleStatusIfUnchanged(outcomeCtx, rule, "error"); err != nil {
		e.log.Error("set refused rule to error", "rule_id", rule.ID, "err", err)
		return false
	}
	return true
}

// loadAndCompileRule returns the CompiledRule from cache, or compiles it from the rule's
// stored conditions. rule.Logic and rule.Conditions are stored as separate DB columns;
// we reconstruct the Rule IR directly rather than re-parsing full DSL JSON.
func (e *Evaluator) loadAndCompileRule(rule *store.AlertRuleRow) (*dsl.CompiledRule, error) {
	if compiled, ok := e.cache.Get(rule.ID, int(rule.DslVersion), rule.UpdatedAt); ok {
		return compiled, nil
	}
	conditions, err := dsl.ParseConditions(rule.Conditions)
	if err != nil {
		return nil, fmt.Errorf("parse conditions for rule %s: %w", rule.ID, err)
	}
	r := dsl.Rule{
		Logic:      dsl.Logic(rule.Logic),
		Conditions: conditions,
	}
	compiled, err := dsl.Compile(r, rule.ID, int(rule.DslVersion), rule.OrgID, rule.WatchlistIds)
	if err != nil {
		return nil, fmt.Errorf("compile rule %s: %w", rule.ID, err)
	}
	e.cache.Set(rule.ID, int(rule.DslVersion), rule.UpdatedAt, compiled)
	return compiled, nil
}

// ──────────────────────────────────────────────────────────────────────────────
// Database helpers
// ──────────────────────────────────────────────────────────────────────────────

// bypassTx opens a database/sql transaction with RLS bypass enabled and calls fn.
// Use for queries that reference org-scoped tables from worker paths.
// statementTimeoutMS overrides the connection-level statement_timeout for this
// transaction when > 0.
func (e *Evaluator) bypassTx(ctx context.Context, statementTimeoutMS int, fn func(*sql.Tx) error) error {
	return e.bypassTxOptions(ctx, nil, statementTimeoutMS, fn)
}

// bypassSnapshotTx is bypassTx in one read-only REPEATABLE READ snapshot, for several reads
// that must not mix states from before and after a concurrent change.
func (e *Evaluator) bypassSnapshotTx(ctx context.Context, statementTimeoutMS int, fn func(*sql.Tx) error) error {
	return e.bypassTxOptions(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}, statementTimeoutMS, fn)
}

// bypassTxOptions is bypassTx with the transaction begun with opts; nil gives the default
// isolation level, read-write.
func (e *Evaluator) bypassTxOptions(ctx context.Context, opts *sql.TxOptions, statementTimeoutMS int, fn func(*sql.Tx) error) error {
	tx, err := e.db.BeginTx(ctx, opts)
	if err != nil {
		return fmt.Errorf("begin bypass tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	if _, err := tx.ExecContext(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		return fmt.Errorf("set bypass_rls: %w", err)
	}
	if statementTimeoutMS > 0 {
		if err := store.SetStatementTimeout(ctx, tx, statementTimeoutMS); err != nil {
			return fmt.Errorf("set statement timeout: %w", err)
		}
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// changeScan selects the CVEs whose change-date column dateCol lies in (since, until]
// and that satisfy filter (an SQL predicate on cves, or empty). It reads them page by
// page in (dateCol, cve_id) order with a keyset on that pair, which an index on
// (dateCol, cve_id) serves (migration 000065), so each page starts where the previous
// one ended however the changed CVEs are spread over the cve_id order.
//
// Each page is its own statement, so a merge can move a CVE's date while the scan runs.
// A CVE whose date moves forward to a time at or before until is read at its new
// position, a second time if the scan had already read it; changedCVEs removes the
// duplicate. A CVE whose date moves past until is not read; the next run's scan starts
// before this run's until, so that run reads it. A CVE
// whose date moves backward behind the scan's position is stamped by a writer that
// committed during this run, which is the case cursorRescanWindow exists for: the next
// run reads it. until also ends the scan: every page holds keys after the previous
// page's last key and at or before (until, the largest cve_id), and only a writer whose
// clock reads at or before until can add a key to that range.
type changeScan struct {
	dateCol string
	filter  string
}

var (
	modifiedScan    = changeScan{dateCol: "date_modified_canonical"}
	matchInputsScan = changeScan{dateCol: "date_match_inputs_changed"}
	epssScan        = changeScan{dateCol: "date_epss_updated"}
	retractedScan   = changeScan{dateCol: "date_modified_canonical", filter: retractedCVE}
)

// changeKey is one CVE's position in a scan: its change date (zero in a scan by ID
// alone) and its ID.
type changeKey struct {
	date  time.Time
	cveID string
}

// changePageFunc reads the page of a scan that follows after, or the first page when
// after is nil.
type changePageFunc func(ctx context.Context, after *changeKey) ([]changeKey, error)

// collectChanges reads every page of a scan and returns the CVE IDs in scan order. A
// page shorter than pageSize is the last.
func collectChanges(ctx context.Context, pageSize int, page changePageFunc) ([]string, error) {
	var ids []string
	var after *changeKey
	for {
		keys, err := page(ctx, after)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			ids = append(ids, k.cveID)
		}
		if len(keys) < pageSize {
			return ids, nil
		}
		after = &keys[len(keys)-1]
	}
}

// changePage returns the page reader of scan s over (since, until].
func (e *Evaluator) changePage(s changeScan, since, until time.Time, pageSize int) changePageFunc {
	filter := ""
	if s.filter != "" {
		filter = " AND (" + s.filter + ")"
	}
	order := ` ORDER BY ` + s.dateCol + `, cve_id`
	// The later pages need no lower bound on since: the previous page's last date is after it.
	//nolint:gosec // G202: the column names and filters come from the changeScan values above, never from input.
	first := `SELECT ` + s.dateCol + `, cve_id FROM cves
		WHERE ` + s.dateCol + ` > $1 AND ` + s.dateCol + ` <= $2` + filter + order + ` LIMIT $3`
	//nolint:gosec // G202: as above.
	next := `SELECT ` + s.dateCol + `, cve_id FROM cves
		WHERE (` + s.dateCol + `, cve_id) > ($1, $2) AND ` + s.dateCol + ` <= $3` + filter + order + ` LIMIT $4`
	return func(ctx context.Context, after *changeKey) ([]changeKey, error) {
		var (
			rows *sql.Rows
			err  error
		)
		if after == nil {
			rows, err = e.db.QueryContext(ctx, first, since, until, pageSize)
		} else {
			rows, err = e.db.QueryContext(ctx, next, after.date, after.cveID, until, pageSize)
		}
		if err != nil {
			return nil, err
		}
		defer rows.Close() //nolint:errcheck
		var keys []changeKey
		for rows.Next() {
			var k changeKey
			if err := rows.Scan(&k.date, &k.cveID); err != nil {
				return nil, err
			}
			keys = append(keys, k)
		}
		return keys, rows.Err()
	}
}

// idPage returns the page reader of a scan of every CVE that satisfies filter (an SQL
// predicate on cves, or empty), in cve_id order.
func (e *Evaluator) idPage(filter string, pageSize int) changePageFunc {
	if filter != "" {
		filter = " AND (" + filter + ")"
	}
	query := `SELECT cve_id FROM cves WHERE cve_id > $1` + filter + ` ORDER BY cve_id LIMIT $2`
	return func(ctx context.Context, after *changeKey) ([]changeKey, error) {
		afterID := ""
		if after != nil {
			afterID = after.cveID
		}
		ids, err := scanCVEIDs(e.db.QueryContext(ctx, query, afterID, pageSize))
		if err != nil {
			return nil, err
		}
		keys := make([]changeKey, len(ids))
		for i, id := range ids {
			keys[i].cveID = id
		}
		return keys, nil
	}
}

// changedCVEs runs each scan over (since, until] and returns the IDs they read, sorted,
// each once: evaluateRuleInChunks relies on disjoint chunks.
func (e *Evaluator) changedCVEs(ctx context.Context, since, until time.Time, pageSize int, scans ...changeScan) ([]string, error) {
	var ids []string
	for _, s := range scans {
		got, err := collectChanges(ctx, pageSize, e.changePage(s, since, until, pageSize))
		if err != nil {
			return nil, fmt.Errorf("scan %s: %w", s.dateCol, err)
		}
		ids = append(ids, got...)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// getCVEsModifiedSince returns the IDs of the CVEs whose date_modified_canonical or
// date_match_inputs_changed lies in (since, until], sorted, each once.
// date_match_inputs_changed moves when a rule match input outside material_hash changes
// (a CNA product name, an NVD vulnerable flag), so a CVE whose realtime evaluation of such
// a change failed is evaluated here. Both dates are stamped from the merge worker's clock
// or the database clock, so cursorRescanWindow covers both. Each date is its own scan
// (see changeScan). A zero since returns every CVE, in cve_id order. Rejected and
// withdrawn CVEs are included: evaluateRule resolves open events only for CVEs in its
// candidate list, and the evaluation query (candidateSelect) keeps them from matching.
func (e *Evaluator) getCVEsModifiedSince(ctx context.Context, since, until time.Time, pageSize int) ([]string, error) {
	if since.IsZero() {
		return collectChanges(ctx, pageSize, e.idPage("", pageSize))
	}
	return e.changedCVEs(ctx, since, until, pageSize, modifiedScan, matchInputsScan)
}

// retractedCVE is the SQL predicate for a CVE that a feed has rejected or withdrawn.
const retractedCVE = `COALESCE(lower(status), '') IN ('rejected', 'withdrawn')`

// getCVEsEPSSUpdatedSince returns the IDs of the CVEs whose EPSS score was updated in
// (since, until], and of the CVEs retracted in that window, sorted, each once:
// EPSS-only rules are evaluated on this path alone, and a tombstone clears epss_score
// without touching date_epss_updated, so their open events would otherwise never
// resolve. Each is its own scan (see changeScan). A zero since returns every CVE that
// has a score or is retracted, in cve_id order.
func (e *Evaluator) getCVEsEPSSUpdatedSince(ctx context.Context, since, until time.Time, pageSize int) ([]string, error) {
	if since.IsZero() {
		return collectChanges(ctx, pageSize, e.idPage("epss_score IS NOT NULL OR "+retractedCVE, pageSize))
	}
	return e.changedCVEs(ctx, since, until, pageSize, epssScan, retractedScan)
}

// watchlistChange is what adding and removing a watchlist's items gives the rules bound to it
// to evaluate, though no CVE changed.
type watchlistChange struct {
	evaluate []string // CVEs to evaluate
	ifOpen   []string // CVEs to evaluate for a rule that has an open event for them
}

// listChanges are the changes of watchlists since a time, read for each list when a rule needs
// them. What a list changed can take long to decide, and it must hold up no rule that the list
// is not bound to.
type listChanges struct {
	since   time.Time
	changed map[orgWatchlist]bool // the lists with a change since then
	read    map[orgWatchlist]listChangeRead
}

// orgWatchlist names a watchlist and an org that reads it. A rule can hold the ID of another
// org's list, which gives that rule nothing and must not change what the list's own org reads.
type orgWatchlist struct{ orgID, watchlistID uuid.UUID }

type listChangeRead struct {
	change watchlistChange
	err    error
}

// getListChangesSince returns the changes of every watchlist after since, with none read yet.
func (e *Evaluator) getListChangesSince(ctx context.Context, since time.Time) (*listChanges, error) {
	changes := &listChanges{since: since, changed: make(map[orgWatchlist]bool), read: make(map[orgWatchlist]listChangeRead)}
	err := e.bypassTx(ctx, 0, func(tx *sql.Tx) error {
		// Each branch has its own partial index.
		rows, err := tx.QueryContext(ctx, `
			SELECT org_id, watchlist_id FROM watchlist_items
			WHERE item_type = 'cve' AND GREATEST(created_at, deleted_at) > $1
			UNION
			SELECT org_id, watchlist_id FROM watchlist_items
			WHERE version IS NOT NULL AND GREATEST(created_at, deleted_at) > $1`, since)
		if err != nil {
			return err
		}
		defer rows.Close() //nolint:errcheck
		for rows.Next() {
			var list orgWatchlist
			if err := rows.Scan(&list.orgID, &list.watchlistID); err != nil {
				return err
			}
			changes.changed[list] = true
		}
		return rows.Err()
	})
	return changes, err
}

// watchlistChangeOf returns the CVEs that the items added to or removed from the org's
// watchlist after changes.since concern, reading them once. A CVE already in the corpus when an
// item is added has no reason to appear in the modified-date or EPSS scans, so a rule bound to
// the watchlist would not see it until the CVE next changed. Re-evaluating an unchanged CVE is
// idempotent (see cursorRescanWindow).
//
// A CVE item gives its CVE, a removed one included so the rule resolves its event. An added
// item with a version gives the CVEs it matches. The other CVEs of its package, and those of a
// removed item's, can only have stopped matching, so they are evaluated for open events alone:
// if the list holds the package without a version too, its history must not alert (PLAN.md
// section 9.2). An item without a version gives nothing.
func (e *Evaluator) watchlistChangeOf(ctx context.Context, orgID, watchlistID uuid.UUID, changes *listChanges) (watchlistChange, error) {
	list := orgWatchlist{orgID, watchlistID}
	if !changes.changed[list] {
		return watchlistChange{}, nil
	}
	if read, ok := changes.read[list]; ok {
		return read.change, read.err
	}
	var change watchlistChange
	err := e.bypassSnapshotTx(ctx, 0, func(tx *sql.Tx) error {
		if err := dsl.PrepareRuleQueryTx(ctx, tx); err != nil {
			return err
		}
		versions, err := store.WatchlistVersionChanges(ctx, tx, orgID, watchlistID, changes.since)
		if err != nil {
			return err
		}
		change = watchlistChange{evaluate: versions.Matched, ifOpen: versions.Named}

		rows, err := tx.QueryContext(ctx, `
			SELECT cve_id FROM watchlist_items
			WHERE item_type = 'cve' AND watchlist_id = $1 AND org_id = $2 AND GREATEST(created_at, deleted_at) > $3`,
			watchlistID, orgID, changes.since)
		if err != nil {
			return err
		}
		listed, err := scanCVEIDs(rows, err)
		change.evaluate = append(change.evaluate, listed...)
		return err
	})
	if err != nil {
		change, err = watchlistChange{}, fmt.Errorf("get changes of watchlist %s: %w", watchlistID, err)
	}
	changes.read[list] = listChangeRead{change, err}
	return change, err
}

// candidatesForRule returns the CVE IDs a rule evaluates in one batch or EPSS run: the
// run's change set plus the CVEs that changes of the watchlists the rule is bound to give it
// (see watchlistChange). Each ID appears once, because evaluateRuleInChunks relies on disjoint
// chunks.
func (e *Evaluator) candidatesForRule(ctx context.Context, rule *store.AlertRuleRow, changeSet []string, changes *listChanges) ([]string, error) {
	var listed, ifOpen []string
	for _, id := range rule.WatchlistIds {
		change, err := e.watchlistChangeOf(ctx, rule.OrgID, id, changes)
		if err != nil {
			return nil, err
		}
		listed = append(listed, change.evaluate...)
		ifOpen = append(ifOpen, change.ifOpen...)
	}
	if len(ifOpen) > 0 {
		open, err := e.rules.GetOpenAlertEvents(ctx, rule.ID, rule.OrgID, ifOpen)
		if err != nil {
			return nil, fmt.Errorf("get open events of changed watchlist versions: %w", err)
		}
		for _, ev := range open {
			listed = append(listed, ev.CVEID)
		}
	}
	if len(listed) == 0 {
		return changeSet, nil
	}
	return mergeIDs(changeSet, listed), nil
}

// mergeIDs returns the IDs in a or b, sorted, each once.
func mergeIDs(a, b []string) []string {
	merged := slices.Concat(a, b)
	slices.Sort(merged)
	return slices.Compact(merged)
}

// readsListOnEPSSPath reports whether the EPSS path alone evaluates a rule that has
// watchlists. A change of a CVE's packages, products or CNA data can change what the lists
// match while its score stays, so the path evaluates such a rule against the CVEs that the
// batch path would select too.
func readsListOnEPSSPath(rule *store.AlertRuleRow) bool {
	return rule.IsEpssOnly && len(rule.WatchlistIds) > 0
}

// getCVEsBatch fetches the next page of non-rejected CVE IDs ordered by cve_id ASC,
// starting after afterID (empty string = start from beginning).
func (e *Evaluator) getCVEsBatch(ctx context.Context, afterID string, limit int) ([]string, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if afterID == "" {
		rows, err = e.db.QueryContext(ctx,
			`SELECT cve_id FROM cves
			 WHERE COALESCE(lower(status), '') NOT IN ('rejected', 'withdrawn')
			 ORDER BY cve_id ASC LIMIT $1`, limit)
	} else {
		rows, err = e.db.QueryContext(ctx,
			`SELECT cve_id FROM cves
			 WHERE cve_id > $1
			   AND COALESCE(lower(status), '') NOT IN ('rejected', 'withdrawn')
			 ORDER BY cve_id ASC LIMIT $2`, afterID, limit)
	}
	return scanCVEIDs(rows, err)
}

// scanCVEIDs scans a single-column cve_id result into a string slice.
func scanCVEIDs(rows *sql.Rows, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// readCursor reads the batch/EPSS cursor from feed_sync_state. Returns a zero cursor if no row.
func (e *Evaluator) readCursor(ctx context.Context, feedName string) (evalCursor, error) {
	var raw []byte
	err := e.db.QueryRowContext(ctx,
		`SELECT cursor_json FROM feed_sync_state WHERE feed_name = $1`, feedName,
	).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return evalCursor{}, nil
	}
	if err != nil {
		return evalCursor{}, fmt.Errorf("read cursor %s: %w", feedName, err)
	}
	var cur evalCursor
	if err := json.Unmarshal(raw, &cur); err != nil {
		return evalCursor{}, fmt.Errorf("parse cursor %s: %w", feedName, err)
	}
	return cur, nil
}

// writeCursor upserts the batch/EPSS cursor in feed_sync_state. It sets last_success_at
// for held passes too: the scheduler enqueues the next run from last_success_at, and a held
// pass has completed; the hold itself is recorded in cursor_json. While a pass is under way
// it leaves last_success_at alone: if the job that continues the pass is lost, the scheduler
// finds the evaluator due and enqueues another.
func (e *Evaluator) writeCursor(ctx context.Context, feedName string, cur evalCursor) error {
	raw, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	_, err = e.db.ExecContext(ctx, `
		INSERT INTO feed_sync_state
			(feed_name, cursor_json, last_success_at, last_attempt_at, consecutive_failures)
		VALUES ($1, $2, CASE WHEN $3 THEN now() END, now(), 0)
		ON CONFLICT (feed_name) DO UPDATE
			SET cursor_json     = EXCLUDED.cursor_json,
			    last_success_at = COALESCE(EXCLUDED.last_success_at, feed_sync_state.last_success_at),
			    last_attempt_at = now()
	`, feedName, raw, cur.Pass == nil)
	if err != nil {
		return fmt.Errorf("write cursor %s: %w", feedName, err)
	}
	return nil
}

// recordRun writes the alert_rule_runs row of a finished evaluation of rule on path. A
// failed write is logged and does not fail the evaluation, whose events are committed: it
// leaves the run without a row, or its row in status 'running'.
func (e *Evaluator) recordRun(ctx context.Context, rule *store.ActiveRuleRow, path string, candidatesEval, matchCount int, partial bool, evalErr error) {
	run, err := e.rules.InsertAlertRuleRun(ctx, rule.ID, rule.OrgID, path)
	if err != nil {
		status, _ := runStatus(partial, evalErr)
		e.logRunNotRecorded(rule.ID, path, status, err)
		return
	}
	e.completeRun(ctx, run.ID, rule.ID, path, candidatesEval, matchCount, partial, evalErr)
}

// completeRun writes the outcome of an evaluation of the rule on path to its
// alert_rule_runs row. A failed write is logged and leaves the row in status 'running'.
func (e *Evaluator) completeRun(ctx context.Context, runID, ruleID uuid.UUID, path string, candidatesEval, matchCount int, partial bool, evalErr error) {
	status, errMsg := runStatus(partial, evalErr)
	if err := e.rules.UpdateAlertRuleRun(ctx, runID, status, int32(candidatesEval), int32(matchCount), errMsg); err != nil { //nolint:gosec // G115: summed over the CVEs of one run; assumes fewer than 2^31 of them
		e.logRunNotRecorded(ruleID, path, status, err)
	}
}

func (e *Evaluator) logRunNotRecorded(ruleID uuid.UUID, path, status string, err error) {
	e.log.Error("record rule run", "rule_id", ruleID, "path", path, "status", status, "err", err)
}

// runStatus returns the run status string and optional error message for UpdateAlertRuleRun.
func runStatus(partial bool, err error) (string, *string) {
	if err != nil {
		s := err.Error()
		return "error", &s
	}
	if partial {
		return "partial", nil
	}
	return "complete", nil
}
