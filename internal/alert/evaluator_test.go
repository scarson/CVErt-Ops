// ABOUTME: Integration tests for the alert evaluator using a testcontainer Postgres database.
// ABOUTME: Tests cover realtime, batch, EPSS, activation, dry-run, zombie sweeper, and cache paths.
package alert_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// ──────────────────────────────────────────────────────────────────────────────
// Unit tests (no DB)
// ──────────────────────────────────────────────────────────────────────────────

func TestRuleCache_GetSetEvict(t *testing.T) {
	cache := alert.NewRuleCache()
	ruleID := uuid.New()

	// Get from empty cache → miss
	if _, ok := cache.Get(ruleID, 1, time.Time{}); ok {
		t.Fatal("expected miss on empty cache")
	}

	// Set then Get → hit
	cache.Set(ruleID, 1, time.Time{}, nil) // nil compiled rule is fine for cache tests
	if _, ok := cache.Get(ruleID, 1, time.Time{}); !ok {
		t.Fatal("expected hit after Set")
	}

	// Get wrong version → miss
	if _, ok := cache.Get(ruleID, 2, time.Time{}); ok {
		t.Fatal("expected miss on wrong dsl_version")
	}

	// Get for another stored state of the rule → miss
	if _, ok := cache.Get(ruleID, 1, time.Unix(1, 0)); ok {
		t.Fatal("expected miss on another updated_at")
	}

	// Evict then Get → miss
	cache.Evict(ruleID)
	if _, ok := cache.Get(ruleID, 1, time.Time{}); ok {
		t.Fatal("expected miss after Evict")
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Integration test helpers
// ──────────────────────────────────────────────────────────────────────────────

func newTestEvaluator(t *testing.T, tdb *testutil.TestDB) *alert.Evaluator {
	t.Helper()
	cache := alert.NewRuleCache()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	return alert.New(tdb.DB(), tdb.Store, cache, log, 0)
}

// createTestOrg inserts an organization row and returns its ID.
// Required because alert_rules.org_id has a FK to organizations(id).
func createTestOrg(t *testing.T, db *sql.DB) uuid.UUID {
	t.Helper()
	id := uuid.New()
	_, err := db.ExecContext(context.Background(),
		`INSERT INTO organizations (id, name) VALUES ($1, $2)`,
		id, "Test Org "+id.String()[:8],
	)
	if err != nil {
		t.Fatalf("createTestOrg: %v", err)
	}
	return id
}

// insertCVE inserts a minimal CVE row. status="" means NULL.
func insertCVE(t *testing.T, db *sql.DB, cveID, status, description string, cvssV3 *float64, materialHash string) {
	t.Helper()
	ctx := context.Background()
	var statusVal, descVal, hashVal interface{}
	if status != "" {
		statusVal = status
	}
	if description != "" {
		descVal = description
	}
	if materialHash != "" {
		hashVal = materialHash
	}
	_, err := db.ExecContext(ctx, `
		INSERT INTO cves (cve_id, status, description_primary, cvss_v3_score, material_hash)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (cve_id) DO UPDATE SET
			status               = EXCLUDED.status,
			description_primary  = EXCLUDED.description_primary,
			cvss_v3_score        = EXCLUDED.cvss_v3_score,
			material_hash        = EXCLUDED.material_hash,
			date_modified_canonical = now()
	`, cveID, statusVal, descVal, cvssV3, hashVal)
	if err != nil {
		t.Fatalf("insertCVE %s: %v", cveID, err)
	}
}

// mustRule creates an active alert rule and registers a cleanup to soft-delete it.
func mustRule(t *testing.T, ctx context.Context, st store.AlertRuleStore, orgID uuid.UUID, logic, conditions string, watchlistIDs []uuid.UUID) *store.AlertRuleRow {
	t.Helper()
	conds := json.RawMessage(conditions)
	row, err := st.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{
		Name:         fmt.Sprintf("test-rule-%s", uuid.New().String()[:8]),
		Logic:        logic,
		Conditions:   conds,
		WatchlistIds: watchlistIDs,
		Status:       "draft",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	t.Cleanup(func() {
		_ = st.SoftDeleteAlertRule(context.Background(), orgID, row.ID)
	})
	return row
}

// activateRule sets a rule's status to 'active'.
func activateRule(t *testing.T, ctx context.Context, st store.AlertRuleStore, orgID, ruleID uuid.UUID) {
	t.Helper()
	if err := st.SetAlertRuleStatus(ctx, orgID, ruleID, "active"); err != nil {
		t.Fatalf("activate rule: %v", err)
	}
}

// countAlertEvents returns the number of alert_events for (rule, cve).
func countAlertEvents(t *testing.T, db *sql.DB, ruleID uuid.UUID, cveID string) int {
	t.Helper()
	var n int
	err := db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM alert_events WHERE rule_id = $1 AND cve_id = $2`,
		ruleID, cveID,
	).Scan(&n)
	if err != nil {
		t.Fatalf("countAlertEvents: %v", err)
	}
	return n
}

// getMatchState returns last_match_state for the most recent alert_event for (rule, cve).
func getMatchState(t *testing.T, db *sql.DB, ruleID uuid.UUID, cveID string) bool {
	t.Helper()
	var state bool
	err := db.QueryRowContext(context.Background(),
		`SELECT last_match_state FROM alert_events WHERE rule_id = $1 AND cve_id = $2 LIMIT 1`,
		ruleID, cveID,
	).Scan(&state)
	if err != nil {
		t.Fatalf("getMatchState: %v", err)
	}
	return state
}

// getSuppressDelivery returns suppress_delivery for the first alert_event for (rule, cve).
func getSuppressDelivery(t *testing.T, db *sql.DB, ruleID uuid.UUID, cveID string) bool {
	t.Helper()
	var s bool
	err := db.QueryRowContext(context.Background(),
		`SELECT suppress_delivery FROM alert_events WHERE rule_id = $1 AND cve_id = $2 LIMIT 1`,
		ruleID, cveID,
	).Scan(&s)
	if err != nil {
		t.Fatalf("getSuppressDelivery: %v", err)
	}
	return s
}

// getRuleStatus returns the current status of an alert rule.
func getRuleStatus(t *testing.T, db *sql.DB, ruleID uuid.UUID) string {
	t.Helper()
	var s string
	err := db.QueryRowContext(context.Background(),
		`SELECT status FROM alert_rules WHERE id = $1`,
		ruleID,
	).Scan(&s)
	if err != nil {
		t.Fatalf("getRuleStatus: %v", err)
	}
	return s
}

// countRuns returns the number of alert_rule_runs for a rule.
func countRuns(t *testing.T, db *sql.DB, ruleID uuid.UUID) int {
	t.Helper()
	var n int
	err := db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM alert_rule_runs WHERE rule_id = $1`,
		ruleID,
	).Scan(&n)
	if err != nil {
		t.Fatalf("countRuns: %v", err)
	}
	return n
}

// insertCVEWithEPSS inserts a CVE row with EPSS score and date_epss_updated columns set.
func insertCVEWithEPSS(t *testing.T, db *sql.DB, cveID, status, description string, cvssV3, epssScore *float64, materialHash string) {
	t.Helper()
	ctx := context.Background()
	var statusVal, descVal, hashVal interface{}
	if status != "" {
		statusVal = status
	}
	if description != "" {
		descVal = description
	}
	if materialHash != "" {
		hashVal = materialHash
	}
	_, err := db.ExecContext(ctx, `
		INSERT INTO cves (cve_id, status, description_primary, cvss_v3_score, epss_score, date_epss_updated, material_hash)
		VALUES ($1, $2, $3, $4, $5, now(), $6)
		ON CONFLICT (cve_id) DO UPDATE SET
			status               = EXCLUDED.status,
			description_primary  = EXCLUDED.description_primary,
			cvss_v3_score        = EXCLUDED.cvss_v3_score,
			epss_score           = EXCLUDED.epss_score,
			date_epss_updated    = now(),
			material_hash        = EXCLUDED.material_hash,
			date_modified_canonical = now()
	`, cveID, statusVal, descVal, cvssV3, epssScore, hashVal)
	if err != nil {
		t.Fatalf("insertCVEWithEPSS %s: %v", cveID, err)
	}
}

// mustEPSSRule creates an active alert rule with has_epss_condition/is_epss_only flags set.
func mustEPSSRule(t *testing.T, ctx context.Context, st store.AlertRuleStore, orgID uuid.UUID, logic, conditions string, isEPSSOnly bool) *store.AlertRuleRow {
	t.Helper()
	conds := json.RawMessage(conditions)
	row, err := st.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{
		Name:             fmt.Sprintf("test-epss-rule-%s", uuid.New().String()[:8]),
		Logic:            logic,
		Conditions:       conds,
		HasEpssCondition: true,
		IsEpssOnly:       isEPSSOnly,
		Status:           "draft",
	})
	if err != nil {
		t.Fatalf("create EPSS alert rule: %v", err)
	}
	t.Cleanup(func() {
		_ = st.SoftDeleteAlertRule(context.Background(), orgID, row.ID)
	})
	return row
}

// countAllAlertEventsForRule returns the total number of alert_events for a rule.
func countAllAlertEventsForRule(t *testing.T, db *sql.DB, ruleID uuid.UUID) int {
	t.Helper()
	var n int
	err := db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM alert_events WHERE rule_id = $1`,
		ruleID,
	).Scan(&n)
	if err != nil {
		t.Fatalf("countAllAlertEventsForRule: %v", err)
	}
	return n
}

// getRunPath returns the path column for the most recent alert_rule_run for a rule.
func getRunPath(t *testing.T, db *sql.DB, ruleID uuid.UUID) string {
	t.Helper()
	var p string
	err := db.QueryRowContext(context.Background(),
		`SELECT path FROM alert_rule_runs WHERE rule_id = $1 ORDER BY started_at DESC LIMIT 1`,
		ruleID,
	).Scan(&p)
	if err != nil {
		t.Fatalf("getRunPath: %v", err)
	}
	return p
}

// getLatestRunStatus returns the status column for the most recent alert_rule_run for a rule.
func getLatestRunStatus(t *testing.T, db *sql.DB, ruleID uuid.UUID) string {
	t.Helper()
	var s string
	err := db.QueryRowContext(context.Background(),
		`SELECT status FROM alert_rule_runs WHERE rule_id = $1 ORDER BY started_at DESC LIMIT 1`,
		ruleID,
	).Scan(&s)
	if err != nil {
		t.Fatalf("getLatestRunStatus: %v", err)
	}
	return s
}

// latestRunCounts returns candidates_evaluated and matches_found of the rule's most
// recent run.
func latestRunCounts(t *testing.T, db *sql.DB, ruleID uuid.UUID) (candidates, matches int) {
	t.Helper()
	if err := db.QueryRowContext(context.Background(),
		`SELECT candidates_evaluated, matches_found FROM alert_rule_runs WHERE rule_id = $1 ORDER BY started_at DESC LIMIT 1`,
		ruleID).Scan(&candidates, &matches); err != nil {
		t.Fatalf("read run counts: %v", err)
	}
	return candidates, matches
}

// getCursorSince reads the "since" value from the feed_sync_state cursor JSON for the named feed.
func getCursorSince(t *testing.T, db *sql.DB, feedName string) time.Time {
	t.Helper()
	var raw []byte
	err := db.QueryRowContext(context.Background(),
		`SELECT cursor_json FROM feed_sync_state WHERE feed_name = $1`, feedName,
	).Scan(&raw)
	if err != nil {
		t.Fatalf("getCursorSince for %s: %v", feedName, err)
	}
	var cur struct {
		Since time.Time `json:"since"`
	}
	if err := json.Unmarshal(raw, &cur); err != nil {
		t.Fatalf("parse cursor for %s: %v", feedName, err)
	}
	return cur.Since
}

// bulkInsertCVEs inserts count CVEs with sequential IDs using a batch INSERT for speed.
// All CVEs get status="Analyzed", the given cvssV3 score, and unique material hashes.
func bulkInsertCVEs(t *testing.T, db *sql.DB, prefix string, count int, cvssV3 float64) {
	t.Helper()
	ctx := context.Background()
	const batchSize = 500
	for start := 0; start < count; start += batchSize {
		end := start + batchSize
		if end > count {
			end = count
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("bulkInsertCVEs begin tx: %v", err)
		}
		for i := start; i < end; i++ {
			cveID := fmt.Sprintf("%s-%06d", prefix, i)
			_, err := tx.ExecContext(ctx, `
				INSERT INTO cves (cve_id, status, description_primary, cvss_v3_score, material_hash)
				VALUES ($1, 'Analyzed', 'bulk test', $2, $3)
				ON CONFLICT (cve_id) DO NOTHING
			`, cveID, cvssV3, fmt.Sprintf("bulkhash-%s-%d", prefix, i))
			if err != nil {
				_ = tx.Rollback()
				t.Fatalf("bulkInsertCVEs insert %s: %v", cveID, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("bulkInsertCVEs commit: %v", err)
		}
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Integration tests — shared single container per test function
// ──────────────────────────────────────────────────────────────────────────────

func TestEvaluatorRealtime(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`

	t.Run("Match", func(t *testing.T) {
		cveID := "CVE-RT-MATCH-001"
		score := 8.5
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "critical vuln", &score, "hash001")

		rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime: %v", err)
		}

		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
			t.Fatalf("want 1 alert_event, got %d", n)
		}
	})

	t.Run("NoMatch", func(t *testing.T) {
		cveID := "CVE-RT-NOMATCH-001"
		score := 5.0 // below 7.0 threshold
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "low severity vuln", &score, "hash002")

		rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime: %v", err)
		}

		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 0 {
			t.Fatalf("want 0 alert_events, got %d", n)
		}
	})

	t.Run("Dedup", func(t *testing.T) {
		cveID := "CVE-RT-DEDUP-001"
		score := 9.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "dedup test", &score, "hashdedup")

		rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		for i := 0; i < 2; i++ {
			if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
				t.Fatalf("EvaluateRealtime iteration %d: %v", i, err)
			}
		}

		// RecordAlertEvent leaves an open event at the same key unchanged, so one row remains
		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
			t.Fatalf("want 1 alert_event after dedup, got %d", n)
		}
	})

	t.Run("RegexMatch", func(t *testing.T) {
		cveID := "CVE-RT-REGEX-001"
		score := 8.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "Apache HTTP server vulnerability", &score, "hashregex1")

		// Rule requires cvss>=7.0 AND description matches "apache"
		const regexConds = `[
			{"field":"cvss_v3_score","operator":"gte","value":7.0},
			{"field":"description_primary","operator":"regex","value":"apache"}
		]`
		rule := mustRule(t, ctx, tdb.Store, orgID, "and", regexConds, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime: %v", err)
		}

		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
			t.Fatalf("want 1 alert_event for regex match, got %d", n)
		}
	})

	t.Run("RegexNoMatch", func(t *testing.T) {
		cveID := "CVE-RT-REGEX-002"
		score := 8.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "Windows kernel vulnerability", &score, "hashregex2")

		const regexConds = `[
			{"field":"cvss_v3_score","operator":"gte","value":7.0},
			{"field":"description_primary","operator":"regex","value":"apache"}
		]`
		rule := mustRule(t, ctx, tdb.Store, orgID, "and", regexConds, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime: %v", err)
		}

		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 0 {
			t.Fatalf("want 0 alert_events for regex no-match, got %d", n)
		}
	})

	// A regex matches regardless of case (PLAN.md §10.2), so a pattern written
	// with an upper-case literal matches a description in any case.
	t.Run("RegexUpperCaseLiteral", func(t *testing.T) {
		cveID := "CVE-RT-REGEX-003"
		score := 8.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "apache http server vulnerability", &score, "hashregex3")

		const regexConds = `[
			{"field":"cvss_v3_score","operator":"gte","value":7.0},
			{"field":"description_primary","operator":"regex","value":"Apache HTTP"}
		]`
		rule := mustRule(t, ctx, tdb.Store, orgID, "and", regexConds, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime: %v", err)
		}
		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
			t.Fatalf("want 1 alert_event for an upper-case regex literal, got %d", n)
		}
	})

	// A pattern that turns case-insensitivity off matches the description as
	// stored, so the description must not be lower-cased before matching.
	t.Run("RegexPatternFlagsCaseSensitive", func(t *testing.T) {
		cveID := "CVE-RT-REGEX-004"
		score := 8.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "Apache HTTP server vulnerability", &score, "hashregex4")

		const regexConds = `[
			{"field":"cvss_v3_score","operator":"gte","value":7.0},
			{"field":"description_primary","operator":"regex","value":"(?-i)apache"}
		]`
		rule := mustRule(t, ctx, tdb.Store, orgID, "and", regexConds, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime: %v", err)
		}
		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 0 {
			t.Fatalf("want 0 alert_events for a case-sensitive pattern of another case, got %d", n)
		}
	})

	t.Run("RejectedCVE", func(t *testing.T) {
		cveID := "CVE-RT-REJECTED-001"
		score := 9.5
		insertCVE(t, tdb.DB(), cveID, "Rejected", "rejected vuln", &score, "hashrejected")

		rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime: %v", err)
		}

		// Rejected CVEs are excluded by the evaluator
		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 0 {
			t.Fatalf("want 0 alert_events for rejected CVE, got %d", n)
		}
	})

	t.Run("ResolutionDetection", func(t *testing.T) {
		cveID := "CVE-RT-RESOLVE-001"
		// First evaluation: score 9.0 → matches
		score := 9.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "critical", &score, "hashresolve1")

		rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("first evaluation: %v", err)
		}
		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
			t.Fatalf("want 1 event after first eval, got %d", n)
		}

		// Second evaluation: score drops below threshold → should resolve
		lowScore := 4.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "patched", &lowScore, "hashresolve2")

		// NOTE: RecordAlertEvent records only matches, so no event is recorded at the new
		// hash. Resolution detection looks at previously matched events that no longer
		// match the DSL for this CVE: the first event has hash "hashresolve1", the CVE now
		// has hash "hashresolve2". The evaluator evaluates cveID against the rule, finds
		// no match (score too low), and marks the existing event as resolved.
		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("second evaluation: %v", err)
		}

		// The first alert_event should now have last_match_state = false
		if state := getMatchState(t, tdb.DB(), rule.ID, cveID); state {
			t.Fatal("want last_match_state=false after resolution, got true")
		}
	})
}

func TestEvaluatorActivation(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	// Insert some CVEs that match the rule (cvss >= 7.0)
	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	for i := 1; i <= 5; i++ {
		cveID := fmt.Sprintf("CVE-ACT-%04d", i)
		score := 8.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "activation test", &score, fmt.Sprintf("acthash%d", i))
	}
	// Insert one that does NOT match
	lowScore := 3.0
	insertCVE(t, tdb.DB(), "CVE-ACT-NOMATCH", "Analyzed", "low severity", &lowScore, "acthash-low")

	// Create rule with status='activating'
	conds := json.RawMessage(cvssCondition)
	row, err := tdb.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{
		Name:       "activation-test-rule",
		Logic:      "and",
		Conditions: conds,
		Status:     "activating",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	t.Cleanup(func() {
		_ = tdb.SoftDeleteAlertRule(context.Background(), orgID, row.ID)
	})

	if err := ev.EvaluateActivation(ctx, row.ID, orgID); err != nil {
		t.Fatalf("EvaluateActivation: %v", err)
	}

	// Rule should be 'active'
	if s := getRuleStatus(t, tdb.DB(), row.ID); s != "active" {
		t.Fatalf("want rule status 'active', got %q", s)
	}

	// 5 matching CVEs → 5 events with suppress_delivery=true
	for i := 1; i <= 5; i++ {
		cveID := fmt.Sprintf("CVE-ACT-%04d", i)
		if n := countAlertEvents(t, tdb.DB(), row.ID, cveID); n != 1 {
			t.Fatalf("CVE %s: want 1 alert_event, got %d", cveID, n)
		}
		if !getSuppressDelivery(t, tdb.DB(), row.ID, cveID) {
			t.Fatalf("CVE %s: want suppress_delivery=true", cveID)
		}
	}

	// Non-matching CVE → no event
	if n := countAlertEvents(t, tdb.DB(), row.ID, "CVE-ACT-NOMATCH"); n != 0 {
		t.Fatalf("non-matching CVE: want 0 events, got %d", n)
	}

	// A run row should have been written
	if n := countRuns(t, tdb.DB(), row.ID); n == 0 {
		t.Fatal("want at least 1 alert_rule_run, got 0")
	}
}

// TestEvaluator_CVEWithoutStatus verifies every evaluation path matches a CVE whose
// sources supply no status, such as one known only from CISA KEV. NULL NOT IN (...)
// is NULL, so a status filter that does not handle NULL drops these CVEs silently.
func TestEvaluator_CVEWithoutStatus(t *testing.T) {
	const cveID = "CVE-NOSTATUS-001"
	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	score := 9.0

	paths := []struct {
		name string
		run  func(ctx context.Context, ev *alert.Evaluator, ruleID, orgID uuid.UUID) error
	}{
		{"Realtime", func(ctx context.Context, ev *alert.Evaluator, _, _ uuid.UUID) error {
			return ev.EvaluateRealtime(ctx, cveID)
		}},
		{"Batch", func(ctx context.Context, ev *alert.Evaluator, _, _ uuid.UUID) error {
			return ev.EvaluateBatch(ctx)
		}},
		{"Activation", func(ctx context.Context, ev *alert.Evaluator, ruleID, orgID uuid.UUID) error {
			return ev.EvaluateActivation(ctx, ruleID, orgID)
		}},
	}
	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			tdb := testutil.NewTestDB(t)
			ev := newTestEvaluator(t, tdb)
			ctx := context.Background()
			orgID := createTestOrg(t, tdb.DB())
			insertCVE(t, tdb.DB(), cveID, "", "no status", &score, "nostatushash")
			rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
			activateRule(t, ctx, tdb.Store, orgID, rule.ID)

			if err := path.run(ctx, ev, rule.ID, orgID); err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
				t.Fatalf("want 1 alert_event, got %d", n)
			}
		})
	}

	t.Run("EPSS", func(t *testing.T) {
		tdb := testutil.NewTestDB(t)
		ev := newTestEvaluator(t, tdb)
		ctx := context.Background()
		orgID := createTestOrg(t, tdb.DB())
		epss := 0.95
		insertCVEWithEPSS(t, tdb.DB(), cveID, "", "no status", &score, &epss, "nostatushash")
		rule := mustEPSSRule(t, ctx, tdb.Store, orgID, "and", `[{"field":"epss_score","operator":"gte","value":0.9}]`, true)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateEPSS(ctx); err != nil {
			t.Fatalf("EvaluateEPSS: %v", err)
		}
		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
			t.Fatalf("want 1 alert_event, got %d", n)
		}
	})

	t.Run("DryRun", func(t *testing.T) {
		tdb := testutil.NewTestDB(t)
		ev := newTestEvaluator(t, tdb)
		ctx := context.Background()
		orgID := createTestOrg(t, tdb.DB())
		insertCVE(t, tdb.DB(), cveID, "", "no status", &score, "nostatushash")
		rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		result, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{})
		if err != nil {
			t.Fatalf("DryRun: %v", err)
		}
		if !slices.Contains(result.SampleCVEs, cveID) {
			t.Fatalf("SampleCVEs = %v, want %s", result.SampleCVEs, cveID)
		}
	})
}

// insertActivationJob inserts an alert_activation job for ruleID in the given status,
// with the lock key and payload the API enqueues. A running job is locked lockedAgo
// before now; a dead job has used all its attempts.
func insertActivationJob(t *testing.T, db *sql.DB, orgID, ruleID uuid.UUID, status string, lockedAgo time.Duration) uuid.UUID {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{
		"rule_id": ruleID.String(),
		"org_id":  orgID.String(),
	})
	var jobID uuid.UUID
	if err := db.QueryRowContext(context.Background(), `
		INSERT INTO job_queue (queue, lock_key, payload, status, attempts, max_attempts, locked_by, locked_at, finished_at)
		VALUES ('alert_activation', $1, $2, $3,
		        CASE WHEN $3 = 'dead' THEN 3 ELSE 1 END, 3,
		        CASE WHEN $3 = 'running' THEN 'worker-1' END,
		        CASE WHEN $3 = 'running' THEN now() - $4::interval END,
		        CASE WHEN $3 = 'dead' THEN now() END)
		RETURNING id
	`, alert.ActivationLockKey(ruleID), payload, status, fmt.Sprintf("%d seconds", int(lockedAgo.Seconds()))).Scan(&jobID); err != nil {
		t.Fatalf("insert %s activation job: %v", status, err)
	}
	return jobID
}

// TestEvaluatorSweepZombieActivations checks that the sweeper moves a rule from
// 'activating' to 'error' only when the rule was last updated over 15 minutes ago and
// has no pending or running activation job, and that it leaves job rows as they are.
func TestEvaluatorSweepZombieActivations(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())
	otherOrgID := createTestOrg(t, tdb.DB())
	// The app role is NOBYPASSRLS, so rules of every org are visible to the sweep only
	// through its RLS bypass transaction.
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	ev := alert.New(tdb.AppStore.DB(), tdb.AppStore, alert.NewRuleCache(), log, 0)

	type job struct {
		status    string
		lockedAgo time.Duration
	}
	cases := []struct {
		name       string
		orgID      uuid.UUID
		status     string
		updatedAgo time.Duration
		jobs       []job
		deleted    bool
		wantStatus string
	}{
		{name: "dead job", orgID: orgID, status: "activating", updatedAgo: 20 * time.Minute,
			jobs: []job{{status: "dead"}}, wantStatus: "error"},
		{name: "no job", orgID: otherOrgID, status: "activating", updatedAgo: 20 * time.Minute,
			wantStatus: "error"},
		{name: "pending job", orgID: orgID, status: "activating", updatedAgo: 20 * time.Minute,
			jobs: []job{{status: "pending"}}, wantStatus: "activating"},
		{name: "running job locked long ago", orgID: orgID, status: "activating", updatedAgo: 20 * time.Minute,
			jobs: []job{{status: "running", lockedAgo: 20 * time.Minute}}, wantStatus: "activating"},
		{name: "dead job then pending job", orgID: orgID, status: "activating", updatedAgo: 20 * time.Minute,
			jobs: []job{{status: "dead"}, {status: "pending"}}, wantStatus: "activating"},
		{name: "no job, recently updated", orgID: orgID, status: "activating", updatedAgo: 5 * time.Minute,
			wantStatus: "activating"},
		{name: "active rule, no job", orgID: orgID, status: "active", updatedAgo: 20 * time.Minute,
			wantStatus: "active"},
		{name: "active rule, dead job", orgID: orgID, status: "active", updatedAgo: 20 * time.Minute,
			jobs: []job{{status: "dead"}}, wantStatus: "active"},
		{name: "deleted rule, no job", orgID: orgID, status: "activating", updatedAgo: 20 * time.Minute,
			deleted: true, wantStatus: "activating"},
	}

	conds := json.RawMessage(`[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`)
	ruleIDs := make([]uuid.UUID, len(cases))
	jobStatuses := make([]map[uuid.UUID]string, len(cases))
	for i, tc := range cases {
		row, err := tdb.CreateAlertRule(ctx, tc.orgID, store.CreateAlertRuleParams{
			Name:       tc.name,
			Logic:      "and",
			Conditions: conds,
			Status:     tc.status,
		})
		if err != nil {
			t.Fatalf("%s: create alert rule: %v", tc.name, err)
		}
		ruleIDs[i] = row.ID
		jobStatuses[i] = map[uuid.UUID]string{}
		for _, j := range tc.jobs {
			jobStatuses[i][insertActivationJob(t, tdb.DB(), tc.orgID, row.ID, j.status, j.lockedAgo)] = j.status
		}
		if tc.deleted {
			if err := tdb.SoftDeleteAlertRule(ctx, tc.orgID, row.ID); err != nil {
				t.Fatalf("%s: delete rule: %v", tc.name, err)
			}
		}
		if _, err := tdb.DB().ExecContext(ctx,
			`UPDATE alert_rules SET updated_at = now() - $2::interval WHERE id = $1`,
			row.ID, fmt.Sprintf("%d seconds", int(tc.updatedAgo.Seconds())),
		); err != nil {
			t.Fatalf("%s: set updated_at: %v", tc.name, err)
		}
	}

	if err := ev.SweepZombieActivations(ctx); err != nil {
		t.Fatalf("SweepZombieActivations: %v", err)
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := getRuleStatus(t, tdb.DB(), ruleIDs[i]); got != tc.wantStatus {
				t.Errorf("rule status = %q, want %q", got, tc.wantStatus)
			}
			for jobID, want := range jobStatuses[i] {
				var got string
				if err := tdb.DB().QueryRowContext(ctx, `SELECT status FROM job_queue WHERE id = $1`, jobID).Scan(&got); err != nil {
					t.Fatalf("get job status: %v", err)
				}
				if got != want {
					t.Errorf("job %s status = %q, want %q (sweep must not change jobs)", jobID, got, want)
				}
			}
		})
	}
}

func TestEvaluatorBatch(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`

	// Insert a CVE that matches
	cveID := "CVE-BATCH-001"
	score := 9.0
	insertCVE(t, tdb.DB(), cveID, "Analyzed", "batch test", &score, "batchhash1")

	rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	// First batch: cursor is zero, so all CVEs are candidates
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("first EvaluateBatch: %v", err)
	}

	// Matching CVE should have an event
	if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
		t.Fatalf("want 1 alert_event after batch, got %d", n)
	}

	// Cursor should be written to feed_sync_state
	var feedName string
	err := tdb.DB().QueryRowContext(ctx,
		`SELECT feed_name FROM feed_sync_state WHERE feed_name = 'alert:batch'`,
	).Scan(&feedName)
	if err != nil {
		t.Fatalf("cursor not written to feed_sync_state: %v", err)
	}

	// Second batch: cursor advanced, no new CVEs modified → no new events
	cursorBefore := time.Now()
	_ = cursorBefore // cursor check: second batch evaluates only CVEs modified after cursor
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("second EvaluateBatch: %v", err)
	}
	// Still just 1 event (RecordAlertEvent leaves the open event unchanged, and the cursor filters most CVEs)
	if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
		t.Fatalf("want 1 alert_event after second batch, got %d", n)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// mockDispatcher records Fanout calls for assertion in evaluator tests.
// The evaluator tests use a real DB but mock the dispatcher because Fanout's
// delivery behavior is covered by the notify package tests.
// ──────────────────────────────────────────────────────────────────────────────

type mockDispatcher struct {
	calls []struct {
		orgID   uuid.UUID
		eventID uuid.UUID
		ruleID  uuid.UUID
		cveID   string
	}
	// lookup reads the event's rule and CVE when Fanout is called. A lookup made later
	// would credit a call made under a CVE's old ID to its new ID after a rename.
	lookup func(ctx context.Context, eventID uuid.UUID) (ruleID uuid.UUID, cveID string, err error)
	t      *testing.T
	mu     sync.Mutex
}

// newMockDispatcher returns a mockDispatcher that reads each called event's rule and CVE
// from tdb's alert_events.
func newMockDispatcher(t *testing.T, tdb *testutil.TestDB) *mockDispatcher {
	t.Helper()
	return &mockDispatcher{
		t: t,
		lookup: func(ctx context.Context, eventID uuid.UUID) (uuid.UUID, string, error) {
			var ruleID uuid.UUID
			var cveID string
			err := tdb.DB().QueryRowContext(ctx,
				`SELECT rule_id, cve_id FROM alert_events WHERE id = $1`, eventID).Scan(&ruleID, &cveID)
			return ruleID, cveID, err
		},
	}
}

func (m *mockDispatcher) Fanout(ctx context.Context, orgID, eventID uuid.UUID) error {
	if m.lookup == nil {
		panic("mockDispatcher.Fanout: no event lookup; build the mock with newMockDispatcher")
	}
	ruleID, cveID, err := m.lookup(ctx, eventID)
	if err != nil {
		m.t.Errorf("mockDispatcher.Fanout: look up event %s: %v", eventID, err)
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, struct {
		orgID   uuid.UUID
		eventID uuid.UUID
		ruleID  uuid.UUID
		cveID   string
	}{orgID, eventID, ruleID, cveID})
	return nil
}

func (m *mockDispatcher) FanoutResolution(_ context.Context, _, _ uuid.UUID, _ string) error {
	return nil
}

func TestEvaluateRealtime_FanoutCalledForNewEvent(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	disp := newMockDispatcher(t, tdb)
	ev.SetDispatcher(disp)

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	cveID := "CVE-FANOUT-NEW-001"
	score := 8.5
	insertCVE(t, tdb.DB(), cveID, "Analyzed", "fanout test", &score, "hashfanout1")

	rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
		t.Fatalf("EvaluateRealtime: %v", err)
	}

	disp.mu.Lock()
	defer disp.mu.Unlock()
	if len(disp.calls) != 1 {
		t.Fatalf("want 1 Fanout call, got %d", len(disp.calls))
	}
	if disp.calls[0].cveID != cveID {
		t.Fatalf("want Fanout cveID=%q, got %q", cveID, disp.calls[0].cveID)
	}
	var eventID uuid.UUID
	if err := tdb.DB().QueryRowContext(ctx,
		`SELECT id FROM alert_events WHERE org_id = $1 AND rule_id = $2 AND cve_id = $3`,
		orgID, rule.ID, cveID).Scan(&eventID); err != nil {
		t.Fatalf("read recorded event: %v", err)
	}
	if disp.calls[0].eventID != eventID {
		t.Fatalf("want Fanout eventID=%s (the event recorded for the rule and CVE), got %s", eventID, disp.calls[0].eventID)
	}
	if disp.calls[0].orgID != orgID {
		t.Fatalf("want Fanout orgID=%s, got %s", orgID, disp.calls[0].orgID)
	}
}

func TestEvaluateRealtime_FanoutNotCalledForSuppressedEvent(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`

	// Create 2 CVEs that match so activation scan has something to write
	for i := 1; i <= 2; i++ {
		cveID := fmt.Sprintf("CVE-FANOUT-SUPP-%04d", i)
		score := 9.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "suppressed fanout test", &score, fmt.Sprintf("hashsupp%d", i))
	}

	// Create rule in 'activating' state (the activation scan records its pages with delivery suppressed)
	conds := json.RawMessage(cvssCondition)
	row, err := tdb.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{
		Name:       "fanout-suppress-test-rule",
		Logic:      "and",
		Conditions: conds,
		Status:     "activating",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	t.Cleanup(func() {
		_ = tdb.SoftDeleteAlertRule(context.Background(), orgID, row.ID)
	})

	// Build a fresh evaluator with the mock dispatcher attached
	cache := alert.NewRuleCache()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	ev := alert.New(tdb.DB(), tdb.Store, cache, log, 0)
	disp := newMockDispatcher(t, tdb)
	ev.SetDispatcher(disp)

	if err := ev.EvaluateActivation(ctx, row.ID, orgID); err != nil {
		t.Fatalf("EvaluateActivation: %v", err)
	}

	disp.mu.Lock()
	defer disp.mu.Unlock()
	if len(disp.calls) != 0 {
		t.Fatalf("want 0 Fanout calls for suppressed events, got %d", len(disp.calls))
	}
}

func TestEvaluateRealtime_FanoutNotCalledForDuplicateEvent(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	disp := newMockDispatcher(t, tdb)
	ev.SetDispatcher(disp)

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	cveID := "CVE-FANOUT-DEDUP-001"
	score := 8.5
	insertCVE(t, tdb.DB(), cveID, "Analyzed", "fanout dedup test", &score, "hashfanoutdedup")

	rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	// First call: new alert_event inserted → Fanout fires.
	if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
		t.Fatalf("EvaluateRealtime (first): %v", err)
	}
	// Second call: same material_hash, event still open → RecordAlertEvent returns uuid.Nil → Fanout must not fire.
	if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
		t.Fatalf("EvaluateRealtime (second): %v", err)
	}

	disp.mu.Lock()
	defer disp.mu.Unlock()
	if len(disp.calls) != 1 {
		t.Fatalf("want exactly 1 Fanout call (dedup suppresses second), got %d", len(disp.calls))
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// EvaluateEPSS tests
// ──────────────────────────────────────────────────────────────────────────────

func TestEvaluatorEPSS(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	t.Run("HappyPath", func(t *testing.T) {
		// Insert a CVE with high EPSS score
		cveID := "CVE-EPSS-001"
		score := 6.0
		epss := 0.95
		insertCVEWithEPSS(t, tdb.DB(), cveID, "Analyzed", "epss test vuln", &score, &epss, "epss-hash-001")

		// Create an EPSS-only rule: epss_score >= 0.9
		const epssCond = `[{"field":"epss_score","operator":"gte","value":0.9}]`
		rule := mustEPSSRule(t, ctx, tdb.Store, orgID, "and", epssCond, true)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateEPSS(ctx); err != nil {
			t.Fatalf("EvaluateEPSS: %v", err)
		}

		// The CVE with EPSS 0.95 should match the rule
		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
			t.Fatalf("want 1 alert_event for EPSS match, got %d", n)
		}

		// A run row should be written with path=epss
		if n := countRuns(t, tdb.DB(), rule.ID); n == 0 {
			t.Fatal("want at least 1 alert_rule_run for EPSS, got 0")
		}
		if p := getRunPath(t, tdb.DB(), rule.ID); p != "epss" {
			t.Fatalf("want run path 'epss', got %q", p)
		}
	})

	t.Run("NoMatchBelowThreshold", func(t *testing.T) {
		cveID := "CVE-EPSS-002"
		score := 6.0
		epss := 0.1 // below 0.9 threshold
		insertCVEWithEPSS(t, tdb.DB(), cveID, "Analyzed", "low epss", &score, &epss, "epss-hash-002")

		const epssCond = `[{"field":"epss_score","operator":"gte","value":0.9}]`
		rule := mustEPSSRule(t, ctx, tdb.Store, orgID, "and", epssCond, true)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateEPSS(ctx); err != nil {
			t.Fatalf("EvaluateEPSS: %v", err)
		}

		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 0 {
			t.Fatalf("want 0 alert_events for low EPSS, got %d", n)
		}
	})

	t.Run("OnlyEPSSRulesEvaluated", func(t *testing.T) {
		// Insert a CVE with high EPSS and high CVSS
		cveID := "CVE-EPSS-003"
		score := 9.0
		epss := 0.99
		insertCVEWithEPSS(t, tdb.DB(), cveID, "Analyzed", "epss-only check", &score, &epss, "epss-hash-003")

		// Create a non-EPSS rule (cvss only) — should NOT be picked up by EvaluateEPSS
		const cvssOnlyCond = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
		nonEPSSRule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssOnlyCond, nil)
		activateRule(t, ctx, tdb.Store, orgID, nonEPSSRule.ID)

		// Create an EPSS rule — should be picked up
		const epssCond = `[{"field":"epss_score","operator":"gte","value":0.9}]`
		epssRule := mustEPSSRule(t, ctx, tdb.Store, orgID, "and", epssCond, true)
		activateRule(t, ctx, tdb.Store, orgID, epssRule.ID)

		if err := ev.EvaluateEPSS(ctx); err != nil {
			t.Fatalf("EvaluateEPSS: %v", err)
		}

		// EPSS rule should have a match
		if n := countAlertEvents(t, tdb.DB(), epssRule.ID, cveID); n != 1 {
			t.Fatalf("want 1 alert_event for EPSS rule, got %d", n)
		}
		// Non-EPSS rule should NOT be evaluated by EvaluateEPSS path
		// (it may have events from other evaluator calls, but no "epss" path run)
		var epssRunCount int
		err := tdb.DB().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM alert_rule_runs WHERE rule_id = $1 AND path = 'epss'`,
			nonEPSSRule.ID,
		).Scan(&epssRunCount)
		if err != nil {
			t.Fatalf("query epss runs: %v", err)
		}
		if epssRunCount != 0 {
			t.Fatalf("non-EPSS rule should have 0 epss-path runs, got %d", epssRunCount)
		}
	})

	t.Run("CursorAdvancement", func(t *testing.T) {
		// Insert a matching CVE
		cveID := "CVE-EPSS-CURSOR-001"
		score := 6.0
		epss := 0.95
		insertCVEWithEPSS(t, tdb.DB(), cveID, "Analyzed", "cursor test", &score, &epss, "epss-hash-cursor1")

		const epssCond = `[{"field":"epss_score","operator":"gte","value":0.9}]`
		rule := mustEPSSRule(t, ctx, tdb.Store, orgID, "and", epssCond, true)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		// First EPSS run
		if err := ev.EvaluateEPSS(ctx); err != nil {
			t.Fatalf("first EvaluateEPSS: %v", err)
		}

		// Cursor should be written
		cursor1 := getCursorSince(t, tdb.DB(), "alert:epss")
		if cursor1.IsZero() {
			t.Fatal("EPSS cursor should be non-zero after first run")
		}

		// Second EPSS run with no new EPSS updates — cursor should advance
		if err := ev.EvaluateEPSS(ctx); err != nil {
			t.Fatalf("second EvaluateEPSS: %v", err)
		}

		cursor2 := getCursorSince(t, tdb.DB(), "alert:epss")
		if !cursor2.After(cursor1) {
			t.Fatalf("EPSS cursor should advance: cursor1=%v, cursor2=%v", cursor1, cursor2)
		}
	})

	t.Run("MixedEPSSAndCVSSRule", func(t *testing.T) {
		// A rule with both EPSS and CVSS conditions (has_epss_condition=true, is_epss_only=false)
		// should still be picked up by EvaluateEPSS
		cveID := "CVE-EPSS-MIXED-001"
		score := 8.0
		epss := 0.95
		insertCVEWithEPSS(t, tdb.DB(), cveID, "Analyzed", "mixed condition", &score, &epss, "epss-hash-mixed1")

		const mixedConds = `[
			{"field":"epss_score","operator":"gte","value":0.9},
			{"field":"cvss_v3_score","operator":"gte","value":7.0}
		]`
		rule := mustEPSSRule(t, ctx, tdb.Store, orgID, "and", mixedConds, false)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateEPSS(ctx); err != nil {
			t.Fatalf("EvaluateEPSS: %v", err)
		}

		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
			t.Fatalf("want 1 alert_event for mixed EPSS+CVSS rule, got %d", n)
		}
	})
}

// ──────────────────────────────────────────────────────────────────────────────
// DryRun tests
// ──────────────────────────────────────────────────────────────────────────────

func TestEvaluatorDryRun(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`

	t.Run("MatchingCVEs", func(t *testing.T) {
		// Insert CVEs: 3 match, 1 does not
		for i := 1; i <= 3; i++ {
			cveID := fmt.Sprintf("CVE-DRY-MATCH-%04d", i)
			score := 8.0
			insertCVE(t, tdb.DB(), cveID, "Analyzed", "dry run test", &score, fmt.Sprintf("dryhash-match%d", i))
		}
		lowScore := 4.0
		insertCVE(t, tdb.DB(), "CVE-DRY-NOMATCH-001", "Analyzed", "low score", &lowScore, "dryhash-nomatch1")

		rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		result, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{})
		if err != nil {
			t.Fatalf("DryRun: %v", err)
		}
		if result == nil {
			t.Fatal("DryRun returned nil result")
		}
		if result.MatchCount < 3 {
			t.Fatalf("want at least 3 matches, got %d", result.MatchCount)
		}
		if result.Partial {
			t.Fatal("DryRun should not be partial for small corpus")
		}
		if result.CandidatesEvaluated < 3 {
			t.Fatalf("want at least 3 candidates evaluated, got %d", result.CandidatesEvaluated)
		}

		// DryRun must NOT write any alert_events
		if n := countAllAlertEventsForRule(t, tdb.DB(), rule.ID); n != 0 {
			t.Fatalf("DryRun should not write alert_events, got %d", n)
		}
	})

	t.Run("RuleNotFound", func(t *testing.T) {
		result, err := ev.DryRun(ctx, uuid.New(), orgID, alert.DryRunOptions{})
		if err != nil {
			t.Fatalf("DryRun with missing rule: %v", err)
		}
		if result != nil {
			t.Fatalf("want nil result for missing rule, got %+v", result)
		}
	})

	t.Run("SampleCVEsCapped", func(t *testing.T) {
		// Insert 15 matching CVEs so we exceed the 10-sample cap
		for i := 1; i <= 15; i++ {
			cveID := fmt.Sprintf("CVE-DRY-SAMPLE-%04d", i)
			score := 9.0
			insertCVE(t, tdb.DB(), cveID, "Analyzed", "sample test", &score, fmt.Sprintf("dryhash-sample%d", i))
		}

		rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		result, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{})
		if err != nil {
			t.Fatalf("DryRun: %v", err)
		}
		if len(result.SampleCVEs) > 10 {
			t.Fatalf("SampleCVEs should be capped at 10, got %d", len(result.SampleCVEs))
		}
	})

	t.Run("WithRegexPostFilter", func(t *testing.T) {
		// Insert CVEs: one with "apache" in description, one without
		score := 8.0
		insertCVE(t, tdb.DB(), "CVE-DRY-REGEX-001", "Analyzed", "Apache HTTP server flaw", &score, "dryhash-regex1")
		insertCVE(t, tdb.DB(), "CVE-DRY-REGEX-002", "Analyzed", "Windows kernel flaw", &score, "dryhash-regex2")

		const regexConds = `[
			{"field":"cvss_v3_score","operator":"gte","value":7.0},
			{"field":"description_primary","operator":"regex","value":"apache"}
		]`
		rule := mustRule(t, ctx, tdb.Store, orgID, "and", regexConds, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		result, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{})
		if err != nil {
			t.Fatalf("DryRun: %v", err)
		}

		// Only the Apache CVE should match the regex post-filter; Windows CVE must not.
		for _, id := range result.SampleCVEs {
			if id == "CVE-DRY-REGEX-002" {
				t.Fatal("CVE-DRY-REGEX-002 should not match apache regex")
			}
		}

		// Confirm no events were written
		if n := countAllAlertEventsForRule(t, tdb.DB(), rule.ID); n != 0 {
			t.Fatalf("DryRun should not write alert_events, got %d", n)
		}
	})

	t.Run("ExcludesRejectedCVEs", func(t *testing.T) {
		score := 9.5
		insertCVE(t, tdb.DB(), "CVE-DRY-REJECTED-001", "Rejected", "rejected vuln", &score, "dryhash-rejected1")

		rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		result, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{})
		if err != nil {
			t.Fatalf("DryRun: %v", err)
		}

		for _, id := range result.SampleCVEs {
			if id == "CVE-DRY-REJECTED-001" {
				t.Fatal("rejected CVE should not appear in DryRun results")
			}
		}
	})
}

// ──────────────────────────────────────────────────────────────────────────────
// CandidateCap fail-closed (security-critical)
// ──────────────────────────────────────────────────────────────────────────────

// TestDryRun_CandidateCapFailClosed verifies that when the candidate count exceeds
// the 5000 candidateCap, the evaluator returns partial=true and zero matches.
// This is the fail-closed security behavior: regex rules must not match-all on overflow.
func TestDryRun_CandidateCapFailClosed(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping candidateCap test in short mode (inserts 5100 rows)")
	}
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	// Insert 5100 CVEs that all match cvss >= 1.0 (intentionally broad rule)
	bulkInsertCVEs(t, tdb.DB(), "CVE-CAP", 5100, 8.0)

	// A broad rule that matches everything with cvss >= 1.0
	const broadCondition = `[{"field":"cvss_v3_score","operator":"gte","value":1.0}]`
	rule := mustRule(t, ctx, tdb.Store, orgID, "and", broadCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	capHitsBefore := promtestutil.ToFloat64(metrics.AlertCandidateCapExceededTotal)
	result, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{})
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if result == nil {
		t.Fatal("DryRun returned nil result")
	}
	// PLAN.md §10.2: exceeding the cap emits an operator-facing metric.
	if got := promtestutil.ToFloat64(metrics.AlertCandidateCapExceededTotal) - capHitsBefore; got != 1 {
		t.Errorf("candidate cap metric rose by %v, want 1", got)
	}
	if !result.Partial {
		t.Fatalf("want Partial=true when candidates exceed 5000, got false (MatchCount=%d, CandidatesEvaluated=%d)",
			result.MatchCount, result.CandidatesEvaluated)
	}
	// When partial=true, MatchCount should be 0 (fail-closed: no matches reported)
	if result.MatchCount != 0 {
		t.Fatalf("want MatchCount=0 on partial (fail-closed), got %d", result.MatchCount)
	}
	// CandidatesEvaluated should be candidateCap+1 (5001) to signal overflow
	if result.CandidatesEvaluated != 5001 {
		t.Fatalf("want CandidatesEvaluated=5001 on partial, got %d", result.CandidatesEvaluated)
	}
}

// TestEvaluateBatch_RuleMatchingMoreThanCandidateCap verifies that a batch run evaluates
// every changed CVE for a rule whose prefilter matches more than candidateCap of them.
// The run advances the cursor past these CVEs, so any that are not evaluated in this run
// are never evaluated by the batch path.
func TestEvaluateBatch_RuleMatchingMoreThanCandidateCap(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping candidateCap test in short mode (inserts 5100 rows)")
	}
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	bulkInsertCVEs(t, tdb.DB(), "CVE-BATCHCAP", 5100, 8.0)

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}

	if n := countAllAlertEventsForRule(t, tdb.DB(), rule.ID); n != 5100 {
		t.Fatalf("want 5100 alert_events (one per matching changed CVE), got %d", n)
	}
	if s := getLatestRunStatus(t, tdb.DB(), rule.ID); s != "complete" {
		t.Fatalf("want run status complete, got %q", s)
	}
}

// TestEvaluateEPSS_RuleMatchingMoreThanCandidateCap verifies that an EPSS run evaluates
// every CVE with a new EPSS score for a rule whose prefilter matches more than
// candidateCap of them. EPSS score changes do not trigger realtime evaluation, so the
// EPSS run is the only path that can alert on them.
func TestEvaluateEPSS_RuleMatchingMoreThanCandidateCap(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping candidateCap test in short mode (inserts 5100 rows)")
	}
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	bulkInsertCVEs(t, tdb.DB(), "CVE-EPSSCAP", 5100, 8.0)
	if _, err := tdb.DB().ExecContext(ctx,
		`UPDATE cves SET epss_score = 0.9, date_epss_updated = now() WHERE cve_id LIKE 'CVE-EPSSCAP-%'`,
	); err != nil {
		t.Fatalf("set EPSS scores: %v", err)
	}

	const epssCondition = `[{"field":"epss_score","operator":"gte","value":0.5}]`
	rule := mustEPSSRule(t, ctx, tdb.Store, orgID, "and", epssCondition, true)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	if err := ev.EvaluateEPSS(ctx); err != nil {
		t.Fatalf("EvaluateEPSS: %v", err)
	}

	if n := countAllAlertEventsForRule(t, tdb.DB(), rule.ID); n != 5100 {
		t.Fatalf("want 5100 alert_events (one per CVE with a new matching EPSS score), got %d", n)
	}
	if s := getLatestRunStatus(t, tdb.DB(), rule.ID); s != "complete" {
		t.Fatalf("want run status complete, got %q", s)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// EvaluateBatch — additional tests for cursor and EPSS-only rule skipping
// ──────────────────────────────────────────────────────────────────────────────

func TestEvaluatorBatch_CursorAdvancement(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	score := 9.0
	insertCVE(t, tdb.DB(), "CVE-BATCHCUR-001", "Analyzed", "cursor test", &score, "batchcur1")

	rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	// First batch
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("first EvaluateBatch: %v", err)
	}

	cursor1 := getCursorSince(t, tdb.DB(), "alert:batch")
	if cursor1.IsZero() {
		t.Fatal("batch cursor should be non-zero after first run")
	}

	// Insert a new CVE after the cursor
	time.Sleep(10 * time.Millisecond) // ensure date_modified_canonical > cursor
	insertCVE(t, tdb.DB(), "CVE-BATCHCUR-002", "Analyzed", "after cursor", &score, "batchcur2")

	// Second batch
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("second EvaluateBatch: %v", err)
	}

	// New CVE should be matched
	if n := countAlertEvents(t, tdb.DB(), rule.ID, "CVE-BATCHCUR-002"); n != 1 {
		t.Fatalf("want 1 alert_event for new CVE after cursor, got %d", n)
	}

	// Cursor should have advanced
	cursor2 := getCursorSince(t, tdb.DB(), "alert:batch")
	if !cursor2.After(cursor1) {
		t.Fatalf("batch cursor should advance: cursor1=%v, cursor2=%v", cursor1, cursor2)
	}
}

// TestEvaluatorBatch_ChangeStampedAheadOfEvaluatorClock verifies that a run evaluates a
// CVE whose change date is ahead of the evaluator's clock, as when the clock that stamps
// it (the merge worker's, or the database's now()) runs ahead, by less than
// cursorRescanWindow.
func TestEvaluatorBatch_ChangeStampedAheadOfEvaluatorClock(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	score := 9.0
	rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("first EvaluateBatch: %v", err)
	}

	insertCVE(t, tdb.DB(), "CVE-BATCHSKEW-001", "Analyzed", "stamped ahead", &score, "batchskew1")
	ahead := time.Now().UTC().Add(time.Minute) // half of cursorRescanWindow
	if _, err := tdb.DB().ExecContext(ctx,
		`UPDATE cves SET date_modified_canonical = $2 WHERE cve_id = $1`, "CVE-BATCHSKEW-001", ahead); err != nil {
		t.Fatalf("stamp ahead: %v", err)
	}

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("second EvaluateBatch: %v", err)
	}
	if n := countAlertEvents(t, tdb.DB(), rule.ID, "CVE-BATCHSKEW-001"); n != 1 {
		t.Fatalf("want 1 alert_event for a CVE stamped a minute ahead of the evaluator, got %d", n)
	}
}

func TestEvaluatorBatch_SkipsEPSSOnlyRules(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	// Insert a CVE with high EPSS that matches EPSS condition
	epss := 0.95
	score := 9.0
	insertCVEWithEPSS(t, tdb.DB(), "CVE-BATCHEPSS-001", "Analyzed", "epss only test", &score, &epss, "batchepss1")

	// Create an EPSS-only rule (is_epss_only=true)
	const epssCond = `[{"field":"epss_score","operator":"gte","value":0.9}]`
	epssRule := mustEPSSRule(t, ctx, tdb.Store, orgID, "and", epssCond, true)
	activateRule(t, ctx, tdb.Store, orgID, epssRule.ID)

	// Create a non-EPSS rule
	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	cvssRule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, cvssRule.ID)

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}

	// CVSS rule should have a batch run
	var cvssRunCount int
	err := tdb.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM alert_rule_runs WHERE rule_id = $1 AND path = 'batch'`,
		cvssRule.ID,
	).Scan(&cvssRunCount)
	if err != nil {
		t.Fatalf("query cvss batch runs: %v", err)
	}
	if cvssRunCount == 0 {
		t.Fatal("CVSS rule should have batch-path runs")
	}

	// EPSS-only rule should NOT have a batch run (ListActiveRulesForEvaluation filters is_epss_only=true out)
	var epssRunCount int
	err = tdb.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM alert_rule_runs WHERE rule_id = $1 AND path = 'batch'`,
		epssRule.ID,
	).Scan(&epssRunCount)
	if err != nil {
		t.Fatalf("query epss batch runs: %v", err)
	}
	if epssRunCount != 0 {
		t.Fatalf("EPSS-only rule should have 0 batch-path runs, got %d", epssRunCount)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// EvaluateActivation — additional tests for keyset pagination and status transition
// ──────────────────────────────────────────────────────────────────────────────

func TestEvaluatorActivation_KeysetPagination(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	// Insert more CVEs than activationBatch (1000) to exercise keyset pagination.
	// We use a smaller number that still proves pagination works: we just need > 1 page.
	// The evaluator pages in batches of 1000 (activationBatch), so we insert 1005 CVEs.
	const total = 1005
	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	score := 8.0
	for i := 1; i <= total; i++ {
		cveID := fmt.Sprintf("CVE-ACTPAGE-%05d", i)
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "pagination test", &score, fmt.Sprintf("actpagehash%d", i))
	}

	conds := json.RawMessage(cvssCondition)
	row, err := tdb.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{
		Name:       "activation-pagination-rule",
		Logic:      "and",
		Conditions: conds,
		Status:     "activating",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	t.Cleanup(func() {
		_ = tdb.SoftDeleteAlertRule(context.Background(), orgID, row.ID)
	})

	if err := ev.EvaluateActivation(ctx, row.ID, orgID); err != nil {
		t.Fatalf("EvaluateActivation: %v", err)
	}

	// Rule should be 'active'
	if s := getRuleStatus(t, tdb.DB(), row.ID); s != "active" {
		t.Fatalf("want rule status 'active', got %q", s)
	}

	// All 1005 matching CVEs should have events
	n := countAllAlertEventsForRule(t, tdb.DB(), row.ID)
	if n < total {
		t.Fatalf("want at least %d alert_events, got %d", total, n)
	}
}

func TestEvaluatorActivation_RuleNotFound(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	err := ev.EvaluateActivation(ctx, uuid.New(), orgID)
	if err == nil {
		t.Fatal("want error for missing rule")
	}
}

func TestEvaluatorActivation_StatusTransitionToActive(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	conds := json.RawMessage(cvssCondition)
	row, err := tdb.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{
		Name:       "status-transition-rule",
		Logic:      "and",
		Conditions: conds,
		Status:     "activating",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	t.Cleanup(func() {
		_ = tdb.SoftDeleteAlertRule(context.Background(), orgID, row.ID)
	})

	// Verify starts as 'activating'
	if s := getRuleStatus(t, tdb.DB(), row.ID); s != "activating" {
		t.Fatalf("want initial status 'activating', got %q", s)
	}

	if err := ev.EvaluateActivation(ctx, row.ID, orgID); err != nil {
		t.Fatalf("EvaluateActivation: %v", err)
	}

	// Verify transitions to 'active'
	if s := getRuleStatus(t, tdb.DB(), row.ID); s != "active" {
		t.Fatalf("want final status 'active', got %q", s)
	}

	// Verify run row written with activation path
	if p := getRunPath(t, tdb.DB(), row.ID); p != "activation" {
		t.Fatalf("want run path 'activation', got %q", p)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Fanout error propagation
// ──────────────────────────────────────────────────────────────────────────────

// failingDispatcher returns an error from Fanout() to test that the evaluator
// logs the error and continues processing subsequent events.
type failingDispatcher struct {
	calls int
	mu    sync.Mutex
}

func (f *failingDispatcher) Fanout(_ context.Context, _, _ uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return fmt.Errorf("simulated fanout failure")
}

func (f *failingDispatcher) FanoutResolution(_ context.Context, _, _ uuid.UUID, _ string) error {
	return fmt.Errorf("simulated resolution fanout failure")
}

func TestEvaluateRealtime_FanoutErrorContinuesProcessing(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev, logBuf := newLoggedEvaluator(tdb, tdb.Store)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	disp := &failingDispatcher{}
	ev.SetDispatcher(disp)

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	cveID := "CVE-FANOUT-ERR-001"
	score := 9.0
	insertCVE(t, tdb.DB(), cveID, "Analyzed", "fanout error test", &score, "hashfanouterr1")

	rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	// EvaluateRealtime must not return an error even when Fanout fails.
	if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
		t.Fatalf("EvaluateRealtime should not fail when Fanout errors: %v", err)
	}

	// Alert event should still be committed (the event is written before Fanout).
	if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
		t.Fatalf("alert_event should be committed despite Fanout error, got %d", n)
	}

	// Fanout should have been called.
	disp.mu.Lock()
	defer disp.mu.Unlock()
	if disp.calls != 1 {
		t.Errorf("Fanout should have been called once, got %d", disp.calls)
	}
	assertOneErrorLine(t, logBuf, "fanout notification", rule.ID, cveID, "simulated fanout failure")
}

// ──────────────────────────────────────────────────────────────────────────────
// SweepZombieActivations — additional tests
// ──────────────────────────────────────────────────────────────────────────────

func TestSweepZombieActivations_NoZombies(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()

	// No zombie jobs in the queue — sweep should succeed silently
	if err := ev.SweepZombieActivations(ctx); err != nil {
		t.Fatalf("SweepZombieActivations with no zombies: %v", err)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// RuleCache — concurrent access tests
// ──────────────────────────────────────────────────────────────────────────────

func TestRuleCache_ConcurrentAccess(t *testing.T) {
	t.Parallel()
	cache := alert.NewRuleCache()
	ruleID := uuid.New()

	// Run concurrent Set and Get operations to verify thread-safety
	var wg sync.WaitGroup
	const goroutines = 50

	// Half the goroutines write, half read
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		if i%2 == 0 {
			go func(version int) {
				defer wg.Done()
				cache.Set(ruleID, version, time.Time{}, nil)
			}(i)
		} else {
			go func(version int) {
				defer wg.Done()
				cache.Get(ruleID, version, time.Time{})
			}(i)
		}
	}
	wg.Wait()
	// No race condition or panic = pass
}

func TestRuleCache_ConcurrentEvict(t *testing.T) {
	cache := alert.NewRuleCache()
	ruleID := uuid.New()

	// Pre-populate multiple versions
	for v := 1; v <= 10; v++ {
		cache.Set(ruleID, v, time.Time{}, nil)
	}

	// Evict while reading concurrently
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		cache.Evict(ruleID)
	}()
	go func() {
		defer wg.Done()
		for v := 1; v <= 10; v++ {
			cache.Get(ruleID, v, time.Time{})
		}
	}()
	wg.Wait()

	// After eviction, all versions should miss
	for v := 1; v <= 10; v++ {
		if _, ok := cache.Get(ruleID, v, time.Time{}); ok {
			t.Fatalf("expected miss for version %d after Evict", v)
		}
	}
}

func TestRuleCache_EvictOnlyTargetRule(t *testing.T) {
	cache := alert.NewRuleCache()
	ruleA := uuid.New()
	ruleB := uuid.New()

	cache.Set(ruleA, 1, time.Time{}, nil)
	cache.Set(ruleB, 1, time.Time{}, nil)

	cache.Evict(ruleA)

	// ruleA should be evicted
	if _, ok := cache.Get(ruleA, 1, time.Time{}); ok {
		t.Fatal("ruleA should be evicted")
	}
	// ruleB should still be cached
	if _, ok := cache.Get(ruleB, 1, time.Time{}); !ok {
		t.Fatal("ruleB should still be cached")
	}
}

func TestRuleCache_EvictMultipleVersions(t *testing.T) {
	cache := alert.NewRuleCache()
	ruleID := uuid.New()

	// Set multiple versions
	cache.Set(ruleID, 1, time.Time{}, nil)
	cache.Set(ruleID, 2, time.Time{}, nil)
	cache.Set(ruleID, 3, time.Time{}, nil)

	// Verify all cached
	for v := 1; v <= 3; v++ {
		if _, ok := cache.Get(ruleID, v, time.Time{}); !ok {
			t.Fatalf("expected hit for version %d before evict", v)
		}
	}

	// Evict removes ALL versions
	cache.Evict(ruleID)
	for v := 1; v <= 3; v++ {
		if _, ok := cache.Get(ruleID, v, time.Time{}); ok {
			t.Fatalf("expected miss for version %d after evict", v)
		}
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Bug fix tests — Task 6
// ──────────────────────────────────────────────────────────────────────────────

// A process that has compiled a rule evaluates the conditions stored later by another
// process, whose edit cannot reach this process's cache.
func TestEvaluateRealtime_RuleEditedByAnotherProcess(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())
	score := 8.0
	const before, after = "CVE-2026-1001", "CVE-2026-1002"
	insertCVE(t, tdb.DB(), before, "Analyzed", "before the edit", &score, "hash-before")
	insertCVE(t, tdb.DB(), after, "Analyzed", "after the edit", &score, "hash-after")
	rule, err := tdb.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{
		Name:       "edited elsewhere",
		Logic:      "and",
		Conditions: json.RawMessage(`[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`),
		Status:     "active",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	matches := func(cveID string) int {
		t.Helper()
		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime(%s): %v", cveID, err)
		}
		var n int
		if err := tdb.DB().QueryRowContext(ctx, "SELECT count(*) FROM alert_events WHERE rule_id = $1 AND cve_id = $2", rule.ID, cveID).Scan(&n); err != nil {
			t.Fatalf("count events: %v", err)
		}
		return n
	}

	if got := matches(before); got != 1 {
		t.Fatalf("events before the edit = %d, want 1", got)
	}
	if _, _, err := tdb.UpdateAlertRule(ctx, orgID, rule.ID, func(r *store.AlertRuleRow) error {
		r.Conditions = json.RawMessage(`[{"field":"cvss_v3_score","operator":"gte","value":9.0}]`)
		return nil
	}); err != nil {
		t.Fatalf("UpdateAlertRule: %v", err)
	}
	if got := matches(after); got != 0 {
		t.Errorf("events of a CVE only the earlier conditions match = %d, want 0", got)
	}
}

func TestEvaluateActivation_DoesNotOverrideDisabledStatus(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	// Insert a CVE that will match the rule
	score := 8.0
	insertCVE(t, tdb.DB(), "CVE-DISABLE-001", "Analyzed", "disable test", &score, "disablehash1")

	// Create rule in 'activating' status
	conds := json.RawMessage(`[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`)
	row, err := tdb.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{
		Name:       "disable-race-rule",
		Logic:      "and",
		Conditions: conds,
		Status:     "activating",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}
	t.Cleanup(func() {
		_ = tdb.SoftDeleteAlertRule(context.Background(), orgID, row.ID)
	})

	// Simulate user disabling the rule during activation (before EvaluateActivation completes)
	if err := tdb.SetAlertRuleStatus(ctx, orgID, row.ID, "disabled"); err != nil {
		t.Fatalf("disable rule: %v", err)
	}

	// Run activation — should complete without error
	if err := ev.EvaluateActivation(ctx, row.ID, orgID); err != nil {
		t.Fatalf("EvaluateActivation: %v", err)
	}

	// Rule should remain 'disabled' — NOT overwritten to 'active'
	if s := getRuleStatus(t, tdb.DB(), row.ID); s != "disabled" {
		t.Fatalf("want rule status 'disabled' (user-set), got %q", s)
	}
}

// TestApplyPostFilters_UsesORLogicForORRules checks an "or" rule of regex
// conditions matches a CVE that any of them matches. Such a rule needs a
// watchlist to select its candidates (PLAN.md §10.2).
func TestApplyPostFilters_UsesORLogicForORRules(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	// Insert CVEs: one matches "apache", other matches "windows", neither matches both
	score := 8.0
	insertCVE(t, tdb.DB(), "CVE-ORPF-001", "Analyzed", "Apache HTTP server exploit", &score, "orpf-hash1")
	insertCVE(t, tdb.DB(), "CVE-ORPF-002", "Analyzed", "Windows kernel overflow", &score, "orpf-hash2")
	insertCVE(t, tdb.DB(), "CVE-ORPF-003", "Analyzed", "Linux privilege escalation", &score, "orpf-hash3")

	wl, err := tdb.CreateWatchlist(ctx, orgID, uuid.NullUUID{}, "or regex", sql.NullString{})
	if err != nil {
		t.Fatalf("CreateWatchlist: %v", err)
	}
	var items []store.CreateWatchlistItemParams
	for _, id := range []string{"CVE-ORPF-001", "CVE-ORPF-002", "CVE-ORPF-003"} {
		items = append(items, store.CreateWatchlistItemParams{ItemType: "cve", CveID: &id})
	}
	if _, err := tdb.ReplaceWatchlistItems(ctx, orgID, wl.ID, items); err != nil {
		t.Fatalf("ReplaceWatchlistItems: %v", err)
	}

	// "apache" OR "windows": CVE-ORPF-001 and CVE-ORPF-002 match, CVE-ORPF-003 does not.
	const orRegexConds = `[
		{"field":"description_primary","operator":"regex","value":"apache"},
		{"field":"description_primary","operator":"regex","value":"windows"}
	]`
	rule := mustRule(t, ctx, tdb.Store, orgID, "or", orRegexConds, []uuid.UUID{wl.ID})
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	result, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{})
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if result == nil {
		t.Fatal("DryRun returned nil")
	}
	matched := make(map[string]bool)
	for _, id := range result.SampleCVEs {
		matched[id] = true
	}
	if !matched["CVE-ORPF-001"] {
		t.Error("CVE-ORPF-001 (apache) should match OR rule")
	}
	if !matched["CVE-ORPF-002"] {
		t.Error("CVE-ORPF-002 (windows) should match OR rule")
	}
	if matched["CVE-ORPF-003"] {
		t.Error("CVE-ORPF-003 (linux) should NOT match OR rule")
	}
}

// TestEvaluator_StoredOrRuleMixingRegexFailsClosed checks a stored "or" rule
// with a regex beside a SQL condition, which Validate refuses, does not
// evaluate as "and" (CVE-ORMIX-002 would match cvss >= 7 alone): its compile
// fails, dry-run returns the error, and evaluation sets it to status=error.
func TestEvaluator_StoredOrRuleMixingRegexFailsClosed(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	score := 8.0
	insertCVE(t, tdb.DB(), "CVE-ORMIX-001", "Analyzed", "Apache HTTP server exploit", &score, "ormix-hash1")
	insertCVE(t, tdb.DB(), "CVE-ORMIX-002", "Analyzed", "Linux privilege escalation", &score, "ormix-hash2")

	const orMixedConds = `[
		{"field":"cvss_v3_score","operator":"gte","value":7.0},
		{"field":"description_primary","operator":"regex","value":"apache"}
	]`
	rule := mustRule(t, ctx, tdb.Store, orgID, "or", orMixedConds, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	if _, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{}); err == nil {
		t.Fatal("DryRun: want a compile error for an or rule mixing regex with a SQL condition")
	}
	if err := ev.EvaluateRealtime(ctx, "CVE-ORMIX-002"); err != nil {
		t.Fatalf("EvaluateRealtime: %v", err)
	}
	for _, id := range []string{"CVE-ORMIX-001", "CVE-ORMIX-002"} {
		if n := countAlertEvents(t, tdb.DB(), rule.ID, id); n != 0 {
			t.Errorf("%s: want 0 alert_events from a rule that fails to compile, got %d", id, n)
		}
	}
	got, err := tdb.GetAlertRule(ctx, orgID, rule.ID)
	if err != nil {
		t.Fatalf("GetAlertRule: %v", err)
	}
	if got.Status != "error" {
		t.Errorf("rule status = %q, want error", got.Status)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Batch evaluator — empty candidates
// ──────────────────────────────────────────────────────────────────────────────

func TestEvaluatorBatch_NoCandidates(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()

	// Run batch with no CVEs and no rules — should succeed and write cursor
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch with no CVEs: %v", err)
	}

	// Cursor should be written even when no candidates
	cursor := getCursorSince(t, tdb.DB(), "alert:batch")
	if cursor.IsZero() {
		t.Fatal("batch cursor should be set even with no candidates")
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// EPSS evaluator — empty candidates
// ──────────────────────────────────────────────────────────────────────────────

func TestEvaluatorEPSS_NoCandidates(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()

	// Run EPSS with no CVEs having EPSS scores — should succeed and write cursor
	if err := ev.EvaluateEPSS(ctx); err != nil {
		t.Fatalf("EvaluateEPSS with no EPSS candidates: %v", err)
	}

	cursor := getCursorSince(t, tdb.DB(), "alert:epss")
	if cursor.IsZero() {
		t.Fatal("EPSS cursor should be set even with no candidates")
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Batch and EPSS evaluators — rows stamped before the cursor
// ──────────────────────────────────────────────────────────────────────────────

// cursorLag is how far before the stored cursor a late-visible row is stamped. It stands
// for the Postgres clock running behind the app clock, or for a writer transaction whose
// timestamp was taken before the evaluator ran but which committed after it.
const cursorLag = time.Second

// TestEvaluatorCursor_RowStampedBeforeCursor checks that a CVE row which becomes visible
// after an evaluation run, but whose timestamp is earlier than the cursor that run stored,
// is still evaluated by the next run.
func TestEvaluatorCursor_RowStampedBeforeCursor(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	t.Run("EPSS", func(t *testing.T) {
		const epssCond = `[{"field":"epss_score","operator":"gte","value":0.9}]`
		rule := mustEPSSRule(t, ctx, tdb.Store, orgID, "and", epssCond, true)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateEPSS(ctx); err != nil {
			t.Fatalf("first EvaluateEPSS: %v", err)
		}
		cursor := getCursorSince(t, tdb.DB(), "alert:epss")

		const cveID = "CVE-EPSS-LAG-001"
		score := 6.0
		epss := 0.95
		insertCVEWithEPSS(t, tdb.DB(), cveID, "Analyzed", "stamped before cursor", &score, &epss, "epss-lag-hash-001")
		if _, err := tdb.DB().ExecContext(ctx,
			`UPDATE cves SET date_epss_updated = $1 WHERE cve_id = $2`,
			cursor.Add(-cursorLag), cveID,
		); err != nil {
			t.Fatalf("backdate date_epss_updated: %v", err)
		}

		if err := ev.EvaluateEPSS(ctx); err != nil {
			t.Fatalf("second EvaluateEPSS: %v", err)
		}
		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
			t.Fatalf("want 1 alert_event for CVE stamped %v before the EPSS cursor, got %d", cursorLag, n)
		}
	})

	t.Run("Batch", func(t *testing.T) {
		const cvssCond = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
		rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCond, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)

		if err := ev.EvaluateBatch(ctx); err != nil {
			t.Fatalf("first EvaluateBatch: %v", err)
		}
		cursor := getCursorSince(t, tdb.DB(), "alert:batch")

		const cveID = "CVE-BATCH-LAG-001"
		score := 9.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "stamped before cursor", &score, "batch-lag-hash-001")
		if _, err := tdb.DB().ExecContext(ctx,
			`UPDATE cves SET date_modified_canonical = $1 WHERE cve_id = $2`,
			cursor.Add(-cursorLag), cveID,
		); err != nil {
			t.Fatalf("backdate date_modified_canonical: %v", err)
		}

		if err := ev.EvaluateBatch(ctx); err != nil {
			t.Fatalf("second EvaluateBatch: %v", err)
		}
		if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
			t.Fatalf("want 1 alert_event for CVE stamped %v before the batch cursor, got %d", cursorLag, n)
		}
	})
}

// TestEvaluatorCursor_RescanDoesNotRedispatch checks that a CVE evaluated again because
// it falls inside the window re-scanned behind the cursor is not notified a second time.
func TestEvaluatorCursor_RescanDoesNotRedispatch(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	disp := newMockDispatcher(t, tdb)
	ev.SetDispatcher(disp)

	const cvssCond = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	const cveID = "CVE-RESCAN-001"
	score := 9.0
	insertCVE(t, tdb.DB(), cveID, "Analyzed", "rescan test", &score, "rescan-hash-001")

	rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCond, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	for i := range 2 {
		if err := ev.EvaluateBatch(ctx); err != nil {
			t.Fatalf("EvaluateBatch run %d: %v", i+1, err)
		}
	}

	// The second run must have re-scanned the CVE: it was modified moments before the
	// first run's cursor, well inside the re-scanned window.
	rows, err := tdb.DB().QueryContext(ctx,
		`SELECT candidates_evaluated FROM alert_rule_runs
		 WHERE rule_id = $1 AND path = 'batch'
		 ORDER BY started_at ASC`,
		rule.ID,
	)
	if err != nil {
		t.Fatalf("query batch runs: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var runCandidates []int
	for rows.Next() {
		var n int
		if err := rows.Scan(&n); err != nil {
			t.Fatalf("scan batch run: %v", err)
		}
		runCandidates = append(runCandidates, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate batch runs: %v", err)
	}
	if len(runCandidates) != 2 || runCandidates[1] != 1 {
		t.Fatalf("batch runs candidates_evaluated = %v, want [1 1]", runCandidates)
	}

	if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
		t.Fatalf("want 1 alert_event after re-scan, got %d", n)
	}
	disp.mu.Lock()
	defer disp.mu.Unlock()
	if len(disp.calls) != 1 {
		t.Fatalf("want 1 Fanout call across both runs, got %d", len(disp.calls))
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Batch evaluator — multi-page pagination
// ──────────────────────────────────────────────────────────────────────────────

func TestEvaluateBatch_PaginatesMultiplePages(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	// candidatePageSize is 1000 — seed more than one page of CVEs.
	const totalCVEs = 1050
	score := 9.0
	for i := range totalCVEs {
		cveID := fmt.Sprintf("CVE-PAGE-%04d", i)
		hash := fmt.Sprintf("pagehash-%04d", i)
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "pagination test", &score, hash)
	}

	// Create a rule with cvss_v3_score >= 7.0 — matches all seeded CVEs.
	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCondition, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch with %d CVEs: %v", totalCVEs, err)
	}

	// Verify a rule run was recorded with the full candidate count (all pages).
	var candidatesEvaluated int32
	err := tdb.DB().QueryRowContext(ctx,
		`SELECT candidates_evaluated FROM alert_rule_runs
		 WHERE rule_id = $1 AND path = 'batch'
		 ORDER BY started_at DESC LIMIT 1`,
		rule.ID,
	).Scan(&candidatesEvaluated)
	if err != nil {
		t.Fatalf("query candidates_evaluated: %v", err)
	}
	if int(candidatesEvaluated) < totalCVEs {
		t.Errorf("candidates_evaluated = %d, want >= %d (pagination should collect all pages)",
			candidatesEvaluated, totalCVEs)
	}

	// Verify that all CVEs generated alert events (the rule matches all of them).
	var totalEvents int
	err = tdb.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM alert_events WHERE rule_id = $1`, rule.ID,
	).Scan(&totalEvents)
	if err != nil {
		t.Fatalf("count alert events: %v", err)
	}
	if totalEvents < totalCVEs {
		t.Errorf("alert_events = %d, want >= %d (all CVEs should match)", totalEvents, totalCVEs)
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// Batch evaluator — rule failures must not move the cursor past unevaluated CVEs
// ──────────────────────────────────────────────────────────────────────────────

// eventRecordFailingStore uses the real store but fails RecordAlertEvent for one rule
// while failuresLeft > 0. failuresLeft < 0 fails every call. It simulates a transient
// database failure (statement timeout, dropped connection) during one rule's evaluation.
type eventRecordFailingStore struct {
	store.AlertRuleStore
	ruleID       uuid.UUID
	mu           sync.Mutex
	failuresLeft int
}

func (s *eventRecordFailingStore) RecordAlertEvent(ctx context.Context, orgID, ruleID uuid.UUID, cveID, materialHash string, payload json.RawMessage) (uuid.UUID, bool, error) {
	if ruleID == s.ruleID {
		s.mu.Lock()
		fail := s.failuresLeft != 0
		if s.failuresLeft > 0 {
			s.failuresLeft--
		}
		s.mu.Unlock()
		if fail {
			return uuid.Nil, false, errors.New("simulated record failure")
		}
	}
	return s.AlertRuleStore.RecordAlertEvent(ctx, orgID, ruleID, cveID, materialHash, payload)
}

// newLoggedEvaluator returns an evaluator over st whose error log is written to the
// returned buffer, so tests that trigger rule failures can assert the log instead of
// printing it.
func newLoggedEvaluator(tdb *testutil.TestDB, st store.AlertRuleStore) (*alert.Evaluator, *bytes.Buffer) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}))
	return alert.New(tdb.DB(), st, alert.NewRuleCache(), log, 0), &buf
}

// assertOneErrorLine checks that the evaluator's error log holds exactly one line, and that
// it has message msg, the rule and CVE IDs, and errText.
func assertOneErrorLine(t *testing.T, logBuf *bytes.Buffer, msg string, ruleID uuid.UUID, cveID, errText string) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != 1 || lines[0] == "" {
		t.Fatalf("error log has %d lines, want exactly 1: %q", len(lines), logBuf.String())
	}
	for _, want := range []string{
		fmt.Sprintf("msg=%q", msg),
		"rule_id=" + ruleID.String(),
		"cve_id=" + cveID,
		errText,
	} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("error log line %q does not contain %q", lines[0], want)
		}
	}
}

// backdateModified sets a CVE's date_modified_canonical and date_match_inputs_changed
// to age before now, outside the window each batch run re-scans behind its cursor.
func backdateModified(t *testing.T, db *sql.DB, cveID string, age time.Duration) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(),
		`UPDATE cves SET date_modified_canonical   = now() - make_interval(secs => $1),
		                 date_match_inputs_changed = now() - make_interval(secs => $1)
		 WHERE cve_id = $2`,
		age.Seconds(), cveID,
	); err != nil {
		t.Fatalf("backdate change dates for %s: %v", cveID, err)
	}
}

// TestEvaluateBatch_RuleErrorDoesNotSkipCVEs checks that a CVE in a run where a rule's
// evaluation failed is evaluated for that rule by a later run.
func TestEvaluateBatch_RuleErrorDoesNotSkipCVEs(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	const cveID = "CVE-RULEERR-001"
	score := 9.0
	insertCVE(t, tdb.DB(), cveID, "Analyzed", "rule error test", &score, "ruleerr-hash-001")
	backdateModified(t, tdb.DB(), cveID, time.Hour)

	const cvssCond = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCond, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)

	st := &eventRecordFailingStore{AlertRuleStore: tdb.Store, ruleID: rule.ID, failuresLeft: 1}
	ev, logBuf := newLoggedEvaluator(tdb, st)

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("first EvaluateBatch: %v", err)
	}
	if s := getLatestRunStatus(t, tdb.DB(), rule.ID); s != "error" {
		t.Fatalf("first run status = %q, want error", s)
	}
	if !strings.Contains(logBuf.String(), "simulated record failure") {
		t.Fatalf("want the rule failure logged, got log %q", logBuf.String())
	}

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("second EvaluateBatch: %v", err)
	}
	if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
		t.Fatalf("want 1 alert_event once the rule evaluates successfully, got %d", n)
	}
}

// TestEvaluator_UncompilableRuleSetToError checks that a rule whose stored conditions no
// longer compile is marked status=error, so it fails closed visibly (PLAN §10.5).
func TestEvaluator_UncompilableRuleSetToError(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	const cveID = "CVE-RULECOMPILE-001"
	score := 9.0
	insertCVE(t, tdb.DB(), cveID, "Analyzed", "compile error test", &score, "rulecompile-hash-001")

	uncompilableRule := func(t *testing.T) *store.AlertRuleRow {
		t.Helper()
		const cvssCond = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
		rule := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCond, nil)
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)
		if _, err := tdb.DB().ExecContext(ctx,
			`UPDATE alert_rules SET conditions = '[{"field":"no_such_field","operator":"eq","value":1}]' WHERE id = $1`,
			rule.ID,
		); err != nil {
			t.Fatalf("corrupt rule conditions: %v", err)
		}
		return rule
	}

	paths := []struct {
		name     string
		evaluate func(*alert.Evaluator) error
	}{
		{"Batch", func(ev *alert.Evaluator) error { return ev.EvaluateBatch(ctx) }},
		{"Realtime", func(ev *alert.Evaluator) error { return ev.EvaluateRealtime(ctx, cveID) }},
	}
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			rule := uncompilableRule(t)
			ev, logBuf := newLoggedEvaluator(tdb, tdb.Store)
			if err := p.evaluate(ev); err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			if s := getRuleStatus(t, tdb.DB(), rule.ID); s != "error" {
				t.Fatalf("rule status = %q, want error", s)
			}
			if !strings.Contains(logBuf.String(), "no_such_field") {
				t.Fatalf("want the compile failure logged, got log %q", logBuf.String())
			}
		})
	}
}

// getCursorHeldRuns reads the "held_runs" value from the feed_sync_state cursor JSON.
func getCursorHeldRuns(t *testing.T, db *sql.DB, feedName string) int {
	t.Helper()
	var raw []byte
	err := db.QueryRowContext(context.Background(),
		`SELECT cursor_json FROM feed_sync_state WHERE feed_name = $1`, feedName,
	).Scan(&raw)
	if err != nil {
		t.Fatalf("getCursorHeldRuns for %s: %v", feedName, err)
	}
	var cur struct {
		HeldRuns int `json:"held_runs"`
	}
	if err := json.Unmarshal(raw, &cur); err != nil {
		t.Fatalf("parse cursor for %s: %v", feedName, err)
	}
	return cur.HeldRuns
}

// TestEvaluateBatch_PersistentRuleErrorAdvancesCursorAfterCap checks that a rule failing on
// every run holds the batch cursor for a bounded number of runs, that other rules keep
// evaluating meanwhile, and that the cursor then advances with an error logged.
func TestEvaluateBatch_PersistentRuleErrorAdvancesCursorAfterCap(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	const cveID = "CVE-RULECAP-001"
	score := 9.0
	insertCVE(t, tdb.DB(), cveID, "Analyzed", "held cursor cap test", &score, "rulecap-hash-001")

	const cvssCond = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	failing := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCond, nil)
	activateRule(t, ctx, tdb.Store, orgID, failing.ID)
	healthy := mustRule(t, ctx, tdb.Store, orgID, "and", cvssCond, nil)
	activateRule(t, ctx, tdb.Store, orgID, healthy.ID)

	st := &eventRecordFailingStore{AlertRuleStore: tdb.Store, ruleID: failing.ID, failuresLeft: -1}
	ev, logBuf := newLoggedEvaluator(tdb, st)

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("first EvaluateBatch: %v", err)
	}
	if n := countAlertEvents(t, tdb.DB(), healthy.ID, cveID); n != 1 {
		t.Fatalf("want 1 alert_event for the healthy rule, got %d", n)
	}
	if !getCursorSince(t, tdb.DB(), "alert:batch").IsZero() {
		t.Fatal("cursor advanced past a run in which a rule failed")
	}
	if n := getCursorHeldRuns(t, tdb.DB(), "alert:batch"); n != 1 {
		t.Fatalf("held_runs = %d after one failed run, want 1", n)
	}

	const maxRuns = 100
	advanced := false
	for i := 0; i < maxRuns && !advanced; i++ {
		if err := ev.EvaluateBatch(ctx); err != nil {
			t.Fatalf("EvaluateBatch run %d: %v", i+2, err)
		}
		advanced = !getCursorSince(t, tdb.DB(), "alert:batch").IsZero()
	}
	if !advanced {
		t.Fatalf("cursor still held after %d runs with a persistently failing rule", maxRuns+1)
	}
	if n := getCursorHeldRuns(t, tdb.DB(), "alert:batch"); n != 0 {
		t.Fatalf("held_runs = %d after the cursor advanced, want 0", n)
	}
	if !strings.Contains(logBuf.String(), "did not evaluate") {
		t.Fatalf("want an error logged when the cursor advances past unevaluated CVEs, got log %q", logBuf.String())
	}
}
