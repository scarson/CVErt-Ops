// ABOUTME: Integration tests for the retention runner.
// ABOUTME: Verifies bounded-batch cleanup, max runtime, disabled gate, and per-org tier grouping.
package retention_test

import (
	"context"
	"database/sql"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/scarson/cvert-ops/internal/retention"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func defaultConfig() retention.Config {
	return retention.Config{
		Enabled:            true,
		BatchSize:          1000,
		MaxRuntimeSeconds:  60,
		RawPayloadDays:     90,
		FeedFetchLogDays:   90,
		JobQueueHours:      24,
		AILogDays:          90,
		SecurityEventsDays: 90,
		AlertRuleRunsDays:  30,
		AlertEventsDays:    365,
		NotifDelivDays:     90,
		AuditLogDays:       365,
		WatchlistItemsDays: 30,
	}
}

// insertSessionWithToken inserts, with raw SQL, a browser session of userID and its
// first refresh token jti, expiring at expiresAt. The session is created now and goes
// idle seven days later. It returns the session ID.
func insertSessionWithToken(t *testing.T, ctx context.Context, db *testutil.TestDB, userID, jti uuid.UUID, expiresAt time.Time) uuid.UUID {
	t.Helper()
	now := time.Now().UTC()
	sessionID := uuid.New()
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO browser_sessions (id, user_id, token_version, created_at, last_renewed_at, idle_expires_at)
		 VALUES ($1, $2, 1, $3, $3, $4)`, sessionID, userID, now, now.Add(7*24*time.Hour),
	); err != nil {
		t.Fatalf("seed browser session: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO refresh_tokens (jti, user_id, token_version, expires_at, session_id, created_at)
		 VALUES ($1, $2, 1, $3, $4, $5)`, jti, userID, expiresAt, sessionID, now,
	); err != nil {
		t.Fatalf("seed refresh token: %v", err)
	}
	return sessionID
}

// setSessionTimes sets, with raw SQL, when the session ended (by logout) and when it
// goes idle. A nil endedAt leaves the session not ended.
func setSessionTimes(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, endedAt *time.Time, idleExpiresAt time.Time) {
	t.Helper()
	if _, err := db.Pool().Exec(ctx,
		`UPDATE browser_sessions
		 SET ended_at = $2, end_reason = CASE WHEN $2::timestamptz IS NULL THEN NULL ELSE 'logout' END, idle_expires_at = $3
		 WHERE id = $1`, sessionID, endedAt, idleExpiresAt,
	); err != nil {
		t.Fatalf("set session times: %v", err)
	}
}

// insertChallenge inserts, with raw SQL, a refresh challenge of the session expiring
// at expiresAt. It returns the challenge hash.
func insertChallenge(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, expiresAt time.Time) []byte {
	t.Helper()
	hash := []byte(uuid.NewString())
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO dbsc_challenges (challenge_hash, session_id, purpose, created_at, expires_at)
		 VALUES ($1, $2, 'refresh', $3, $4)`, hash, sessionID, expiresAt.Add(-15*time.Minute), expiresAt,
	); err != nil {
		t.Fatalf("seed challenge: %v", err)
	}
	return hash
}

// rowExists reports whether the query, a SELECT EXISTS with one argument, finds a row.
func rowExists(t *testing.T, ctx context.Context, db *testutil.TestDB, query string, arg any) bool {
	t.Helper()
	var exists bool
	if err := db.Pool().QueryRow(ctx, query, arg).Scan(&exists); err != nil {
		t.Fatalf("check row: %v", err)
	}
	return exists
}

func TestRunner_AllTables(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	old := now.Add(-100 * 24 * time.Hour)
	recent := now.Add(-10 * 24 * time.Hour)
	org := db.MustCreateOrg(t, ctx, "RetAllOrg")

	// Seed cve_raw_payloads.
	for _, ts := range []time.Time{old, recent} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO cve_raw_payloads (cve_id, source_name, payload, ingested_at)
			 VALUES ('CVE-2024-ALL', 'nvd', '{}', $1)`, ts,
		); err != nil {
			t.Fatalf("seed raw payloads: %v", err)
		}
	}

	// Seed feed_fetch_log.
	for _, ts := range []time.Time{old, recent} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO feed_fetch_log (feed_name, started_at, status) VALUES ('nvd', $1, 'success')`, ts,
		); err != nil {
			t.Fatalf("seed feed log: %v", err)
		}
	}

	// Seed job_queue (succeeded, old finished_at).
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO job_queue (queue, priority, payload, status, finished_at)
		 VALUES ('test', 0, '{}', 'succeeded', $1)`, old,
	); err != nil {
		t.Fatalf("seed job: %v", err)
	}

	// Seed refresh_tokens (expired long ago).
	var userID uuid.UUID
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO users (email, display_name, password_hash)
		 VALUES ('retall@example.com', 'RetAll', 'hash') RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatalf("create user: %v", err)
	}
	insertSessionWithToken(t, ctx, db, userID, uuid.New(), old)

	// Seed ai_request_log.
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO ai_request_log (org_id, user_id, feature, input_hash, prompt_version, model, cache_hit, latency_ms, status, created_at)
		 VALUES ($1, $1, 'nl_search', 'old', 'v1', 'mock', false, 100, 'success', $2)`,
		org.ID, old,
	); err != nil {
		t.Fatalf("seed ai log: %v", err)
	}

	// Seed ai_cache (expired).
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO ai_cache (org_id, feature, prompt_version, input_hash, response, expires_at)
		 VALUES ($1, 'nl_search', 'v1', 'expired', '"x"', $2)`,
		org.ID, now.Add(-1*time.Hour),
	); err != nil {
		t.Fatalf("seed ai cache: %v", err)
	}

	// Seed ai_usage_counters (old daily).
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO ai_usage_counters (org_id, feature, date, count) VALUES ($1, 'nl_search', $2, 5)`,
		org.ID, old.Format("2006-01-02"),
	); err != nil {
		t.Fatalf("seed ai usage: %v", err)
	}

	// Seed security_events (old + recent).
	for _, ts := range []time.Time{old, recent} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO security_events (event_type, severity, created_at)
			 VALUES ('auth.login_failed', 'info', $1)`, ts,
		); err != nil {
			t.Fatalf("seed security_events: %v", err)
		}
	}

	// Seed alert_events (old).
	var ruleID uuid.UUID
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO alert_rules (org_id, name, logic, conditions, status)
		 VALUES ($1, 'retRule', 'and', '[]'::jsonb, 'active') RETURNING id`, org.ID,
	).Scan(&ruleID); err != nil {
		t.Fatalf("create rule: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, first_fired_at, last_fired_at, last_match_state, resolved_at, feed_seq)
		 VALUES ($1, $2, 'CVE-2024-ALL', 'hash', $3, $3, false, $3, nextval('alert_event_feed_seq'))`, org.ID, ruleID, old,
	); err != nil {
		t.Fatalf("seed alert event: %v", err)
	}

	// Seed alert_rule_runs (old + recent).
	for _, ts := range []time.Time{old, recent} {
		db.MustRecordRuleRun(t, ctx, org.ID, ruleID, "complete", ts)
	}

	// Seed notification_deliveries (old, finished).
	var chanID uuid.UUID
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO notification_channels (org_id, name, type, config)
		 VALUES ($1, 'retChan', 'webhook', '{"url":"http://example.com"}') RETURNING id`, org.ID,
	).Scan(&chanID); err != nil {
		t.Fatalf("create channel: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO notification_deliveries (org_id, rule_id, channel_id, payload, created_at, kind, status)
		 VALUES ($1, $2, $3, '[]', $4, 'alert', 'succeeded')`, org.ID, ruleID, chanID, old,
	); err != nil {
		t.Fatalf("seed delivery: %v", err)
	}

	// Seed audit_log (old).
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO audit_log (org_id, actor_email, action, entity_type, entity_id, success, created_at)
		 VALUES ($1, 'test@example.com', 'create', 'alert_rule', 'ent-1', true, $2)`, org.ID, old,
	); err != nil {
		t.Fatalf("seed audit log: %v", err)
	}

	cfg := defaultConfig()
	cfg.AlertEventsDays = 90 // match other tables so 100-day-old data gets cleaned
	cfg.AuditLogDays = 90    // match other tables so 100-day-old data gets cleaned
	runner, _ := newTestRunner(t, db, cfg)
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Verify old rows deleted.
	counts := map[string]int{
		"cve_raw_payloads":        0,
		"feed_fetch_log":          0,
		"refresh_tokens":          0,
		"ai_request_log":          0,
		"ai_cache":                0,
		"ai_usage_counters":       0,
		"security_events":         0,
		"alert_rule_runs":         0,
		"alert_events":            0,
		"notification_deliveries": 0,
		"audit_log":               0,
	}
	for table := range counts {
		var n int
		if err := db.DB().QueryRowContext(ctx,
			"SELECT COUNT(*) FROM "+table, //nolint:gosec // table name is hardcoded
		).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		counts[table] = n
	}

	// cve_raw_payloads: old deleted, recent kept → 1
	if counts["cve_raw_payloads"] != 1 {
		t.Errorf("cve_raw_payloads remaining = %d, want 1", counts["cve_raw_payloads"])
	}
	// feed_fetch_log: old deleted, recent kept → 1
	if counts["feed_fetch_log"] != 1 {
		t.Errorf("feed_fetch_log remaining = %d, want 1", counts["feed_fetch_log"])
	}
	// refresh_tokens: expired long ago, cleaned → 0
	if counts["refresh_tokens"] != 0 {
		t.Errorf("refresh_tokens remaining = %d, want 0", counts["refresh_tokens"])
	}
	// AI tables: all old/expired → 0
	if counts["ai_request_log"] != 0 {
		t.Errorf("ai_request_log remaining = %d, want 0", counts["ai_request_log"])
	}
	if counts["ai_cache"] != 0 {
		t.Errorf("ai_cache remaining = %d, want 0", counts["ai_cache"])
	}
	if counts["ai_usage_counters"] != 0 {
		t.Errorf("ai_usage_counters remaining = %d, want 0", counts["ai_usage_counters"])
	}
	// security_events: old deleted, recent kept → 1
	if counts["security_events"] != 1 {
		t.Errorf("security_events remaining = %d, want 1", counts["security_events"])
	}
	// alert_rule_runs: old deleted, recent kept → 1
	if counts["alert_rule_runs"] != 1 {
		t.Errorf("alert_rule_runs remaining = %d, want 1", counts["alert_rule_runs"])
	}
	// Org-scoped: all old → 0
	if counts["alert_events"] != 0 {
		t.Errorf("alert_events remaining = %d, want 0", counts["alert_events"])
	}
	if counts["notification_deliveries"] != 0 {
		t.Errorf("notification_deliveries remaining = %d, want 0", counts["notification_deliveries"])
	}
	if counts["audit_log"] != 0 {
		t.Errorf("audit_log remaining = %d, want 0", counts["audit_log"])
	}

	// Job queue: succeeded old → 0 for test queue
	var jqRemaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM job_queue WHERE queue = 'test'",
	).Scan(&jqRemaining); err != nil {
		t.Fatalf("count job_queue: %v", err)
	}
	if jqRemaining != 0 {
		t.Errorf("job_queue remaining = %d, want 0", jqRemaining)
	}
}

func TestRunner_MaxRuntime(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	old := now.Add(-100 * 24 * time.Hour)

	// Seed many old rows.
	for i := 0; i < 50; i++ {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO cve_raw_payloads (cve_id, source_name, payload, ingested_at)
			 VALUES ($1, 'nvd', '{}', $2)`,
			"CVE-2024-RUNTIME", old.Add(time.Duration(i)*time.Second),
		); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	cfg := defaultConfig()
	cfg.MaxRuntimeSeconds = 0 // the deadline is the run's start, reached before any table is cleaned
	cfg.BatchSize = 5

	runner, logs := newTestRunner(t, db, cfg)
	next, err := runner.Run(ctx, retention.Progress{First: "job_queue"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if next.First != "job_queue" {
		t.Errorf("next run starts with %q, want job_queue", next.First)
	}
	if got := loggedTables(t, logs, "INFO", "retention cleanup goes on in another run"); len(got) != 1 {
		t.Errorf("logged %d times that the cleanup goes on, want once", len(got))
	}

	// The deadline is reached before the first batch of any table, so nothing is deleted.
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM cve_raw_payloads WHERE cve_id = 'CVE-2024-RUNTIME'",
	).Scan(&remaining); err != nil {
		t.Fatalf("count: %v", err)
	}
	if remaining != 50 {
		t.Errorf("rows remaining with the deadline at the run's start = %d, want 50", remaining)
	}
	due, err := db.EnqueueJobIfDue(ctx, retention.JobQueue, retention.JobLockKey, retention.JobInterval)
	if err != nil {
		t.Fatalf("EnqueueJobIfDue: %v", err)
	}
	if !due {
		t.Error("a run stopped at its max runtime counts as a completed cleanup")
	}
}

func TestRunner_Disabled(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	old := now.Add(-100 * 24 * time.Hour)

	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO cve_raw_payloads (cve_id, source_name, payload, ingested_at)
		 VALUES ('CVE-2024-DISABLED', 'nvd', '{}', $1)`, old,
	); err != nil {
		t.Fatalf("seed: %v", err)
	}

	cfg := defaultConfig()
	cfg.Enabled = false

	runner, _ := newTestRunner(t, db, cfg)
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Row should still exist.
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM cve_raw_payloads WHERE cve_id = 'CVE-2024-DISABLED'",
	).Scan(&remaining); err != nil {
		t.Fatalf("count: %v", err)
	}
	if remaining != 1 {
		t.Errorf("remaining = %d, want 1 (disabled should not delete)", remaining)
	}
}

func TestRunner_PerOrgGroup(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	// 200 days old: within enterprise 365d window, outside free 90d window.
	boundary := now.Add(-200 * 24 * time.Hour)

	orgFree := db.MustCreateOrg(t, ctx, "RetFreeOrg")
	orgEnt := db.MustCreateOrg(t, ctx, "RetEntOrg")

	// Set enterprise tier + retention override on orgEnt.
	// Tier differentiation comes from tier_overrides, not the tier name itself
	// (groupByRetentionDays uses the same defaultDays for all tiers).
	if err := db.UpdateOrgTier(ctx, orgEnt.ID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`UPDATE organizations SET tier_overrides = '{"retention_alert_events_days": 365}' WHERE id = $1`, orgEnt.ID,
	); err != nil {
		t.Fatalf("set tier overrides: %v", err)
	}

	// Create alert rules.
	var ruleIDFree, ruleIDEnt uuid.UUID
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO alert_rules (org_id, name, logic, conditions, status)
		 VALUES ($1, 'rule', 'and', '[]'::jsonb, 'active') RETURNING id`, orgFree.ID,
	).Scan(&ruleIDFree); err != nil {
		t.Fatalf("create rule free: %v", err)
	}
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO alert_rules (org_id, name, logic, conditions, status)
		 VALUES ($1, 'rule', 'and', '[]'::jsonb, 'active') RETURNING id`, orgEnt.ID,
	).Scan(&ruleIDEnt); err != nil {
		t.Fatalf("create rule ent: %v", err)
	}

	// Seed alert events at boundary timestamp for both orgs.
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, first_fired_at, last_fired_at, last_match_state, resolved_at, feed_seq)
		 VALUES ($1, $2, 'CVE-2024-ORG1', 'hash', $3, $3, false, $3, nextval('alert_event_feed_seq'))`, orgFree.ID, ruleIDFree, boundary,
	); err != nil {
		t.Fatalf("seed free event: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, first_fired_at, last_fired_at, last_match_state, resolved_at, feed_seq)
		 VALUES ($1, $2, 'CVE-2024-ORG2', 'hash', $3, $3, false, $3, nextval('alert_event_feed_seq'))`, orgEnt.ID, ruleIDEnt, boundary,
	); err != nil {
		t.Fatalf("seed ent event: %v", err)
	}

	cfg := defaultConfig()
	// Free: 90 days → boundary (200d old) should be deleted.
	// Enterprise: 365 days → boundary (200d old) should be retained.
	cfg.AlertEventsDays = 90 // free default

	runner, _ := newTestRunner(t, db, cfg)
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Free org's event should be deleted (200d > 90d retention).
	var freeRemaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM alert_events WHERE org_id = $1", orgFree.ID,
	).Scan(&freeRemaining); err != nil {
		t.Fatalf("count free: %v", err)
	}
	if freeRemaining != 0 {
		t.Errorf("free org remaining = %d, want 0 (200d old, 90d retention)", freeRemaining)
	}

	// Enterprise org's event should survive (200d < 365d retention).
	var entRemaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM alert_events WHERE org_id = $1", orgEnt.ID,
	).Scan(&entRemaining); err != nil {
		t.Fatalf("count ent: %v", err)
	}
	if entRemaining != 1 {
		t.Errorf("enterprise org remaining = %d, want 1 (200d old, 365d retention)", entRemaining)
	}
}

func TestRunner_AuditLogRetention(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	// 200 days old: within enterprise 365d window, outside free 90d window.
	boundary := now.Add(-200 * 24 * time.Hour)

	orgFree := db.MustCreateOrg(t, ctx, "AuditFreeOrg")
	orgEnt := db.MustCreateOrg(t, ctx, "AuditEntOrg")

	// Set enterprise tier + retention override on orgEnt.
	if err := db.UpdateOrgTier(ctx, orgEnt.ID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`UPDATE organizations SET tier_overrides = '{"retention_audit_log_days": 365}' WHERE id = $1`, orgEnt.ID,
	); err != nil {
		t.Fatalf("set tier overrides: %v", err)
	}

	// Seed audit_log entries at boundary timestamp for both orgs.
	for _, p := range []struct {
		orgID uuid.UUID
		email string
	}{
		{orgFree.ID, "free@example.com"},
		{orgEnt.ID, "ent@example.com"},
	} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO audit_log (org_id, actor_email, action, entity_type, entity_id, success, created_at)
			 VALUES ($1, $2, 'create', 'alert_rule', 'ent-1', true, $3)`,
			p.orgID, p.email, boundary,
		); err != nil {
			t.Fatalf("seed audit_log %s: %v", p.email, err)
		}
	}

	cfg := defaultConfig()
	// Free: 90 days → boundary (200d old) should be deleted.
	// Enterprise: 365 days override → boundary (200d old) should be retained.
	cfg.AuditLogDays = 90

	runner, _ := newTestRunner(t, db, cfg)
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Free org's entry should be deleted (200d > 90d retention).
	var freeRemaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM audit_log WHERE org_id = $1", orgFree.ID,
	).Scan(&freeRemaining); err != nil {
		t.Fatalf("count free: %v", err)
	}
	if freeRemaining != 0 {
		t.Errorf("free org remaining = %d, want 0 (200d old, 90d retention)", freeRemaining)
	}

	// Enterprise org's entry should survive (200d < 365d retention).
	var entRemaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM audit_log WHERE org_id = $1", orgEnt.ID,
	).Scan(&entRemaining); err != nil {
		t.Fatalf("count ent: %v", err)
	}
	if entRemaining != 1 {
		t.Errorf("enterprise org remaining = %d, want 1 (200d old, 365d retention)", entRemaining)
	}
}

func TestRunner_AuditLogBatchSize(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	old := now.Add(-200 * 24 * time.Hour)
	org := db.MustCreateOrg(t, ctx, "AuditBatchOrg")

	// Insert 15 old audit_log entries.
	for i := 0; i < 15; i++ {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO audit_log (org_id, actor_email, action, entity_type, entity_id, success, created_at)
			 VALUES ($1, 'batch@example.com', 'create', 'alert_rule', $2, true, $3)`,
			org.ID, uuid.New().String(), old.Add(time.Duration(i)*time.Second),
		); err != nil {
			t.Fatalf("seed audit_log %d: %v", i, err)
		}
	}

	cfg := defaultConfig()
	cfg.AuditLogDays = 90
	cfg.BatchSize = 5 // should loop: 5 + 5 + 5

	runner, _ := newTestRunner(t, db, cfg)
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}

	// All 15 should be deleted (runner loops batches of 5).
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM audit_log WHERE org_id = $1", org.ID,
	).Scan(&remaining); err != nil {
		t.Fatalf("count: %v", err)
	}
	if remaining != 0 {
		t.Errorf("remaining = %d, want 0 (all 15 should be deleted via batch loop)", remaining)
	}
}

func TestRunner_UnlimitedRetentionSkipsOrg(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	old := now.Add(-500 * 24 * time.Hour) // 500 days old

	org := db.MustCreateOrg(t, ctx, "UnlimitedRetOrg")
	if err := db.UpdateOrgTier(ctx, org.ID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	// Set retention override to -1 (unlimited) for alert events.
	if _, err := db.Pool().Exec(ctx,
		`UPDATE organizations SET tier_overrides = '{"retention_alert_events_days": -1}' WHERE id = $1`, org.ID,
	); err != nil {
		t.Fatalf("set tier overrides: %v", err)
	}

	// Create an alert rule and a very old alert event.
	var ruleID uuid.UUID
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO alert_rules (org_id, name, logic, conditions, status)
		 VALUES ($1, 'rule', 'and', '[]'::jsonb, 'active') RETURNING id`, org.ID,
	).Scan(&ruleID); err != nil {
		t.Fatalf("create rule: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, first_fired_at, last_fired_at, last_match_state, resolved_at, feed_seq)
		 VALUES ($1, $2, 'CVE-2024-UNLIM', 'hash', $3, $3, false, $3, nextval('alert_event_feed_seq'))`, org.ID, ruleID, old,
	); err != nil {
		t.Fatalf("seed alert event: %v", err)
	}

	cfg := defaultConfig()
	cfg.AlertEventsDays = 90 // default would delete 500-day-old data

	runner, _ := newTestRunner(t, db, cfg)
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Org with unlimited retention (-1 override) should keep its old data.
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM alert_events WHERE org_id = $1", org.ID,
	).Scan(&remaining); err != nil {
		t.Fatalf("count: %v", err)
	}
	if remaining != 1 {
		t.Errorf("remaining = %d, want 1 (unlimited retention should skip org)", remaining)
	}
}

// TestRunner_ExpiredTokensAndInvitations covers account tokens, deleted 24 hours after
// they expire, invitations, deleted 30 days after they expire or are accepted, and records
// of invitation mails, deleted 24 hours after the mail. Two rows past the cutoff in each
// table, with a batch size of 1, need more than one batch.
func TestRunner_ExpiredTokensAndInvitations(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	org := db.MustCreateOrg(t, ctx, "ExpiredTokensOrg")
	user := db.MustCreateUser(t, ctx, "tokens@example.com", "Tokens", "hash", 1)

	now := time.Now()
	at := func(age time.Duration) time.Time { return now.Add(-age) }
	const day = 24 * time.Hour
	for _, table := range []string{"password_reset_tokens", "email_verification_tokens"} {
		for name, token := range map[string]struct {
			expires time.Time
			used    *time.Time
		}{
			"gone 1":             {at(25 * time.Hour), nil},
			"gone 2, used":       {at(48 * time.Hour), new(at(49 * time.Hour))},
			"kept, just expired": {at(23 * time.Hour), nil},
			"kept, used":         {at(-time.Hour), new(at(0))},
			"kept, usable":       {at(-time.Hour), nil},
		} {
			if _, err := db.Pool().Exec(ctx, //nolint:gosec // G202: table name is hardcoded
				"INSERT INTO "+table+" (user_id, token_hash, expires_at, used_at) VALUES ($1, $2, $3, $4)",
				user.ID, []byte(name), token.expires, token.used); err != nil {
				t.Fatalf("seed %s: %v", table, err)
			}
		}
	}
	for name, invitation := range map[string]struct {
		expires  time.Time
		accepted *time.Time
	}{
		"gone 1, expired":       {at(31 * day), nil},
		"gone 2, accepted":      {at(25 * day), new(at(31 * day))},
		"kept, expired lately":  {at(29 * day), nil},
		"kept, accepted lately": {at(28 * day), new(at(29 * day))},
		"kept, open":            {at(-day), nil},
		"kept, accepted early":  {at(-day), new(at(day))},
	} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO org_invitations (org_id, email, token, created_by, expires_at, accepted_at) VALUES ($1, 'i@example.com', $2, $3, $4, $5)`,
			org.ID, name, user.ID, invitation.expires, invitation.accepted); err != nil {
			t.Fatalf("seed org_invitations: %v", err)
		}
	}

	for name, age := range map[string]time.Duration{
		"gone 1":     25 * time.Hour,
		"gone 2":     48 * time.Hour,
		"kept, late": 23 * time.Hour,
		"kept, sent": 0,
	} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO invitation_mails (org_id, email, created_at) VALUES ($1, $2, $3)`, org.ID, name, at(age)); err != nil {
			t.Fatalf("seed invitation_mails: %v", err)
		}
	}

	cfg := defaultConfig()
	cfg.BatchSize = 1
	runner, _ := newTestRunner(t, db, cfg)
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}

	for table, query := range map[string]string{
		"invitation_mails":          "SELECT email FROM invitation_mails",
		"password_reset_tokens":     "SELECT convert_from(token_hash, 'UTF8') FROM password_reset_tokens",
		"email_verification_tokens": "SELECT convert_from(token_hash, 'UTF8') FROM email_verification_tokens",
		"org_invitations":           "SELECT token FROM org_invitations",
	} {
		rows, err := db.Pool().Query(ctx, query)
		if err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		left, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		want := map[string]int{"invitation_mails": 2, "org_invitations": 4, "password_reset_tokens": 3, "email_verification_tokens": 3}[table]
		if len(left) != want {
			t.Errorf("%s: %d rows left (%q), want %d", table, len(left), left, want)
		}
		for _, name := range left {
			if strings.HasPrefix(name, "gone") {
				t.Errorf("%s: row %q was not deleted", table, name)
			}
		}
	}
}

// TestRunner_RecordsCompletedRun requires a completed run to delay the next one by a day,
// even though the run may delete its own finished row from job_queue, and a run that did
// not complete not to.
func TestRunner_RecordsCompletedRun(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	due := func() bool {
		t.Helper()
		enqueued, err := db.EnqueueJobIfDue(ctx, retention.JobQueue, retention.JobLockKey, retention.JobInterval)
		if err != nil {
			t.Fatalf("EnqueueJobIfDue: %v", err)
		}
		// Clear the queue, as a finished job's row is cleared in the end.
		if _, err := db.Pool().Exec(ctx, "DELETE FROM job_queue"); err != nil {
			t.Fatalf("clear job_queue: %v", err)
		}
		return enqueued
	}

	disabled := defaultConfig()
	disabled.Enabled = false
	runner, _ := newTestRunner(t, db, disabled)
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run disabled: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	runner, _ = newTestRunner(t, db, defaultConfig())
	if _, err := runner.Run(cancelled, retention.Progress{}); err == nil {
		t.Fatal("Run with a cancelled context returned nil")
	}
	if !due() {
		t.Error("no cleanup is due after a disabled and a cancelled run")
	}

	runner, _ = newTestRunner(t, db, defaultConfig())
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if due() {
		t.Error("a cleanup is due right after a completed run")
	}
	// Records of completed runs outlive every cleanup.
	if _, err := db.Pool().Exec(ctx,
		"UPDATE system_jobs_log SET started_at = now() - interval '10 years', ended_at = now() - interval '10 years'"); err != nil {
		t.Fatalf("age run record: %v", err)
	}
	runner, _ = newTestRunner(t, db, defaultConfig())
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !rowExists(t, ctx, db, "SELECT count(*) = 2 FROM system_jobs_log WHERE job_type = $1", retention.JobQueue) {
		t.Error("the cleanup deleted a run record")
	}
}

// seedAgedRow inserts one row, last changed at old, into a table with a configured
// retention window. org has the alert rule, channel and watchlist the rows need.
type seedAgedRow func(t *testing.T, db *testutil.TestDB, orgID uuid.UUID, old time.Time)

func execSeed(query string) seedAgedRow {
	return func(t *testing.T, db *testutil.TestDB, orgID uuid.UUID, old time.Time) {
		t.Helper()
		// The CTE gives the query names for its two arguments, whichever it uses.
		if _, err := db.Pool().Exec(context.Background(),
			"WITH arg AS (SELECT $1::uuid AS org_id, $2::timestamptz AS old) "+query, orgID, old); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
}

// configuredWindows holds, for each table with a configured window, a row past the
// default window and the setting that keeps it.
var configuredWindows = []struct {
	table string
	seed  seedAgedRow
	set   func(cfg *retention.Config, window int)
}{
	{
		"cve_raw_payloads",
		execSeed(`INSERT INTO cve_raw_payloads (cve_id, source_name, payload, ingested_at) SELECT 'CVE-2024-1', 'nvd', '{}', old FROM arg`),
		func(cfg *retention.Config, window int) { cfg.RawPayloadDays = window },
	},
	{
		"feed_fetch_log",
		execSeed(`INSERT INTO feed_fetch_log (feed_name, started_at, status) SELECT 'nvd', old, 'success' FROM arg`),
		func(cfg *retention.Config, window int) { cfg.FeedFetchLogDays = window },
	},
	{
		"job_queue",
		execSeed(`INSERT INTO job_queue (queue, payload, status, finished_at) SELECT 'test', '{}', 'succeeded', old FROM arg`),
		func(cfg *retention.Config, window int) { cfg.JobQueueHours = window },
	},
	{
		"ai_request_log",
		execSeed(`INSERT INTO ai_request_log (org_id, user_id, feature, input_hash, prompt_version, model, cache_hit, latency_ms, status, created_at)
		          SELECT org_id, org_id, 'nl_search', 'h', 'v1', 'mock', false, 1, 'success', old FROM arg`),
		func(cfg *retention.Config, window int) { cfg.AILogDays = window },
	},
	{
		"ai_usage_counters",
		execSeed(`INSERT INTO ai_usage_counters (org_id, feature, date, count) SELECT org_id, 'nl_search', old::date, 1 FROM arg`),
		func(cfg *retention.Config, window int) { cfg.AILogDays = window },
	},
	{
		"security_events",
		execSeed(`INSERT INTO security_events (event_type, severity, created_at) SELECT 'x', 'critical', old FROM arg`),
		func(cfg *retention.Config, window int) { cfg.SecurityEventsDays = window },
	},
	{
		"watchlist_items",
		execSeed(`, w AS (INSERT INTO watchlists (org_id, name) SELECT org_id, 'w' FROM arg RETURNING id, org_id)
		          INSERT INTO watchlist_items (watchlist_id, org_id, item_type, cve_id, deleted_at)
		          SELECT w.id, w.org_id, 'cve', 'CVE-2024-1', arg.old FROM w, arg`),
		func(cfg *retention.Config, window int) { cfg.WatchlistItemsDays = window },
	},
	{
		"alert_rule_runs",
		func(t *testing.T, db *testutil.TestDB, orgID uuid.UUID, old time.Time) {
			t.Helper()
			rule := db.MustCreateAlertRule(t, t.Context(), orgID, "rule with a run")
			db.MustRecordRuleRun(t, t.Context(), orgID, rule.ID, "complete", old)
		},
		func(cfg *retention.Config, window int) { cfg.AlertRuleRunsDays = window },
	},
	{
		"alert_events",
		execSeed(`, r AS (INSERT INTO alert_rules (org_id, name, logic, conditions, status) SELECT org_id, 'r', 'and', '[]', 'active' FROM arg RETURNING id, org_id)
		          INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, first_fired_at, last_fired_at, last_match_state, resolved_at, feed_seq)
		          SELECT r.org_id, r.id, 'CVE-2024-1', 'h', arg.old, arg.old, false, arg.old, nextval('alert_event_feed_seq') FROM r, arg`),
		func(cfg *retention.Config, window int) { cfg.AlertEventsDays = window },
	},
	{
		"notification_deliveries",
		execSeed(`, c AS (INSERT INTO notification_channels (org_id, name, type, config) SELECT org_id, 'c', 'webhook', '{"url":"https://example.com/hook"}' FROM arg RETURNING id, org_id)
		          INSERT INTO notification_deliveries (org_id, rule_id, channel_id, status, payload, created_at)
		          SELECT c.org_id, gen_random_uuid(), c.id, 'succeeded', '[]', arg.old FROM c, arg`),
		func(cfg *retention.Config, window int) { cfg.NotifDelivDays = window },
	},
	{
		"audit_log",
		execSeed(`INSERT INTO audit_log (org_id, action, entity_type, entity_id, created_at) SELECT org_id, 'create', 'channel', gen_random_uuid(), old FROM arg`),
		func(cfg *retention.Config, window int) { cfg.AuditLogDays = window },
	},
}

// TestRunner_KeepForeverWindow gives each window in turn the value -1 and requires a row
// far past every default window to stay, and the same row to go with the default window.
func TestRunner_KeepForeverWindow(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	org := db.MustCreateOrg(t, ctx, "KeepForeverOrg")
	old := time.Now().Add(-1000 * 24 * time.Hour)

	count := func(table string) (n int) {
		t.Helper()
		if err := db.Pool().QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		return n
	}
	for _, w := range configuredWindows {
		w.seed(t, db, org.ID, old)
	}
	kept := defaultConfig()
	for _, w := range configuredWindows {
		w.set(&kept, -1)
	}
	runner, _ := newTestRunner(t, db, kept)
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, w := range configuredWindows {
		if got := count(w.table); got != 1 {
			t.Errorf("%s with window -1: %d rows left, want 1", w.table, got)
		}
	}

	runner, _ = newTestRunner(t, db, defaultConfig())
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, w := range configuredWindows {
		if got := count(w.table); got != 0 {
			t.Errorf("%s with the default window: %d rows left, want 0", w.table, got)
		}
	}
}

// TestRunner_VeryLongWindowKeepsRows covers windows meant as "for ever": counted back from
// the run's start they leave the range of a timestamp or a time.Duration, and the cutoff
// must not come out in the future.
func TestRunner_VeryLongWindowKeepsRows(t *testing.T) {
	t.Parallel()
	for _, window := range []int{9_999_999, 99_999_999, 999_999_999, math.MaxInt32, math.MaxInt64} {
		t.Run(strconv.Itoa(window), func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			org := db.MustCreateOrg(t, ctx, "LongWindowOrg")
			cfg := defaultConfig()
			for _, w := range configuredWindows {
				w.seed(t, db, org.ID, time.Now().Add(-time.Hour))
				w.set(&cfg, window)
			}
			// This org's own window for one table is as long as the instance's.
			overridden := db.MustCreateOrg(t, ctx, "LongOverrideOrg")
			if _, err := db.Pool().Exec(ctx,
				`UPDATE organizations SET tier_overrides = jsonb_build_object('retention_audit_log_days', $2::bigint) WHERE id = $1`,
				overridden.ID, window); err != nil {
				t.Fatalf("set override: %v", err)
			}
			execSeed(`INSERT INTO audit_log (org_id, action, entity_type, entity_id, created_at) SELECT org_id, 'create', 'channel', gen_random_uuid(), old FROM arg`)(
				t, db, overridden.ID, time.Now().Add(-time.Hour))

			runner, _ := newTestRunner(t, db, cfg)
			if err := runOnce(ctx, runner); err != nil {
				t.Fatalf("Run: %v", err)
			}
			for _, w := range configuredWindows {
				want := 1
				if w.table == "audit_log" {
					want = 2
				}
				var got int
				if err := db.Pool().QueryRow(ctx, "SELECT count(*) FROM "+w.table).Scan(&got); err != nil {
					t.Fatalf("count %s: %v", w.table, err)
				}
				if got != want {
					t.Errorf("%s: %d rows left, want %d", w.table, got, want)
				}
			}
		})
	}
}

// TestRunner_ZeroOverrideUsesInstanceWindow covers a per-org override of 0 days: it must
// not delete the org's whole history.
func TestRunner_ZeroOverrideUsesInstanceWindow(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	org := db.MustCreateOrg(t, ctx, "ZeroOverrideOrg")
	if _, err := db.Pool().Exec(ctx,
		`UPDATE organizations SET tier_overrides = '{"retention_audit_log_days": 0}' WHERE id = $1`, org.ID); err != nil {
		t.Fatalf("set override: %v", err)
	}
	now := time.Now()
	for _, age := range []time.Duration{24 * time.Hour, 400 * 24 * time.Hour} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO audit_log (org_id, action, entity_type, entity_id, created_at) VALUES ($1, 'create', 'channel', 'c', $2)`,
			org.ID, now.Add(-age)); err != nil {
			t.Fatalf("seed audit log: %v", err)
		}
	}

	runner, _ := newTestRunner(t, db, defaultConfig(), "retention override of 0 days ignored, using the instance's window")
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !rowExists(t, ctx, db, "SELECT count(*) = 1 AND min(created_at) > now() - interval '2 days' FROM audit_log WHERE org_id = $1", org.ID) {
		t.Error("audit_log should keep the day-old row and lose the one past the instance's window")
	}
}

func TestRunner_AICleanup(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	old := now.Add(-100 * 24 * time.Hour)
	org := db.MustCreateOrg(t, ctx, "AICleanupOrg")

	// Seed ai_request_log, ai_cache, ai_usage_counters.
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO ai_request_log (org_id, user_id, feature, input_hash, prompt_version, model, cache_hit, latency_ms, status, created_at)
		 VALUES ($1, $1, 'nl_search', 'old', 'v1', 'mock', false, 100, 'success', $2)`,
		org.ID, old,
	); err != nil {
		t.Fatalf("seed ai log: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO ai_cache (org_id, feature, prompt_version, input_hash, response, expires_at)
		 VALUES ($1, 'nl_search', 'v1', 'expired', '"x"', $2)`,
		org.ID, now.Add(-1*time.Hour),
	); err != nil {
		t.Fatalf("seed ai cache: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO ai_usage_counters (org_id, feature, date, count) VALUES ($1, 'nl_search', $2, 5)`,
		org.ID, old.Format("2006-01-02"),
	); err != nil {
		t.Fatalf("seed ai usage: %v", err)
	}

	runner, _ := newTestRunner(t, db, defaultConfig())
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}

	for _, table := range []string{"ai_request_log", "ai_cache", "ai_usage_counters"} {
		var remaining int
		if err := db.DB().QueryRowContext(ctx,
			"SELECT COUNT(*) FROM "+table+" WHERE org_id = $1", org.ID, //nolint:gosec // table name is hardcoded
		).Scan(&remaining); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if remaining != 0 {
			t.Errorf("%s remaining = %d, want 0", table, remaining)
		}
	}
}

func TestRunner_BatchLoop(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	old := now.Add(-100 * 24 * time.Hour)

	// Insert 25 old rows.
	for i := 0; i < 25; i++ {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO cve_raw_payloads (cve_id, source_name, payload, ingested_at)
			 VALUES ($1, 'nvd', '{}', $2)`,
			"CVE-2024-BATCH", old.Add(time.Duration(i)*time.Second),
		); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	cfg := defaultConfig()
	cfg.BatchSize = 10 // should loop: 10 + 10 + 5

	runner, _ := newTestRunner(t, db, cfg)
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}

	// All 25 should be deleted (runner loops until 0 returned).
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM cve_raw_payloads WHERE cve_id = 'CVE-2024-BATCH'",
	).Scan(&remaining); err != nil {
		t.Fatalf("count: %v", err)
	}
	if remaining != 0 {
		t.Errorf("remaining = %d, want 0 (all 25 should be deleted via batch loop)", remaining)
	}
}

func TestRunner_ErrorIsolation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	old := now.Add(-100 * 24 * time.Hour)

	// Seed data in cve_raw_payloads and feed_fetch_log.
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO cve_raw_payloads (cve_id, source_name, payload, ingested_at)
		 VALUES ('CVE-2024-ERR', 'nvd', '{}', $1)`, old,
	); err != nil {
		t.Fatalf("seed raw: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO feed_fetch_log (feed_name, started_at, status) VALUES ('nvd', $1, 'success')`, old,
	); err != nil {
		t.Fatalf("seed fetch log: %v", err)
	}

	// Break cve_raw_payloads so its cleanup query fails (rename the column
	// referenced in the DELETE). feed_fetch_log should still be cleaned.
	if _, err := db.Pool().Exec(ctx,
		`ALTER TABLE cve_raw_payloads RENAME COLUMN ingested_at TO ingested_at_broken`,
	); err != nil {
		t.Fatalf("break table: %v", err)
	}

	cfg := defaultConfig()
	runner, logs := newTestRunner(t, db, cfg, "retention cleanup error")
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run returned error: %v (should be nil even with per-table errors)", err)
	}
	if got := loggedTables(t, logs, "ERROR", "retention cleanup error"); !slices.Equal(got, []string{"cve_raw_payloads"}) {
		t.Errorf("cleanup errors logged for tables %v, want [cve_raw_payloads]", got)
	}

	// feed_fetch_log should be cleaned despite the cve_raw_payloads error.
	var feedRemaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM feed_fetch_log WHERE feed_name = 'nvd'",
	).Scan(&feedRemaining); err != nil {
		t.Fatalf("count feed: %v", err)
	}
	if feedRemaining != 0 {
		t.Errorf("feed_fetch_log remaining = %d, want 0 (error in earlier table should not block)", feedRemaining)
	}
}

// seedRemovedWatchlistItem inserts a CVE watchlist item created 100 days ago. A nil
// deletedAt seeds a live item. Returns the item ID.
func seedRemovedWatchlistItem(t *testing.T, db *testutil.TestDB, watchlistID, orgID uuid.UUID, cveID string, deletedAt *time.Time) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := db.Pool().QueryRow(context.Background(),
		`INSERT INTO watchlist_items (watchlist_id, org_id, item_type, cve_id, created_at, deleted_at)
		 VALUES ($1, $2, 'cve', $3, now() - interval '100 days', $4) RETURNING id`,
		watchlistID, orgID, cveID, deletedAt,
	).Scan(&id); err != nil {
		t.Fatalf("seed watchlist item: %v", err)
	}
	return id
}

func watchlistItemExists(t *testing.T, db *testutil.TestDB, id uuid.UUID) bool {
	t.Helper()
	var exists bool
	if err := db.Pool().QueryRow(context.Background(),
		`SELECT EXISTS (SELECT 1 FROM watchlist_items WHERE id = $1)`, id,
	).Scan(&exists); err != nil {
		t.Fatalf("check watchlist item: %v", err)
	}
	return exists
}

func TestRunner_WatchlistItems(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	removedOld := now.Add(-40 * 24 * time.Hour)
	removedRecent := now.Add(-5 * 24 * time.Hour)

	org := db.MustCreateOrg(t, ctx, "RetWatchlistOrg")
	wl, err := db.CreateWatchlist(ctx, org.ID, uuid.NullUUID{}, "retention", sql.NullString{})
	if err != nil {
		t.Fatalf("create watchlist: %v", err)
	}
	oldID := seedRemovedWatchlistItem(t, db, wl.ID, org.ID, "CVE-2024-0001", &removedOld)
	recentID := seedRemovedWatchlistItem(t, db, wl.ID, org.ID, "CVE-2024-0002", &removedRecent)
	liveID := seedRemovedWatchlistItem(t, db, wl.ID, org.ID, "CVE-2024-0003", nil)

	cfg := defaultConfig()
	cfg.WatchlistItemsDays = 30
	runner, _ := newTestRunner(t, db, cfg)
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if watchlistItemExists(t, db, oldID) {
		t.Error("item removed 40 days ago survived a 30-day retention window")
	}
	if !watchlistItemExists(t, db, recentID) {
		t.Error("item removed 5 days ago was purged inside a 30-day retention window")
	}
	if !watchlistItemExists(t, db, liveID) {
		t.Error("live item was purged")
	}
}

// TestRunner_WatchlistItemsMinimumWindow checks that a configured window shorter than
// the alert evaluators need is raised to the minimum.
func TestRunner_WatchlistItemsMinimumWindow(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	removedTenDays := now.Add(-10 * 24 * time.Hour)
	removedThreeDays := now.Add(-3 * 24 * time.Hour)

	org := db.MustCreateOrg(t, ctx, "RetWatchlistMinOrg")
	wl, err := db.CreateWatchlist(ctx, org.ID, uuid.NullUUID{}, "retention", sql.NullString{})
	if err != nil {
		t.Fatalf("create watchlist: %v", err)
	}
	tenDaysID := seedRemovedWatchlistItem(t, db, wl.ID, org.ID, "CVE-2024-0001", &removedTenDays)
	threeDaysID := seedRemovedWatchlistItem(t, db, wl.ID, org.ID, "CVE-2024-0002", &removedThreeDays)

	cfg := defaultConfig()
	cfg.WatchlistItemsDays = 1
	const minimumWarning = "watchlist item retention window below minimum, using minimum"
	runner, logs := newTestRunner(t, db, cfg, minimumWarning)
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if records := logs.JSONRecords(t, "msg", minimumWarning); len(records) != 1 || records[0]["level"] != "WARN" ||
		records[0]["configured_days"] != float64(1) || records[0]["minimum_days"] != float64(7) {
		t.Errorf("minimum-window warnings = %v, want one WARN with configured_days 1 and minimum_days 7; log:\n%s", records, logs.String())
	}

	if watchlistItemExists(t, db, tenDaysID) {
		t.Error("item removed 10 days ago survived the 7-day minimum window")
	}
	if !watchlistItemExists(t, db, threeDaysID) {
		t.Error("item removed 3 days ago was purged inside the 7-day minimum window")
	}
}

// TestRunner_KeepsUnsentDeliveries checks that retention deletes old finished
// deliveries but keeps old pending and processing ones, which are still to be sent
// (a suspended org's deliveries are held pending until it is unsuspended).
func TestRunner_KeepsUnsentDeliveries(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	old := time.Now().UTC().Add(-100 * 24 * time.Hour)
	org := db.MustCreateOrg(t, ctx, "RetUnsentOrg")

	var ruleID, chanID uuid.UUID
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO alert_rules (org_id, name, logic, conditions, status)
		 VALUES ($1, 'retUnsentRule', 'and', '[]'::jsonb, 'active') RETURNING id`, org.ID,
	).Scan(&ruleID); err != nil {
		t.Fatalf("create rule: %v", err)
	}
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO notification_channels (org_id, name, type, config)
		 VALUES ($1, 'retUnsentChan', 'webhook', '{"url":"http://example.com"}') RETURNING id`, org.ID,
	).Scan(&chanID); err != nil {
		t.Fatalf("create channel: %v", err)
	}
	for _, status := range []string{"pending", "processing", "succeeded", "failed", "cancelled"} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO notification_deliveries (org_id, rule_id, channel_id, payload, created_at, kind, status, batch_open)
			 VALUES ($1, $2, $3, '[]', $4, 'alert', $5, false)`, org.ID, ruleID, chanID, old, status,
		); err != nil {
			t.Fatalf("seed %s delivery: %v", status, err)
		}
	}

	runner, _ := newTestRunner(t, db, defaultConfig())
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}

	rows, err := db.DB().QueryContext(ctx,
		`SELECT status FROM notification_deliveries WHERE org_id = $1 ORDER BY status`, org.ID)
	if err != nil {
		t.Fatalf("query deliveries: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var kept []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatalf("scan: %v", err)
		}
		kept = append(kept, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate: %v", err)
	}
	if strings.Join(kept, ",") != "pending,processing" {
		t.Errorf("deliveries kept = %v, want [pending processing]", kept)
	}
}

// TestRunner_BrowserSessionsAndChallenges checks that a run deletes challenges that
// expired more than a minute ago, and browser sessions that ended or went idle more than 24 hours ago
// once none of their refresh tokens is still valid, and keeps the rest.
func TestRunner_BrowserSessionsAndChallenges(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC()
	twoDaysAgo := now.Add(-2 * 24 * time.Hour)
	hourAgo := now.Add(-time.Hour)

	var userID uuid.UUID
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO users (email, display_name, password_hash)
		 VALUES ('retsessions@example.com', 'RetSessions', 'hash') RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatalf("create user: %v", err)
	}

	// Ended two days ago; its token expired an hour ago, so the refresh-token cleanup
	// deletes it, and the session cleanup, which runs after it, then deletes the session.
	endedTokenExpiredRecently := insertSessionWithToken(t, ctx, db, userID, uuid.New(), hourAgo)
	setSessionTimes(t, ctx, db, endedTokenExpiredRecently, &twoDaysAgo, now.Add(5*24*time.Hour))
	cascadedChallenge := insertChallenge(t, ctx, db, endedTokenExpiredRecently, now.Add(10*time.Minute))

	// Never ended; went idle two days ago, when its token expired.
	idleLongAgo := insertSessionWithToken(t, ctx, db, userID, uuid.New(), twoDaysAgo)
	setSessionTimes(t, ctx, db, idleLongAgo, nil, twoDaysAgo)

	// Ended two days ago, but its token is still valid.
	endedWithLiveToken := insertSessionWithToken(t, ctx, db, userID, uuid.New(), now.Add(time.Hour))
	setSessionTimes(t, ctx, db, endedWithLiveToken, &twoDaysAgo, now.Add(5*24*time.Hour))

	// Ended an hour ago, inside the 24-hour window.
	endedRecently := insertSessionWithToken(t, ctx, db, userID, uuid.New(), hourAgo)
	setSessionTimes(t, ctx, db, endedRecently, &hourAgo, now.Add(5*24*time.Hour))

	// Ended 25 and 23 hours ago, on either side of the 24-hour window; their tokens
	// expired an hour ago.
	endedJustOutsideWindow := insertSessionWithToken(t, ctx, db, userID, uuid.New(), hourAgo)
	endedAt25h := now.Add(-25 * time.Hour)
	setSessionTimes(t, ctx, db, endedJustOutsideWindow, &endedAt25h, now.Add(5*24*time.Hour))
	endedJustInsideWindow := insertSessionWithToken(t, ctx, db, userID, uuid.New(), hourAgo)
	endedAt23h := now.Add(-23 * time.Hour)
	setSessionTimes(t, ctx, db, endedJustInsideWindow, &endedAt23h, now.Add(5*24*time.Hour))

	// Live, with challenges that expired 2 minutes and 30 seconds ago, and an unexpired
	// one. The run keeps a challenge for a minute past its expiry.
	live := insertSessionWithToken(t, ctx, db, userID, uuid.New(), now.Add(7*24*time.Hour))
	expiredChallenge := insertChallenge(t, ctx, db, live, now.Add(-2*time.Minute))
	justExpiredChallenge := insertChallenge(t, ctx, db, live, now.Add(-30*time.Second))
	unexpiredChallenge := insertChallenge(t, ctx, db, live, now.Add(10*time.Minute))

	runner, _ := newTestRunner(t, db, defaultConfig())
	if err := runOnce(ctx, runner); err != nil {
		t.Fatalf("Run: %v", err)
	}

	const sessionExists = `SELECT EXISTS (SELECT 1 FROM browser_sessions WHERE id = $1)`
	for _, c := range []struct {
		name string
		id   uuid.UUID
		want bool
	}{
		{"ended two days ago, token expired an hour ago", endedTokenExpiredRecently, false},
		{"idle two days ago", idleLongAgo, false},
		{"ended two days ago with a valid token", endedWithLiveToken, true},
		{"ended an hour ago", endedRecently, true},
		{"ended 25 hours ago, token expired an hour ago", endedJustOutsideWindow, false},
		{"ended 23 hours ago, token expired an hour ago", endedJustInsideWindow, true},
		{"live", live, true},
	} {
		if got := rowExists(t, ctx, db, sessionExists, c.id); got != c.want {
			t.Errorf("%s: session exists = %v, want %v", c.name, got, c.want)
		}
	}

	const challengeExists = `SELECT EXISTS (SELECT 1 FROM dbsc_challenges WHERE challenge_hash = $1)`
	for _, c := range []struct {
		name string
		hash []byte
		want bool
	}{
		{"unexpired challenge of a deleted session", cascadedChallenge, false},
		{"challenge expired 2 minutes ago", expiredChallenge, false},
		{"challenge expired 30 seconds ago", justExpiredChallenge, true},
		{"unexpired challenge", unexpiredChallenge, true},
	} {
		if got := rowExists(t, ctx, db, challengeExists, c.hash); got != c.want {
			t.Errorf("%s: challenge exists = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestRunner_AlertRuleRuns cleans the rule runs of all orgs, a deleted one included, in
// batches smaller than their number, and logs how many it deleted. The instance's window
// applies to every org: a tier override does not lengthen it. A run with no time left goes
// on with this table.
func TestRunner_AlertRuleRuns(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now()
	expired, recent := now.Add(-(30*24+1)*time.Hour), now.Add(-(30*24-1)*time.Hour)
	var kept []uuid.UUID
	for _, name := range []string{"LiveOrg", "OverrideOrg", "DeletedOrg"} {
		org := db.MustCreateOrg(t, ctx, name)
		rule := db.MustCreateAlertRule(t, ctx, org.ID, "rule")
		db.MustRecordRuleRun(t, ctx, org.ID, rule.ID, "complete", expired)
		db.MustRecordRuleRun(t, ctx, org.ID, rule.ID, "running", expired)
		kept = append(kept, db.MustRecordRuleRun(t, ctx, org.ID, rule.ID, "complete", recent))
	}
	if _, err := db.Pool().Exec(ctx, `UPDATE organizations SET
		tier_overrides = CASE name WHEN 'OverrideOrg' THEN '{"retention_alert_rule_runs_days": 365}'::jsonb ELSE tier_overrides END,
		deleted_at = CASE name WHEN 'DeletedOrg' THEN now() END`); err != nil {
		t.Fatalf("set override and delete org: %v", err)
	}

	cfg := defaultConfig()
	cfg.BatchSize = 4
	cfg.MaxRuntimeSeconds = 0
	runner, _ := newTestRunner(t, db, cfg)
	next, err := runner.Run(ctx, retention.Progress{First: "alert_rule_runs"})
	if err != nil {
		t.Fatalf("Run with no time: %v", err)
	}
	if next.First != "alert_rule_runs" {
		t.Errorf("a run stopped before the rule runs continues with %q", next.First)
	}

	cfg.MaxRuntimeSeconds = 60
	runner, logs := newTestRunner(t, db, cfg)
	next, err = runner.Run(ctx, next)
	if err != nil || next.First != "" {
		t.Fatalf("Run = %+v, %v, want a finished cleanup", next, err)
	}
	var left []uuid.UUID
	if err := db.Pool().QueryRow(ctx, "SELECT array_agg(id ORDER BY id) FROM alert_rule_runs").Scan(&left); err != nil {
		t.Fatalf("read rule runs: %v", err)
	}
	slices.SortFunc(kept, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	if !slices.Equal(left, kept) {
		t.Errorf("runs left = %v, want the recent ones %v", left, kept)
	}
	var reported []any
	for _, record := range logs.JSONRecords(t, "msg", "retention cleanup completed") {
		if record["table"] == "alert_rule_runs" {
			reported = append(reported, record["deleted"])
		}
	}
	if !slices.Equal(reported, []any{6.0}) {
		t.Errorf("deleted counts logged for alert_rule_runs = %v, want one of 6", reported)
	}
}
