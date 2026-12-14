// ABOUTME: Test helpers for notify integration tests — org, alert rule, channel and fired event setup, event aging, alert batch reads and test triggers.
// ABOUTME: Mirrors the helpers in internal/store/*_test.go for the notify_test package.
package notify_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"

	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// mustCreateAlertRule creates a draft alert rule matching critical severity, or fatals
// the test.
func mustCreateAlertRule(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name string) *store.AlertRuleRow {
	t.Helper()
	return mustCreateAlertRuleWhere(t, s, ctx, orgID, name, `[{"field":"severity","operator":"eq","value":"critical"}]`)
}

// mustCreateAlertRuleWhere creates a draft alert rule with the given DSL conditions, all
// of which must hold, or fatals the test.
func mustCreateAlertRuleWhere(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name, conditions string) *store.AlertRuleRow {
	t.Helper()
	r, err := s.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{
		Name:       name,
		Logic:      "and",
		Conditions: json.RawMessage(conditions),
		Status:     "draft",
	})
	if err != nil {
		t.Fatalf("CreateAlertRule(%q): %v", name, err)
	}
	return r
}

// mustCreateActiveBoundRule creates an active alert rule bound to each of channelIDs, or
// fatals the test. An alert fan-out delivers only for such a rule: for a draft rule, or
// one with no bound channel, the claim retires the event's payload with no delivery.
func mustCreateActiveBoundRule(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name string, channelIDs ...uuid.UUID) *store.AlertRuleRow {
	t.Helper()
	return mustActivateAndBind(t, s, ctx, orgID, mustCreateAlertRule(t, s, ctx, orgID, name), channelIDs...)
}

// mustActivateAndBind makes the rule active and binds it to each of channelIDs, or fatals
// the test, and returns the rule.
func mustActivateAndBind(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID uuid.UUID, r *store.AlertRuleRow, channelIDs ...uuid.UUID) *store.AlertRuleRow {
	t.Helper()
	if err := s.SetAlertRuleStatus(ctx, orgID, r.ID, "active"); err != nil {
		t.Fatalf("SetAlertRuleStatus(%q, active): %v", r.Name, err)
	}
	for _, chID := range channelIDs {
		if err := s.BindChannelToRule(ctx, r.ID, chID, orgID); err != nil {
			t.Fatalf("BindChannelToRule(%q, %s): %v", r.Name, chID, err)
		}
	}
	return r
}

// mustSnapshotPayload returns the delivery payload store.NewCVESnapshot builds from the
// ingested CVE's current row: the payload an evaluator reading the CVE now records.
func mustSnapshotPayload(t *testing.T, s *testutil.TestDB, ctx context.Context, cveID string) json.RawMessage {
	t.Helper()
	row, err := s.GetCVESnapshot(ctx, cveID)
	if err != nil || row == nil {
		t.Fatalf("GetCVESnapshot(%s) = %v, %v", cveID, row, err)
	}
	payload, err := json.Marshal(store.NewCVESnapshot(row.CveID, row.Severity, row.CvssV3Score, row.CvssV4Score,
		row.EpssScore, row.DescriptionPrimary.String, row.ExploitAvailable, row.InCisaKev))
	if err != nil {
		t.Fatalf("marshal snapshot of %s: %v", cveID, err)
	}
	return payload
}

// mustCurrentHash returns the CVE's material_hash in the form the candidate query reads
// it, COALESCE(material_hash, ”).
func mustCurrentHash(t *testing.T, s *testutil.TestDB, ctx context.Context, cveID string) string {
	t.Helper()
	var hash string
	if err := s.DB().QueryRowContext(ctx, `SELECT COALESCE(material_hash, '') FROM cves WHERE cve_id = $1`, cveID).Scan(&hash); err != nil {
		t.Fatalf("read material_hash of %s: %v", cveID, err)
	}
	return hash
}

// mustRecordFire records a fire of ruleID for the ingested CVE cveID at its current
// material_hash through RecordAlertEvent, with the delivery payload store.NewCVESnapshot
// builds from the CVE's current row, and returns the event's ID and the payload. It fatals
// the test unless an event was inserted or reopened with delivery enabled.
func mustRecordFire(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID, ruleID uuid.UUID, cveID string) (uuid.UUID, json.RawMessage) {
	t.Helper()
	payload := mustSnapshotPayload(t, s, ctx, cveID)
	id, suppressed, err := s.RecordAlertEvent(ctx, orgID, ruleID, cveID, mustCurrentHash(t, s, ctx, cveID), payload)
	if err != nil || id == uuid.Nil || suppressed {
		t.Fatalf("RecordAlertEvent(%s) = %v, suppressed %v, %v; want a fire with delivery enabled", cveID, id, suppressed, err)
	}
	return id, payload
}

// agedFireTime is a fire time well before orphan recovery's bound (the database's now()
// minus five minutes), set on events a recovery pass must not skip for their age.
var agedFireTime = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

// ageAlertEvents sets first_fired_at and last_fired_at of each event to agedFireTime, so
// recovery treats them as past its bound.
func ageAlertEvents(t *testing.T, s *testutil.TestDB, ctx context.Context, eventIDs ...uuid.UUID) {
	t.Helper()
	setFireTimes(t, s, ctx, agedFireTime, eventIDs...)
}

// setFireTimes sets first_fired_at and last_fired_at of each event to at.
func setFireTimes(t *testing.T, s *testutil.TestDB, ctx context.Context, at time.Time, eventIDs ...uuid.UUID) {
	t.Helper()
	res, err := s.DB().ExecContext(ctx,
		`UPDATE alert_events SET first_fired_at = $1, last_fired_at = $1 WHERE id = ANY($2::uuid[])`,
		at, pq.Array(eventIDs))
	if err != nil {
		t.Fatalf("set alert event fire times: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != int64(len(eventIDs)) {
		t.Fatalf("set fire times of %d alert events (%v), want %d", n, err, len(eventIDs))
	}
}

// orphanedEvents runs the recovery scan as a recovery pass does, from the zero cursor
// with the store's recovery bound, and returns the org ID of each event it returns, by
// event ID.
func orphanedEvents(t *testing.T, s *testutil.TestDB, ctx context.Context) map[uuid.UUID]uuid.UUID {
	t.Helper()
	bound, err := s.AlertRecoveryBound(ctx)
	if err != nil {
		t.Fatalf("AlertRecoveryBound: %v", err)
	}
	rows, err := s.OrphanedAlertEvents(ctx, time.Time{}, uuid.Nil, bound, 1000)
	if err != nil {
		t.Fatalf("OrphanedAlertEvents: %v", err)
	}
	got := make(map[uuid.UUID]uuid.UUID, len(rows))
	for _, row := range rows {
		got[row.ID] = row.OrgID
	}
	return got
}

// assertPayloadEqual checks that the event's stored fan-out payload is want.
func assertPayloadEqual(t *testing.T, s *testutil.TestDB, ctx context.Context, eventID uuid.UUID, want json.RawMessage, msg string) {
	t.Helper()
	got := storedFanoutPayload(t, s, ctx, eventID)
	if got == nil {
		t.Errorf("%s: event %s has no fan-out payload, want %s", msg, eventID, want)
		return
	}
	assert.JSONEq(t, string(want), string(got), "%s: event %s fan-out payload", msg, eventID)
}

// alertEventFlags returns whether the event is open (last_match_state) and whether its
// delivery is suppressed.
func alertEventFlags(t *testing.T, s *testutil.TestDB, ctx context.Context, eventID uuid.UUID) (open, suppressed bool) {
	t.Helper()
	if err := s.DB().QueryRowContext(ctx,
		`SELECT last_match_state, suppress_delivery FROM alert_events WHERE id = $1`, eventID).Scan(&open, &suppressed); err != nil {
		t.Fatalf("read state of event %s: %v", eventID, err)
	}
	return open, suppressed
}

// ruleDeliveryCount returns how many deliveries of any kind or status the rule has.
func ruleDeliveryCount(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID uuid.UUID) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRowContext(ctx,
		`SELECT count(*) FROM notification_deliveries WHERE rule_id = $1`, ruleID).Scan(&n); err != nil {
		t.Fatalf("count deliveries of rule %s: %v", ruleID, err)
	}
	return n
}

// installTrigger creates the PL/pgSQL function test_<name>, whose body is the statements
// in body, and a trigger of the same name on table that runs it: CREATE TRIGGER
// test_<name> <when> ON <table> <scope> EXECUTE FUNCTION test_<name>(), where when is for
// example "BEFORE INSERT" and scope "FOR EACH STATEMENT". It returns a function that drops
// both; the test's cleanup drops them if the test has not.
func installTrigger(t *testing.T, ctx context.Context, s *testutil.TestDB, name, when, table, scope, body string) (drop func()) {
	t.Helper()
	fn := "test_" + name
	for _, ddl := range []string{
		fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			%s
		END
		$$`, fn, body),
		fmt.Sprintf(`CREATE TRIGGER %s %s ON %s %s EXECUTE FUNCTION %s()`, fn, when, table, scope, fn),
	} {
		if _, err := s.DB().ExecContext(ctx, ddl); err != nil {
			t.Fatalf("create trigger %s: %v", fn, err)
		}
	}
	var once sync.Once
	drop = func() {
		once.Do(func() {
			for _, ddl := range []string{
				fmt.Sprintf(`DROP TRIGGER %s ON %s`, fn, table),
				fmt.Sprintf(`DROP FUNCTION %s()`, fn),
			} {
				if _, err := s.DB().ExecContext(context.Background(), ddl); err != nil {
					t.Errorf("drop trigger %s: %v", fn, err)
				}
			}
		})
	}
	t.Cleanup(drop)
	return drop
}

// storedFanoutPayload returns the event's fanout_payload, or nil when it is null.
func storedFanoutPayload(t *testing.T, s *testutil.TestDB, ctx context.Context, eventID uuid.UUID) json.RawMessage {
	t.Helper()
	var raw []byte
	if err := s.DB().QueryRowContext(ctx, `SELECT fanout_payload FROM alert_events WHERE id = $1`, eventID).Scan(&raw); err != nil {
		t.Fatalf("read fanout_payload of event %s: %v", eventID, err)
	}
	return raw
}

// alertBatchEntries returns the payload entries of every alert delivery of the rule to
// chanID, in delivery creation order and entry order.
func alertBatchEntries(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID, chanID uuid.UUID) []json.RawMessage {
	t.Helper()
	rows, err := s.DB().QueryContext(ctx,
		`SELECT payload FROM notification_deliveries
		 WHERE rule_id = $1 AND channel_id = $2 AND kind = 'alert' ORDER BY created_at, id`, ruleID, chanID)
	if err != nil {
		t.Fatalf("query alert deliveries: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var entries []json.RawMessage
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatalf("scan alert delivery: %v", err)
		}
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			t.Fatalf("unmarshal alert delivery payload %s: %v", raw, err)
		}
		entries = append(entries, items...)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate alert deliveries: %v", err)
	}
	return entries
}

// assertBatchEntries checks that the rule's alert deliveries to chanID hold exactly want,
// entry by entry.
func assertBatchEntries(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID, chanID uuid.UUID, want ...json.RawMessage) {
	t.Helper()
	got := alertBatchEntries(t, s, ctx, ruleID, chanID)
	if len(got) != len(want) {
		t.Fatalf("channel %s: alert batch entries %s, want %d entries %s", chanID, got, len(want), want)
	}
	for i := range want {
		assert.JSONEq(t, string(want[i]), string(got[i]), "channel %s: alert batch entry %d", chanID, i)
	}
}

// mustCreateNotificationChannel creates a webhook notification channel or fatals the test.
func mustCreateNotificationChannel(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name string) (uuid.UUID, string) {
	t.Helper()
	cfg, _ := json.Marshal(map[string]string{"url": "https://example.com/hook"})
	row, secret, err := notify.CreateChannel(s, ctx, orgID, name, "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel(%q): %v", name, err)
	}
	return row.ID, secret
}
