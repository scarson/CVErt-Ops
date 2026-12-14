// ABOUTME: Test helpers for notify integration tests — org, alert rule, channel and fired event setup, event aging, and alert batch reads.
// ABOUTME: Mirrors the helpers in internal/store/*_test.go for the notify_test package.
package notify_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"

	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// mustCreateAlertRule creates an alert rule or fatals the test.
func mustCreateAlertRule(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name string) *store.AlertRuleRow {
	t.Helper()
	r, err := s.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{
		Name:       name,
		Logic:      "and",
		Conditions: json.RawMessage(`[{"field":"severity","operator":"eq","value":"critical"}]`),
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
	r := mustCreateAlertRule(t, s, ctx, orgID, name)
	if err := s.SetAlertRuleStatus(ctx, orgID, r.ID, "active"); err != nil {
		t.Fatalf("SetAlertRuleStatus(%q, active): %v", name, err)
	}
	for _, chID := range channelIDs {
		if err := s.BindChannelToRule(ctx, r.ID, chID, orgID); err != nil {
			t.Fatalf("BindChannelToRule(%q, %s): %v", name, chID, err)
		}
	}
	return r
}

// mustRecordFire records a fire of ruleID for the ingested CVE cveID through
// RecordAlertEvent, with the delivery payload store.NewCVESnapshot builds from the CVE's
// current row, and returns the event's ID and the payload. It fatals the test unless an
// event was inserted or reopened with delivery enabled.
func mustRecordFire(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID, ruleID uuid.UUID, cveID string) (uuid.UUID, json.RawMessage) {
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
	var hash string
	if err := s.DB().QueryRowContext(ctx, `SELECT COALESCE(material_hash, '') FROM cves WHERE cve_id = $1`, cveID).Scan(&hash); err != nil {
		t.Fatalf("read material_hash of %s: %v", cveID, err)
	}
	id, suppressed, err := s.RecordAlertEvent(ctx, orgID, ruleID, cveID, hash, payload)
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
	res, err := s.DB().ExecContext(ctx,
		`UPDATE alert_events SET first_fired_at = $1, last_fired_at = $1 WHERE id = ANY($2::uuid[])`,
		agedFireTime, pq.Array(eventIDs))
	if err != nil {
		t.Fatalf("age alert events: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != int64(len(eventIDs)) {
		t.Fatalf("aged %d alert events (%v), want %d", n, err, len(eventIDs))
	}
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
