// ABOUTME: Test helper that gives each retention Runner its own JSON log buffer.
// ABOUTME: A test's warnings and errors are checked against the messages it names, so none reach the test output unasserted.
package retention_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"slices"
	"testing"

	"github.com/scarson/cvert-ops/internal/retention"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// globalTables are the tables Run cleans before the tier-gated ones, in its order.
var globalTables = []string{
	"cve_raw_payloads", "feed_fetch_log", "job_queue", "refresh_tokens", "dbsc_challenges",
	"browser_sessions", "ai_request_log", "ai_cache", "ai_usage_counters", "security_events",
	"watchlist_items", "password_reset_tokens", "email_verification_tokens", "org_invitations",
}

// newTestRunner returns a Runner for db that logs as JSON to the returned buffer,
// which holds this test's records alone. When the test ends, a record at WARN or
// above whose message is not one of expected fails it: a test that means to cause a
// warning or an error names its message.
func newTestRunner(t *testing.T, db *testutil.TestDB, cfg retention.Config, expected ...string) (*retention.Runner, *testutil.CapturedLog) {
	t.Helper()
	logs := &testutil.CapturedLog{}
	runner := retention.NewRunner(db.Store, cfg, slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		for _, r := range logRecords(t, logs) {
			level, _ := r["level"].(string)
			msg, _ := r["msg"].(string)
			if (level == "WARN" || level == "ERROR") && !slices.Contains(expected, msg) {
				t.Errorf("unexpected %s record %q: %v", level, msg, r)
			}
		}
	})
	return runner, logs
}

// logRecords decodes every JSON record in logs.
func logRecords(t *testing.T, logs *testutil.CapturedLog) []map[string]any {
	t.Helper()
	var records []map[string]any
	for line := range bytes.Lines(logs.Bytes()) {
		var r map[string]any
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatalf("decode log record %q: %v", line, err)
		}
		records = append(records, r)
	}
	return records
}

// loggedTables returns the table attribute of each record with message msg, in order.
// A record with msg at any level other than level fails the test.
func loggedTables(t *testing.T, logs *testutil.CapturedLog, level, msg string) []string {
	t.Helper()
	var tables []string
	for _, r := range logs.JSONRecords(t, "msg", msg) {
		if got, _ := r["level"].(string); got != level {
			t.Errorf("record %q logged at %s, want %s: %v", msg, got, level, r)
		}
		table, _ := r["table"].(string)
		tables = append(tables, table)
	}
	return tables
}
