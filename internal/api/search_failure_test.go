// ABOUTME: Tests of the answer to a search by rule conditions whose query runs past the statement timeout.
// ABOUTME: A saved search and a natural-language search both answer a typed 503, as a dry-run does.
package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/scarson/cvert-ops/internal/ai"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestSearches_StatementTimeoutAnswersTimeLimit drives a real PostgreSQL statement timeout:
// another transaction holds an exclusive lock on cves, so the query waits until it is cancelled.
// Not parallel: it replaces the default logger.
func TestSearches_StatementTimeoutAnswersTimeLimit(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	o := newOrgAPI(t)
	o.srv.llm = ai.NewMockClient()
	searchID := member(t, o.must(t, http.MethodPost, "/saved-searches",
		`{"name":"s","query_json":{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"high"}]}}`, http.StatusCreated), "id")

	ctx := t.Context()
	lock, err := o.db.Pool().Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire the locking connection: %v", err)
	}
	defer lock.Release()
	if _, err := lock.Exec(ctx, "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET statement_timeout = 500', current_database()); END $$"); err != nil {
		t.Fatalf("set the statement timeout: %v", err)
	}
	o.db.Pool().Reset() // later connections take the setting
	tx, err := lock.Begin(ctx)
	if err != nil {
		t.Fatalf("begin the locking transaction: %v", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, "LOCK TABLE cves IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatalf("lock cves: %v", err)
	}

	for path, body := range map[string]string{
		"/saved-searches/" + searchID + "/execute": "",
		"/ai/nl-search": `{"query":"critical vulnerabilities"}`,
	} {
		status, raw := o.call(t, o.owner, http.MethodPost, path, body)
		var problem struct{ Type, Detail string }
		if err := json.Unmarshal(raw, &problem); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
		if status != http.StatusServiceUnavailable || problem.Type != problemTypeSearchTimeLimit || problem.Detail == "" {
			t.Errorf("POST %s: got %d %s, want 503 with type %s", path, status, raw, problemTypeSearchTimeLimit)
		}
	}

	warnings := 0
	for _, record := range logs.JSONRecords(t, "org_id", o.orgID) {
		if record["level"] == "ERROR" {
			t.Errorf("logged an error: %v", record)
		}
		if record["msg"] == "search exceeded its time limit" && record["level"] == "WARN" {
			warnings++
		}
	}
	if warnings != 2 {
		t.Errorf("logged %d time limit warnings, want 2", warnings)
	}
}
