// ABOUTME: Tests for how a failed alert-rule dry-run evaluation is answered, unit and through both routes with a real statement timeout.
// ABOUTME: The time limit answers a typed 503 and logs a warning; a cancelled request logs at Info, any other failure an error, and both answer 500.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestWriteDryRunFailure(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	orgID := uuid.New()
	tests := []struct {
		name       string
		err        error
		clientGone bool // the request's context is cancelled, as when the client disconnects
		want       int
		wantType   string
		wantLevel  string
		wantMsg    string
	}{
		{"time limit", fmt.Errorf("query candidates: %w", alert.ErrDryRunTimeLimit), false,
			http.StatusServiceUnavailable, problemTypeDryRunTimeLimit, "WARN", "dry-run exceeded its time limit"},
		{"other error", errors.New("connection refused"), false,
			http.StatusInternalServerError, "", "ERROR", "dry-run evaluation"},
		{"client went away", fmt.Errorf("dry-run: %w", context.Canceled), true,
			http.StatusInternalServerError, "", "INFO", "dry-run ended: the request was cancelled"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			ctx := logpkg.Enrich(context.WithValue(t.Context(), ctxOrgID, orgID), "request_id", t.Name())
			if tc.clientGone {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dry-run", nil)
			writeDryRunFailure(rec, req, tc.err)

			if rec.Code != tc.want {
				t.Fatalf("got %d, want %d", rec.Code, tc.want)
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("Content-Type = %q, want application/problem+json", ct)
			}
			var problem struct {
				Type   string `json:"type"`
				Status int    `json:"status"`
				Detail string `json:"detail"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if problem.Type != tc.wantType {
				t.Errorf("type = %q, want %q", problem.Type, tc.wantType)
			}
			if problem.Status != tc.want {
				t.Errorf("status member = %d, want %d", problem.Status, tc.want)
			}
			if problem.Detail == "" {
				t.Error("problem has no detail")
			}

			records := logs.JSONRecords(t, "request_id", t.Name())
			if len(records) != 1 {
				t.Fatalf("logged %d records for this request, want 1: %v", len(records), records)
			}
			line := records[0]
			if line["level"] != tc.wantLevel || line["msg"] != tc.wantMsg || line["error"] != tc.err.Error() {
				t.Errorf("log = %v, want level %s, msg %q, error %q", line, tc.wantLevel, tc.wantMsg, tc.err.Error())
			}
			if line["org_id"] != orgID.String() {
				t.Errorf("log org_id = %v, want %s", line["org_id"], orgID)
			}
		})
	}
}

// TestWriteDryRunFailure_SlotsBusy checks that a dry-run with no free slot answers a
// typed 503 with Retry-After: 1.
func TestWriteDryRunFailure_SlotsBusy(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/dry-run", nil)
	writeDryRunFailure(rec, req, errDryRunSlotsBusy)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d, want 503", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After = %q, want 1", got)
	}
	var problem struct {
		Type   string `json:"type"`
		Status int    `json:"status"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem.Type != "urn:cvert:error:dry_run_busy" || problem.Status != http.StatusServiceUnavailable || problem.Detail == "" {
		t.Errorf("problem = %+v, want type urn:cvert:error:dry_run_busy, status 503 and a detail", problem)
	}
}

// TestDryRun_StatementTimeoutAnswersTimeLimit drives a real PostgreSQL statement
// timeout through both dry-run routes. Another transaction holds an exclusive lock on
// cves, so each route's candidate query waits until the dry-run's 10-second statement
// timeout cancels it. The routes run as parallel subtests, so the test takes about 10
// s, and each request has a 30-second client timeout, so a dry-run that does not apply
// its statement timeout fails instead of hanging. Not parallel: it replaces the
// default logger to check each time limit is logged as a warning, not as an error.
func TestDryRun_StatementTimeoutAnswersTimeLimit(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	f := newDryRunFixture(t)
	ctx := context.Background()
	savedPath := "/alert-rules/" + f.createRule(t, highScoreRule) + "/dry-run"

	lock, err := f.db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin lock tx: %v", err)
	}
	defer lock.Rollback() //nolint:errcheck
	if _, err := lock.ExecContext(ctx, "LOCK TABLE cves IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatalf("lock cves: %v", err)
	}

	// dbNow reads the database server's clock, the clock the statement timeout runs on,
	// through a pool connection other than the one holding the lock; clock_timestamp
	// reads no table, so the lock does not hold it up. The test process's clock runs
	// on another host and can drift from it, so the wait is measured on this one.
	dbNow := func(t *testing.T) time.Time {
		t.Helper()
		readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var now time.Time
		if err := f.db.DB().QueryRowContext(readCtx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			t.Fatalf("read the database clock: %v", err)
		}
		return now
	}

	client := *f.ts.Client()
	client.Timeout = 30 * time.Second
	t.Run("routes", func(t *testing.T) {
		for name, call := range map[string][2]string{
			"saved":   {savedPath, `{"lookback_days":30}`},
			"unsaved": {"/alert-rules/dry-run", `{` + highScoreConditions + `,"lookback_days":30}`},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				// The readings bracket the request: the first completes before it is
				// sent and the second starts after its answer, so, provided the database
				// clock does not step backwards, their difference includes the whole
				// statement timeout.
				start := dbNow(t)
				status, _, raw := f.postWith(t, &client, f.token, f.orgID, call[0], call[1])
				elapsed := dbNow(t).Sub(start)
				var problem struct {
					Type string `json:"type"`
				}
				if err := json.Unmarshal(raw, &problem); err != nil {
					t.Fatalf("decode problem %s: %v", raw, err)
				}
				if status != http.StatusServiceUnavailable || problem.Type != problemTypeDryRunTimeLimit {
					t.Errorf("got %d %s, want 503 with type %s", status, raw, problemTypeDryRunTimeLimit)
				}
				if elapsed < 10*time.Second {
					t.Errorf("answered after %s on the database clock, want at least the 10 s statement timeout", elapsed)
				}
			})
		}
	})
	if err := lock.Rollback(); err != nil {
		t.Fatalf("release the lock on cves: %v", err)
	}

	// One warning per route, and nothing logged at error level.
	warnings := 0
	for line := range bytes.Lines(logs.Bytes()) {
		var entry struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
			OrgID string `json:"org_id"`
		}
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		// This test's requests carry its org's ID; a record from another test's
		// leftover goroutine carries another org's ID or none.
		if entry.OrgID != f.orgID {
			continue
		}
		switch {
		case entry.Level == "ERROR":
			t.Errorf("logged an error: %s", line)
		case entry.Msg == "dry-run exceeded its time limit":
			if entry.Level != "WARN" || entry.OrgID != f.orgID {
				t.Errorf("time-limit log %s, want level WARN and org_id %s", line, f.orgID)
			}
			warnings++
		}
	}
	if warnings != 2 {
		t.Errorf("logged %d time-limit warnings, want 2", warnings)
	}
}
