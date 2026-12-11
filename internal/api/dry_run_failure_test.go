// ABOUTME: Tests for how a failed alert-rule dry-run evaluation is answered, unit and through both routes with a real statement timeout.
// ABOUTME: The time limit answers a typed 503 and logs a warning; a cancelled request logs at Info, any other failure an error, and both answer 500.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
)

func TestWriteDryRunFailure(t *testing.T) {
	var logs bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })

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
			logs.Reset()
			rec := httptest.NewRecorder()
			ctx := context.WithValue(t.Context(), ctxOrgID, orgID)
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

			var line struct {
				Level string `json:"level"`
				Msg   string `json:"msg"`
				Error string `json:"error"`
				OrgID string `json:"org_id"`
			}
			if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
				t.Fatalf("decode log line %q: %v", logs.String(), err)
			}
			if line.Level != tc.wantLevel || line.Msg != tc.wantMsg || line.Error != tc.err.Error() {
				t.Errorf("log = %+v, want level %s, msg %q, error %q", line, tc.wantLevel, tc.wantMsg, tc.err.Error())
			}
			if line.OrgID != orgID.String() {
				t.Errorf("log org_id = %q, want %s", line.OrgID, orgID)
			}
		})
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
	var logs bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })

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

	client := *f.ts.Client()
	client.Timeout = 30 * time.Second
	t.Run("routes", func(t *testing.T) {
		for name, call := range map[string][2]string{
			"saved":   {savedPath, `{"lookback_days":30}`},
			"unsaved": {"/alert-rules/dry-run", `{` + highScoreConditions + `,"lookback_days":30}`},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				start := time.Now()
				status, _, raw := f.postWith(t, &client, f.token, f.orgID, call[0], call[1])
				elapsed := time.Since(start)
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
					t.Errorf("answered after %s, want at least the 10 s statement timeout", elapsed)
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
