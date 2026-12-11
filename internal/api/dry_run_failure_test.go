// ABOUTME: Unit tests for how a failed alert-rule dry-run evaluation is answered.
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
