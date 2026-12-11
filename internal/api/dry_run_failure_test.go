// ABOUTME: Unit tests for how a failed alert-rule dry-run evaluation is answered.
// ABOUTME: The dry-run time limit answers a typed 503 problem; any other failure is logged and answers 500.
package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/alert"
)

func TestWriteDryRunFailure(t *testing.T) {
	var logs bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })

	tests := []struct {
		name     string
		err      error
		want     int
		wantType string
		wantLog  bool
	}{
		{"time limit", fmt.Errorf("query candidates: %w", alert.ErrDryRunTimeLimit),
			http.StatusServiceUnavailable, problemTypeDryRunTimeLimit, false},
		{"other error", errors.New("connection refused"), http.StatusInternalServerError, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/dry-run", nil)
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
			if logged := strings.Contains(logs.String(), tc.err.Error()); logged != tc.wantLog {
				t.Errorf("error logged = %v, want %v; logs: %s", logged, tc.wantLog, logs.String())
			}
		})
	}
}
