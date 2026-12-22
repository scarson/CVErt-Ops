// ABOUTME: Bug fix tests for retention Runner.Run error propagation.
// ABOUTME: Verifies Run returns context.Canceled when context is cancelled.
package retention_test

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"testing"

	"github.com/scarson/cvert-ops/internal/retention"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// cancelWhenLogged is a log that calls cancel once a record contains text.
type cancelWhenLogged struct {
	*testutil.CapturedLog
	text   string
	cancel context.CancelFunc
}

func (c cancelWhenLogged) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(c.text)) {
		c.cancel()
	}
	return c.CapturedLog.Write(p)
}

// TestRunnerRun_ReturnsCancelledContextError cancels the run once it has started and
// before it cleans the first table.
func TestRunnerRun_ReturnsCancelledContextError(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logs := &testutil.CapturedLog{}
	runner := retention.NewRunner(db.Store, defaultConfig(), slog.New(slog.NewJSONHandler(
		cancelWhenLogged{CapturedLog: logs, text: "retention cleanup started", cancel: cancel}, nil)))
	_, err := runner.Run(ctx, retention.Progress{})
	if err == nil {
		t.Fatal("expected error from cancelled context, got nil")
	}
	if err != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	// The first table stops at its first check, and Run goes on to no other.
	if got := loggedTables(t, logs, "WARN", "retention context cancelled"); !slices.Equal(got, []string{"cve_raw_payloads"}) {
		t.Errorf("context-cancelled warnings for tables %v, want only the first table's", got)
	}
}
