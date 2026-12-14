// ABOUTME: Bug fix tests for retention Runner.Run error propagation.
// ABOUTME: Verifies Run returns context.Canceled when context is cancelled.
package retention_test

import (
	"context"
	"slices"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestRunnerRun_ReturnsCancelledContextError(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	cfg := defaultConfig()
	runner, logs := newTestRunner(t, db, cfg, "retention context cancelled")
	err := runner.Run(ctx)
	if err == nil {
		t.Fatal("expected error from cancelled context, got nil")
	}
	if err != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	// Each global table stops at its first check, and Run returns before the
	// tier-gated tables.
	if got := loggedTables(t, logs, "WARN", "retention context cancelled"); !slices.Equal(got, globalTables) {
		t.Errorf("context-cancelled warnings for tables %v, want %v", got, globalTables)
	}
}
