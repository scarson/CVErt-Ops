// ABOUTME: Unit tests for the waits between the runs of a failing digest report, and for a panic in a run.
// ABOUTME: Times are fixed values; no test waits.
package notify

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
)

func TestDigestRetries(t *testing.T) {
	t.Parallel()
	retries := digestRetries{}
	report, other := uuid.New(), uuid.New()
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	updatedAt := now.Add(-time.Hour)

	for i, minutes := range []int{1, 2, 4, 8, 16, 32, 60, 60} {
		want := time.Duration(minutes) * time.Minute
		updatedAt = updatedAt.Add(time.Minute) // a change does not restart the count
		if got := retries.failed(report, updatedAt, now); got != want {
			t.Fatalf("wait after failure %d = %v, want %v", i+1, got, want)
		}
		if got := retries.waiting(now.Add(want - time.Second)); !slices.Equal(got, []store.DigestSkip{{ReportID: report, UpdatedAt: updatedAt}}) {
			t.Errorf("reports waiting a second before the end of wait %d = %v, want the report as changed at %v", i+1, got, updatedAt)
		}
		now = now.Add(want)
		if got := retries.waiting(now); len(got) != 0 {
			t.Errorf("reports waiting at the end of wait %d = %v, want none", i+1, got)
		}
	}
	if got := retries.failed(other, updatedAt, now); got != time.Minute {
		t.Errorf("another report's first wait = %v, want a minute", got)
	}

	retries.waiting(now.Add(3 * time.Hour))
	if len(retries) != 0 {
		t.Errorf("%d reports are remembered long after they could run, want none", len(retries))
	}
}

// TestWorker_RunDigestReport_Panic runs a report without a run, which panics. A panic that
// left the digest's goroutine would end the process, and every process that ran the report.
func TestWorker_RunDigestReport_Panic(t *testing.T) {
	t.Parallel()
	w := NewWorker(&store.Store{}, nil, WorkerConfig{MaxConcurrentPerOrg: 1}, nil, "", nil)
	err := w.runDigestReport(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "panic: ") {
		t.Fatalf("error = %v, want the panic", err)
	}
}
