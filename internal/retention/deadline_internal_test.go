// ABOUTME: Unit tests of the retention runner's per-table loop against its max runtime deadline.
// ABOUTME: They set the runner's clock directly, so they are in the runner's own package.
package retention

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// TestCleanupTable_Deadline checks that a table's cleanup stops without deleting
// anything once the clock has reached the deadline, and runs while it is before it.
func TestCleanupTable_Deadline(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name      string
		deadline  time.Time
		wantCalls int
		wantWarn  bool
	}{
		{"clock at the deadline", now, 0, true},
		{"clock after the deadline", now.Add(-time.Nanosecond), 0, true},
		{"clock before the deadline", now.Add(time.Nanosecond), 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			r := &Runner{
				cfg: Config{BatchSize: 10},
				log: slog.New(slog.NewTextHandler(&logs, nil)),
				now: func() time.Time { return now },
			}
			calls := 0
			r.cleanupTable(context.Background(), "test_table", c.deadline, func(context.Context, time.Time, int) (int64, error) {
				calls++
				return 0, nil
			}, now)
			if calls != c.wantCalls {
				t.Errorf("delete batches run = %d, want %d", calls, c.wantCalls)
			}
			const warn = `level=WARN msg="retention max runtime reached, stopping" table=test_table deleted_so_far=0`
			if got := strings.Contains(logs.String(), warn); got != c.wantWarn {
				t.Errorf("max runtime warning logged = %v, want %v; logs: %s", got, c.wantWarn, logs.String())
			}
		})
	}
}
