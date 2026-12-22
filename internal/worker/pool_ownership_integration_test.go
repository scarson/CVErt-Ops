// ABOUTME: Integration test for a worker that finishes a job after stale recovery took it away.
// ABOUTME: The outcome must be logged as discarded and must not change the job another worker holds.
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestProcessOne_JobReclaimedWhileRunning is not parallel: it captures the process's
// default logger to check the warning.
func TestProcessOne_JobReclaimedWhileRunning(t *testing.T) {
	for name, handlerErr := range map[string]error{"success": nil, "failure": errors.New("late failure")} {
		t.Run(name, func(t *testing.T) {
			tdb := testutil.NewTestDB(t)
			ctx := t.Context()
			due := time.Now().Add(-time.Hour)
			jobID, err := tdb.EnqueueJob(ctx, "q", 0, json.RawMessage(`{}`), nil, 3, &due)
			if err != nil {
				t.Fatalf("EnqueueJob: %v", err)
			}

			p := New(tdb.Store)
			p.Register("q", func(ctx context.Context, _ json.RawMessage) error {
				if _, err := tdb.DB().ExecContext(ctx,
					"UPDATE job_queue SET locked_at = now() - interval '1 hour' WHERE id = $1", jobID); err != nil {
					t.Errorf("backdate locked_at: %v", err)
				}
				if n, err := tdb.RecoverStaleJobs(ctx, staleThreshold); err != nil || n != 1 {
					t.Errorf("RecoverStaleJobs = %d, %v; want 1", n, err)
				}
				if job, err := tdb.ClaimJob(ctx, "q", "second-worker"); err != nil || job == nil {
					t.Errorf("second claim = %+v, %v; want the job", job, err)
				}
				return handlerErr
			})
			logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
			p.processOne(ctx, "q")

			var status, lockedBy string
			if err := tdb.DB().QueryRowContext(ctx,
				"SELECT status, COALESCE(locked_by, '') FROM job_queue WHERE id = $1", jobID,
			).Scan(&status, &lockedBy); err != nil {
				t.Fatalf("read job: %v", err)
			}
			if status != "running" || lockedBy != "second-worker" {
				t.Errorf("job = %s held by %q, want running held by the second worker", status, lockedBy)
			}
			warnings := logs.JSONRecords(t, "level", "WARN")
			if len(warnings) != 1 || warnings[0]["job_id"] != jobID.String() || warnings[0]["outcome"] != name {
				t.Errorf("warnings = %v, want one naming job %s and outcome %s", warnings, jobID, name)
			}
		})
	}
}
