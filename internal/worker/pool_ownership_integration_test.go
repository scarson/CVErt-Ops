// ABOUTME: Integration tests for how the pool records a job's outcome in job_queue.
// ABOUTME: Covers a job reclaimed while it ran, and a job that continues over several runs.
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestProcessOne_JobReclaimedWhileRunning is not parallel: it captures the process's
// default logger to check the warning.
func TestProcessOne_JobReclaimedWhileRunning(t *testing.T) {
	for name, handlerErr := range map[string]error{
		"success": nil, "failure": errors.New("late failure"), "continued": ContinueWith(json.RawMessage(`{"late":true}`)),
	} {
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

// TestProcessOne_ContinuesJob runs one job over three runs, the second of which fails: the
// failed run is repeated from its own payload, and progress restores the attempts.
func TestProcessOne_ContinuesJob(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := t.Context()
	jobID, err := tdb.EnqueueJob(ctx, "steps", 0, json.RawMessage(`{"step":0}`), nil, 2, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	var steps []int
	p := New(tdb.Store)
	p.Register("steps", func(_ context.Context, payload json.RawMessage) error {
		var in struct {
			Step int `json:"step"`
		}
		if err := json.Unmarshal(payload, &in); err != nil {
			return err
		}
		steps = append(steps, in.Step)
		switch len(steps) {
		case 1:
			return ContinueWith(json.RawMessage(`{"step":1}`))
		case 2:
			return errors.New("interrupted")
		case 3:
			return ContinueWith(json.RawMessage(`{"step":2}`))
		case 4:
			return errors.New("interrupted")
		}
		return nil
	})
	for range 5 {
		p.processOne(ctx, "steps")
		// A failed run waits before its next attempt.
		if _, err := tdb.DB().ExecContext(ctx, "UPDATE job_queue SET run_after = now() WHERE id = $1", jobID); err != nil {
			t.Fatalf("make the job due: %v", err)
		}
	}
	if want := []int{0, 1, 1, 2, 2}; !slices.Equal(steps, want) {
		t.Errorf("runs started from steps %v, want %v", steps, want)
	}
	var status string
	if err := tdb.DB().QueryRowContext(ctx, "SELECT status FROM job_queue WHERE id = $1", jobID).Scan(&status); err != nil {
		t.Fatalf("read job: %v", err)
	}
	if status != "succeeded" {
		t.Errorf("status = %q, want succeeded", status)
	}
}
