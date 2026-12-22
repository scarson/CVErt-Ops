// ABOUTME: Tests that a digest run holds its org's suspension steady: the run's claim share-locks the
// ABOUTME: org row, so a concurrent suspend waits until the run's transaction ends.
package store_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestRunDueDigest_SuspendWaitsForRun(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "DigestLockOrg")
	if _, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "DigestLockReport",
		ScheduledTime: "10:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(-1 * time.Hour),
		Status:        "active",
	}); err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}

	inRun := make(chan bool, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseRun := func() { releaseOnce.Do(func() { close(release) }) }
	// A failing test still ends the run, so its transaction does not outlive the test.
	t.Cleanup(releaseRun)
	runDone := make(chan error, 1)
	go func() {
		_, err := s.RunDueDigest(ctx, nil, func(run *store.DigestRun) error {
			if err := run.Claim(ctx); err != nil {
				return err
			}
			inRun <- run.OrgSuspended
			<-release
			return nil
		})
		runDone <- err
	}()
	select {
	case suspended := <-inRun:
		if suspended {
			t.Fatalf("run saw the org suspended before any suspend")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("digest run did not start")
	}

	suspendDone := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		_, err := s.DB().ExecContext(ctx, `UPDATE organizations SET suspended_at = now() WHERE id = $1`, org.ID)
		suspendDone <- err
	}()
	// The suspend waits on the run's share lock; it fails the test if it returns first.
	s.WaitForLockWait(t, ctx, "UPDATE organizations SET suspended_at", finished)

	releaseRun()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("RunDueDigest: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("digest run did not finish")
	}
	select {
	case err := <-suspendDone:
		if err != nil {
			t.Fatalf("suspend: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("suspend did not finish after the run's transaction ended")
	}
}
