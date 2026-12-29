// ABOUTME: Runs the package assessment job through the maintenance worker.
// ABOUTME: Checks the queue registration shared by serve and worker.
package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/worker"
)

func TestAssessmentJob(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	db.MustIngest(t, ctx, testutil.DjangoAdvisory(), "osv")
	if _, err := db.DB().ExecContext(ctx, "UPDATE cve_affected_packages SET unassessed_versions=NULL"); err != nil {
		t.Fatal(err)
	}
	id, err := db.EnqueueJob(ctx, "system_assess_versions", 0, json.RawMessage(`{}`), nil, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	pool := worker.New(db.Store)
	registerMaintenanceJobs(pool, db.Store, new(config.Config))
	stopped := make(chan struct{})
	go func() { pool.Start(ctx); close(stopped) }()
	defer func() { cancel(); <-stopped }()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		var status string
		var count int
		if err := db.DB().QueryRowContext(ctx, `SELECT status,(SELECT count(*) FROM cve_affected_packages WHERE unassessed_versions='unsupported') FROM job_queue WHERE id=$1`, id).Scan(&status, &count); err != nil {
			t.Fatal(err)
		}
		if status == "succeeded" && count == len(testutil.DjangoAdvisory().AffectedPackages) {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("job %s, %d marked", status, count)
		case <-ticker.C:
		}
	}
}
