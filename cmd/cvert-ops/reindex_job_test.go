// ABOUTME: End-to-end test of the system_reindex job: queued job → worker pool → rebuilt search index.
// ABOUTME: Proves the queue the admin API enqueues on has a consuming handler that completes.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/worker"
)

func TestSearchReindexJob_RunsAndRebuildsIndex(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()

	cveID := "CVE-2024-99960"
	desc := "Deserialization flaw in message broker"
	if err := merge.Ingest(ctx, tdb.Store, feed.CanonicalPatch{
		CVEID:              cveID,
		Status:             "published",
		DescriptionPrimary: &desc,
		AffectedPackages:   []feed.AffectedPackage{{Ecosystem: "maven", PackageName: "broker-core"}},
	}, "nvd"); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	var want string
	if err := tdb.DB().QueryRowContext(ctx,
		"SELECT fts_document::text FROM cve_search_index WHERE cve_id = $1", cveID,
	).Scan(&want); err != nil {
		t.Fatalf("read fts_document: %v", err)
	}
	if _, err := tdb.DB().ExecContext(ctx, "DELETE FROM cve_search_index WHERE cve_id = $1", cveID); err != nil {
		t.Fatalf("delete index row: %v", err)
	}

	// Enqueue exactly as POST /api/v1/admin/reindex does.
	lockKey := "system:reindex"
	jobID, err := tdb.EnqueueJob(ctx, merge.SearchReindexQueue, 0, json.RawMessage(`{}`), &lockKey, merge.SearchReindexMaxAttempts, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	// Register handlers through the same function serve and worker use, so a
	// missing production registration fails this test.
	pool := worker.New(tdb.Store)
	registerMaintenanceJobs(pool, tdb.Store, &config.Config{}) //nolint:exhaustruct // test: no retention job is enqueued
	poolCtx, stopPool := context.WithCancel(ctx)
	poolDone := make(chan struct{})
	go func() {
		pool.Start(poolCtx)
		close(poolDone)
	}()
	t.Cleanup(func() {
		stopPool()
		<-poolDone
	})

	deadline := time.Now().Add(30 * time.Second)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var status string
	for {
		if err := tdb.DB().QueryRowContext(ctx,
			"SELECT status FROM job_queue WHERE id = $1", jobID,
		).Scan(&status); err != nil {
			t.Fatalf("read job status: %v", err)
		}
		if status != "pending" && status != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("job still %q after 30s", status)
		}
		<-ticker.C
	}
	if status != "succeeded" {
		t.Fatalf("job status = %q, want succeeded", status)
	}

	var got string
	err = tdb.DB().QueryRowContext(ctx,
		"SELECT fts_document::text FROM cve_search_index WHERE cve_id = $1", cveID,
	).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		t.Fatal("search index row not rebuilt")
	}
	if err != nil {
		t.Fatalf("read rebuilt fts_document: %v", err)
	}
	if got != want {
		t.Errorf("rebuilt fts_document:\n got  %s\n want %s", got, want)
	}
}

// TestSearchReindexHandler_SavesProgress runs the handler with a slice that ends after one
// batch: it must ask for another run from its progress, and finish from there.
func TestSearchReindexHandler_SavesProgress(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := t.Context()
	desc := "Race in session cache"
	if err := merge.Ingest(ctx, tdb.Store, feed.CanonicalPatch{
		CVEID: "CVE-2024-99961", Status: "published", DescriptionPrimary: &desc,
	}, "nvd"); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	jobID, err := tdb.EnqueueJob(ctx, merge.SearchReindexQueue, 0, json.RawMessage(`{}`), nil, 1, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	poolCtx, stopPool := context.WithCancel(ctx)
	defer stopPool()
	handler := searchReindexHandler(tdb.Store, 0)
	payloads := make(chan string, 2)
	pool := worker.New(tdb.Store)
	pool.Register(merge.SearchReindexQueue, func(ctx context.Context, payload json.RawMessage) error {
		select {
		case payloads <- string(payload):
		default: // a third run: progress was lost
			stopPool()
			return nil
		}
		err := handler(ctx, payload)
		if err == nil {
			stopPool()
		}
		return err
	})
	pool.Start(poolCtx) // returns once the finished rebuild has stopped it
	close(payloads)
	var got []string
	for p := range payloads {
		got = append(got, p)
	}
	if want := []string{`{}`, `{"after": "CVE-2024-99961", "rebuilt": 1}`}; !slices.Equal(got, want) {
		t.Errorf("runs started from %q, want %q", got, want)
	}
	var status string
	if err := tdb.DB().QueryRowContext(ctx, "SELECT status FROM job_queue WHERE id = $1", jobID).Scan(&status); err != nil {
		t.Fatalf("read job: %v", err)
	}
	if status != "succeeded" {
		t.Errorf("job status = %q, want succeeded", status)
	}
}
