// ABOUTME: Integration tests for RebuildSearchIndex against a real Postgres corpus.
// ABOUTME: Verifies missing and stale cve_search_index rows are rebuilt to match merge output.
package merge_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// ingestForReindex merges three CVEs with descriptions, CWEs and affected
// packages (unsorted, with a duplicate) and returns the fts_document text the
// merge pipeline wrote for each.
func ingestForReindex(t *testing.T, s *testutil.TestDB) map[string]string {
	t.Helper()
	ctx := context.Background()

	descs := map[string]string{
		"CVE-2024-99950": "Heap overflow in image decoder",
		"CVE-2024-99951": "SQL injection in admin console",
		"CVE-2024-99952": "Path traversal in archive extraction",
	}
	for id, desc := range descs {
		patch := feed.CanonicalPatch{
			CVEID:              id,
			Status:             "published",
			DescriptionPrimary: &desc,
			CWEIDs:             []string{"CWE-89", "CWE-22"},
			AffectedPackages: []feed.AffectedPackage{
				{Ecosystem: "pip", PackageName: "zlib-wrapper"},
				{Ecosystem: "npm", PackageName: "archiver"},
				{Ecosystem: "npm", PackageName: "zlib-wrapper"},
			},
		}
		if err := merge.Ingest(ctx, s.Store, patch, "nvd"); err != nil {
			t.Fatalf("Ingest %s: %v", id, err)
		}
	}

	want := make(map[string]string, len(descs))
	for id := range descs {
		want[id] = readFTSDocument(t, s, id)
	}
	return want
}

// rebuildSearchIndex rebuilds the whole index in one slice and returns the number of CVEs
// rebuilt.
func rebuildSearchIndex(ctx context.Context, s *testutil.TestDB, batchSize int32) (int, error) {
	progress, done, err := merge.RebuildSearchIndex(ctx, s.Store, batchSize, merge.RebuildProgress{}, time.Hour)
	if err == nil && !done {
		err = errors.New("rebuild stopped before the end of the corpus")
	}
	return progress.Rebuilt, err
}

func readFTSDocument(t *testing.T, s *testutil.TestDB, cveID string) string {
	t.Helper()
	var doc string
	if err := s.DB().QueryRowContext(context.Background(),
		"SELECT fts_document::text FROM cve_search_index WHERE cve_id = $1", cveID,
	).Scan(&doc); err != nil {
		t.Fatalf("read fts_document for %s: %v", cveID, err)
	}
	return doc
}

func TestRebuildSearchIndex_RestoresMissingAndStaleRows(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	want := ingestForReindex(t, s)

	// One row lost entirely, one row holding a tsvector that no longer
	// matches the CVE's text.
	if _, err := s.DB().ExecContext(ctx,
		"DELETE FROM cve_search_index WHERE cve_id = 'CVE-2024-99950'"); err != nil {
		t.Fatalf("delete index row: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx,
		"UPDATE cve_search_index SET fts_document = to_tsvector('english', 'stale') WHERE cve_id = 'CVE-2024-99951'"); err != nil {
		t.Fatalf("corrupt index row: %v", err)
	}

	// Batch size 2 forces the three CVEs across a batch boundary.
	n, err := rebuildSearchIndex(ctx, s, 2)
	if err != nil {
		t.Fatalf("RebuildSearchIndex: %v", err)
	}
	if n != len(want) {
		t.Errorf("RebuildSearchIndex processed %d CVEs, want %d", n, len(want))
	}

	for id, doc := range want {
		if got := readFTSDocument(t, s, id); got != doc {
			t.Errorf("%s fts_document after rebuild:\n got  %s\n want %s", id, got, doc)
		}
	}
}

// TestRebuildSearchIndex_PackageOrderIgnoresCollation verifies the rebuild
// orders package names the way merge does (bytewise), not by the database
// collation. Under a linguistic collation "alpha" sorts before "Zebra";
// bytewise, "Zebra" comes first.
func TestRebuildSearchIndex_PackageOrderIgnoresCollation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	if _, err := s.DB().ExecContext(ctx,
		`ALTER TABLE cve_affected_packages ALTER COLUMN package_name TYPE text COLLATE "en-US-x-icu"`); err != nil {
		t.Fatalf("set package_name collation: %v", err)
	}

	cveID := "CVE-2024-99953"
	desc := "Prototype pollution in object merge helper"
	if err := merge.Ingest(ctx, s.Store, feed.CanonicalPatch{
		CVEID:              cveID,
		Status:             "published",
		DescriptionPrimary: &desc,
		AffectedPackages: []feed.AffectedPackage{
			{Ecosystem: "npm", PackageName: "alpha"},
			{Ecosystem: "npm", PackageName: "Zebra"},
		},
	}, "nvd"); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	want := readFTSDocument(t, s, cveID)

	if _, err := rebuildSearchIndex(ctx, s, 100); err != nil {
		t.Fatalf("RebuildSearchIndex: %v", err)
	}
	if got := readFTSDocument(t, s, cveID); got != want {
		t.Errorf("fts_document changed by rebuild under en-US collation:\n got  %s\n want %s", got, want)
	}
}

// TestRebuildSearchIndex_RetriesBatchAfterDeadlock reproduces the lock cycle a
// late-binding PK migration can form with a rebuild batch: merge holds the
// destination CVE's lock and then asks for the source ID's lock, while the
// batch holds the source's lock and waits for the destination's. Postgres
// aborts the rebuild's transaction; the rebuild must retry the batch rather
// than fail the whole job.
func TestRebuildSearchIndex_RetriesBatchAfterDeadlock(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	want := ingestForReindex(t, s)

	// The batch takes locks in ascending key order, so it takes lowID first.
	lowID, highID := "CVE-2024-99950", "CVE-2024-99951"
	if merge.CVEAdvisoryKey(lowID) > merge.CVEAdvisoryKey(highID) {
		lowID, highID = highID, lowID
	}

	// Postgres checks a waiting backend for a deadlock once, deadlock_timeout
	// after its wait begins, and the backend that finds the cycle is the one
	// aborted. For the rebuild to be the victim regardless of scheduling, the
	// cycle must already exist when the rebuild starts waiting on highID, and
	// this session's own check must come long after the rebuild's (1s default).
	//
	// This session plays the merge transaction: destination lock first.
	conn, err := s.DB().Conn(ctx)
	if err != nil {
		t.Fatalf("open conn: %v", err)
	}
	defer conn.Close() //nolint:errcheck
	if _, err := conn.ExecContext(ctx, "SET deadlock_timeout = '60s'"); err != nil {
		t.Fatalf("set deadlock_timeout: %v", err)
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", merge.CVEAdvisoryKey(highID)); err != nil {
		t.Fatalf("lock %s: %v", highID, err)
	}

	// A third session holds lowID so the rebuild queues on it first.
	gate, err := s.DB().Conn(ctx)
	if err != nil {
		t.Fatalf("open gate conn: %v", err)
	}
	defer gate.Close() //nolint:errcheck
	if _, err := gate.ExecContext(ctx, "SELECT pg_advisory_lock($1)", merge.CVEAdvisoryKey(lowID)); err != nil {
		t.Fatalf("lock %s: %v", lowID, err)
	}

	rebuildErr := make(chan error, 1)
	go func() {
		_, err := rebuildSearchIndex(ctx, s, 100)
		rebuildErr <- err
	}()
	waitForAdvisoryWaiters(t, s, merge.CVEAdvisoryKey(lowID), 1)

	// Queue this session on lowID behind the rebuild. Waiters are granted in
	// queue order, so when the gate releases lowID the rebuild takes it and
	// then waits on highID, closing the cycle as its wait begins.
	lockErr := make(chan error, 1)
	go func() {
		_, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", merge.CVEAdvisoryKey(lowID))
		lockErr <- err
	}()
	waitForAdvisoryWaiters(t, s, merge.CVEAdvisoryKey(lowID), 2)
	if _, err := gate.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", merge.CVEAdvisoryKey(lowID)); err != nil {
		t.Fatalf("gate unlock %s: %v", lowID, err)
	}

	// The rebuild holds lowID until its transaction ends, and it cannot commit
	// while waiting on highID, so this lock is granted only once Postgres has
	// aborted the rebuild's transaction.
	select {
	case err := <-lockErr:
		if err != nil {
			t.Fatalf("setup: expected the rebuild to be the deadlock victim, but this session was: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("deadlock between the rebuild and this session was not broken")
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_unlock_all()"); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	select {
	case err := <-rebuildErr:
		if err != nil {
			t.Fatalf("RebuildSearchIndex after deadlock: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("RebuildSearchIndex did not finish after the locks were released")
	}
	for id, doc := range want {
		if got := readFTSDocument(t, s, id); got != doc {
			t.Errorf("%s fts_document after retried rebuild:\n got  %s\n want %s", id, got, doc)
		}
	}
}

// waitForAdvisoryWaiters waits until n sessions in this test's database are
// queued for the advisory lock key. pg_locks covers the whole cluster, which
// other tests' databases share, and splits a bigint key into classid (high 32
// bits) and objid (low 32 bits).
func waitForAdvisoryWaiters(t *testing.T, s *testutil.TestDB, key int64, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := s.DB().QueryRowContext(context.Background(), `
			SELECT count(*) FROM pg_locks
			WHERE locktype = 'advisory' AND NOT granted AND objsubid = 1
			  AND classid::bigint = $1 AND objid::bigint = $2
			  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`,
			int64(uint32(key>>32)), int64(uint32(key)), //nolint:gosec // G115: splitting the key into its two 32-bit halves is intended
		).Scan(&waiting); err != nil {
			t.Fatalf("read pg_locks: %v", err)
		}
		if waiting == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d sessions waiting on advisory lock %d, want %d", waiting, key, n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRebuildSearchIndex_EmptyCorpus(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)

	n, err := rebuildSearchIndex(context.Background(), s, 100)
	if err != nil {
		t.Fatalf("RebuildSearchIndex: %v", err)
	}
	if n != 0 {
		t.Errorf("RebuildSearchIndex processed %d CVEs on an empty corpus, want 0", n)
	}
}

// TestRebuildSearchIndex_WaitsForMergeLock verifies the rebuild takes the same
// per-CVE advisory lock as the merge pipeline, so it cannot interleave with an
// in-flight merge and write a tsvector built from pre-merge text.
func TestRebuildSearchIndex_WaitsForMergeLock(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	ingestForReindex(t, s)

	// Hold the merge lock for one CVE on a separate session.
	conn, err := s.DB().Conn(ctx)
	if err != nil {
		t.Fatalf("open conn: %v", err)
	}
	defer conn.Close() //nolint:errcheck
	key := merge.CVEAdvisoryKey("CVE-2024-99951")
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", key); err != nil {
		t.Fatalf("acquire advisory lock: %v", err)
	}

	blockedCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	if _, err := rebuildSearchIndex(blockedCtx, s, 100); err == nil {
		t.Fatal("RebuildSearchIndex completed while the merge lock was held; want it to block")
	} else if !errors.Is(blockedCtx.Err(), context.DeadlineExceeded) {
		t.Fatalf("RebuildSearchIndex failed before the deadline: %v", err)
	}

	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", key); err != nil {
		t.Fatalf("release advisory lock: %v", err)
	}
	if _, err := rebuildSearchIndex(ctx, s, 100); err != nil {
		t.Fatalf("RebuildSearchIndex after lock release: %v", err)
	}
}

// TestRebuildSearchIndex_ResumesFromProgress runs a rebuild with a time slice that ends
// after each batch, and changes the corpus between the calls on both sides of the point
// reached: every row must match merge's in the end, and no CVE is visited twice.
func TestRebuildSearchIndex_ResumesFromProgress(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	want := ingestForReindex(t, s)
	if _, err := s.DB().ExecContext(ctx, "DELETE FROM cve_search_index"); err != nil {
		t.Fatalf("clear index: %v", err)
	}

	progress, done, err := merge.RebuildSearchIndex(ctx, s.Store, 2, merge.RebuildProgress{}, 0)
	if err != nil || done {
		t.Fatalf("first slice: done = %v, err = %v; want more to do", done, err)
	}
	if want := (merge.RebuildProgress{After: "CVE-2024-99951", Rebuilt: 2}); progress != want {
		t.Fatalf("progress after the first slice = %+v, want %+v", progress, want)
	}

	// A CVE before the point reached is added, one before it changes, and one after it
	// changes.
	for id, desc := range map[string]string{
		"CVE-2024-99940": "Added behind the rebuild",
		"CVE-2024-99950": "Changed behind the rebuild",
		"CVE-2024-99952": "Changed ahead of the rebuild",
	} {
		if err := merge.Ingest(ctx, s.Store, feed.CanonicalPatch{CVEID: id, Status: "published", DescriptionPrimary: &desc}, "nvd"); err != nil {
			t.Fatalf("Ingest %s: %v", id, err)
		}
		want[id] = readFTSDocument(t, s, id)
	}

	for calls := 0; !done; calls++ {
		if calls == 5 {
			t.Fatalf("rebuild not done after %d more calls, progress %+v", calls, progress)
		}
		if progress, done, err = merge.RebuildSearchIndex(ctx, s.Store, 2, progress, 0); err != nil {
			t.Fatalf("RebuildSearchIndex: %v", err)
		}
	}
	if progress.Rebuilt != 3 {
		t.Errorf("rebuilt %d CVEs, want the 2 of the first slice and the 1 after it", progress.Rebuilt)
	}
	for id, doc := range want {
		if got := readFTSDocument(t, s, id); got != doc {
			t.Errorf("%s fts_document after rebuild:\n got  %s\n want %s", id, got, doc)
		}
	}
}

// refuseIndexRows makes the database refuse index rows whose CVE ID matches pattern, with
// the given SQLSTATE.
func refuseIndexRows(t *testing.T, s *testutil.TestDB, pattern, code string) {
	t.Helper()
	if _, err := s.DB().ExecContext(t.Context(), fmt.Sprintf(`
		CREATE FUNCTION refuse_index_row() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'refused' USING ERRCODE = '%s'; END $$;
		CREATE TRIGGER refuse_index_row BEFORE INSERT OR UPDATE ON cve_search_index
		FOR EACH ROW WHEN (NEW.cve_id LIKE '%s') EXECUTE FUNCTION refuse_index_row()`, code, pattern)); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
}

// A CVE whose index row the database refuses keeps the row it had, costs no other CVE of
// its batch, and is counted across the slices of the rebuild.
func TestRebuildSearchIndex_LeavesOutARefusedCVE(t *testing.T) {
	// Not parallel: it replaces the default logger.
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	s := testutil.NewTestDB(t)
	want := ingestForReindex(t, s)
	if _, err := s.DB().ExecContext(t.Context(), "UPDATE cve_search_index SET fts_document = to_tsvector('stale')"); err != nil {
		t.Fatalf("make the index stale: %v", err)
	}
	want["CVE-2024-99951"] = readFTSDocument(t, s, "CVE-2024-99951")
	refuseIndexRows(t, s, "CVE-2024-99951", "54000")

	progress, done, err := merge.RebuildSearchIndex(t.Context(), s.Store, 2, merge.RebuildProgress{}, 0)
	if err != nil || done {
		t.Fatalf("first slice: done = %v, err = %v; want more to do", done, err)
	}
	if want := (merge.RebuildProgress{After: "CVE-2024-99951", Rebuilt: 1, LeftOut: 1}); progress != want {
		t.Fatalf("progress after the first slice = %+v, want %+v", progress, want)
	}
	progress, done, err = merge.RebuildSearchIndex(t.Context(), s.Store, 2, progress, time.Hour)
	if err != nil || !done || progress.Rebuilt != 2 || progress.LeftOut != 1 {
		t.Fatalf("second slice: %+v, done = %v, err = %v; want 2 rebuilt and 1 left out", progress, done, err)
	}
	for id, doc := range want {
		if got := readFTSDocument(t, s, id); got != doc {
			t.Errorf("%s fts_document after rebuild:\n got  %s\n want %s", id, got, doc)
		}
	}
	warnings := logs.JSONRecords(t, "msg", "search index rebuild: CVE left out")
	if len(warnings) != 1 || warnings[0]["cve_id"] != "CVE-2024-99951" || !strings.Contains(fmt.Sprint(warnings[0]["error"]), "54000") {
		t.Errorf("warnings %v, want one for CVE-2024-99951 with its SQLSTATE", warnings)
	}
}

// A rebuild that would leave out more CVEs than a feed run may leave out records fails,
// also when the slices before this one left out some of them.
func TestRebuildSearchIndex_LimitOfCVEsLeftOut(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	s := testutil.NewTestDB(t)
	ingestForReindex(t, s)
	refuseIndexRows(t, s, "CVE-2024-9995%", "54000")

	if _, done, err := merge.RebuildSearchIndex(t.Context(), s.Store, 2, merge.RebuildProgress{LeftOut: feed.MaxLeftOutRecords - 3}, time.Hour); err != nil || !done {
		t.Errorf("at the limit: done = %v, err = %v; want a finished rebuild", done, err)
	}
	start := merge.RebuildProgress{LeftOut: feed.MaxLeftOutRecords - 2}
	next, done, err := merge.RebuildSearchIndex(t.Context(), s.Store, 2, start, time.Hour)
	if refused := new(merge.RefusedError); !errors.As(err, &refused) || done {
		t.Errorf("over the limit: progress %+v, done = %v, err = %v; want a failure", next, done, err)
	}
}

// A failure that is not a CVE's own ends the rebuild.
func TestRebuildSearchIndex_DatabaseFailureEndsIt(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ingestForReindex(t, s)
	refuseIndexRows(t, s, "CVE-2024-99951", "53100")
	next, done, err := merge.RebuildSearchIndex(t.Context(), s.Store, 2, merge.RebuildProgress{}, time.Hour)
	if err == nil || done || next != (merge.RebuildProgress{}) {
		t.Errorf("progress %+v, done = %v, err = %v; want a failure without progress", next, done, err)
	}
}

// It also ends the rebuild when it comes up while the CVEs of a refused batch are rebuilt
// one at a time, and the CVE it hits is not left out.
func TestRebuildSearchIndex_DatabaseFailureAfterARefusedCVE(t *testing.T) {
	// Not parallel: it replaces the default logger.
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	s := testutil.NewTestDB(t)
	ingestForReindex(t, s)
	refuseIndexRows(t, s, "CVE-2024-99950", "54000")
	if _, err := s.DB().ExecContext(t.Context(), `
		CREATE FUNCTION disk_full() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'no space left on device' USING ERRCODE = '53100'; END $$;
		CREATE TRIGGER disk_full BEFORE INSERT OR UPDATE ON cve_search_index
		FOR EACH ROW WHEN (NEW.cve_id = 'CVE-2024-99951') EXECUTE FUNCTION disk_full()`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	next, done, err := merge.RebuildSearchIndex(t.Context(), s.Store, 2, merge.RebuildProgress{}, time.Hour)
	if refused := new(merge.RefusedError); err == nil || errors.As(err, &refused) || done || next != (merge.RebuildProgress{}) {
		t.Errorf("progress %+v, done = %v, err = %v; want the disk's failure without progress", next, done, err)
	}
	if n := len(logs.JSONRecords(t, "msg", "search index rebuild: CVE left out")); n != 1 {
		t.Errorf("%d CVEs left out, want only the refused one", n)
	}
}
