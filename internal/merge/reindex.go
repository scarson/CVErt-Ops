// ABOUTME: Rebuild of cve_search_index from the canonical cves rows and their packages, in resumable slices.
// ABOUTME: Runs as the system_reindex job behind POST /api/v1/admin/reindex.
package merge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/feed"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// SearchReindexQueue is the job_queue queue name for search index rebuilds.
// The admin API enqueues on it and the worker pool consumes it.
const SearchReindexQueue = "system_reindex"

// SearchReindexMaxAttempts is how often one run of a rebuild job is tried. Each run
// continues from the last one's progress (RebuildProgress), and a run that advanced gives
// the next one all its attempts.
const SearchReindexMaxAttempts = 5

// RebuildProgress is how far a rebuild has got. It is the payload of the rebuild's job;
// the zero value starts from the first CVE.
type RebuildProgress struct {
	// After is the last CVE ID rebuilt.
	After string `json:"after,omitempty"`
	// Rebuilt is the number of CVEs rebuilt so far.
	Rebuilt int `json:"rebuilt,omitempty"`
	// LeftOut is the number of CVEs left out so far because the database refused their rows.
	LeftOut int `json:"left_out,omitempty"`
}

// RebuildSearchIndex recomputes cve_search_index rows from the canonical cves
// row and its affected packages, using the same text (searchTextOf) and tsvector
// recipe as merge step 10 (UpsertCVESearchIndex). It walks the corpus in cve_id order from
// progress, in batches of batchSize, until it reaches the end, which it reports
// as done, or until it has worked for the time slice. It rebuilds at least one
// batch, and returns the progress the next call continues from.
//
// A CVE added or changed while a rebuild is in progress needs no second visit:
// its merge writes the row itself, wherever the rebuild has got to.
//
// Each batch is one transaction that takes the per-CVE merge advisory lock
// for every CVE in the batch before reading them. Under READ COMMITTED the read
// then sees every merge that committed before the locks were granted, and
// merges that start later wait for this commit, so the rebuild never writes a
// tsvector built from pre-merge text. Merge's late-binding PK migration takes
// a second lock out of key order, so a batch that holds a migration's source
// ID while waiting for its destination can deadlock with it. Postgres aborts
// one of the two transactions; when the batch is the one aborted, it is rolled
// back whole and retried up to maxBatchAttempts times.
//
// A CVE whose row the database refuses keeps the row it had and is left out with a
// warning. More than feed.MaxLeftOutRecords of them in one rebuild fail it.
func RebuildSearchIndex(ctx context.Context, s Store, batchSize int32, progress RebuildProgress, slice time.Duration) (next RebuildProgress, done bool, err error) {
	if batchSize <= 0 {
		return progress, false, errors.New("rebuild search index: batch size must be positive")
	}

	start := time.Now()
	for {
		ids, err := generated.New(s.DB()).ListCVEIDsAfter(ctx, generated.ListCVEIDsAfterParams{
			AfterCveID: progress.After,
			BatchSize:  batchSize,
		})
		if err != nil {
			return progress, false, fmt.Errorf("rebuild search index: list CVE IDs after %q: %w", progress.After, err)
		}
		if len(ids) == 0 {
			return progress, true, nil
		}

		reached, err := rebuildSearchIndexOf(ctx, s, ids, progress)
		if err != nil {
			return progress, false, fmt.Errorf("rebuild search index: batch after %q: %w", progress.After, err)
		}
		progress = reached
		if time.Since(start) >= slice {
			return progress, false, nil
		}
	}
}

// rebuildSearchIndexOf rebuilds the rows for ids in one batch, or one CVE at a time when
// the database refuses the batch, so that only the CVEs it refuses are left out. It
// returns progress moved past ids.
func rebuildSearchIndexOf(ctx context.Context, s Store, ids []string, progress RebuildProgress) (RebuildProgress, error) {
	n, err := retryDeadlocks(ctx, s, ids)
	if err == nil || !refusedByDatabase(err) {
		progress.Rebuilt += n
		progress.After = ids[len(ids)-1]
		return progress, err
	}
	for _, id := range ids {
		n, err := retryDeadlocks(ctx, s, []string{id})
		if err != nil {
			if !refusedByDatabase(err) {
				return progress, err
			}
			refused := &RefusedError{cause: err}
			slog.WarnContext(ctx, "search index rebuild: CVE left out", "cve_id", feed.CutForLog(id), "error", refused)
			progress.LeftOut++
			if progress.LeftOut > feed.MaxLeftOutRecords {
				return progress, fmt.Errorf("%d CVEs could not be indexed, which points at a defect and not at the CVEs; the last one: %w", progress.LeftOut, refused)
			}
		}
		progress.Rebuilt += n
		progress.After = id
	}
	return progress, nil
}

// retryDeadlocks runs rebuildSearchIndexBatch, again when Postgres aborts it to break a
// deadlock.
func retryDeadlocks(ctx context.Context, s Store, ids []string) (int, error) {
	for attempt := 1; ; attempt++ {
		n, err := rebuildSearchIndexBatch(ctx, s, ids)
		if err == nil || !isDeadlock(err) || attempt == maxBatchAttempts {
			return n, err
		}
	}
}

// maxBatchAttempts bounds how many times one rebuild batch is retried after
// Postgres aborts it to break a deadlock.
const maxBatchAttempts = 3

// isDeadlock reports whether err is Postgres's deadlock_detected (40P01).
func isDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

// rebuildSearchIndexBatch rebuilds the cve_search_index rows for ids under the
// merge advisory locks. CVEs deleted since ids was listed are skipped.
func rebuildSearchIndexBatch(ctx context.Context, s Store, ids []string) (int, error) {
	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	// Rollback is a no-op after Commit; always safe to defer.
	defer func() { _ = tx.Rollback() }()

	q := generated.New(tx)

	keys := make([]int64, len(ids))
	for i, id := range ids {
		keys[i] = CVEAdvisoryKey(id)
	}
	if err := q.LockCVEAdvisoryKeys(ctx, keys); err != nil {
		return 0, fmt.Errorf("advisory locks: %w", err)
	}

	rows, err := q.ListSearchIndexInputs(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("read search index inputs: %w", err)
	}
	batch := generated.UpsertCVESearchIndexBatchParams{
		CveIds:       make([]string, len(rows)),
		Descriptions: make([]string, len(rows)),
		CweNames:     make([]string, len(rows)),
		PackageNames: make([]string, len(rows)),
	}
	for i, r := range rows {
		text := searchTextOf(r.DescriptionPrimary.String, r.CweIds, r.PackageNames)
		batch.CveIds[i] = r.CveID
		batch.Descriptions[i] = text.description
		batch.CweNames[i] = text.cweNames
		batch.PackageNames[i] = text.packageNames
	}
	if err := q.UpsertCVESearchIndexBatch(ctx, batch); err != nil {
		return 0, fmt.Errorf("upsert search index: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	return len(rows), nil
}
