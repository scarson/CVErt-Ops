// ABOUTME: EPSS feed handler for the worker pool — applies daily EPSS scores to the CVE corpus.
// ABOUTME: Wraps the EPSS adapter's Apply() method with sync state tracking and fetch logging.
package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"database/sql"

	"github.com/scarson/cvert-ops/internal/feed/epss"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/worker"
)

// ApplyFunc matches the signature of epss.Adapter.Apply. Defined as a type for test injection.
type ApplyFunc func(ctx context.Context, db *sql.DB, cursor json.RawMessage) (epss.Result, error)

// EPSSHandler returns a worker.Handler that runs the EPSS adapter and persists sync state.
// In production, pass epssAdapter.Apply as applyFn.
func EPSSHandler(st *store.Store, applyFn ApplyFunc) worker.Handler {
	return epssHandlerWithStore(st, st, applyFn)
}

// epssHandlerWithStore is the internal implementation that accepts a separate HandlerStore
// for sync state operations. This enables testing error paths without mocking the full store.
func epssHandlerWithStore(syncSt HandlerStore, mergeSt *store.Store, applyFn ApplyFunc) worker.Handler {
	return func(ctx context.Context, payload json.RawMessage) error {
		var p Payload
		if len(payload) > 0 {
			if err := json.Unmarshal(payload, &p); err != nil {
				return fmt.Errorf("unmarshal epss ingest payload: %w", err)
			}
		}

		start := time.Now()
		slog.Info("epss ingest started")

		// Read current cursor from sync state.
		state, err := syncSt.GetFeedSyncState(ctx, "epss")
		if err != nil {
			return fmt.Errorf("get feed sync state: %w", err)
		}
		if p.skipPaused(state) {
			return nil
		}

		var cursor json.RawMessage
		var prevFailures int32
		var prevLastSuccess *time.Time
		if state != nil {
			cursor = state.CursorJSON
			prevFailures = state.ConsecutiveFailures
			prevLastSuccess = state.LastSuccessAt
		}
		cursorBefore := cursor

		// Run the EPSS adapter.
		result, applyErr := applyFn(ctx, mergeSt.DB(), cursor)

		now := time.Now()

		// The job context may have expired, and the outcome must still be recorded.
		outcomeCtx, cancelOutcome := worker.OutcomeContext(ctx)
		defer cancelOutcome()

		if applyErr != nil {
			failures := prevFailures + 1
			backoff := now.Add(waitAfterFailure(failures, applyErr))
			if syncErr := syncSt.UpsertFeedSyncState(outcomeCtx, store.FeedSyncState{
				FeedName:            "epss",
				CursorJSON:          cursor,
				LastSuccessAt:       prevLastSuccess,
				LastAttemptAt:       &now,
				ConsecutiveFailures: failures,
				LastError:           applyErr.Error(),
				BackoffUntil:        &backoff,
			}); syncErr != nil {
				slog.Error("epss sync state write failed on error path", "error", syncErr)
			}
			if _, logErr := syncSt.InsertFeedFetchLog(outcomeCtx, store.FeedFetchLog{
				FeedName:     "epss",
				StartedAt:    start,
				EndedAt:      &now,
				Status:       "error",
				CursorBefore: cursorBefore,
				CursorAfter:  cursor,
				ErrorSummary: applyErr.Error(),
			}); logErr != nil {
				slog.Error("epss fetch log write failed", "error", logErr)
			}
			// Record metrics AFTER DB writes (tp§9.6).
			metrics.FeedErrorsTotal.WithLabelValues("epss").Inc()
			metrics.FeedState.ConsecutiveFailures.WithLabelValues("epss").Set(float64(failures))
			metrics.FeedFetchDuration.WithLabelValues("epss").Observe(time.Since(start).Seconds())

			slog.Error("epss ingest failed", "error", applyErr, "duration", time.Since(start))
			return applyErr
		}

		leftOut := leftOutCounts{refused: result.LeftOut}

		// Success: persist new cursor and reset failure counters.
		if syncErr := syncSt.UpsertFeedSyncState(outcomeCtx, store.FeedSyncState{
			FeedName:            "epss",
			CursorJSON:          result.Cursor,
			LastSuccessAt:       &now,
			LastAttemptAt:       &now,
			ConsecutiveFailures: 0,
			LastError:           "",
		}); syncErr != nil {
			slog.Error("epss sync state write failed on success path", "error", syncErr)
			return fmt.Errorf("persist sync state for epss: %w", syncErr)
		}
		if _, logErr := syncSt.InsertFeedFetchLog(outcomeCtx, store.FeedFetchLog{
			FeedName:     "epss",
			StartedAt:    start,
			EndedAt:      &now,
			Status:       "success",
			CursorBefore: cursorBefore,
			CursorAfter:  result.Cursor,
			ErrorSummary: leftOut.summary(),
		}); logErr != nil {
			slog.Error("epss fetch log write failed", "error", logErr)
		}
		// Record metrics AFTER DB writes (tp§9.6). The adapter does not report how many
		// scores it read or changed, so the item counters have no epss series.
		leftOut.count("epss")
		metrics.FeedFetchDuration.WithLabelValues("epss").Observe(time.Since(start).Seconds())
		metrics.FeedState.ConsecutiveFailures.WithLabelValues("epss").Set(0)
		metrics.FeedState.LastSuccess.WithLabelValues("epss").SetToCurrentTime()

		slog.Info("epss ingest completed", "duration", time.Since(start))
		return nil
	}
}
