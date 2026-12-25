// ABOUTME: Feed ingestion handler for the worker pool — fetches from adapters and merges into CVE corpus.
// ABOUTME: Handles cursor persistence, sync state tracking, and fetch logging for all standard adapters.
package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/sony/gobreaker/v2"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/worker"
)

// pageReserve is the job time a run keeps free: with less than this left before
// the job deadline and pages still to fetch, the run ends between pages. It covers
// one NVD page, 2,000 CVEs, at the roughly 13 CVEs per second seen on a real backfill.
const pageReserve = 3 * time.Minute

// Payload is the JSON payload for feed_ingest jobs.
type Payload struct {
	FeedName string `json:"feed_name"`
	// RunPaused makes the job run although the feed is paused. It is set for a run an
	// admin asked for while the feed was paused; any other job of a paused feed, a
	// retry included, ends without a fetch.
	RunPaused bool `json:"run_paused,omitempty"`
}

// skipPaused reports whether a job must end without a fetch because its feed is paused,
// and logs that it does.
func (p Payload) skipPaused(state *store.FeedSyncState) bool {
	if state == nil || state.PausedAt == nil || p.RunPaused {
		return false
	}
	slog.Info("feed paused, skipping queued run", "feed", state.FeedName, "paused_at", *state.PausedAt)
	return true
}

// HandlerStore defines the store operations needed by feed ingest handlers.
type HandlerStore interface {
	GetFeedSyncState(ctx context.Context, feedName string) (*store.FeedSyncState, error)
	UpsertFeedSyncState(ctx context.Context, state store.FeedSyncState) error
	InsertFeedFetchLog(ctx context.Context, log store.FeedFetchLog) (uuid.UUID, error)
	GetLastFeedSuccessCursor(ctx context.Context, feedName string) (cursor json.RawMessage, found bool, err error)
}

// MergeFunc matches the signature of merge.Ingest. Defined as a type for test injection.
type MergeFunc func(ctx context.Context, s merge.Store, patch feed.CanonicalPatch, sourceName string) error

// RealtimeEvaluator runs alert evaluation against a single CVE after its
// material_hash or match_inputs_hash changes. Implemented by *alert.Evaluator.
type RealtimeEvaluator interface {
	EvaluateRealtime(ctx context.Context, cveID string) error
}

// CVEHashReader reads the material_hash and match_inputs_hash of a CVE. Used to
// detect hash changes after merge for realtime alert evaluation.
type CVEHashReader interface {
	GetCVEChangeHashes(ctx context.Context, cveID string) (store.CVEChangeHashes, error)
}

// Handler returns a worker.Handler that fetches from the named feed adapter,
// merges each patch into the CVE corpus, and persists cursor/sync state.
func Handler(st *store.Store, client *http.Client, mergeFn MergeFunc) worker.Handler {
	return handlerWithStore(st, st, client, mergeFn, NewAdapter, nil, nil)
}

// HandlerWithFactory returns a worker.Handler that uses the given adapter factory.
// Used by main.go to inject a factory that also handles generic feed configs.
func HandlerWithFactory(st *store.Store, client *http.Client, mergeFn MergeFunc, factory AdapterFactory) worker.Handler {
	return handlerWithStore(st, st, client, mergeFn, factory, nil, nil)
}

// HandlerWithAlerts returns a worker.Handler like Handler but with realtime
// alert evaluation triggered after merges that change material_hash or match_inputs_hash.
func HandlerWithAlerts(st *store.Store, client *http.Client, mergeFn MergeFunc, eval RealtimeEvaluator) worker.Handler {
	return handlerWithStore(st, st, client, mergeFn, NewAdapter, eval, st)
}

// HandlerWithFactoryAndAlerts returns a worker.Handler like HandlerWithFactory
// but with realtime alert evaluation triggered after merges that change material_hash
// or match_inputs_hash.
func HandlerWithFactoryAndAlerts(st *store.Store, client *http.Client, mergeFn MergeFunc, factory AdapterFactory, eval RealtimeEvaluator) worker.Handler {
	return handlerWithStore(st, st, client, mergeFn, factory, eval, st)
}

// handlerWithStore is the internal implementation that accepts a separate HandlerStore
// for sync state operations. This enables testing error paths without mocking the full store.
// eval and hashReader are optional; when both are non-nil, realtime alert evaluation
// fires after merges that change material_hash or match_inputs_hash.
func handlerWithStore(syncSt HandlerStore, mergeSt merge.Store, client *http.Client, mergeFn MergeFunc, factory AdapterFactory, eval RealtimeEvaluator, hashReader CVEHashReader) worker.Handler {
	// Per-feed circuit breakers, lazily created on first use.
	var breakerMu sync.Mutex
	breakers := make(map[string]*gobreaker.CircuitBreaker[struct{}])

	getBreaker := func(feedName string) *gobreaker.CircuitBreaker[struct{}] {
		breakerMu.Lock()
		defer breakerMu.Unlock()
		if cb, ok := breakers[feedName]; ok {
			return cb
		}
		cb := feed.NewBreaker(feedName, feed.DefaultBreakerFailures, feed.DefaultBreakerTimeout)
		breakers[feedName] = cb
		return cb
	}

	return func(ctx context.Context, payload json.RawMessage) error {
		var p Payload
		if err := json.Unmarshal(payload, &p); err != nil {
			return fmt.Errorf("unmarshal feed ingest payload: %w", err)
		}

		// Check circuit breaker — skip this feed if open.
		// Use State() instead of Execute() to avoid registering a success that
		// resets ConsecutiveFailures and prevents the breaker from ever tripping.
		cb := getBreaker(p.FeedName)
		if cb.State() == gobreaker.StateOpen {
			slog.Warn("feed circuit breaker open, skipping", "feed", p.FeedName)
			return nil
		}

		start := time.Now()
		slog.Info("feed ingest started", "feed", p.FeedName)

		adapter, err := factory(p.FeedName, client)
		if err != nil {
			return fmt.Errorf("create adapter for %q: %w", p.FeedName, err)
		}
		// An adapter that holds resources for its run, such as a downloaded
		// archive it pages through, releases them when the run ends.
		if closer, ok := adapter.(io.Closer); ok {
			defer func() {
				if closeErr := closer.Close(); closeErr != nil {
					slog.Error("feed adapter close failed", "feed", p.FeedName, "error", closeErr)
				}
			}()
		}

		// Read current cursor from sync state.
		state, err := syncSt.GetFeedSyncState(ctx, p.FeedName)
		if err != nil {
			return fmt.Errorf("get feed sync state: %w", err)
		}
		if p.skipPaused(state) {
			return nil
		}

		var cursor json.RawMessage
		var prevFailures int32
		var prevLastSuccess *time.Time
		var prevLastError string
		var prevBackoffUntil *time.Time
		if state != nil {
			cursor = state.CursorJSON
			prevFailures = state.ConsecutiveFailures
			prevLastSuccess = state.LastSuccessAt
			prevLastError = state.LastError
			prevBackoffUntil = state.BackoffUntil
		}
		cursorBefore := cursor
		leftOut, err := newLeftOutRecords(ctx, syncSt, p.FeedName, cursor, prevLastSuccess)
		if err != nil {
			return err
		}

		// Track the last successful cursor for mid-pagination error recovery.
		lastSuccessfulCursor := cursor
		var itemsFetched int32
		var itemsUpserted int32
		var pageCompleted bool
		var stoppedAtTimeLimit bool

		// Pagination loop with three-layer termination, plus the job time limit.
		var fetchErr error
		for {
			var result *feed.FetchResult
			result, fetchErr = adapter.Fetch(ctx, cursor)
			if fetchErr != nil {
				slog.Error("feed fetch failed", "feed", p.FeedName, "error", fetchErr)
				break
			}

			itemsFetched += int32(len(result.Patches)) //nolint:gosec // G115: page sizes are always small
			leftOut.addPage(result, cursor)

			slog.Info("feed page fetched",
				"feed", p.FeedName,
				"page_items", len(result.Patches),
				"page_unreadable", result.Unreadable.Count,
				"total_fetched", itemsFetched,
				"last_page", result.LastPage,
			)

			// Merge each patch.
			for _, patch := range result.Patches {
				// Read hashes before merge for change detection.
				var hashBefore store.CVEChangeHashes
				var hashReadOK bool
				if eval != nil && hashReader != nil {
					var hashErr error
					hashBefore, hashErr = hashReader.GetCVEChangeHashes(ctx, patch.CVEID)
					if hashErr != nil {
						slog.Error("pre-merge hash read failed",
							"feed", p.FeedName,
							"cve_id", feed.CutForLog(patch.CVEID),
							"error", hashErr,
						)
					} else {
						hashReadOK = true
					}
				}

				mergeErr := mergeFn(ctx, mergeSt, patch, result.SourceMeta.SourceName)
				if refused, ok := errors.AsType[*merge.RefusedError](mergeErr); ok {
					// No retry can store this record, and stopping here would keep every
					// record after it out of the corpus.
					leftOut.refuse(p.FeedName, patch, cursor, refused)
					if leftOut.overLimit() {
						break
					}
					continue
				}
				if mergeErr != nil {
					slog.Error("feed merge failed",
						"feed", p.FeedName,
						"cve_id", feed.CutForLog(patch.CVEID),
						"error", mergeErr,
					)
					fetchErr = fmt.Errorf("merge %s: %w", feed.CutForLog(patch.CVEID), mergeErr)
					break
				}
				itemsUpserted++

				// Check if material_hash or match_inputs_hash changed and trigger realtime
				// alert evaluation. A match_inputs_hash change alone (a CNA product name, an
				// NVD vulnerable flag) can change which rules match without being material.
				if eval != nil && hashReader != nil {
					hashAfter, hashErr := hashReader.GetCVEChangeHashes(ctx, patch.CVEID)
					if hashErr != nil {
						slog.Error("post-merge hash read failed",
							"feed", p.FeedName,
							"cve_id", feed.CutForLog(patch.CVEID),
							"error", hashErr,
						)
					} else if hashReadOK && hashAfter != hashBefore {
						if evalErr := eval.EvaluateRealtime(ctx, patch.CVEID); evalErr != nil {
							slog.Error("realtime alert evaluation failed",
								"feed", p.FeedName,
								"cve_id", feed.CutForLog(patch.CVEID),
								"error", evalErr,
							)
						}
					}
				}
			}
			if fetchErr == nil && leftOut.overLimit() {
				_, fetchErr = leftOut.tooMany(itemsUpserted)
			}
			if fetchErr == nil {
				fetchErr = result.Incomplete
			}
			if fetchErr != nil {
				break
			}

			// Update cursor checkpoint. Adapters are required to return a non-nil
			// NextCursor on every page (including the last); see feed.Adapter doc.
			cursorMoved := !bytes.Equal(result.NextCursor, cursor)
			lastSuccessfulCursor = result.NextCursor
			cursor = result.NextCursor
			pageCompleted = true
			leftOut.completePage()

			// Persist cursor progress after each page for crash recovery, but not past
			// records left out that would fail the run if it ended here.
			savedCursor := lastSuccessfulCursor
			if returnTo, tooMany := leftOut.tooMany(itemsUpserted); tooMany != nil {
				savedCursor = returnTo
			}
			// Carry forward existing failure tracking so a crash between here
			// and the final success/error persist doesn't reset backoff state.
			pageNow := time.Now()
			if syncErr := syncSt.UpsertFeedSyncState(ctx, store.FeedSyncState{
				FeedName:            p.FeedName,
				CursorJSON:          savedCursor,
				LastSuccessAt:       prevLastSuccess,
				LastAttemptAt:       &pageNow,
				ConsecutiveFailures: prevFailures,
				LastError:           prevLastError,
				BackoffUntil:        prevBackoffUntil,
			}); syncErr != nil {
				slog.Error("mid-pagination cursor persist failed",
					"feed", p.FeedName, "error", syncErr)
			}

			// The page is stored, and what ended it early fails the run.
			if result.Interrupted != nil {
				slog.Error("feed page interrupted", "feed", p.FeedName, "error", result.Interrupted)
				fetchErr = result.Interrupted
				break
			}

			// Three-layer loop termination:
			// 1. LastPage — adapter explicitly signals final page
			if result.LastPage {
				break
			}
			// 2. Nil NextCursor — legacy/fallback signal
			if result.NextCursor == nil {
				break
			}
			// 3. Empty page — safety net against infinite loops. A page whose records were
			// all unreadable is not empty, and the limit of those ends such a loop. Nor does
			// a page end the run that passed over a part of the source without records and
			// moved the cursor: the source ends, and so does the job time.
			if len(result.Patches) == 0 && result.Unreadable.Count == 0 && !(result.PassedEmpty && cursorMoved) {
				break
			}

			// Pages remain, but the next one may not fit in this job: end the run
			// here so the next job continues from the saved cursor.
			if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < pageReserve {
				stoppedAtTimeLimit = true
				break
			}
		}

		// A page that overran pageReserve and hit the job deadline, after earlier
		// pages completed, is the same outcome: the backfill advanced, and the next
		// job merges the interrupted page again. With no completed page the run made
		// no progress and stays a failure, so a page too large for one job is
		// reported instead of being retried forever.
		if fetchErr != nil && pageCompleted && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			slog.Warn("feed page interrupted by job deadline, next job repeats it",
				"feed", p.FeedName, "error", fetchErr)
			fetchErr = nil
			stoppedAtTimeLimit = true
		}

		// A run that left out too many records fails, and the cursor returns to before the
		// first of them, so that they are read again once the defect is repaired.
		cursorReturned := false
		if returnTo, tooMany := leftOut.tooMany(itemsUpserted); tooMany != nil {
			lastSuccessfulCursor = returnTo
			cursorReturned = true
			leftOut.passed = leftOutCounts{}
			if fetchErr == nil {
				fetchErr = tooMany
			}
		}

		// A failed run that completed a page moved the feed on, unless the cursor returned.
		// Such runs are how a long walk of a source with a request limit proceeds, so they
		// neither add up to a longer backoff nor open the circuit breaker.
		progressed := pageCompleted && !cursorReturned
		breakerOutcome := fetchErr
		if progressed {
			breakerOutcome = nil
		}

		// Report fetch outcome to circuit breaker so it can track consecutive failures.
		cb.Execute(func() (struct{}, error) { return struct{}{}, breakerOutcome }) //nolint:errcheck,gosec // G104: reporting outcome to breaker; result already in fetchErr

		now := time.Now()

		// The job context may have expired, and the outcome must still be recorded.
		outcomeCtx, cancelOutcome := worker.OutcomeContext(ctx)
		defer cancelOutcome()

		if fetchErr != nil {
			// Persist failure state with last successful cursor.
			failures := prevFailures + 1
			if progressed {
				failures = 1
			}
			backoff := now.Add(waitAfterFailure(failures, fetchErr))
			if syncErr := syncSt.UpsertFeedSyncState(outcomeCtx, store.FeedSyncState{
				FeedName:            p.FeedName,
				CursorJSON:          lastSuccessfulCursor,
				LastSuccessAt:       prevLastSuccess,
				LastAttemptAt:       &now,
				ConsecutiveFailures: failures,
				LastError:           fetchErr.Error(),
				BackoffUntil:        &backoff,
			}); syncErr != nil {
				slog.Error("feed sync state write failed on error path",
					"feed", p.FeedName, "error", syncErr)
			}
			if _, logErr := syncSt.InsertFeedFetchLog(outcomeCtx, store.FeedFetchLog{
				FeedName:      p.FeedName,
				StartedAt:     start,
				EndedAt:       &now,
				Status:        "error",
				ItemsFetched:  itemsFetched,
				ItemsUpserted: itemsUpserted,
				CursorBefore:  cursorBefore,
				CursorAfter:   lastSuccessfulCursor,
				ErrorSummary:  leftOut.passed.appendTo(fetchErr.Error()),
			}); logErr != nil {
				slog.Error("feed fetch log write failed",
					"feed", p.FeedName, "error", logErr)
			}

			// Record metrics AFTER DB writes (tp§9.6).
			metrics.FeedErrorsTotal.WithLabelValues(p.FeedName).Inc()
			leftOut.passed.count(p.FeedName)
			metrics.FeedState.ConsecutiveFailures.WithLabelValues(p.FeedName).Set(float64(failures))
			metrics.FeedFetchDuration.WithLabelValues(p.FeedName).Observe(time.Since(start).Seconds())

			slog.Error("feed ingest failed",
				"feed", p.FeedName,
				"items_fetched", itemsFetched,
				"error", fetchErr,
				"duration", time.Since(start),
			)
			return fetchErr
		}

		// Success: persist final cursor and reset failure counters. A run stopped at
		// the time limit has not caught up, so it leaves LastSuccessAt alone. That
		// keeps the feed due, and the scheduler starts the next job on its next tick,
		// unless the feed has since been paused.
		lastSuccess := &now
		logStatus := "success"
		if stoppedAtTimeLimit {
			lastSuccess = prevLastSuccess
			logStatus = "partial"
		}
		if syncErr := syncSt.UpsertFeedSyncState(outcomeCtx, store.FeedSyncState{
			FeedName:            p.FeedName,
			CursorJSON:          lastSuccessfulCursor,
			LastSuccessAt:       lastSuccess,
			LastAttemptAt:       &now,
			ConsecutiveFailures: 0,
			LastError:           "",
		}); syncErr != nil {
			slog.Error("feed sync state write failed on success path",
				"feed", p.FeedName, "error", syncErr)
			return fmt.Errorf("persist sync state for %s: %w", p.FeedName, syncErr)
		}
		if _, logErr := syncSt.InsertFeedFetchLog(outcomeCtx, store.FeedFetchLog{
			FeedName:      p.FeedName,
			StartedAt:     start,
			EndedAt:       &now,
			Status:        logStatus,
			ItemsFetched:  itemsFetched,
			ItemsUpserted: itemsUpserted,
			CursorBefore:  cursorBefore,
			CursorAfter:   lastSuccessfulCursor,
			ErrorSummary:  leftOut.passed.summary(),
		}); logErr != nil {
			slog.Error("feed fetch log write failed",
				"feed", p.FeedName, "error", logErr)
		}

		// Record metrics AFTER DB writes (tp§9.6).
		metrics.FeedItemsFetchedTotal.WithLabelValues(p.FeedName).Add(float64(itemsFetched))
		metrics.FeedItemsMergedTotal.WithLabelValues(p.FeedName).Add(float64(itemsUpserted))
		leftOut.passed.count(p.FeedName)
		metrics.FeedFetchDuration.WithLabelValues(p.FeedName).Observe(time.Since(start).Seconds())
		metrics.FeedState.ConsecutiveFailures.WithLabelValues(p.FeedName).Set(0)

		if stoppedAtTimeLimit {
			slog.Info("feed ingest stopped at job time limit, next job continues",
				"feed", p.FeedName,
				"items_fetched", itemsFetched,
				"items_upserted", itemsUpserted,
				"duration", time.Since(start),
			)
			return nil
		}

		metrics.FeedState.LastSuccess.WithLabelValues(p.FeedName).SetToCurrentTime()

		slog.Info("feed ingest completed",
			"feed", p.FeedName,
			"items_fetched", itemsFetched,
			"items_upserted", itemsUpserted,
			"duration", time.Since(start),
		)
		return nil
	}
}

// waitAfterFailure is how long a feed waits after its run failed with err, the given number
// of failures in a row: at least as long as the source asked for.
func waitAfterFailure(failures int32, err error) time.Duration {
	wait := backoffDuration(failures)
	if busy, ok := errors.AsType[*feed.BusyError](err); ok {
		wait = max(wait, busy.RetryAfter)
	}
	return wait
}

// backoffDuration computes exponential backoff: 30s * 2^min(failures, 10),
// capping at ~8.5 hours.
func backoffDuration(failures int32) time.Duration {
	base := 30 * time.Second
	return base * time.Duration(1<<min(max(failures, 0), 10))
}
