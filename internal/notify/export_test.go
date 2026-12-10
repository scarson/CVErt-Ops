// ABOUTME: Test-only hooks into Worker internals for the notify_test package.
// ABOUTME: They replace the Slack pacer's clock and make one chunk progress write fail.
package notify

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/scarson/cvert-ops/internal/store"
)

// PacerClock is the clock a Slack pacer reads and waits on.
type PacerClock = pacerClock

// UseSlackPacer makes w pace Slack messages with a pacer of its own, spaced interval
// apart on clock, in place of the process-wide one.
func UseSlackPacer(w *Worker, interval time.Duration, clock PacerClock) {
	w.pacer = newDestinationPacer(interval, clock)
}

// FailChunkProgressOnce makes the first write of chunk number chunk's progress by w
// fail with err, after the chunk has been sent. Other writes go to the store.
func FailChunkProgressOnce(w *Worker, chunk int, err error) {
	record := w.recordChunkSent
	var failed atomic.Bool
	w.recordChunkSent = func(ctx context.Context, claim store.ClaimedDelivery, destination string, sent int) (bool, error) {
		if sent == chunk && failed.CompareAndSwap(false, true) {
			return false, err
		}
		return record(ctx, claim, destination, sent)
	}
}

// ChunkDestination is the chunks_destination value a delivery to cfg records.
func ChunkDestination(cfg WebhookConfig) string {
	return chunkDestination(cfg)
}
