// ABOUTME: Keeps the per-feed gauges in step with feed_sync_state, and creates the per-feed counters.
// ABOUTME: The scheduler exports every scheduled feed at start and each minute, whichever process ran it last.
package ingest

import (
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/store"
)

// exportFeedState sets the gauges of a scheduled feed from its sync state, which is nil
// when the feed has not run. The schedule's alert evaluation entries are not feeds and
// have no gauges. A paused feed has no interval: it is not expected to succeed.
// Its failures stay exported beside the paused gauge, which keeps them from alerting.
//
// It also creates the feed's counters of records left out, at zero: increase() does not
// see the step from no series to its first value.
func exportFeedState(gauges metrics.FeedStateGauges, entry FeedScheduleEntry, state *store.FeedSyncState) {
	if !IsKnownFeed(entry.FeedName) {
		return
	}
	for _, reason := range []string{metrics.LeftOutRefused, metrics.LeftOutUnreadable, metrics.LeftOutMalformedID} {
		metrics.FeedRecordsLeftOutTotal.WithLabelValues(entry.FeedName, reason)
	}
	if state != nil {
		gauges.ConsecutiveFailures.WithLabelValues(entry.FeedName).Set(float64(state.ConsecutiveFailures))
		if state.LastSuccessAt != nil {
			gauges.LastSuccess.WithLabelValues(entry.FeedName).Set(float64(state.LastSuccessAt.Unix()))
		}
	}
	if state != nil && state.PausedAt != nil {
		gauges.Paused.WithLabelValues(entry.FeedName).Set(1)
		gauges.Interval.DeleteLabelValues(entry.FeedName)
		return
	}
	gauges.Paused.WithLabelValues(entry.FeedName).Set(0)
	gauges.Interval.WithLabelValues(entry.FeedName).Set(entry.Interval.Seconds())
}
