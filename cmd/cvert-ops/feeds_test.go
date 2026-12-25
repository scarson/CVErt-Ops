// ABOUTME: Tests which feeds a serve or worker process schedules.
// ABOUTME: FEED_SCHEDULER_ENABLED turns all of them on or off, built-in and generic.
package main

import (
	"slices"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/feed/generic"
	"github.com/scarson/cvert-ops/internal/ingest"
)

func TestScheduledFeeds(t *testing.T) {
	t.Parallel()
	configs := []generic.Config{{Name: "acme-psirt", Schedule: "0 */6 * * *"}, {Name: "manual"}}
	if got := scheduledFeeds(&config.Config{FeedSchedulerEnabled: false}, configs); len(got) != 0 {
		t.Errorf("with the feed scheduler off, scheduled feeds = %v, want none", got)
	}
	want := append(ingest.BuiltInFeedSchedule(),
		ingest.FeedScheduleEntry{FeedName: "acme-psirt", Queue: "feed_ingest", Interval: 6 * time.Hour})
	if got := scheduledFeeds(&config.Config{FeedSchedulerEnabled: true}, configs); !slices.Equal(got, want) {
		t.Errorf("with the feed scheduler on, scheduled feeds = %v, want %v", got, want)
	}
}
