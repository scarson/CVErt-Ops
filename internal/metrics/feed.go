// ABOUTME: Prometheus metrics for feed ingestion health and throughput.
// ABOUTME: Instrumented by the ingest handlers after each run and by the feed scheduler from feed_sync_state.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// FeedItemsFetchedTotal counts items fetched from feed sources.
var FeedItemsFetchedTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "cvertops_feed_items_fetched_total",
		Help: "Total items fetched from feed sources.",
	},
	[]string{"feed"},
)

// FeedItemsMergedTotal counts items successfully merged into the CVE corpus.
var FeedItemsMergedTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "cvertops_feed_items_merged_total",
		Help: "Total items successfully merged into the CVE corpus.",
	},
	[]string{"feed"},
)

// Reasons a feed run left out a record, the reason label of FeedRecordsLeftOutTotal.
const (
	// LeftOutRefused is a record whose data cannot be stored.
	LeftOutRefused = "refused"
	// LeftOutUnreadable is a record that its adapter could not read.
	LeftOutUnreadable = "unreadable"
	// LeftOutMalformedID is a custom feed's record whose CVE ID is malformed.
	LeftOutMalformedID = "malformed_id"
)

// FeedRecordsLeftOutTotal counts the records that feed runs left out and went on past. It
// does not count those that a failed or interrupted run leaves to the next one.
var FeedRecordsLeftOutTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "cvertops_feed_records_left_out_total",
		Help: "Total feed records that runs left out and went on past, by reason: refused (its data cannot be stored), unreadable (its data cannot be read) or malformed_id.",
	},
	[]string{"feed", "reason"},
)

// FeedFetchDuration observes feed fetch operation latency.
var FeedFetchDuration = promauto.NewHistogramVec(
	prometheus.HistogramOpts{
		Name:    "cvertops_feed_fetch_duration_seconds",
		Help:    "Duration of feed fetch operations.",
		Buckets: []float64{1, 5, 15, 30, 60, 120, 300},
	},
	[]string{"feed"},
)

// FeedErrorsTotal counts feed fetch errors.
var FeedErrorsTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "cvertops_feed_errors_total",
		Help: "Total feed fetch errors.",
	},
	[]string{"feed"},
)

// FeedStateGauges mirror a feed's row in feed_sync_state and its schedule.
type FeedStateGauges struct {
	LastSuccess         *prometheus.GaugeVec
	ConsecutiveFailures *prometheus.GaugeVec
	Interval            *prometheus.GaugeVec
	Paused              *prometheus.GaugeVec
}

// NewFeedStateGauges creates the gauges and registers them with reg.
func NewFeedStateGauges(reg prometheus.Registerer) FeedStateGauges {
	gauge := func(name, help string) *prometheus.GaugeVec {
		return promauto.With(reg).NewGaugeVec(prometheus.GaugeOpts{Name: name, Help: help}, []string{"feed"})
	}
	return FeedStateGauges{
		LastSuccess: gauge("cvertops_feed_last_success_timestamp",
			"Unix timestamp of the last successful feed fetch."),
		ConsecutiveFailures: gauge("cvertops_feed_consecutive_failures",
			"Current count of consecutive fetch failures per feed."),
		Interval: gauge("cvertops_feed_interval_seconds",
			"Seconds between scheduled runs of a feed. Absent while the feed is paused or has no schedule."),
		Paused: gauge("cvertops_feed_paused",
			"1 while a site admin has paused a scheduled feed, 0 otherwise. A feed waiting after failures is not paused."),
	}
}

// FeedState holds the gauges of the default registry.
var FeedState = NewFeedStateGauges(prometheus.DefaultRegisterer)

// FeedCircuitBreakerState tracks the circuit breaker state per feed.
// 0=closed (healthy), 1=half-open (probing), 2=open (blocking).
var FeedCircuitBreakerState = promauto.NewGaugeVec(
	prometheus.GaugeOpts{
		Name: "cvertops_feed_circuit_breaker_state",
		Help: "Circuit breaker state per feed: 0=closed, 1=half-open, 2=open.",
	},
	[]string{"feed"},
)
