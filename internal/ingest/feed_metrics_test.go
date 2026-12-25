// ABOUTME: Tests the per-feed gauges the scheduler keeps in step with feed_sync_state.
// ABOUTME: Also covers the EPSS handler's metrics and the metric names in the feed alert rules.
package ingest

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.yaml.in/yaml/v4"

	"github.com/scarson/cvert-ops/internal/feed/epss"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/store"
	dbtestutil "github.com/scarson/cvert-ops/internal/testutil"
)

// feedGauges returns the values of a gauge by feed.
func feedGauges(t *testing.T, reg *prometheus.Registry, name string) map[string]float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	values := map[string]float64{}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, m := range family.GetMetric() {
			values[m.GetLabel()[0].GetValue()] = m.GetGauge().GetValue()
		}
	}
	return values
}

func TestScheduler_ExportsFeedState(t *testing.T) {
	t.Parallel()
	success := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	paused := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	ms := newMockSchedulerStore()
	ms.syncStates["nvd"] = &store.FeedSyncState{FeedName: "nvd", LastSuccessAt: &success, ConsecutiveFailures: 3}
	ms.syncStates["kev"] = &store.FeedSyncState{FeedName: "kev", LastSuccessAt: &success, PausedAt: &paused}
	reg := prometheus.NewRegistry()
	s := NewSchedulerWithRegistry(ms, reg, BuiltInFeedSchedule())
	s.tick(context.Background())

	const lastSuccess, failures, interval = "cvertops_feed_last_success_timestamp",
		"cvertops_feed_consecutive_failures", "cvertops_feed_interval_seconds"
	got := feedGauges(t, reg, lastSuccess)
	if len(got) != 2 || got["nvd"] != float64(success.Unix()) || got["kev"] != float64(success.Unix()) {
		t.Errorf("last success gauges = %v, want nvd and kev at %d", got, success.Unix())
	}
	if got := feedGauges(t, reg, failures); got["nvd"] != 3 {
		t.Errorf("nvd consecutive failures = %v, want 3", got["nvd"])
	}
	intervals := feedGauges(t, reg, interval)
	if intervals["nvd"] != 7200 || intervals["epss"] != 86400 {
		t.Errorf("intervals = %v, want nvd 7200 and epss 86400", intervals)
	}
	if _, ok := intervals["kev"]; ok {
		t.Error("paused kev has an interval, so it would be reported as stale")
	}
	const pausedName = "cvertops_feed_paused"
	if got := feedGauges(t, reg, pausedName); got["kev"] != 1 || got["nvd"] != 0 || len(got) != len(intervals)+1 {
		t.Errorf("paused gauges = %v, want kev 1 and every other scheduled feed 0", got)
	}
	for feedName := range intervals {
		if !IsKnownFeed(feedName) {
			t.Errorf("%s is not a feed but has an interval", feedName)
		}
	}

	// A pause removes the interval, and resuming puts it back.
	ms.syncStates["nvd"].PausedAt = &paused
	ms.syncStates["kev"].PausedAt = nil
	s.tick(context.Background())
	intervals = feedGauges(t, reg, interval)
	if _, ok := intervals["nvd"]; ok {
		t.Error("nvd still has an interval after its pause")
	}
	if intervals["kev"] != 86400 {
		t.Errorf("resumed kev interval = %v, want 86400", intervals["kev"])
	}
	if got := feedGauges(t, reg, pausedName); got["kev"] != 0 || got["nvd"] != 1 {
		t.Errorf("paused gauges = %v after resuming kev and pausing nvd, want kev 0 and nvd 1", got)
	}
}

// TestEPSSHandler_RecordsMetrics reads the process-wide metrics of the epss feed, which
// other EPSS tests change too, so it does not run in parallel.
func TestEPSSHandler_RecordsMetrics(t *testing.T) {
	db := dbtestutil.NewTestDB(t)
	ctx := context.Background()
	var applyErr error
	handler := EPSSHandler(db.Store, func(context.Context, *sql.DB, json.RawMessage) (epss.Result, error) {
		return epss.Result{Cursor: json.RawMessage(`{}`)}, applyErr
	})
	epssErrors := metrics.FeedErrorsTotal.WithLabelValues("epss")
	epssFailures := metrics.FeedState.ConsecutiveFailures.WithLabelValues("epss")
	epssLastSuccess := metrics.FeedState.LastSuccess.WithLabelValues("epss")
	errorsBefore := testutil.ToFloat64(epssErrors)

	epssLastSuccess.Set(0)
	applyErr = errors.New("upstream down")
	if err := handler(ctx, nil); err == nil {
		t.Fatal("handler returned nil for a failed run")
	}
	if got := testutil.ToFloat64(epssErrors) - errorsBefore; got != 1 {
		t.Errorf("feed errors grew by %v, want 1", got)
	}
	if got := testutil.ToFloat64(epssFailures); got != 1 {
		t.Errorf("consecutive failures = %v, want 1", got)
	}
	if got := testutil.ToFloat64(epssLastSuccess); got != 0 {
		t.Errorf("last success = %v after a failed run, want it unchanged", got)
	}

	applyErr = nil
	before := time.Now()
	if err := handler(ctx, nil); err != nil {
		t.Fatalf("handler: %v", err)
	}
	if got := testutil.ToFloat64(epssFailures); got != 0 {
		t.Errorf("consecutive failures = %v after a success, want 0", got)
	}
	if got := testutil.ToFloat64(epssLastSuccess); got < float64(before.Unix()) {
		t.Errorf("last success = %v, want at least %d", got, before.Unix())
	}
}

// TestScheduler_BackoffIsNotAPause covers a feed the scheduler holds back after failures:
// it stays visible to every rule about failing and stale feeds.
func TestScheduler_BackoffIsNotAPause(t *testing.T) {
	t.Parallel()
	until := time.Now().Add(time.Hour)
	ms := newMockSchedulerStore()
	ms.syncStates["nvd"] = &store.FeedSyncState{FeedName: "nvd", ConsecutiveFailures: 9, BackoffUntil: &until}
	reg := prometheus.NewRegistry()
	NewSchedulerWithRegistry(ms, reg, BuiltInFeedSchedule()).tick(context.Background())
	for name, want := range map[string]float64{
		"cvertops_feed_paused": 0, "cvertops_feed_consecutive_failures": 9, "cvertops_feed_interval_seconds": 7200,
	} {
		if got, ok := feedGauges(t, reg, name)["nvd"]; !ok || got != want {
			t.Errorf("%s = %v (exported %v), want %v", name, got, ok, want)
		}
	}
}

// increase() does not see the step from no series to its first value, so the scheduler
// creates the counters of every feed at zero, a paused one's too.
func TestExportFeedState_CreatesTheLeftOutCounters(t *testing.T) {
	// Not parallel: the counters are the process's own.
	metrics.FeedRecordsLeftOutTotal.DeletePartialMatch(prometheus.Labels{"feed": "kev"})
	paused := time.Now()
	exportFeedState(metrics.NewFeedStateGauges(prometheus.NewRegistry()), FeedScheduleEntry{FeedName: "kev", Interval: time.Hour},
		&store.FeedSyncState{FeedName: "kev", PausedAt: &paused})
	if n := metrics.FeedRecordsLeftOutTotal.DeletePartialMatch(prometheus.Labels{"feed": "kev"}); n != 3 {
		t.Errorf("%d counters for the feed, want one for each of the 3 reasons", n)
	}
}

// TestFeedRules_UseExportedMetrics ties the alert rules to the metrics: a rule on
// a renamed metric never fires and reports nothing.
func TestFeedRules_UseExportedMetrics(t *testing.T) {
	t.Parallel()
	rules, err := os.ReadFile("../../deploy/grafana/alerts.yml")
	if err != nil {
		t.Fatalf("read alert rules: %v", err)
	}
	var file struct {
		Groups []struct {
			Rules []struct {
				Expr string `yaml:"expr"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(rules, &file); err != nil {
		t.Fatalf("parse alert rules: %v", err)
	}
	var expressions []string
	for _, group := range file.Groups {
		for _, rule := range group.Rules {
			expressions = append(expressions, rule.Expr)
		}
	}
	for _, want := range []string{
		"time() - cvertops_feed_last_success_timestamp > 2 * cvertops_feed_interval_seconds + 3600",
		"cvertops_feed_consecutive_failures > 5 unless on (job, feed) cvertops_feed_paused == 1",
		"max by (job, feed) (cvertops_feed_interval_seconds) " +
			"unless on (job, feed) cvertops_feed_last_success_timestamp " +
			"and on (job, feed) count_over_time(max by (job, feed) (cvertops_feed_interval_seconds)[2d:5m]) > 518",
		"sum by (job, feed) (increase(cvertops_feed_records_left_out_total{reason=~\"" + metrics.LeftOutRefused + "|" + metrics.LeftOutUnreadable + "\"}[1d])) > 0",
	} {
		if !slices.Contains(expressions, want) {
			t.Errorf("alerts.yml has no rule with the expression %q", want)
		}
	}
	for name, metric := range map[string]prometheus.Collector{
		"cvertops_feed_consecutive_failures":   metrics.FeedState.ConsecutiveFailures,
		"cvertops_feed_paused":                 metrics.FeedState.Paused,
		"cvertops_feed_last_success_timestamp": metrics.FeedState.LastSuccess,
		"cvertops_feed_interval_seconds":       metrics.FeedState.Interval,
		"cvertops_feed_records_left_out_total": metrics.FeedRecordsLeftOutTotal,
	} {
		descs := make(chan *prometheus.Desc, 1)
		metric.Describe(descs)
		if desc := (<-descs).String(); !strings.Contains(desc, `"`+name+`"`) {
			t.Errorf("metric %s is defined as %s", name, desc)
		}
	}
}

// TestFeedHealthDashboard_RedWhereTheAlertFires keeps the Feed Health dashboard's failure
// panel and FeedConsecutiveFailures (more than 5) on one threshold, so that a red feed that
// is not paused is a feed the alert reports.
func TestFeedHealthDashboard_RedWhereTheAlertFires(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../deploy/grafana/dashboards/feed-health.json")
	if err != nil {
		t.Fatalf("read dashboard: %v", err)
	}
	var dashboard struct {
		Panels []struct {
			Title       string `json:"title"`
			FieldConfig struct {
				Defaults struct {
					Thresholds struct {
						Steps []struct {
							Color string   `json:"color"`
							Value *float64 `json:"value"`
						} `json:"steps"`
					} `json:"thresholds"`
				} `json:"defaults"`
			} `json:"fieldConfig"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(raw, &dashboard); err != nil {
		t.Fatalf("parse dashboard: %v", err)
	}
	for _, panel := range dashboard.Panels {
		if panel.Title != "Consecutive Failures" {
			continue
		}
		for _, step := range panel.FieldConfig.Defaults.Thresholds.Steps {
			if step.Color == "red" && step.Value != nil {
				if *step.Value != 6 {
					t.Errorf("the panel turns red at %v failures, want 6, where the alert fires", *step.Value)
				}
				return
			}
		}
	}
	t.Fatal("the dashboard has no panel Consecutive Failures with a red threshold")
}
