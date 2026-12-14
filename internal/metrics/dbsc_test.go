// ABOUTME: Tests for the DBSC request metric.
// ABOUTME: Verifies the counter is registered and counts each endpoint and outcome under its own labels.
package metrics_test

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/scarson/cvert-ops/internal/metrics"
)

// TestDBSCRequestsTotal_Registered verifies that the default gatherer, which
// the /metrics endpoint serves (promhttp.Handler), reports the counter. A
// counter vector reports nothing until a label pair exists, so one is created
// first.
func TestDBSCRequestsTotal_Registered(t *testing.T) {
	metrics.DBSCRequestsTotal.WithLabelValues("refresh", "accepted")
	count, err := testutil.GatherAndCount(prometheus.DefaultGatherer, "cvertops_dbsc_requests_total")
	if err != nil {
		t.Fatalf("gather cvertops_dbsc_requests_total: %v", err)
	}
	if count == 0 {
		t.Error("the default gatherer reports no cvertops_dbsc_requests_total series, want the counter registered")
	}
}

func TestDBSCRequestsTotal_Increments(t *testing.T) {
	before := testutil.ToFloat64(metrics.DBSCRequestsTotal.WithLabelValues("refresh", "terminated"))
	other := testutil.ToFloat64(metrics.DBSCRequestsTotal.WithLabelValues("register", "terminated"))
	metrics.DBSCRequestsTotal.WithLabelValues("refresh", "terminated").Inc()
	if after := testutil.ToFloat64(metrics.DBSCRequestsTotal.WithLabelValues("refresh", "terminated")); after != before+1 {
		t.Errorf("DBSCRequestsTotal{refresh,terminated}: got %f, want %f", after, before+1)
	}
	if got := testutil.ToFloat64(metrics.DBSCRequestsTotal.WithLabelValues("register", "terminated")); got != other {
		t.Errorf("DBSCRequestsTotal{register,terminated}: got %f, want %f unchanged", got, other)
	}
}
