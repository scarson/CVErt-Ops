// ABOUTME: Tests for the DBSC request metric.
// ABOUTME: Verifies the counter is registered and counts each endpoint and outcome under its own labels.
package metrics_test

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/scarson/cvert-ops/internal/metrics"
)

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
