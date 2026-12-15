// ABOUTME: Prometheus metrics for DBSC (Device Bound Session Credentials).
// ABOUTME: Counts registration and refresh requests by the outcome Chrome acts on.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// DBSCRequestsTotal counts requests to the DBSC endpoints. endpoint is
// "register" or "refresh"; outcome is "accepted", "challenge", "terminated",
// "refused" or "temporary". A persistent fault in the refresh endpoint signs
// out every bound session as its cookie expires, which shows here as refresh
// outcomes other than accepted and challenge.
var DBSCRequestsTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "cvertops_dbsc_requests_total",
		Help: "DBSC registration and refresh requests by endpoint and outcome.",
	},
	[]string{"endpoint", "outcome"},
)
