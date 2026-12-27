// ABOUTME: Prometheus metrics for the security event pipeline.
// ABOUTME: Tracks event counts by type/severity and the events that were not stored or forwarded.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// SecurityEventsTotal counts security events recorded to the database.
var SecurityEventsTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "cvertops_security_events_total",
		Help: "Total security events recorded.",
	},
	[]string{"event_type", "severity"},
)

// SecurityEventsDropped counts security events left out by their rate limit or a full queue.
var SecurityEventsDropped = promauto.NewCounter(prometheus.CounterOpts{
	Name: "cvertops_security_events_dropped_total",
	Help: "Security events left out by their rate limit or a full queue.",
})

// SecurityEventsWriteFailed counts security events that failed to write to the database.
var SecurityEventsWriteFailed = promauto.NewCounter(prometheus.CounterOpts{
	Name: "cvertops_security_events_write_failed_total",
	Help: "Security events that failed to write to the database.",
})

// SecurityEventsSyslogDropped counts security events that were not forwarded to the
// configured syslog endpoint.
var SecurityEventsSyslogDropped = promauto.NewCounter(prometheus.CounterOpts{
	Name: "cvertops_security_events_syslog_dropped_total",
	Help: "Security events lost on the way to the SIEM syslog endpoint.",
})
