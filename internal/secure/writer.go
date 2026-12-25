// ABOUTME: Security event writer: stores events in the database and forwards them to syslog.
// ABOUTME: Actions are stored at once and never dropped; other events are rate-limited and written in the background.
package secure

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/store"
)

const (
	// writerConcurrency is the maximum number of concurrent DB write goroutines.
	writerConcurrency = 50

	// writerTimeout caps how long a single event write can take.
	writerTimeout = 10 * time.Second

	// recordTimeout caps how long Record waits for the database. The caller's request waits
	// with it.
	recordTimeout = 5 * time.Second

	// stopTimeout caps how long Stop waits for in-flight writes to drain.
	stopTimeout = 10 * time.Second
)

// Event represents a security event to be recorded.
type Event struct {
	Type       string
	Severity   string
	ActorIP    string
	ActorEmail string
	UserID     *uuid.UUID
	OrgID      *uuid.UUID
	Details    map[string]any
}

// StoreParams returns the event as the store takes it.
func (e Event) StoreParams() store.InsertSecurityEventParams {
	return store.InsertSecurityEventParams{
		EventType:  e.Type,
		Severity:   e.Severity,
		ActorIP:    e.ActorIP,
		ActorEmail: e.ActorEmail,
		UserID:     e.UserID,
		OrgID:      e.OrgID,
		Details:    e.Details,
	}
}

// EventWriter writes security events. The event of an action (IsAction) is stored before the
// call returns and is never dropped by a limit: with the action, in the store method's own
// transaction, followed by Stored; or straight after it, by Record or Write. Write stores
// other events in the background, within limits that keep a stranger from filling the table.
// When syslog forwarding is configured, events are also forwarded to a remote syslog
// endpoint, which no caller waits for.
type EventWriter struct {
	store       *store.Store
	rateLimiter *eventRateLimiter
	wg          sync.WaitGroup
	sem         chan struct{}

	// syslogMu orders sends against the replacement and the close of syslog, so that no
	// event is sent to a closed writer. Send never waits for the network, so the lock is
	// held briefly.
	syslogMu       sync.RWMutex
	syslog         *SyslogWriter // nil when forwarding is off
	syslogAddr     string
	syslogFormat   string
	stopped        bool
	replacedSyslog sync.WaitGroup // replaced writers that are still sending their queues
}

// NewEventWriter creates an EventWriter with default rate limiting:
// 10 events per minute per (event_type, actor_ip), 5-minute TTL for stale entries.
func NewEventWriter(s *store.Store) *EventWriter {
	return &EventWriter{
		store:       s,
		rateLimiter: newEventRateLimiter(10, time.Minute, 5*time.Minute, nil),
		sem:         make(chan struct{}, writerConcurrency),
	}
}

// ConfigureSyslog forwards the events that are not dropped to the syslog endpoint at addr in
// format, in addition to the database; an empty addr turns forwarding off. It does
// nothing if both are unchanged. A writer it replaces finishes its queue in the
// background, within the bound of SyslogWriter.Close. On an error the forwarding in
// place continues. It never waits for the network and is safe for concurrent use.
func (w *EventWriter) ConfigureSyslog(addr, format string) error {
	w.syslogMu.Lock()
	defer w.syslogMu.Unlock()
	if w.stopped || (addr == w.syslogAddr && format == w.syslogFormat) {
		return nil
	}
	sw, err := NewSyslogWriter(addr, format)
	if err != nil {
		return err
	}
	if replaced := w.syslog; replaced != nil {
		w.replacedSyslog.Go(func() {
			if err := replaced.Close(); err != nil {
				slog.Error("syslog close failed", "error", err)
			}
		})
	}
	w.syslog, w.syslogAddr, w.syslogFormat = sw, addr, format
	return nil
}

// forward queues event for the syslog endpoint, if forwarding is on.
func (w *EventWriter) forward(event Event) {
	w.syslogMu.RLock()
	defer w.syslogMu.RUnlock()
	if err := w.syslog.Send(event); err != nil {
		slog.Error("security event syslog send failed",
			"event_type", event.Type,
			"error", err,
		)
	}
}

// Record stores event before it returns, whatever the rate limit and the background writes
// are doing, and forwards it to syslog. Ending ctx does not stop it. If the event cannot be
// stored, Record returns an error and logs the whole event, so that the server log has it, and
// syslog gets it all the same. A nil writer records nothing.
func (w *EventWriter) Record(ctx context.Context, event Event) error {
	if w == nil {
		return nil
	}
	defer w.forward(event)

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	if err := w.store.InsertSecurityEvent(ctx, event.StoreParams()); err != nil {
		logWriteFailure(ctx, event, err)
		return fmt.Errorf("record security event %s: %w", event.Type, err)
	}
	countStored(event)
	return nil
}

// Stored counts events that a store method has written in the transaction of their action and
// forwards them to syslog. A nil writer does nothing.
func (w *EventWriter) Stored(events ...Event) {
	if w == nil {
		return
	}
	for _, event := range events {
		countStored(event)
		w.forward(event)
	}
}

// countStored counts event as stored in the database.
func countStored(event Event) {
	metrics.SecurityEventsTotal.WithLabelValues(event.Type, event.Severity).Inc()
}

// logWriteFailure logs all of an event that could not be stored, and counts it.
func logWriteFailure(ctx context.Context, event Event, err error) {
	slog.ErrorContext(ctx, "security event write failed",
		"event_type", event.Type,
		"severity", event.Severity,
		"actor_ip", event.ActorIP,
		"actor_email", event.ActorEmail,
		"actor_user_id", event.UserID,
		"event_org_id", event.OrgID,
		"details", event.Details,
		"error", err,
	)
	metrics.SecurityEventsWriteFailed.Inc()
}

// Write records a security event. The event of an action (IsAction) goes through Record. Any
// other event is written in the background: if the rate limit for the event's (type, actor_ip)
// key is exceeded, or all concurrency slots are occupied, it is dropped with a log message.
// Write errors are logged, never returned or panicked.
func (w *EventWriter) Write(ctx context.Context, event Event) {
	if IsAction(event.Type) {
		_ = w.Record(ctx, event) // Record has logged the error
		return
	}

	key := event.Type + "|" + event.ActorIP
	if !w.rateLimiter.Allow(key) {
		slog.Warn("security event rate limited",
			"event_type", event.Type,
			"actor_ip", event.ActorIP,
		)
		metrics.SecurityEventsDropped.Inc()
		return
	}

	// Acquire a concurrency slot; drop the event if all slots are busy.
	select {
	case w.sem <- struct{}{}:
		// Got a slot.
	default:
		slog.Warn("security event writer at capacity, dropping event",
			"event_type", event.Type)
		metrics.SecurityEventsDropped.Inc()
		return
	}

	// Detach from request context so the goroutine survives handler return.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writerTimeout)

	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer func() { <-w.sem }()
		defer cancel()
		defer func() {
			if r := recover(); r != nil {
				slog.Error("security event writer panic", "recover", r)
			}
		}()

		if err := w.store.InsertSecurityEvent(writeCtx, event.StoreParams()); err != nil {
			logWriteFailure(writeCtx, event, err)
		} else {
			countStored(event)
		}

		// Forward to syslog independently of DB result.
		w.forward(event)
	}()
}

// Stop stops the rate limiter eviction goroutine, waits for all pending
// writes to complete (with a timeout), and closes the syslog
// connections, which sends their queued events within the bound of SyslogWriter.Close.
func (w *EventWriter) Stop() {
	w.rateLimiter.Stop()

	done := make(chan struct{})
	go func() {
		w.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		// All writes drained.
	case <-time.After(stopTimeout):
		slog.Warn("security event writer: timed out waiting for pending writes")
	}

	w.syslogMu.Lock()
	w.stopped = true
	sw := w.syslog
	w.syslogMu.Unlock()
	if err := sw.Close(); err != nil {
		slog.Error("syslog close failed", "error", err)
	}
	w.replacedSyslog.Wait()
}
