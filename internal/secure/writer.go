// ABOUTME: Security event writer: stores events in the database and forwards them to syslog.
// ABOUTME: Actions are stored at once and never dropped; other events are rate-limited and written in the background.
package secure

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/store"
)

const (
	// queuePlaces is how many background writes of one eventQueue can run or wait at once.
	queuePlaces = 1000

	// queuePoolShare is the part of the connection pool that one eventQueue may use, as a
	// divisor. There are two queues, so background writes leave three quarters of the pool to
	// the requests. A queue has at least one connection.
	queuePoolShare = 8

	// writerTimeout caps how long a background write can take, its wait for a connection
	// included.
	writerTimeout = 10 * time.Second

	// recordTimeout caps how long Record waits for the database. The caller's request waits
	// with it.
	recordTimeout = 5 * time.Second

	// stopTimeout caps how long Stop waits for in-flight writes to drain and for the summaries.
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
// Critical events have a limit for each account they name, and a queue of their own, so no
// number of other events displaces them. A summary event (EventSecurityEventsLeftOut) says how
// many events of a type were left out.
// When syslog forwarding is configured, events are also forwarded to a remote syslog
// endpoint, which no caller waits for.
type EventWriter struct {
	store       *store.Store
	rateLimiter *eventRateLimiter
	wg          sync.WaitGroup
	critical    eventQueue // events of SeverityCritical
	others      eventQueue

	leftOutMu   sync.Mutex
	leftOut     map[string]leftOutEvents // by event type, since the last summary
	summaryMu   sync.Mutex               // held while summaries are stored
	summaryDone chan struct{}
	summaryStop sync.Once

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

// eventQueue bounds the background writes of one kind of event: as many as places holds can run
// or wait, and as many as conns holds use a database connection at once.
type eventQueue struct{ places, conns chan struct{} }

func newEventQueue(conns int) eventQueue {
	return eventQueue{places: make(chan struct{}, queuePlaces), conns: make(chan struct{}, conns)}
}

// leftOutEvents are the events of one type that were left out since a time.
type leftOutEvents struct {
	count int
	since time.Time
}

// NewEventWriter creates an EventWriter with default rate limiting: 10 events per minute per
// limitKey, 5-minute TTL for stale entries. Stop ends the goroutines it starts.
func NewEventWriter(s *store.Store) *EventWriter {
	conns := 1
	if s != nil {
		conns = max(1, int(s.Pool().Config().MaxConns)/queuePoolShare)
	}
	w := &EventWriter{
		store:       s,
		rateLimiter: newEventRateLimiter(10, time.Minute, 5*time.Minute, nil),
		critical:    newEventQueue(conns),
		others:      newEventQueue(conns),
		leftOut:     make(map[string]leftOutEvents),
		summaryDone: make(chan struct{}),
	}
	go w.summarizeLoop()
	return w
}

// summarizeLoop stores the summaries of the events left out, once a minute.
func (w *EventWriter) summarizeLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-w.summaryDone:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), recordTimeout)
			w.storeSummaries(ctx)
			cancel()
		}
	}
}

// leaveOut counts an event that is not stored for the next summary.
func (w *EventWriter) leaveOut(eventType string) {
	w.addLeftOut(eventType, leftOutEvents{count: 1, since: time.Now()})
}

func (w *EventWriter) addLeftOut(eventType string, more leftOutEvents) {
	w.leftOutMu.Lock()
	defer w.leftOutMu.Unlock()
	sum, ok := w.leftOut[eventType]
	if !ok || more.since.Before(sum.since) {
		sum.since = more.since
	}
	sum.count += more.count
	w.leftOut[eventType] = sum
}

// storeSummaries stores one EventSecurityEventsLeftOut for each event type of which events were
// left out since the last summary. A count that cannot be stored goes into the next one.
func (w *EventWriter) storeSummaries(ctx context.Context) {
	w.summaryMu.Lock()
	defer w.summaryMu.Unlock()

	w.leftOutMu.Lock()
	leftOut := w.leftOut
	w.leftOut = make(map[string]leftOutEvents)
	w.leftOutMu.Unlock()
	for eventType, sum := range leftOut {
		event := Event{
			Type:     EventSecurityEventsLeftOut,
			Severity: SeverityWarning,
			Details: map[string]any{
				"event_type": eventType,
				"count":      sum.count,
				"since":      sum.since.UTC().Format(time.RFC3339Nano),
			},
		}
		if err := w.store.InsertSecurityEvent(ctx, event.StoreParams()); err != nil {
			slog.Error("security event summary not stored",
				"event_type", eventType, "count", sum.count, "error", err)
			w.addLeftOut(eventType, sum)
			continue
		}
		countStored(event)
		w.forward(event)
	}
}

// limitKey returns the key that event is limited by: its type and address, and for a critical
// event also the account it names, so that events about one account displace none about another.
func limitKey(event Event) string {
	key := event.Type + "|" + event.ActorIP
	if event.Severity == SeverityCritical && event.UserID != nil {
		key += "|" + event.UserID.String()
	}
	return key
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
	// As JSON, a value in the details cannot look like another detail in the text log format.
	details := slog.Any("details", event.Details)
	if encoded, err := json.Marshal(event.Details); err == nil {
		details = slog.Any("details", json.RawMessage(encoded))
	}
	slog.ErrorContext(ctx, "security event write failed",
		"event_type", event.Type,
		"severity", event.Severity,
		"actor_ip", event.ActorIP,
		"actor_email", event.ActorEmail,
		"actor_user_id", event.UserID,
		"event_org_id", event.OrgID,
		details,
		"error", err,
	)
	metrics.SecurityEventsWriteFailed.Inc()
}

// Write records a security event. The event of an action (IsAction) goes through Record. Any
// other event is written in the background: if the rate limit for its limitKey is exceeded, or
// its queue is full, it is left out with a log message and counted for the next summary.
// Write errors are logged, never returned or panicked.
func (w *EventWriter) Write(ctx context.Context, event Event) {
	if IsAction(event.Type) {
		_ = w.Record(ctx, event) // Record has logged the error
		return
	}

	if !w.rateLimiter.Allow(limitKey(event)) {
		slog.Warn("security event rate limited",
			"event_type", event.Type,
			"actor_ip", event.ActorIP,
		)
		metrics.SecurityEventsDropped.Inc()
		w.leaveOut(event.Type)
		return
	}

	queue := w.others
	if event.Severity == SeverityCritical {
		queue = w.critical
	}
	select {
	case queue.places <- struct{}{}:
	default:
		slog.Warn("security event writer at capacity, dropping event",
			"event_type", event.Type)
		metrics.SecurityEventsDropped.Inc()
		w.leaveOut(event.Type)
		return
	}

	// Detach from request context so the goroutine survives handler return.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writerTimeout)

	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer func() { <-queue.places }()
		defer cancel()
		defer func() {
			if r := recover(); r != nil {
				slog.Error("security event writer panic", "recover", r)
			}
		}()

		if err := w.insert(writeCtx, queue, event); err != nil {
			logWriteFailure(writeCtx, event, err)
			w.leaveOut(event.Type)
		} else {
			countStored(event)
		}

		// Forward to syslog independently of DB result.
		w.forward(event)
	}()
}

// insert stores event once one of the queue's connections is free.
func (w *EventWriter) insert(ctx context.Context, queue eventQueue, event Event) error {
	select {
	case queue.conns <- struct{}{}:
		defer func() { <-queue.conns }()
	case <-ctx.Done():
		return fmt.Errorf("wait for a connection: %w", ctx.Err())
	}
	return w.store.InsertSecurityEvent(ctx, event.StoreParams())
}

// Stop stops the rate limiter eviction goroutine, waits for all pending
// writes to complete and stores the last summaries (within stopTimeout), and closes the syslog
// connections, which sends their queued events within the bound of SyslogWriter.Close.
func (w *EventWriter) Stop() {
	w.rateLimiter.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
	defer cancel()

	done := make(chan struct{})
	go func() {
		w.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		// All writes drained.
	case <-ctx.Done():
		slog.Warn("security event writer: timed out waiting for pending writes")
	}
	w.summaryStop.Do(func() { close(w.summaryDone) })
	w.storeSummaries(ctx)

	w.syslogMu.Lock()
	w.stopped = true
	sw := w.syslog
	w.syslogMu.Unlock()
	if err := sw.Close(); err != nil {
		slog.Error("syslog close failed", "error", err)
	}
	w.replacedSyslog.Wait()
}
