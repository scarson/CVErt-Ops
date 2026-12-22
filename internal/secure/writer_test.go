// ABOUTME: Integration tests for EventWriter — verifies DB writes, rate limiting and the drops it logs.
// ABOUTME: Uses testutil.NewTestDB for real Postgres; captures the default logger, so the tests are serial.
package secure_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"slices"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// Messages EventWriter logs when it drops an event.
const (
	rateLimitedMsg = "security event rate limited"
	atCapacityMsg  = "security event writer at capacity, dropping event"
)

// captureWriterLog captures, for this test, the process-wide default logger that
// EventWriter writes to. It refuses a parallel test. The check of checkWriterLog also
// runs when the test ends, for any record written after the test's own call.
func captureWriterLog(t *testing.T, expected ...string) *testutil.CapturedLog {
	t.Helper()
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, &slog.HandlerOptions{Level: slog.LevelDebug})
	t.Cleanup(func() { checkWriterLog(t, logs, expected...) })
	return logs
}

// checkWriterLog reports each WARN or ERROR record whose message is not in expected,
// such as a failed insert, a recovered panic or Stop's drain timeout, and returns
// whether there were none. A test calls it after Stop and before reading any count,
// and stops if it returns false: a count read after a failed write proves nothing.
func checkWriterLog(t *testing.T, logs *testutil.CapturedLog, expected ...string) bool {
	t.Helper()
	ok := true
	for line := range bytes.Lines(logs.Bytes()) {
		var r map[string]any
		if err := json.Unmarshal(line, &r); err != nil {
			t.Errorf("decode log record %q: %v", line, err)
			return false
		}
		level, _ := r["level"].(string)
		msg, _ := r["msg"].(string)
		if (level == "WARN" || level == "ERROR") && !slices.Contains(expected, msg) {
			t.Errorf("unexpected %s record %q: %v", level, msg, r)
			ok = false
		}
	}
	return ok
}

// warnings returns the records with message msg, failing the test for any not at WARN.
func warnings(t *testing.T, logs *testutil.CapturedLog, msg string) []map[string]any {
	t.Helper()
	records := logs.JSONRecords(t, "msg", msg)
	for _, r := range records {
		if r["level"] != "WARN" {
			t.Errorf("record %q logged at %v, want WARN: %v", msg, r["level"], r)
		}
	}
	return records
}

func TestSecurityEventWriter_WritesEvent(t *testing.T) {
	db := testutil.NewTestDB(t)
	logs := captureWriterLog(t)
	w := secure.NewEventWriter(db.AppStore)
	defer w.Stop()

	ctx := context.Background()
	w.Write(ctx, secure.Event{
		Type:       secure.EventAuthLoginFailed,
		Severity:   secure.SeverityInfo,
		ActorIP:    "10.0.0.1",
		ActorEmail: "user@example.com",
		Details:    map[string]any{"reason": "bad password"},
	})

	// Stop waits for all pending goroutines to finish.
	w.Stop()
	if !checkWriterLog(t, logs) {
		t.FailNow()
	}

	count := countSecurityEvents(t, ctx, db)
	if count != 1 {
		t.Fatalf("expected 1 event, got %d", count)
	}

	// Verify the specific event fields.
	var eventType, actorIP string
	err := db.Store.Pool().QueryRow(ctx,
		"SELECT event_type, actor_ip FROM security_events LIMIT 1",
	).Scan(&eventType, &actorIP)
	if err != nil {
		t.Fatalf("query event: %v", err)
	}
	if eventType != secure.EventAuthLoginFailed {
		t.Errorf("event type = %q, want %q", eventType, secure.EventAuthLoginFailed)
	}
	if actorIP != "10.0.0.1" {
		t.Errorf("actor_ip = %q, want %q", actorIP, "10.0.0.1")
	}
}

func TestSecurityEventWriter_RateLimitsWrites(t *testing.T) {
	db := testutil.NewTestDB(t)
	logs := captureWriterLog(t, rateLimitedMsg)
	w := secure.NewEventWriter(db.Store)
	defer w.Stop()

	ctx := context.Background()

	// Write 15 events from the same (type, IP) — only 10 should be written.
	for i := 0; i < 15; i++ {
		w.Write(ctx, secure.Event{
			Type:     secure.EventAuthLoginFailed,
			Severity: secure.SeverityInfo,
			ActorIP:  "10.0.0.1",
		})
	}

	w.Stop()
	if !checkWriterLog(t, logs, rateLimitedMsg) {
		t.FailNow()
	}

	count := countSecurityEvents(t, ctx, db)
	if count != 10 {
		t.Errorf("expected 10 events (rate limited), got %d", count)
	}
	// Each of the 5 dropped events is logged with its type and address.
	limited := warnings(t, logs, rateLimitedMsg)
	if len(limited) != 5 {
		t.Errorf("rate-limited records = %d, want 5", len(limited))
	}
	for _, r := range limited {
		if r["event_type"] != secure.EventAuthLoginFailed || r["actor_ip"] != "10.0.0.1" {
			t.Errorf("rate-limited record = %v, want event_type %s and actor_ip 10.0.0.1", r, secure.EventAuthLoginFailed)
		}
	}
}

func TestSecurityEventWriter_DifferentKeysNotLimited(t *testing.T) {
	db := testutil.NewTestDB(t)
	logs := captureWriterLog(t)
	w := secure.NewEventWriter(db.Store)
	defer w.Stop()

	ctx := context.Background()

	// Write 10 from IP-A and 10 from IP-B — all 20 should be written.
	for i := 0; i < 10; i++ {
		w.Write(ctx, secure.Event{
			Type:     secure.EventAuthLoginFailed,
			Severity: secure.SeverityInfo,
			ActorIP:  "10.0.0.1",
		})
		w.Write(ctx, secure.Event{
			Type:     secure.EventAuthLoginFailed,
			Severity: secure.SeverityInfo,
			ActorIP:  "10.0.0.2",
		})
	}

	w.Stop()
	if !checkWriterLog(t, logs) {
		t.FailNow()
	}

	count := countSecurityEvents(t, ctx, db)
	if count != 20 {
		t.Errorf("expected 20 events, got %d", count)
	}
}

func TestSecurityEventWriter_ConfigureSyslogDuringWrites(t *testing.T) {
	db := testutil.NewTestDB(t)
	logs := captureWriterLog(t, rateLimitedMsg, atCapacityMsg)
	ew := secure.NewEventWriter(db.Store)
	defer ew.Stop()

	ctx := context.Background()
	const goroutines = 20

	// Start multiple goroutines calling Write concurrently.
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for range goroutines {
		go func() {
			defer wg.Done()
			for range 50 {
				ew.Write(ctx, secure.Event{
					Type:     secure.EventAuthLoginFailed,
					Severity: secure.SeverityInfo,
					ActorIP:  "10.0.0.99",
				})
			}
		}()
	}

	// Concurrently switch between two UDP collectors while writes are in flight. A
	// writer closed before the last event was sent to it would log an error, which
	// checkWriterLog reports.
	addrs := []string{listenUDP(t), listenUDP(t)}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 100 {
			if err := ew.ConfigureSyslog(addrs[i%2], "json"); err != nil {
				t.Errorf("configure syslog: %v", err)
			}
		}
	}()

	wg.Wait()
	// The race detector checks ConfigureSyslog against the writes. Every write is also
	// accounted for: stored, or dropped by the rate limiter or at capacity. The split
	// is not fixed, because the limiter's window can roll over during a slow run.
	ew.Stop()
	if !checkWriterLog(t, logs, rateLimitedMsg, atCapacityMsg) {
		t.FailNow()
	}
	limited := warnings(t, logs, rateLimitedMsg)
	for _, r := range limited {
		if r["actor_ip"] != "10.0.0.99" {
			t.Errorf("rate-limited record = %v, want actor_ip 10.0.0.99", r)
		}
	}
	dropped := warnings(t, logs, atCapacityMsg)
	stored := countSecurityEvents(t, ctx, db)
	if total := len(limited) + len(dropped) + stored; total != goroutines*50 {
		t.Errorf("%d rate-limited + %d dropped at capacity + %d stored = %d, want %d writes",
			len(limited), len(dropped), stored, total, goroutines*50)
	}
	if stored < 1 {
		t.Error("no event stored")
	}
}

func TestEventWriter_BoundedConcurrency(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// Hold an exclusive table lock on security_events from a connection of the
	// pool. The EventWriter's INSERT calls use withBypassTx, which takes other
	// connections from the same pool, so the writer goroutines block on the lock
	// and fill the semaphore.
	lockConn, err := db.Store.Pool().Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock conn: %v", err)
	}
	// unlock ends the locking transaction and releases the connection, once: pgx
	// forbids using a released connection. It runs on every path, and returns the
	// ROLLBACK error to the call that checks it.
	var unlockOnce sync.Once
	var rollbackErr error
	unlock := func() error {
		unlockOnce.Do(func() {
			_, rollbackErr = lockConn.Exec(ctx, "ROLLBACK")
			lockConn.Release()
		})
		return rollbackErr
	}
	defer func() { _ = unlock() }()
	// LOCK TABLE blocks all concurrent INSERTs until we release it.
	if _, err := lockConn.Exec(ctx, "BEGIN"); err != nil {
		t.Fatalf("begin lock tx: %v", err)
	}
	if _, err := lockConn.Exec(ctx, "LOCK TABLE security_events IN EXCLUSIVE MODE"); err != nil {
		t.Fatalf("lock security_events: %v", err)
	}

	logs := captureWriterLog(t, atCapacityMsg)
	w := secure.NewEventWriter(db.Store)
	// On a failure path, release the lock before Stop waits for the blocked writes.
	defer func() {
		_ = unlock()
		w.Stop()
	}()

	// Fire 100 writes, each with a unique IP so the rate limiter passes all.
	// The semaphore capacity is 50 (writerConcurrency). With the table locked
	// the first 50 goroutines will block on INSERT, filling the semaphore.
	// Subsequent writes are dropped by the select-default path.
	const totalWrites = 100
	var wg sync.WaitGroup
	wg.Add(totalWrites)
	for i := range totalWrites {
		go func(idx int) {
			defer wg.Done()
			w.Write(ctx, secure.Event{
				Type:     secure.EventAuthLoginFailed,
				Severity: secure.SeverityInfo,
				ActorIP:  fmt.Sprintf("10.1.%d.%d", idx/256, idx%256),
			})
		}(i)
	}
	// Wait for all Write calls to return (they either got a slot or were dropped).
	wg.Wait()

	// baseGoroutines counts the writer goroutines blocked on the lock. The count from
	// before the writes cannot be taken here, because the Write calls have returned;
	// the semaphore bound is checked below through the stored rows and the drops.
	baseGoroutines := runtime.NumGoroutine()
	// Release the lock so blocked goroutines can complete.
	if err := unlock(); err != nil {
		t.Fatalf("rollback lock: %v", err)
	}

	w.Stop()
	if !checkWriterLog(t, logs, atCapacityMsg) {
		t.FailNow()
	}

	// Stop waits up to its drain timeout for the blocked writes, and the log check
	// above fails the test if it timed out. The count must then not have grown by more
	// than 5 over baseGoroutines, which still counted the blocked writers.
	afterStop := runtime.NumGoroutine()
	if afterStop > baseGoroutines+5 {
		t.Errorf("goroutine leak after Stop: before=%d, after=%d", baseGoroutines, afterStop)
	}

	// Verify the concurrency bound: with 100 writes and a semaphore of 50, at most
	// 50 events should have been written (the other 50 were dropped while blocked).
	count := countSecurityEvents(t, ctx, db)
	if count > 50 {
		t.Errorf("expected <= 50 events (semaphore bound), got %d", count)
	}
	if count == 0 {
		t.Error("expected at least some events to be written")
	}
	// Every write either got a slot and was stored, or was dropped with a warning
	// naming its type. Unique addresses keep the rate limiter out of it.
	dropped := warnings(t, logs, atCapacityMsg)
	if len(dropped)+count != totalWrites {
		t.Errorf("%d dropped at capacity + %d stored = %d, want %d writes", len(dropped), count, len(dropped)+count, totalWrites)
	}
	if len(dropped) == 0 {
		t.Error("no write was dropped at capacity")
	}
	for _, r := range dropped {
		if r["event_type"] != secure.EventAuthLoginFailed {
			t.Errorf("at-capacity record = %v, want event_type %s", r, secure.EventAuthLoginFailed)
		}
	}
	t.Logf("events written: %d / %d attempted (semaphore capped at 50)", count, totalWrites)
}

// countSecurityEvents returns the total number of rows in security_events.
func countSecurityEvents(t *testing.T, ctx context.Context, db *testutil.TestDB) int {
	t.Helper()
	var count int
	err := db.Store.Pool().QueryRow(ctx, "SELECT count(*) FROM security_events").Scan(&count)
	if err != nil && err != pgx.ErrNoRows {
		t.Fatalf("count security events: %v", err)
	}
	return count
}

// listenUDP opens a UDP socket that takes syslog messages and returns its syslog address.
func listenUDP(t *testing.T) string {
	t.Helper()
	conn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return "udp://" + conn.LocalAddr().String()
}
