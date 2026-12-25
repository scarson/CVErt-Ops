// ABOUTME: Integration tests for the events written in the background: critical ones have a limit and connections of their own.
// ABOUTME: Also the summary events that say how many were left out, and the share of the connection pool they may use.
package secure_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// leftOut reads the summary events: event type to number left out.
func leftOut(t *testing.T, db *testutil.TestDB) map[string]int {
	t.Helper()
	rows, err := db.Pool().Query(t.Context(),
		"SELECT severity, details FROM security_events WHERE event_type = $1", secure.EventSecurityEventsLeftOut)
	if err != nil {
		t.Fatalf("query summaries: %v", err)
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var severity string
		var raw []byte
		if err := rows.Scan(&severity, &raw); err != nil {
			t.Fatalf("scan summary: %v", err)
		}
		var details struct {
			EventType string `json:"event_type"`
			Count     int    `json:"count"`
			Since     string `json:"since"`
		}
		if err := json.Unmarshal(raw, &details); err != nil {
			t.Fatalf("decode summary %s: %v", raw, err)
		}
		if severity != secure.SeverityWarning || details.Since == "" {
			t.Errorf("summary has severity %s and details %s, want a warning with its start", severity, raw)
		}
		if _, ok := counts[details.EventType]; ok {
			t.Errorf("more than one summary for %s", details.EventType)
		}
		counts[details.EventType] = details.Count
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read summaries: %v", err)
	}
	return counts
}

func countEvents(t *testing.T, db *testutil.TestDB, where string, args ...any) int {
	t.Helper()
	var n int
	if err := db.Pool().QueryRow(t.Context(), "SELECT count(*) FROM security_events WHERE "+where, args...).Scan(&n); err != nil {
		t.Fatalf("count events: %v", err)
	}
	return n
}

// TestEventWriter_CriticalLimitedByAccount: however many events of a type name one account, the
// event of another account at the same address is stored, and so is that of the same account at
// another address.
func TestEventWriter_CriticalLimitedByAccount(t *testing.T) {
	db := testutil.NewTestDB(t)
	logs := captureWriterLog(t, rateLimitedMsg)
	w := secure.NewEventWriter(db.AppStore)
	defer w.Stop()

	flooded, other := uuid.New(), uuid.New()
	for _, eventType := range []string{secure.EventAuthAccountLocked, secure.EventAuthTokenReuseDetected, secure.EventAuthAPIKeyUsedAfterRevoke} {
		write := func(user uuid.UUID, ip string) {
			w.Write(t.Context(), secure.Event{Type: eventType, Severity: secure.SeverityCritical, ActorIP: ip, UserID: &user})
		}
		for range 14 {
			write(flooded, "10.0.0.1")
		}
		write(other, "10.0.0.1")
		write(flooded, "10.0.0.2")
	}
	w.Stop()
	checkWriterLog(t, logs, rateLimitedMsg)

	summaries := leftOut(t, db)
	for _, eventType := range []string{secure.EventAuthAccountLocked, secure.EventAuthTokenReuseDetected, secure.EventAuthAPIKeyUsedAfterRevoke} {
		for name, tc := range map[string]struct {
			user uuid.UUID
			ip   string
			want int
		}{
			"flooded account":                      {flooded, "10.0.0.1", 10},
			"other account at the same address":    {other, "10.0.0.1", 1},
			"the flooded account, another address": {flooded, "10.0.0.2", 1},
		} {
			if got := countEvents(t, db, "event_type = $1 AND user_id = $2 AND actor_ip = $3", eventType, tc.user, tc.ip); got != tc.want {
				t.Errorf("%s: %s has %d events, want %d", eventType, name, got, tc.want)
			}
		}
		if summaries[eventType] != 4 {
			t.Errorf("%s: the summary counts %d events left out, want 4", eventType, summaries[eventType])
		}
	}
}

// TestEventWriter_CriticalBesideFullQueue: a queue full of other events takes no place from a
// critical one.
func TestEventWriter_CriticalBesideFullQueue(t *testing.T) {
	db := testutil.NewTestDB(t)
	logs := captureWriterLog(t, atCapacityMsg)
	w := secure.NewEventWriter(db.Store)
	defer w.Stop()
	release := w.FillQueue(0)

	user := uuid.New()
	w.Write(t.Context(), secure.Event{Type: secure.EventAuthLoginFailed, Severity: secure.SeverityWarning, ActorIP: "10.0.0.1"})
	w.Write(t.Context(), secure.Event{Type: secure.EventAuthAccountLocked, Severity: secure.SeverityCritical, ActorIP: "10.0.0.1", UserID: &user})
	release()
	w.Stop()
	checkWriterLog(t, logs, atCapacityMsg)
	if got := countEvents(t, db, "event_type = $1", secure.EventAuthAccountLocked); got != 1 {
		t.Errorf("%d critical events stored, want 1", got)
	}
	if got := leftOut(t, db); len(got) != 1 || got[secure.EventAuthLoginFailed] != 1 {
		t.Errorf("summaries = %v, want one failed sign-in", got)
	}
}

// TestEventWriter_LeavesConnectionsFree holds every background write up on a table lock: at
// most a quarter of the pool waits with them, and the others are stored afterwards.
func TestEventWriter_LeavesConnectionsFree(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(db.URL)
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	cfg.MaxConns = 16
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	defer pool.Close()

	lock, err := db.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer lock.Rollback(ctx) //nolint:errcheck // ends the lock on a failure path
	if _, err := lock.Exec(ctx, "LOCK TABLE security_events IN EXCLUSIVE MODE"); err != nil {
		t.Fatalf("lock security_events: %v", err)
	}

	logs := captureWriterLog(t)
	w := secure.NewEventWriter(store.New(pool))
	defer w.Stop()
	const each = 40
	for i := range each {
		user := uuid.New()
		ip := fmt.Sprintf("10.0.1.%d", i)
		w.Write(ctx, secure.Event{Type: secure.EventAuthLoginFailed, Severity: secure.SeverityWarning, ActorIP: ip})
		w.Write(ctx, secure.Event{Type: secure.EventAuthAccountLocked, Severity: secure.SeverityCritical, ActorIP: ip, UserID: &user})
	}
	// Both kinds have taken all the connections they may use.
	const share = 4
	if got := w.WaitForBusyConnections(); got != share {
		t.Errorf("background writes may use %d connections and use them all, want %d", got, share)
	}
	if got := pool.Stat().AcquiredConns(); got > share {
		t.Errorf("%d of %d connections are in use, want at most %d", got, cfg.MaxConns, share)
	}
	if err := lock.Rollback(ctx); err != nil {
		t.Fatalf("end the lock: %v", err)
	}
	w.Stop()
	checkWriterLog(t, logs)
	if got := countSecurityEvents(t, ctx, db); got != 2*each {
		t.Errorf("%d events stored, want %d", got, 2*each)
	}
}

// TestEventWriter_KeepsCountUntilStored: a summary that the database refuses is not lost, and
// an event it refused is in the summary that follows. The summaries go to syslog too.
func TestEventWriter_KeepsCountUntilStored(t *testing.T) {
	const summaryFailedMsg, writeFailedMsg = "security event summary not stored", "security event write failed"
	db := testutil.NewTestDB(t)
	ctx := t.Context()
	logs := captureWriterLog(t, rateLimitedMsg, summaryFailedMsg, writeFailedMsg)
	w := secure.NewEventWriter(db.Store)
	defer w.Stop()
	collector, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer collector.Close() //nolint:errcheck // test collector
	flood := func() {
		for range 13 {
			w.Write(ctx, secure.Event{Type: secure.EventSCIMAuthFailed, Severity: secure.SeverityWarning, ActorIP: "10.0.0.1"})
		}
	}
	flood()
	w.Drain()
	floodEnd := time.Now()
	if _, err := db.Pool().Exec(ctx, "ALTER TABLE security_events ADD CONSTRAINT refuse_events CHECK (false) NOT VALID"); err != nil {
		t.Fatalf("add constraint: %v", err)
	}
	w.Write(ctx, secure.Event{Type: secure.EventAuthLoginFailed, Severity: secure.SeverityWarning, ActorIP: "10.0.0.1"})
	w.Drain()
	w.StoreSummaries()
	if got := len(logs.JSONRecords(t, "msg", summaryFailedMsg)); got != 2 {
		t.Errorf("%d records say that a summary was not stored, want 2", got)
	}
	if _, err := db.Pool().Exec(ctx, "ALTER TABLE security_events DROP CONSTRAINT refuse_events"); err != nil {
		t.Fatalf("drop constraint: %v", err)
	}
	flood() // all 13 are over the limit
	if err := w.ConfigureSyslog("udp://"+collector.LocalAddr().String(), "json"); err != nil {
		t.Fatalf("configure syslog: %v", err)
	}
	w.StoreSummaries()
	w.StoreSummaries() // nothing left to count
	checkWriterLog(t, logs, rateLimitedMsg, summaryFailedMsg, writeFailedMsg)
	if got := leftOut(t, db); len(got) != 2 || got[secure.EventSCIMAuthFailed] != 16 || got[secure.EventAuthLoginFailed] != 1 {
		t.Errorf("summaries = %v, want 16 of %s and 1 of %s", got, secure.EventSCIMAuthFailed, secure.EventAuthLoginFailed)
	}
	if got := countEvents(t, db, "details->>'event_type' = $1 AND (details->>'since')::timestamptz < $2", secure.EventSCIMAuthFailed, floodEnd); got != 1 {
		t.Error("the summary does not count from the first event left out")
	}
	if err := collector.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	message := make([]byte, 65536)
	if n, _, err := collector.ReadFrom(message); err != nil || !strings.Contains(string(message[:n]), secure.EventSecurityEventsLeftOut) {
		t.Errorf("collector got %q, %v, want a summary", message[:n], err)
	}
}
