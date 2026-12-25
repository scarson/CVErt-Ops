// ABOUTME: Integration tests for events of actions: stored before the call returns, whatever the limits are doing.
// ABOUTME: Also what is logged and forwarded when the database refuses one.
package secure_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestEventWriter_StoresEveryAction(t *testing.T) {
	db := testutil.NewTestDB(t)
	logs := captureWriterLog(t)
	w := secure.NewEventWriter(db.AppStore)
	defer w.Stop()

	// A caller whose request has ended still gets its event stored.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	const events = 25
	for i := range events {
		w.Write(ctx, secure.Event{
			Type: secure.EventAdminUserDisabled, Severity: secure.SeverityWarning, ActorIP: "10.0.0.1",
			Details: map[string]any{"n": i},
		})
		// Without a Stop: the event is there when Write returns.
		if got := countSecurityEvents(t, t.Context(), db); got != i+1 {
			t.Fatalf("after %d writes %d events are stored", i+1, got)
		}
	}
	checkWriterLog(t, logs)
}

// TestEventWriter_ActionBesideFullQueue: an action's event does not need a place in the queue
// of the background writes, for lack of which another event is dropped.
func TestEventWriter_ActionBesideFullQueue(t *testing.T) {
	db := testutil.NewTestDB(t)
	logs := captureWriterLog(t, atCapacityMsg)
	w := secure.NewEventWriter(db.Store)
	defer w.Stop()
	defer w.FillQueue(0)()

	w.Write(t.Context(), secure.Event{Type: secure.EventAuthLoginFailed, Severity: secure.SeverityInfo, ActorIP: "10.0.0.1"})
	w.Write(t.Context(), secure.Event{Type: secure.EventAdminUserDisabled, Severity: secure.SeverityWarning, ActorIP: "10.0.0.1"})
	if dropped := warnings(t, logs, atCapacityMsg); len(dropped) != 1 || dropped[0]["event_type"] != secure.EventAuthLoginFailed {
		t.Errorf("dropped events = %v, want the failed sign-in", dropped)
	}
	if got := countSecurityEvents(t, t.Context(), db); got != 1 {
		t.Errorf("%d events stored while the queue is full, want the action's", got)
	}
}

// TestEventWriter_ActionCannotBeStored has the database refuse the event: the caller gets an
// error, and the server log and the syslog collector get the event.
func TestEventWriter_ActionCannotBeStored(t *testing.T) {
	const failedMsg = "security event write failed"
	db := testutil.NewTestDB(t)
	ctx := t.Context()
	if _, err := db.Store.Pool().Exec(ctx, "ALTER TABLE security_events ADD CONSTRAINT refuse_events CHECK (false) NOT VALID"); err != nil {
		t.Fatalf("add constraint: %v", err)
	}
	logs := captureWriterLog(t, failedMsg)
	w := secure.NewEventWriter(db.Store)
	defer w.Stop()
	conn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer conn.Close() //nolint:errcheck // test collector
	if err := w.ConfigureSyslog("udp://"+conn.LocalAddr().String(), "json"); err != nil {
		t.Fatalf("configure syslog: %v", err)
	}

	user, org := uuid.New(), uuid.New()
	event := secure.Event{
		Type: secure.EventAdminOrgTierChanged, Severity: secure.SeverityInfo, ActorIP: "10.0.0.7", ActorEmail: "admin@example.com",
		UserID: &user, OrgID: &org, Details: map[string]any{"tier": "enterprise"},
	}
	if err := w.Record(ctx, event); err == nil {
		t.Error("Record reported success for an event that was refused")
	}
	records := logs.JSONRecords(t, "msg", failedMsg)
	if len(records) != 1 {
		t.Fatalf("%d records %q, want 1", len(records), failedMsg)
	}
	record := fmt.Sprint(records[0])
	for _, want := range []string{"ERROR", event.Type, event.ActorIP, event.ActorEmail, user.String(), org.String(), "tier:enterprise"} {
		if !strings.Contains(record, want) {
			t.Errorf("log record %s lacks %q", record, want)
		}
	}
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	message := make([]byte, 65536)
	n, _, err := conn.ReadFrom(message)
	if err != nil || !strings.Contains(string(message[:n]), event.Type) {
		t.Errorf("collector got %q, %v, want the event", message[:n], err)
	}
}

// TestEventWriter_ActionsReachSyslog forwards more actions than the limit of other events to a
// collector that takes the connection only once they are all stored.
func TestEventWriter_ActionsReachSyslog(t *testing.T) {
	db := testutil.NewTestDB(t)
	logs := captureWriterLog(t)
	ctx := t.Context()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close() //nolint:errcheck // test collector
	w := secure.NewEventWriter(db.Store)
	defer w.Stop()
	if err := w.ConfigureSyslog("tcp://"+ln.Addr().String(), "json"); err != nil {
		t.Fatalf("configure syslog: %v", err)
	}
	recorded := secure.Event{Type: secure.EventMFAAdminReset, Severity: secure.SeverityCritical, ActorIP: "10.0.0.1"}
	stored := secure.Event{Type: secure.EventAdminUserEnabled, Severity: secure.SeverityInfo, ActorIP: "10.0.0.1"}
	for range 15 {
		w.Write(ctx, recorded)
	}
	w.Stored(stored, stored)
	checkWriterLog(t, logs)

	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer conn.Close() //nolint:errcheck // test collector
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	counts := map[string]int{}
	lines := bufio.NewScanner(conn)
	for range 17 {
		if !lines.Scan() {
			t.Fatalf("collector's stream ended after %v: %v", counts, lines.Err())
		}
		for _, eventType := range []string{recorded.Type, stored.Type} {
			if strings.Contains(lines.Text(), eventType) {
				counts[eventType]++
			}
		}
	}
	if counts[recorded.Type] != 15 || counts[stored.Type] != 2 {
		t.Errorf("forwarded events = %v, want 15 of %s and 2 of %s", counts, recorded.Type, stored.Type)
	}
}

func TestEventWriter_NilRecordsNothing(t *testing.T) {
	t.Parallel()
	var w *secure.EventWriter
	w.Stored(secure.Event{Type: secure.EventAdminUserEnabled})
	if err := w.Record(t.Context(), secure.Event{Type: secure.EventAdminUserEnabled}); err != nil {
		t.Errorf("Record: %v", err)
	}
}
