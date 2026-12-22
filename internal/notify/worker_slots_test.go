// ABOUTME: Integration test of the per-org delivery slots: a claimed delivery whose org has no
// ABOUTME: free slot goes back to pending unattempted, and the claim tick goes on to other orgs.
package notify_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// slotTestTimeout bounds each wait in the slot test; it is reached only when the
// test fails.
const slotTestTimeout = 10 * time.Second

// waitOrFail returns when ch receives, or fails the test after slotTestTimeout.
func waitOrFail(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(slotTestTimeout):
		t.Fatalf("%s did not happen within %v", what, slotTestTimeout)
	}
}

// deliveryForRule returns the ID of the one delivery queued for rule, failing the test
// unless the rule has exactly one delivery.
func deliveryForRule(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID uuid.UUID) uuid.UUID {
	t.Helper()
	if n := ruleDeliveryCount(t, s, ctx, ruleID); n != 1 {
		t.Fatalf("rule %v has %d deliveries, want one", ruleID, n)
	}
	var id uuid.UUID
	if err := s.DB().QueryRowContext(ctx,
		"SELECT id FROM notification_deliveries WHERE rule_id = $1", ruleID).Scan(&id); err != nil {
		t.Fatalf("read delivery for rule %v: %v", ruleID, err)
	}
	return id
}

// TestWorker_FinishedDeliveryFreesSlotBeforeRunOnceReturns checks that when RunOnce
// returns, the slots of the deliveries it waited for are free: with one slot per org and
// one delivery per claim, each of three consecutive RunOnce calls delivers the org's
// next delivery, and none is returned to pending for want of a slot.
func TestWorker_FinishedDeliveryFreesSlotBeforeRunOnceReturns(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	org := s.MustCreateOrg(t, ctx, "SlotsReuseOrg")
	cfg, _ := json.Marshal(map[string]string{"url": srv.URL})
	ch, _, err := notify.CreateChannel(s, ctx, org.ID, "SlotsReuseChan", "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	ids := make([]uuid.UUID, 3)
	for i := range ids {
		rule := mustCreateAlertRule(t, s, ctx, org.ID, "SlotsReuseRule"+strconv.Itoa(i))
		if _, err := s.BindChannelToRule(ctx, rule.ID, ch.ID, org.ID); err != nil {
			t.Fatalf("BindChannelToRule: %v", err)
		}
		if err := s.UpsertDelivery(ctx, org.ID, rule.ID, ch.ID, json.RawMessage(`{"cve_id":"CVE-2025-9060"}`), 0); err != nil {
			t.Fatalf("UpsertDelivery: %v", err)
		}
		ids[i] = deliveryForRule(t, s, ctx, rule.ID)
		// Due well before any claim's now(), whatever the clock does, in this order.
		if _, err := s.DB().ExecContext(ctx,
			"UPDATE notification_deliveries SET send_after = now() - make_interval(mins => $2) WHERE id = $1",
			ids[i], 10-i); err != nil {
			t.Fatalf("make delivery due: %v", err)
		}
	}

	w := newTestWorker(s, plainHTTPClient(t), notify.WorkerConfig{
		ClaimBatchSize:      1,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 1,
	})
	logs := notify.CaptureLog(w)
	for i, id := range ids {
		w.RunOnce(ctx)
		var status string
		if err := s.DB().QueryRowContext(ctx,
			"SELECT status FROM notification_deliveries WHERE id = $1", id).Scan(&status); err != nil {
			t.Fatalf("read delivery: %v", err)
		}
		if status != "succeeded" {
			t.Errorf("after RunOnce %d: delivery %v status = %q, want succeeded", i+1, id, status)
		}
	}
	if logs.Logged(slog.LevelDebug, "org has no free delivery slot; delivery returned to pending") {
		t.Errorf("a delivery was returned to pending for want of a slot; log:\n%s", logs)
	}
}

// TestWorker_OrgWithoutFreeSlotDoesNotHoldClaimTick checks that a claimed delivery whose
// org has no free delivery slot is returned to pending, with no attempt counted, instead
// of holding the claim tick until a slot frees: another org's delivery in the same claim
// is sent while the first org's only slot is still taken.
func TestWorker_OrgWithoutFreeSlotDoesNotHoldClaimTick(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// The busy org's receiver holds each request until release is closed.
	busyArrived := make(chan struct{}, 2)
	release := make(chan struct{})
	busySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		busyArrived <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(busySrv.Close)
	// Cleanups run last first, so the held request is released before the server closes.
	var releaseOnce sync.Once
	releaseBusy := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseBusy)

	otherArrived := make(chan struct{}, 1)
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherArrived <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(otherSrv.Close)

	busyOrg := s.MustCreateOrg(t, ctx, "SlotsBusyOrg")
	cfg, _ := json.Marshal(map[string]string{"url": busySrv.URL})
	busyChan, _, err := notify.CreateChannel(s, ctx, busyOrg.ID, "SlotsBusyChan", "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	var busy [2]uuid.UUID
	for i, name := range []string{"SlotsBusyFirst", "SlotsBusySecond"} {
		rule := mustCreateAlertRule(t, s, ctx, busyOrg.ID, name)
		if _, err := s.BindChannelToRule(ctx, rule.ID, busyChan.ID, busyOrg.ID); err != nil {
			t.Fatalf("BindChannelToRule: %v", err)
		}
		if err := s.UpsertDelivery(ctx, busyOrg.ID, rule.ID, busyChan.ID, json.RawMessage(`{"cve_id":"CVE-2025-9050"}`), 0); err != nil {
			t.Fatalf("UpsertDelivery: %v", err)
		}
		busy[i] = deliveryForRule(t, s, ctx, rule.ID)
	}
	otherChan := queueDeliveryForStoredConfig(t, s, ctx, "SlotsOther", "webhook", `{"url":"`+otherSrv.URL+`"}`)

	// One claim takes all three, in this order: both busy deliveries, then the other
	// org's. Each is due well before the claim's now(), whatever the clock does.
	for i, id := range busy {
		if _, err := s.DB().ExecContext(ctx,
			"UPDATE notification_deliveries SET send_after = now() - make_interval(mins => $2) WHERE id = $1",
			id, 3-i); err != nil {
			t.Fatalf("make delivery due: %v", err)
		}
	}
	if _, err := s.DB().ExecContext(ctx,
		"UPDATE notification_deliveries SET send_after = now() - interval '1 minute' WHERE channel_id = $1",
		otherChan); err != nil {
		t.Fatalf("make delivery due: %v", err)
	}

	// The client's timeout is longer than any wait below, so the held request ends only
	// when the test releases it.
	w := newTestWorker(s, &http.Client{Timeout: 2 * slotTestTimeout, Transport: testutil.NewOwnTransport(t)}, notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 1,
	})
	logs := notify.CaptureLog(w)

	claimDone := make(chan struct{})
	go func() {
		notify.StartClaim(ctx, w)
		close(claimDone)
	}()
	waitOrFail(t, claimDone, "the claim tick finishing while the busy org's slot is taken")
	waitOrFail(t, busyArrived, "the busy org's first delivery reaching its receiver")
	waitOrFail(t, otherArrived, "the other org's delivery reaching its receiver")

	// The busy org's second delivery was not attempted: it is pending again, due after
	// the slot wait, with no attempt or error recorded.
	var status string
	var attemptCount int
	var lastError sql.NullString
	var delaySeconds float64
	if err := s.DB().QueryRowContext(ctx,
		`SELECT status, attempt_count, last_error, EXTRACT(EPOCH FROM send_after - updated_at)::float8
		 FROM notification_deliveries WHERE id = $1`, busy[1]).
		Scan(&status, &attemptCount, &lastError, &delaySeconds); err != nil {
		t.Fatalf("read delivery: %v", err)
	}
	if status != "pending" || attemptCount != 0 || lastError.Valid || delaySeconds != 5 {
		t.Errorf("busy org's second delivery = status %q, attempt_count %d, last_error %v, due %.3fs after release; want pending, 0, NULL, 5s",
			status, attemptCount, lastError, delaySeconds)
	}
	assertLogged(t, logs, slog.LevelDebug, "org has no free delivery slot; delivery returned to pending", "id="+busy[1].String())

	releaseBusy()
	notify.WaitForDeliveries(w)

	for _, want := range []struct {
		id     uuid.UUID
		status string
	}{{busy[0], "succeeded"}, {busy[1], "pending"}} {
		if err := s.DB().QueryRowContext(ctx,
			"SELECT status FROM notification_deliveries WHERE id = $1", want.id).Scan(&status); err != nil {
			t.Fatalf("read delivery: %v", err)
		}
		if status != want.status {
			t.Errorf("delivery %v status = %q, want %q", want.id, status, want.status)
		}
	}
	if err := s.DB().QueryRowContext(ctx,
		"SELECT status FROM notification_deliveries WHERE channel_id = $1", otherChan).Scan(&status); err != nil {
		t.Fatalf("read delivery: %v", err)
	}
	if status != "succeeded" {
		t.Errorf("other org's delivery status = %q, want succeeded", status)
	}
}
