// ABOUTME: Integration tests for ResolveAlertEvent, which enqueues a resolution's deliveries with the resolve.
// ABOUTME: Forces the interleavings with fan-out, recovery, the delivery worker, suspension and edits with a trigger gate.
package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// resolutionPayload is a resolution entry for cveID; tag tells entries of one CVE apart.
func resolutionPayload(cveID, tag string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"cve_id":%q,"reason":%q}`, cveID, tag))
}

// resolveNotifying resolves the fixture rule's events for cveID as the application role,
// enqueueing payload, and returns whether the resolve is one to notify.
func (f fanoutFixture) resolveNotifying(ctx context.Context, s *testutil.TestDB, cveID string, payload json.RawMessage) (bool, error) {
	return s.AppStore.ResolveAlertEvent(ctx, f.ruleID, f.orgID, cveID,
		&store.ResolutionDelivery{Payload: payload, DebounceSeconds: fanoutDebounceSeconds}, nil)
}

// startResolve runs resolveNotifying with startHeldCall.
func (f fanoutFixture) startResolve(t *testing.T, ctx context.Context, s *testutil.TestDB, release func(), cveID string, payload json.RawMessage) (<-chan callResult[bool], <-chan struct{}) {
	t.Helper()
	return startHeldCall(t, ctx, release, func(ctx context.Context) (bool, error) {
		return f.resolveNotifying(ctx, s, cveID, payload)
	})
}

// assertResolutions checks that the channel's pending resolution deliveries are one batch
// with exactly the entries want, or none when want is empty.
func assertResolutions(t *testing.T, s *testutil.TestDB, f fanoutFixture, channelID uuid.UUID, msg string, want ...json.RawMessage) {
	t.Helper()
	assertBatch(t, s, f.ruleID, channelID, "resolution", want, msg)
}

func assertMatchState(t *testing.T, s *testutil.TestDB, eventID uuid.UUID, open bool, msg string) {
	t.Helper()
	if e := readAlertEventState(t, s, eventID); e.LastMatchState != open {
		t.Errorf("%s: event open = %v, want %v", msg, e.LastMatchState, open)
	}
}

// TestResolveAlertEvent_EnqueuesForRecipients resolves a delivered event under each state
// of the rule and its channels that decides the recipients. The event resolves in every
// case. Each recipient gets one pending resolution, due after the debounce window, and a
// second resolve adds nothing.
func TestResolveAlertEvent_EnqueuesForRecipients(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	setStatus := func(status string) func(*testing.T, *fanoutFixture) {
		return func(t *testing.T, f *fanoutFixture) {
			if err := s.SetAlertRuleStatus(ctx, f.orgID, f.ruleID, status); err != nil {
				t.Fatalf("set rule status %s: %v", status, err)
			}
		}
	}
	for i, tc := range []struct {
		name string
		// prepare changes the fixture, an active rule bound to two channels.
		prepare func(t *testing.T, f *fanoutFixture)
		want    []int // indexes of the fixture's channels that get the resolution
	}{
		{"active rule", func(*testing.T, *fanoutFixture) {}, []int{0, 1}},
		{"rule in error", setStatus("error"), []int{0, 1}},
		{"draft rule", setStatus("draft"), nil},
		{"disabled rule", setStatus("disabled"), nil},
		{"deleted rule", func(t *testing.T, f *fanoutFixture) {
			if err := s.SoftDeleteAlertRule(ctx, f.orgID, f.ruleID); err != nil {
				t.Fatalf("delete rule: %v", err)
			}
		}, nil},
		{"deleted channel", func(t *testing.T, f *fanoutFixture) {
			if err := s.SoftDeleteNotificationChannel(ctx, f.orgID, f.channels[0]); err != nil {
				t.Fatalf("delete channel: %v", err)
			}
		}, []int{1}},
		{"unbound channel", func(t *testing.T, f *fanoutFixture) {
			if _, err := s.UnbindChannelFromRule(ctx, f.ruleID, f.channels[1], f.orgID); err != nil {
				t.Fatalf("unbind channel: %v", err)
			}
		}, []int{0}},
		{"channel of another org", func(t *testing.T, f *fanoutFixture) {
			other := s.MustCreateOrg(t, ctx, "ResolveRecipientsOther")
			foreign, _ := mustCreateNotificationChannel(t, s, ctx, other.ID, "ResolveRecipientsForeign")
			mustBindOtherOrgChannel(t, ctx, s, f.orgID, f.ruleID, foreign)
			f.channels = append(f.channels, foreign)
		}, []int{0, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFanoutFixture(t, ctx, s, "ResolveRecipients "+tc.name, 2)
			cveID := fmt.Sprintf("CVE-2024-7401%d", i)
			ev := f.fire(t, ctx, s, cveID, "h", fanoutPayloadFor(t, cveID, 0.31))
			tc.prepare(t, &f)
			p := resolutionPayload(cveID, "first")

			before := time.Now()
			if notify, err := f.resolveNotifying(ctx, s, cveID, p); err != nil || !notify {
				t.Fatalf("resolve = %v, err %v; want true", notify, err)
			}
			assertMatchState(t, s, ev, false, "after the resolve")
			if notify, err := f.resolveNotifying(ctx, s, cveID, resolutionPayload(cveID, "second")); err != nil || notify {
				t.Fatalf("second resolve = %v, err %v; want false", notify, err)
			}

			want := map[uuid.UUID]bool{}
			for _, n := range tc.want {
				want[f.channels[n]] = true
			}
			for _, ch := range f.channels {
				if !want[ch] {
					assertResolutions(t, s, f, ch, "channel that is no recipient")
					continue
				}
				assertResolutions(t, s, f, ch, "recipient", p)
				var due time.Time
				if err := s.DB().QueryRowContext(ctx,
					`SELECT send_after FROM notification_deliveries WHERE channel_id = $1`, ch).Scan(&due); err != nil {
					t.Fatalf("read send_after: %v", err)
				}
				// The container shares the host's clock; the margin allows for its reading.
				if wait := due.Sub(before); wait < (fanoutDebounceSeconds-5)*time.Second {
					t.Errorf("resolution due %v after the resolve, want the debounce window of %ds", wait, fanoutDebounceSeconds)
				}
			}
		})
	}
}

// TestResolveAlertEvent_QuietResolveEnqueuesNothing makes resolves that nobody is to be
// told about, each on a rule with a live channel. Nothing is enqueued. An event of a
// suspended org or an activation scan resolves; a resolve that names another org or
// another rule leaves the event open.
func TestResolveAlertEvent_QuietResolveEnqueuesNothing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	t.Run("suspended org", func(t *testing.T) {
		f := newFanoutFixture(t, ctx, s, "ResolveQuietSuspended", 1)
		const cveID = "CVE-2024-74021"
		ev := f.fire(t, ctx, s, cveID, "h", fanoutPayloadFor(t, cveID, 0.31))
		s.SetOrgSuspended(t, ctx, f.orgID, true)
		if notify, err := f.resolveNotifying(ctx, s, cveID, resolutionPayload(cveID, "quiet")); err != nil || notify {
			t.Fatalf("resolve = %v, err %v; want false", notify, err)
		}
		assertMatchState(t, s, ev, false, "after the resolve")
		assertNoDeliveries(t, s, f.ruleID, "resolve while suspended")
	})

	t.Run("activation baseline", func(t *testing.T) {
		f := newFanoutFixture(t, ctx, s, "ResolveQuietBaseline", 1)
		const cveID = "CVE-2024-74022"
		ingestCVEs(t, s, cveID)
		if n, err := s.RecordActivationAlertEvents(ctx, f.orgID, f.ruleID, []store.AlertEventMatch{{CVEID: cveID, MaterialHash: "h"}}); err != nil || n != 1 {
			t.Fatalf("RecordActivationAlertEvents = %d, err %v; want 1", n, err)
		}
		if notify, err := f.resolveNotifying(ctx, s, cveID, resolutionPayload(cveID, "quiet")); err != nil || notify {
			t.Fatalf("resolve = %v, err %v; want false", notify, err)
		}
		if e, ok := readEventByKey(t, s, f.ruleID, cveID, "h"); !ok || e.LastMatchState {
			t.Errorf("event = %+v (found %v), want it resolved", e, ok)
		}
		assertNoDeliveries(t, s, f.ruleID, "resolve of an activation baseline")
	})

	t.Run("another org", func(t *testing.T) {
		f := newFanoutFixture(t, ctx, s, "ResolveQuietOrg", 1)
		other := s.MustCreateOrg(t, ctx, "ResolveQuietOtherOrg")
		const cveID = "CVE-2024-74023"
		ev := f.fire(t, ctx, s, cveID, "h", fanoutPayloadFor(t, cveID, 0.31))
		notify, err := s.AppStore.ResolveAlertEvent(ctx, f.ruleID, other.ID, cveID,
			&store.ResolutionDelivery{Payload: resolutionPayload(cveID, "quiet"), DebounceSeconds: 0}, nil)
		if err != nil || notify {
			t.Fatalf("resolve naming another org = %v, err %v; want false", notify, err)
		}
		assertMatchState(t, s, ev, true, "after a resolve naming another org")
		assertNoDeliveries(t, s, f.ruleID, "resolve naming another org")
	})

	t.Run("another rule", func(t *testing.T) {
		f := newFanoutFixture(t, ctx, s, "ResolveQuietRule", 1)
		other := s.MustCreateAlertRule(t, ctx, f.orgID, "ResolveQuietOtherRule").ID
		if err := s.SetAlertRuleStatus(ctx, f.orgID, other, "active"); err != nil {
			t.Fatalf("activate the other rule: %v", err)
		}
		if _, err := s.BindChannelToRule(ctx, other, f.channels[0], f.orgID); err != nil {
			t.Fatalf("bind the channel to the other rule: %v", err)
		}
		const cveID = "CVE-2024-74024"
		ev := f.fire(t, ctx, s, cveID, "h", fanoutPayloadFor(t, cveID, 0.31))
		notify, err := s.AppStore.ResolveAlertEvent(ctx, other, f.orgID, cveID,
			&store.ResolutionDelivery{Payload: resolutionPayload(cveID, "quiet"), DebounceSeconds: 0}, nil)
		if err != nil || notify {
			t.Fatalf("resolve for a rule with no event = %v, err %v; want false", notify, err)
		}
		assertMatchState(t, s, ev, true, "after a resolve for another rule")
		assertNoDeliveries(t, s, f.ruleID, "resolve for another rule")
		assertNoDeliveries(t, s, other, "resolve for a rule with no event")
	})
}

// TestResolveAlertEvent_UpsertFailureRollsBackTheResolve makes the second of two delivery
// inserts fail. The call returns the error, which names the channel with the larger ID,
// so the deliveries are written in channel-ID order. The first delivery and the resolve
// are rolled back: neither channel has a delivery, and the event is open at its feed
// position with its owed alert payload. Without the failure, the next call resolves the
// event and gives each channel one entry.
func TestResolveAlertEvent_UpsertFailureRollsBackTheResolve(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "ResolveUpsertFails", 2)
	const cveID = "CVE-2024-74031"
	alertPayload := fanoutPayloadFor(t, cveID, 0.37)
	ev := f.fire(t, ctx, s, cveID, "h", alertPayload)
	before := readAlertEventState(t, s, ev)
	p := resolutionPayload(cveID, "resolved")

	const refusal = "test refuses the delivery"
	for _, ddl := range []string{
		fmt.Sprintf(`CREATE FUNCTION test_refuse_delivery() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF EXISTS (SELECT 1 FROM notification_deliveries WHERE rule_id = NEW.rule_id) THEN
				RAISE EXCEPTION '%s for channel %%', NEW.channel_id;
			END IF;
			RETURN NEW;
		END
		$$`, refusal),
		`CREATE TRIGGER test_refuse_delivery BEFORE INSERT ON notification_deliveries
		FOR EACH ROW EXECUTE FUNCTION test_refuse_delivery()`,
	} {
		if _, err := s.DB().ExecContext(ctx, ddl); err != nil {
			t.Fatalf("create refusal trigger: %v", err)
		}
	}

	notify, err := f.resolveNotifying(ctx, s, cveID, p)
	assert.ErrorContains(t, err, fmt.Sprintf("%s for channel %s", refusal, f.channels[1]),
		"the refused insert is the second, for the channel with the larger ID")
	if notify {
		t.Error("resolve with a refused delivery reported a resolution, want false")
	}
	assertNoDeliveries(t, s, f.ruleID, "resolve with a refused delivery")
	assertOwed(t, s, ev, alertPayload, "event after the refused resolve")
	if after := readAlertEventState(t, s, ev); !after.equal(before) {
		t.Errorf("event after the refused resolve = %+v, want it unchanged: %+v", after, before)
	}

	if _, err := s.DB().ExecContext(ctx, `DROP FUNCTION test_refuse_delivery() CASCADE`); err != nil {
		t.Fatalf("drop refusal trigger: %v", err)
	}
	if notify, err := f.resolveNotifying(ctx, s, cveID, p); err != nil || !notify {
		t.Fatalf("resolve after the refusal = %v, err %v; want true", notify, err)
	}
	assertMatchState(t, s, ev, false, "after the resolve that followed the refusal")
	for _, ch := range f.channels {
		assertResolutions(t, s, f, ch, "resolve after the refusal", p)
	}
}

// TestResolveAlertEvent_ConcurrentResolversEnqueueOnce runs two resolves of one event. The
// first stops at its delivery insert, before it commits, and the second waits for the
// org's feed lock. If the first commits, the second finds nothing to resolve. If the
// first's connection is lost, as when its process stops, the event is still open for the
// second, which sends the resolution. Either way each channel has one entry.
func TestResolveAlertEvent_ConcurrentResolversEnqueueOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const cveID = "CVE-2024-74041"
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprintf("first connection lost=%v", lost), func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			f := newFanoutFixture(t, ctx, s, "ResolveConcurrent", 2)
			ev := f.fire(t, ctx, s, cveID, "h", fanoutPayloadFor(t, cveID, 0.31))
			first, second := resolutionPayload(cveID, "first"), resolutionPayload(cveID, "second")

			installGate(t, ctx, s, "resolve_gate", "AFTER INSERT", "notification_deliveries", "")
			gate := holdGate(t, s)
			release := func() { _ = gate.Rollback() }
			firstRes, firstDone := f.startResolve(t, ctx, s, release, cveID, first)
			s.WaitForLockWait(t, ctx, "INSERT INTO notification_deliveries", firstDone)
			secondRes, secondDone := f.startResolve(t, ctx, s, release, cveID, second)
			s.WaitForLockWait(t, ctx, "LockAlertEventFeed", secondDone)

			want := first
			if lost {
				want = second
				var terminated int
				if err := s.DB().QueryRowContext(ctx, `
					SELECT count(*) FILTER (WHERE pg_terminate_backend(pid)) FROM pg_stat_activity
					WHERE datname = current_database() AND pid <> pg_backend_pid()
					  AND wait_event_type = 'Lock' AND query LIKE '%INSERT INTO notification_deliveries%'`).Scan(&terminated); err != nil || terminated != 1 {
					t.Fatalf("terminated %d connections, err %v; want the first resolver's", terminated, err)
				}
				if got := <-firstRes; got.err == nil || got.val {
					t.Fatalf("resolve on the lost connection = %v, err %v; want an error", got.val, got.err)
				}
				s.WaitForLockWait(t, ctx, "INSERT INTO notification_deliveries", secondDone)
			}
			mustCommit(t, gate)

			if !lost {
				if got := <-firstRes; got.err != nil || !got.val {
					t.Fatalf("first resolve = %v, err %v; want true", got.val, got.err)
				}
			}
			if got := <-secondRes; got.err != nil || got.val != lost {
				t.Fatalf("second resolve = %v, err %v; want %v", got.val, got.err, lost)
			}
			assertMatchState(t, s, ev, false, "after both resolves")
			for _, ch := range f.channels {
				assertResolutions(t, s, f, ch, "after both resolves", want)
			}
		})
	}
}

// TestResolveAlertEvent_SuspendWaitsForResolve suspends the org while a resolve that read
// it as active has written a delivery and not committed. The suspend waits, so the resolve
// commits with its delivery first and the suspend after it.
func TestResolveAlertEvent_SuspendWaitsForResolve(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "ResolveSuspendWaits", 1)
	const cveID = "CVE-2024-74051"
	ev := f.fire(t, ctx, s, cveID, "h", fanoutPayloadFor(t, cveID, 0.31))
	p := resolutionPayload(cveID, "resolved")

	installGate(t, ctx, s, "resolve_gate", "AFTER INSERT", "notification_deliveries", "")
	gate := holdGate(t, s)
	release := func() { _ = gate.Rollback() }
	resolveRes, resolveDone := f.startResolve(t, ctx, s, release, cveID, p)
	s.WaitForLockWait(t, ctx, "INSERT INTO notification_deliveries", resolveDone)
	suspendRes, suspendDone := startHeldCall(t, ctx, release, func(ctx context.Context) (*store.AdminPatchedOrg, error) {
		suspend := true
		return s.AdminPatchOrg(ctx, f.orgID, store.AdminPatchOrgParams{Suspend: &suspend})
	})
	s.WaitForLockWait(t, ctx, "UPDATE organizations SET suspended_at", suspendDone)
	mustCommit(t, gate)

	if got := <-resolveRes; got.err != nil || !got.val {
		t.Fatalf("resolve = %v, err %v; want true", got.val, got.err)
	}
	if got := <-suspendRes; got.err != nil {
		t.Fatalf("AdminPatchOrg (suspend): %v", got.err)
	}
	if !orgIsSuspended(t, s, f.orgID) {
		t.Error("org is not suspended after the suspend returned")
	}
	assertMatchState(t, s, ev, false, "after the resolve")
	assertResolutions(t, s, f, f.channels[0], "resolve that finished before the suspend", p)
}

// TestResolveAlertEvent_FanOutOfTheSameEvent runs a resolve and a fan-out of the same
// event at once, with a rule of two channels. Both take the org row, the event row and then
// batch rows, so whichever holds the event row first finishes and the other goes on: no
// deadlock. The resolution is sent once. The alert is sent once, except when recovery's
// claim follows the resolve: recovery sends only open events.
func TestResolveAlertEvent_FanOutOfTheSameEvent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const cveID = "CVE-2024-74061"
	for _, tc := range []struct {
		name         string
		resolveFirst bool
		recovery     bool
		wantAlert    bool
	}{
		{"fan-out first", false, false, true},
		{"recovery first", false, true, true},
		{"resolve first then the fire's fan-out", true, false, true},
		{"resolve first then recovery", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			f := newFanoutFixture(t, ctx, s, "ResolveFanOut", 2)
			alertPayload := fanoutPayloadFor(t, cveID, 0.31)
			ev := f.fire(t, ctx, s, cveID, "h", alertPayload)
			p := resolutionPayload(cveID, "resolved")

			installGate(t, ctx, s, "resolve_gate", "AFTER INSERT", "notification_deliveries", "")
			gate := holdGate(t, s)
			release := func() { _ = gate.Rollback() }
			var resolveRes, fanOutRes <-chan callResult[bool]
			var done <-chan struct{}
			if tc.resolveFirst {
				resolveRes, done = f.startResolve(t, ctx, s, release, cveID, p)
				s.WaitForLockWait(t, ctx, "INSERT INTO notification_deliveries", done)
				fanOutRes, done = f.startFanOut(t, ctx, s, release, ev, tc.recovery)
				s.WaitForLockWait(t, ctx, "ClaimAlertEventPayload", done)
			} else {
				fanOutRes, done = f.startFanOut(t, ctx, s, release, ev, tc.recovery)
				s.WaitForLockWait(t, ctx, "INSERT INTO notification_deliveries", done)
				resolveRes, done = f.startResolve(t, ctx, s, release, cveID, p)
				s.WaitForLockWait(t, ctx, "name: ResolveAlertEvent", done)
			}
			mustCommit(t, gate)

			if got := <-resolveRes; got.err != nil || !got.val {
				t.Fatalf("resolve = %v, err %v; want true", got.val, got.err)
			}
			if got := <-fanOutRes; got.err != nil || got.val != tc.wantAlert {
				t.Fatalf("fan-out = %v, err %v; want %v", got.val, got.err, tc.wantAlert)
			}
			assertMatchState(t, s, ev, false, "after both")
			var wantAlerts []json.RawMessage
			if tc.wantAlert {
				wantAlerts = append(wantAlerts, alertPayload)
			}
			for _, ch := range f.channels {
				assertResolutions(t, s, f, ch, "after both", p)
				assertAlertBatch(t, s, f.ruleID, ch, wantAlerts, "after both")
			}
		})
	}
}

// TestResolveAlertEvent_WorkerClaimsBatchDuringResolve starts a resolve while a delivery
// worker's claim of one channel's open resolution batch is not yet committed. The claim
// has read that batch to send it, so an entry appended to it would be lost. The resolve
// waits for the claim and then opens another batch on that channel. On the other channel,
// whose batch is still open, it appends.
func TestResolveAlertEvent_WorkerClaimsBatchDuringResolve(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "ResolveWorkerClaim", 2)
	const cve1, cve2 = "CVE-2024-74071", "CVE-2024-74072"
	p1, p2 := resolutionPayload(cve1, "first"), resolutionPayload(cve2, "second")
	f.fire(t, ctx, s, cve1, "h", fanoutPayloadFor(t, cve1, 0.41))
	ev2 := f.fire(t, ctx, s, cve2, "h", fanoutPayloadFor(t, cve2, 0.42))
	if notify, err := f.resolveNotifying(ctx, s, cve1, p1); err != nil || !notify {
		t.Fatalf("first resolve = %v, err %v; want true", notify, err)
	}
	claimedChannel, openChannel := f.channels[0], f.channels[1]
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE notification_deliveries SET send_after = now() - interval '1 minute' WHERE channel_id = $1`, claimedChannel); err != nil {
		t.Fatalf("make the batch due: %v", err)
	}

	installGate(t, ctx, s, "worker_claim", "AFTER UPDATE", "notification_deliveries", "")
	gate := holdGate(t, s)
	release := func() { _ = gate.Rollback() }
	workerRes, workerDone := startHeldCall(t, ctx, release, func(ctx context.Context) ([]store.ClaimedDelivery, error) {
		return s.AppStore.ClaimPendingDeliveries(ctx, 10)
	})
	s.WaitForLockWait(t, ctx, "MarkDeliveriesProcessing", workerDone)
	resolveRes, resolveDone := f.startResolve(t, ctx, s, release, cve2, p2)
	s.WaitForLockWait(t, ctx, "INSERT INTO notification_deliveries", resolveDone)
	mustCommit(t, gate)

	worker := <-workerRes
	if worker.err != nil || len(worker.val) != 1 {
		t.Fatalf("worker claimed %d deliveries, err %v; want the due batch", len(worker.val), worker.err)
	}
	if got := <-resolveRes; got.err != nil || !got.val {
		t.Fatalf("resolve = %v, err %v; want true", got.val, got.err)
	}
	assert.JSONEq(t, "["+string(p1)+"]", string(worker.val[0].Payload), "payload the worker sends")
	assertResolutions(t, s, f, claimedChannel, "channel whose batch the worker claimed", p2)
	assertResolutions(t, s, f, openChannel, "channel whose batch is open", p1, p2)
	assertMatchState(t, s, ev2, false, "after the resolve")
}

// TestResolveAlertEvent_EditsDoNotWait holds a resolve that has written a delivery and
// not committed, and meanwhile disables the rule, unbinds one of its channels, deletes
// the other and runs retention. None of them waits for a lock of the resolve, so none can
// be part of a deadlock with it. Retention leaves the event, which the resolve holds. The
// recipients are the channels the resolve read.
func TestResolveAlertEvent_EditsDoNotWait(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "ResolveEdits", 2)
	const cveID = "CVE-2024-74081"
	ev := f.fire(t, ctx, s, cveID, "h", fanoutPayloadFor(t, cveID, 0.31))
	if !f.fanOut(t, ctx, s, ev, false) {
		t.Fatal("fan-out returned false, want true")
	}
	p := resolutionPayload(cveID, "resolved")

	installGate(t, ctx, s, "resolve_gate", "AFTER INSERT", "notification_deliveries", "")
	gate := holdGate(t, s)
	release := func() { _ = gate.Rollback() }
	resolveRes, resolveDone := f.startResolve(t, ctx, s, release, cveID, p)
	s.WaitForLockWait(t, ctx, "INSERT INTO notification_deliveries", resolveDone)

	editCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.SetAlertRuleStatus(editCtx, f.orgID, f.ruleID, "disabled"); err != nil {
		t.Errorf("disable the rule during the resolve: %v", err)
	}
	if _, err := s.UnbindChannelFromRule(editCtx, f.ruleID, f.channels[1], f.orgID); err != nil {
		t.Errorf("unbind a channel during the resolve: %v", err)
	}
	if err := s.SoftDeleteNotificationChannel(editCtx, f.orgID, f.channels[0]); err != nil {
		t.Errorf("delete a channel during the resolve: %v", err)
	}
	if n, err := s.CleanupAlertEvents(editCtx, []uuid.UUID{f.orgID}, time.Now().Add(time.Hour), 10); err != nil || n != 0 {
		t.Errorf("retention during the resolve deleted %d events, err %v; want 0", n, err)
	}
	mustCommit(t, gate)

	if got := <-resolveRes; got.err != nil || !got.val {
		t.Fatalf("resolve = %v, err %v; want true", got.val, got.err)
	}
	assertMatchState(t, s, ev, false, "after the resolve")
	for _, ch := range f.channels {
		assertResolutions(t, s, f, ch, "channel the resolve read", p)
	}
	if n, err := s.CleanupAlertEvents(ctx, []uuid.UUID{f.orgID}, time.Now().Add(time.Hour), 10); err != nil || n != 1 {
		t.Errorf("retention after the resolve deleted %d events, err %v; want the event", n, err)
	}
}
