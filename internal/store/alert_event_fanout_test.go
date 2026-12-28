// ABOUTME: Integration tests for FanOutAlertEvent, which claims an alert event's stored fan-out payload.
// ABOUTME: Forces claim, reopen and delivery interleavings with row locks and advisory-lock trigger gates.
package store_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// fanoutDebounceSeconds is the debounce window the tests pass to FanOutAlertEvent.
const fanoutDebounceSeconds = 120

// fanoutFixture is an org with an active rule bound to webhook channels: a rule
// FanOutAlertEvent delivers for. channels is in ascending ID order, the order in which the
// claim writes their deliveries.
type fanoutFixture struct {
	orgID    uuid.UUID
	ruleID   uuid.UUID
	channels []uuid.UUID
}

// newFanoutFixture creates an org, an active rule and channels webhook channels bound to
// the rule.
func newFanoutFixture(t *testing.T, ctx context.Context, s *testutil.TestDB, name string, channels int) fanoutFixture {
	t.Helper()
	org := s.MustCreateOrg(t, ctx, name+"Org")
	rule := s.MustCreateAlertRule(t, ctx, org.ID, name+"Rule")
	if err := s.SetAlertRuleStatus(ctx, org.ID, rule.ID, "active"); err != nil {
		t.Fatalf("activate rule: %v", err)
	}
	f := fanoutFixture{orgID: org.ID, ruleID: rule.ID}
	for i := range channels {
		id, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, fmt.Sprintf("%sChan%d", name, i))
		if _, err := s.BindChannelToRule(ctx, rule.ID, id, org.ID); err != nil {
			t.Fatalf("bind channel: %v", err)
		}
		f.channels = append(f.channels, id)
	}
	slices.SortFunc(f.channels, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	return f
}

// fire records a fire of the fixture's rule for cveID at hash with payload, while the org
// is active, and returns the event's ID.
func (f fanoutFixture) fire(t *testing.T, ctx context.Context, s *testutil.TestDB, cveID, hash string, payload json.RawMessage) uuid.UUID {
	t.Helper()
	return mustRecordNewFire(t, ctx, s, f.orgID, f.ruleID, cveID, hash, payload)
}

// fanOut runs FanOutAlertEvent for the event as the application role, failing the test
// on an error, and returns whether it claimed the payload.
func (f fanoutFixture) fanOut(t *testing.T, ctx context.Context, s *testutil.TestDB, eventID uuid.UUID, onlyIfOpen bool) bool {
	t.Helper()
	claimed, err := s.AppStore.FanOutAlertEvent(ctx, f.orgID, eventID, onlyIfOpen, fanoutDebounceSeconds)
	if err != nil {
		t.Fatalf("FanOutAlertEvent(%s, onlyIfOpen=%v): %v", eventID, onlyIfOpen, err)
	}
	return claimed
}

// startFanOut runs FanOutAlertEvent for the event as the application role with
// startHeldCall.
func (f fanoutFixture) startFanOut(t *testing.T, ctx context.Context, s *testutil.TestDB, release func(), eventID uuid.UUID, onlyIfOpen bool) (<-chan callResult[bool], <-chan struct{}) {
	t.Helper()
	return startHeldCall(t, ctx, release, func(ctx context.Context) (bool, error) {
		return s.AppStore.FanOutAlertEvent(ctx, f.orgID, eventID, onlyIfOpen, fanoutDebounceSeconds)
	})
}

// resolve resolves the fixture rule's events for cveID.
func (f fanoutFixture) resolve(t *testing.T, ctx context.Context, s *testutil.TestDB, cveID string) {
	t.Helper()
	if _, err := s.ResolveAlertEvent(ctx, f.ruleID, f.orgID, cveID, nil, nil); err != nil {
		t.Fatalf("ResolveAlertEvent %s: %v", cveID, err)
	}
}

// pendingBatches returns the entries of each pending delivery of kind of the rule on the
// channel, oldest first.
func pendingBatches(t *testing.T, s *testutil.TestDB, ruleID, channelID uuid.UUID, kind string) [][]json.RawMessage {
	t.Helper()
	rows, err := s.DB().QueryContext(context.Background(), `
		SELECT payload FROM notification_deliveries
		WHERE rule_id = $1 AND channel_id = $2 AND kind = $3 AND status = 'pending'
		ORDER BY created_at, id`, ruleID, channelID, kind)
	if err != nil {
		t.Fatalf("read %s deliveries: %v", kind, err)
	}
	defer func() { _ = rows.Close() }()
	var batches [][]json.RawMessage
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatalf("scan %s delivery: %v", kind, err)
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(raw, &entries); err != nil {
			t.Fatalf("decode %s delivery payload %s: %v", kind, raw, err)
		}
		batches = append(batches, entries)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read %s deliveries: %v", kind, err)
	}
	return batches
}

// canonicalJSON returns raw re-encoded with sorted keys, so two encodings of one JSON
// value compare equal as strings.
func canonicalJSON(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("encode %s: %v", raw, err)
	}
	return string(b)
}

// canonicalEntries returns each entry as canonicalJSON gives it.
func canonicalEntries(t *testing.T, entries []json.RawMessage) []string {
	t.Helper()
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = canonicalJSON(t, e)
	}
	return out
}

// assertAlertBatch checks that the rule has exactly one pending alert delivery on the
// channel and that its entries are want, in order. An empty want means the channel has
// no pending alert delivery.
func assertAlertBatch(t *testing.T, s *testutil.TestDB, ruleID, channelID uuid.UUID, want []json.RawMessage, msg string) {
	t.Helper()
	assertBatch(t, s, ruleID, channelID, "alert", want, msg)
}

// assertBatch is assertAlertBatch for deliveries of any kind.
func assertBatch(t *testing.T, s *testutil.TestDB, ruleID, channelID uuid.UUID, kind string, want []json.RawMessage, msg string) {
	t.Helper()
	batches := pendingBatches(t, s, ruleID, channelID, kind)
	if len(want) == 0 {
		if len(batches) != 0 {
			t.Errorf("%s: channel %s has pending %s deliveries %v, want none", msg, channelID, kind, batches)
		}
		return
	}
	if len(batches) != 1 {
		t.Errorf("%s: channel %s has %d pending %s deliveries %v, want one", msg, channelID, len(batches), kind, batches)
		return
	}
	assert.Equal(t, canonicalEntries(t, want), canonicalEntries(t, batches[0]), "%s: channel %s batch entries", msg, channelID)
}

// ruleDeliveryCount returns how many deliveries of any kind or status the rule has.
func ruleDeliveryCount(t *testing.T, s *testutil.TestDB, ruleID uuid.UUID) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRowContext(context.Background(),
		`SELECT count(*) FROM notification_deliveries WHERE rule_id = $1`, ruleID).Scan(&n); err != nil {
		t.Fatalf("count deliveries: %v", err)
	}
	return n
}

// assertNoDeliveries checks that the rule has no delivery of any kind or status.
func assertNoDeliveries(t *testing.T, s *testutil.TestDB, ruleID uuid.UUID, msg string) {
	t.Helper()
	if n := ruleDeliveryCount(t, s, ruleID); n != 0 {
		t.Errorf("%s: rule %s has %d deliveries, want none", msg, ruleID, n)
	}
}

// statementLockWaitersSQL counts the distinct other sessions of this database whose
// current statement text holds $1 and that are waiting for a lock.
const statementLockWaitersSQL = `
SELECT count(DISTINCT pid) FROM pg_stat_activity
WHERE datname = current_database() AND pid <> pg_backend_pid()
  AND wait_event_type = 'Lock' AND position($1 in query) > 0`

// waitForStatementLockWaiters returns once n distinct sessions of this test's database
// wait for a lock in a statement whose text holds statement. TestDB.WaitForLockWait
// returns at the first waiter, so it cannot show that two wait. pg_stat_activity is read
// through the superuser pool: the application role sees no other session's waits or
// query text. The test fails after ten seconds, or as soon as one of finished is closed,
// since an operation that has returned is not waiting.
func waitForStatementLockWaiters(t *testing.T, ctx context.Context, s *testutil.TestDB, statement string, n int, finished ...<-chan struct{}) {
	t.Helper()
	const deadline = 10 * time.Second
	pollCtx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting int
		err := s.DB().QueryRowContext(pollCtx, statementLockWaitersSQL, statement).Scan(&waiting)
		if err == nil && waiting >= n {
			return
		}
		if pollCtx.Err() != nil {
			t.Fatalf("fewer than %d %s statements waited for a lock within %v (last count %d)", n, statement, deadline, waiting)
		}
		if err != nil {
			t.Fatalf("read lock waits: %v", err)
		}
		for i, done := range finished {
			select {
			case <-done:
				t.Fatalf("operation %d running %s returned before %d sessions waited on a lock", i, statement, n)
			default:
			}
		}
		select {
		case <-ticker.C:
		case <-pollCtx.Done():
		}
	}
}

// fanoutGateLockKey is the advisory lock the gate triggers of these tests wait on.
// Advisory locks are local to a database, and each test has its own.
const fanoutGateLockKey = 7340051

// installGate creates a statement-level trigger named test_<name> on table, firing at
// when (for example "BEFORE INSERT"), whose function waits on fanoutGateLockKey and then
// runs the PL/pgSQL statements in then. While the test holds the lock (holdGate), a
// statement that fires the trigger stops there with the locks it has taken so far. The
// trigger and its function are dropped at the end of the test.
func installGate(t *testing.T, ctx context.Context, s *testutil.TestDB, name, when, table, then string) {
	t.Helper()
	fn := "test_" + name
	for _, ddl := range []string{
		fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM pg_advisory_xact_lock(%d);
			%s
			RETURN NULL;
		END
		$$`, fn, fanoutGateLockKey, then),
		fmt.Sprintf(`CREATE TRIGGER %s %s ON %s FOR EACH STATEMENT EXECUTE FUNCTION %s()`, fn, when, table, fn),
	} {
		if _, err := s.DB().ExecContext(ctx, ddl); err != nil {
			t.Fatalf("create gate %s: %v", name, err)
		}
	}
	t.Cleanup(func() {
		for _, ddl := range []string{
			fmt.Sprintf(`DROP TRIGGER %s ON %s`, fn, table),
			fmt.Sprintf(`DROP FUNCTION %s()`, fn),
		} {
			if _, err := s.DB().ExecContext(context.Background(), ddl); err != nil {
				t.Errorf("drop gate %s: %v", name, err)
			}
		}
	})
}

// holdGate takes fanoutGateLockKey in a transaction of the test and returns it. Committing
// or rolling it back releases the gate.
func holdGate(t *testing.T, s *testutil.TestDB) *sql.Tx {
	t.Helper()
	gate := mustBegin(t, s.DB())
	mustExec(t, gate, "SELECT pg_advisory_xact_lock($1)", fanoutGateLockKey)
	return gate
}

// TestFanOutAlertEvent_WritesEachChannelAndClaims fans out an owed payload to a rule with
// two channels: each gets one pending alert delivery holding exactly the payload, due
// after the debounce window, and the event's payload is claimed. A second call finds
// nothing to claim and writes nothing.
func TestFanOutAlertEvent_WritesEachChannelAndClaims(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "FanOutWrites", 2)
	const cveID = "CVE-2024-73001"
	p := fanoutPayloadFor(t, cveID, 0.31)
	ev := f.fire(t, ctx, s, cveID, "h", p)
	assertOwed(t, s, ev, p, "precondition: the fire's payload")

	if !f.fanOut(t, ctx, s, ev, false) {
		t.Fatal("first fan-out returned false, want true")
	}
	for _, ch := range f.channels {
		assertAlertBatch(t, s, f.ruleID, ch, []json.RawMessage{p}, "after the fan-out")
		var debounced bool
		if err := s.DB().QueryRowContext(ctx, `
			SELECT send_after = created_at + make_interval(secs => $3)
			FROM notification_deliveries WHERE rule_id = $1 AND channel_id = $2`,
			f.ruleID, ch, fanoutDebounceSeconds).Scan(&debounced); err != nil {
			t.Fatalf("read send_after: %v", err)
		}
		if !debounced {
			t.Errorf("channel %s: send_after is not %d s after created_at", ch, fanoutDebounceSeconds)
		}
	}
	assertOwed(t, s, ev, nil, "event after the fan-out")

	if f.fanOut(t, ctx, s, ev, false) {
		t.Error("second fan-out returned true, want false")
	}
	for _, ch := range f.channels {
		assertAlertBatch(t, s, f.ruleID, ch, []json.RawMessage{p}, "after the second fan-out")
	}
}

// TestFanOutAlertEvent_SuspendedOrgKeepsPayload fans out while the org is suspended: the
// call claims nothing, writes nothing and leaves the payload owed. After unsuspend, the
// same call writes it.
func TestFanOutAlertEvent_SuspendedOrgKeepsPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "FanOutSuspended", 1)
	const cveID = "CVE-2024-73011"
	p := fanoutPayloadFor(t, cveID, 0.32)
	ev := f.fire(t, ctx, s, cveID, "h", p)

	s.SetOrgSuspended(t, ctx, f.orgID, true)
	if f.fanOut(t, ctx, s, ev, false) {
		t.Error("fan-out while suspended returned true, want false")
	}
	assertNoDeliveries(t, s, f.ruleID, "fan-out while suspended")
	assertOwed(t, s, ev, p, "event after the fan-out while suspended")

	s.SetOrgSuspended(t, ctx, f.orgID, false)
	if !f.fanOut(t, ctx, s, ev, false) {
		t.Fatal("fan-out after unsuspend returned false, want true")
	}
	assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{p}, "fan-out after unsuspend")
	assertOwed(t, s, ev, nil, "event after the fan-out after unsuspend")
}

// TestFanOutAlertEvent_SuspendWaitsForClaim starts a claim that waits on the event row,
// held by a transaction of the test, and then suspends the org. The suspend waits for the
// claim's transaction, so no suspension can commit while the claim waits: the claim, which
// read the org as active, commits its delivery first, and the suspend after it.
func TestFanOutAlertEvent_SuspendWaitsForClaim(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for i, onlyIfOpen := range []bool{false, true} {
		t.Run(fmt.Sprintf("onlyIfOpen=%v", onlyIfOpen), func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			f := newFanoutFixture(t, ctx, s, "FanOutSuspendWaits", 1)
			cveID := fmt.Sprintf("CVE-2024-7301%d", i+2)
			p := fanoutPayloadFor(t, cveID, 0.32)
			ev := f.fire(t, ctx, s, cveID, "h", p)

			holder := mustBegin(t, s.DB())
			mustExec(t, holder, `SELECT id FROM alert_events WHERE id = $1 FOR UPDATE`, ev)
			release := func() { _ = holder.Rollback() }
			claimRes, claimDone := f.startFanOut(t, ctx, s, release, ev, onlyIfOpen)
			s.WaitForLockWait(t, ctx, "ClaimAlertEventPayload", claimDone)
			suspendRes, suspendDone := startHeldCall(t, ctx, release, func(ctx context.Context) (*store.AdminPatchedOrg, error) {
				suspend := true
				return s.AdminPatchOrg(ctx, f.orgID, store.AdminPatchOrgParams{Suspend: &suspend})
			})
			s.WaitForLockWait(t, ctx, "UPDATE organizations SET suspended_at", suspendDone)
			mustCommit(t, holder)

			claim, suspend := <-claimRes, <-suspendRes
			if claim.err != nil || !claim.val {
				t.Fatalf("claim = %v, err %v; want true", claim.val, claim.err)
			}
			if suspend.err != nil {
				t.Fatalf("AdminPatchOrg (suspend): %v", suspend.err)
			}
			if !orgIsSuspended(t, s, f.orgID) {
				t.Error("org is not suspended after the suspend returned")
			}
			assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{p}, "claim that finished before the suspend")
			assertOwed(t, s, ev, nil, "event after the claim")
		})
	}
}

// TestFanOutAlertEvent_ClaimWaitsForSuspension starts a claim while a transaction that
// suspended the org is not yet committed. The claim waits for it and reads its result:
// committed, the claim writes nothing and leaves the payload owed; rolled back, the claim
// writes the delivery.
func TestFanOutAlertEvent_ClaimWaitsForSuspension(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for i, commit := range []bool{true, false} {
		t.Run(fmt.Sprintf("suspension committed=%v", commit), func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			f := newFanoutFixture(t, ctx, s, "FanOutWaitsSuspension", 1)
			cveID := fmt.Sprintf("CVE-2024-7301%d", i+4)
			p := fanoutPayloadFor(t, cveID, 0.32)
			ev := f.fire(t, ctx, s, cveID, "h", p)

			suspension := mustBegin(t, s.DB())
			mustExec(t, suspension, `UPDATE organizations SET suspended_at = now() WHERE id = $1`, f.orgID)
			claimRes, claimDone := f.startFanOut(t, ctx, s, func() { _ = suspension.Rollback() }, ev, false)
			s.WaitForLockWait(t, ctx, "GetOrgSuspendedForShare", claimDone)
			if commit {
				mustCommit(t, suspension)
			} else if err := suspension.Rollback(); err != nil {
				t.Fatalf("roll back the suspension: %v", err)
			}

			claim := <-claimRes
			if claim.err != nil || claim.val == commit {
				t.Fatalf("claim = %v, err %v; want %v", claim.val, claim.err, !commit)
			}
			if commit {
				assertNoDeliveries(t, s, f.ruleID, "claim after the suspension committed")
				assertOwed(t, s, ev, p, "event after the claim")
				return
			}
			assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{p}, "claim after the suspension rolled back")
			assertOwed(t, s, ev, nil, "event after the claim")
		})
	}
}

// TestFanOutAlertEvent_InactiveRuleRetires fans out events of rules that are draft,
// disabled or deleted: each call claims the payload and writes nothing, so the obligation
// is retired. An activating rule and a rule in error still deliver.
func TestFanOutAlertEvent_InactiveRuleRetires(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	cases := []struct {
		name    string
		status  string
		delete  bool
		deliver bool
	}{
		{"draft", "draft", false, false},
		{"disabled", "disabled", false, false},
		{"deleted", "active", true, false},
		{"activating", "activating", false, true},
		{"error", "error", false, true},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFanoutFixture(t, ctx, s, "FanOutRuleState"+tc.name, 1)
			cveID := fmt.Sprintf("CVE-2024-7302%d", i)
			p := fanoutPayloadFor(t, cveID, 0.33)
			ev := f.fire(t, ctx, s, cveID, "h", p)
			if err := s.SetAlertRuleStatus(ctx, f.orgID, f.ruleID, tc.status); err != nil {
				t.Fatalf("set rule status %s: %v", tc.status, err)
			}
			if tc.delete {
				if err := s.SoftDeleteAlertRule(ctx, f.orgID, f.ruleID); err != nil {
					t.Fatalf("delete rule: %v", err)
				}
			}

			if !f.fanOut(t, ctx, s, ev, false) {
				t.Fatal("fan-out returned false, want true (the payload is claimed)")
			}
			assertOwed(t, s, ev, nil, "event after the fan-out")
			if tc.deliver {
				assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{p}, "rule "+tc.name)
			} else {
				assertNoDeliveries(t, s, f.ruleID, "rule "+tc.name)
			}
		})
	}
}

// TestFanOutAlertEvent_NoBoundChannelRetires fans out for a rule with no bound channel,
// and for one whose only bound channel is deleted: the claim commits with no delivery. A
// rule bound to a live channel delivers.
func TestFanOutAlertEvent_NoBoundChannelRetires(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	t.Run("unbound", func(t *testing.T) {
		f := newFanoutFixture(t, ctx, s, "FanOutUnbound", 0)
		unbound, _ := mustCreateNotificationChannel(t, s, ctx, f.orgID, "FanOutUnboundChan")
		const cveID = "CVE-2024-73031"
		p := fanoutPayloadFor(t, cveID, 0.34)
		ev := f.fire(t, ctx, s, cveID, "h", p)

		if !f.fanOut(t, ctx, s, ev, false) {
			t.Fatal("fan-out returned false, want true (the payload is claimed)")
		}
		assertOwed(t, s, ev, nil, "event after the fan-out")
		assertNoDeliveries(t, s, f.ruleID, "rule with no bound channel")
		assertAlertBatch(t, s, f.ruleID, unbound, nil, "unbound channel")
	})

	t.Run("bound channel deleted", func(t *testing.T) {
		f := newFanoutFixture(t, ctx, s, "FanOutDeletedChan", 1)
		if err := s.SoftDeleteNotificationChannel(ctx, f.orgID, f.channels[0]); err != nil {
			t.Fatalf("delete channel: %v", err)
		}
		bound, err := s.ChannelRuleBindingExists(ctx, f.ruleID, f.channels[0], f.orgID)
		if err != nil {
			t.Fatalf("ChannelRuleBindingExists: %v", err)
		}
		if !bound {
			t.Fatal("precondition: the deleted channel is no longer bound to the rule, want the binding kept")
		}
		const cveID = "CVE-2024-73032"
		p := fanoutPayloadFor(t, cveID, 0.35)
		ev := f.fire(t, ctx, s, cveID, "h", p)

		if !f.fanOut(t, ctx, s, ev, false) {
			t.Fatal("fan-out returned false, want true (the payload is claimed)")
		}
		assertOwed(t, s, ev, nil, "event after the fan-out")
		assertNoDeliveries(t, s, f.ruleID, "rule whose bound channel is deleted")
	})

	t.Run("bound live channel", func(t *testing.T) {
		f := newFanoutFixture(t, ctx, s, "FanOutLiveChan", 1)
		const cveID = "CVE-2024-73033"
		p := fanoutPayloadFor(t, cveID, 0.36)
		ev := f.fire(t, ctx, s, cveID, "h", p)

		if !f.fanOut(t, ctx, s, ev, false) {
			t.Fatal("fan-out returned false, want true")
		}
		assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{p}, "rule bound to a live channel")
	})
}

// TestFanOutAlertEvent_SkipsOtherOrgChannel fans out for a rule bound to a channel of its
// own org and, with a binding row the API refuses to create, to a channel of another org.
// The claim runs with row-level security bypassed, so only the recipient query's org
// condition keeps the other org's channel out: only the rule's org's channel gets a
// delivery.
func TestFanOutAlertEvent_SkipsOtherOrgChannel(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "FanOutOtherOrgChan", 1)
	other := s.MustCreateOrg(t, ctx, "FanOutOtherOrgChanOther")
	foreign, _ := mustCreateNotificationChannel(t, s, ctx, other.ID, "FanOutOtherOrgChanForeign")
	mustBindOtherOrgChannel(t, ctx, s, f.orgID, f.ruleID, foreign)
	const cveID = "CVE-2024-73034"
	p := fanoutPayloadFor(t, cveID, 0.36)
	ev := f.fire(t, ctx, s, cveID, "h", p)

	if !f.fanOut(t, ctx, s, ev, false) {
		t.Fatal("fan-out returned false, want true")
	}
	assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{p}, "the rule's org's channel")
	assertAlertBatch(t, s, f.ruleID, foreign, nil, "the other org's channel")
	assertOwed(t, s, ev, nil, "event after the fan-out")
}

// TestFanOutAlertEvent_UpsertFailureRollsBackEveryChannel makes a delivery insert fail
// when the rule already has an alert delivery, so the claim's second insert fails after
// its first wrote a row, whatever the order of the channels. The call returns the error,
// neither channel has a delivery, so the written row was rolled back, and the payload is
// still owed. The failure names the channel the claim wrote second, which must be the one
// with the larger ID: the claim writes in channel-ID order. Without the failure, the next
// call writes both.
func TestFanOutAlertEvent_UpsertFailureRollsBackEveryChannel(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "FanOutUpsertFails", 2)
	const cveID = "CVE-2024-73041"
	p := fanoutPayloadFor(t, cveID, 0.37)
	ev := f.fire(t, ctx, s, cveID, "h", p)

	const refusal = "test refuses the delivery"
	dropped := false
	drop := func() {
		for _, ddl := range []string{
			`DROP TRIGGER test_refuse_delivery ON notification_deliveries`,
			`DROP FUNCTION test_refuse_delivery()`,
		} {
			if _, err := s.DB().ExecContext(context.Background(), ddl); err != nil {
				t.Errorf("drop refusal trigger: %v", err)
			}
		}
		dropped = true
	}
	for _, ddl := range []string{
		fmt.Sprintf(`CREATE FUNCTION test_refuse_delivery() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF EXISTS (SELECT 1 FROM notification_deliveries
			           WHERE rule_id = NEW.rule_id AND kind = 'alert') THEN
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
	t.Cleanup(func() {
		if !dropped {
			drop()
		}
	})

	claimed, err := s.AppStore.FanOutAlertEvent(ctx, f.orgID, ev, false, fanoutDebounceSeconds)
	if err == nil {
		t.Fatalf("fan-out with a refused delivery returned claimed=%v and no error, want the refusal", claimed)
	}
	assert.ErrorContains(t, err, fmt.Sprintf("%s for channel %s", refusal, f.channels[1]),
		"the refused insert is the second, for the channel with the larger ID")
	if claimed {
		t.Error("fan-out with a refused delivery returned true, want false")
	}
	assertNoDeliveries(t, s, f.ruleID, "fan-out with a refused delivery")
	assertOwed(t, s, ev, p, "event after the refused fan-out")

	drop()
	if !f.fanOut(t, ctx, s, ev, false) {
		t.Fatal("fan-out after the refusal is gone returned false, want true")
	}
	for _, ch := range f.channels {
		assertAlertBatch(t, s, f.ruleID, ch, []json.RawMessage{p}, "fan-out after the refusal is gone")
	}
	assertOwed(t, s, ev, nil, "event after the fan-out")
}

// TestFanOutAlertEvent_OnlyIfOpen fans out a resolved event's leftover payload: with
// onlyIfOpen, as recovery calls it, nothing is claimed or written and the payload stays;
// without it, as the fire's own fan-out calls it after a stale resolve, the payload is
// sent.
func TestFanOutAlertEvent_OnlyIfOpen(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "FanOutOnlyIfOpen", 1)
	const cveID = "CVE-2024-73051"
	p := fanoutPayloadFor(t, cveID, 0.38)
	ev := f.fire(t, ctx, s, cveID, "h", p)
	f.resolve(t, ctx, s, cveID)
	if e := readAlertEventState(t, s, ev); e.LastMatchState {
		t.Fatal("precondition: event is open, want resolved")
	}
	assertFanoutPayload(t, s, ev, p, "precondition: the resolved event's leftover payload")

	if f.fanOut(t, ctx, s, ev, true) {
		t.Error("fan-out with onlyIfOpen of a resolved event returned true, want false")
	}
	assertNoDeliveries(t, s, f.ruleID, "fan-out with onlyIfOpen of a resolved event")
	assertFanoutPayload(t, s, ev, p, "resolved event after the fan-out with onlyIfOpen")

	if !f.fanOut(t, ctx, s, ev, false) {
		t.Fatal("fan-out without onlyIfOpen returned false, want true")
	}
	assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{p}, "fan-out without onlyIfOpen")
	assertFanoutPayload(t, s, ev, nil, "resolved event after the fan-out without onlyIfOpen")
}

// TestFanOutAlertEvent_ConcurrentClaimsOneWrites starts two fan-outs of one open event
// while a transaction of the test holds the event row, and releases it once both wait in
// the claim. The two are evaluator fan-outs, or an evaluator fan-out and a recovery
// claim (onlyIfOpen). Exactly one claims the payload, and each channel's batch holds it
// once.
func TestFanOutAlertEvent_ConcurrentClaimsOneWrites(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := []struct {
		name                     string
		onlyIfOpen1, onlyIfOpen2 bool
	}{
		{"two evaluator fan-outs", false, false},
		{"evaluator fan-out and recovery", false, true},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			f := newFanoutFixture(t, ctx, s, fmt.Sprintf("FanOutConcurrent%d", i), 2)
			cveID := fmt.Sprintf("CVE-2024-7306%d", i+1)
			p := fanoutPayloadFor(t, cveID, 0.39)
			ev := f.fire(t, ctx, s, cveID, "h", p)

			holder := mustBegin(t, s.DB())
			var locked uuid.UUID
			if err := holder.QueryRowContext(ctx, `SELECT id FROM alert_events WHERE id = $1 FOR UPDATE`, ev).Scan(&locked); err != nil {
				t.Fatalf("lock event row: %v", err)
			}
			release := func() { _ = holder.Rollback() }
			res1, done1 := f.startFanOut(t, ctx, s, release, ev, tc.onlyIfOpen1)
			res2, done2 := f.startFanOut(t, ctx, s, release, ev, tc.onlyIfOpen2)
			waitForStatementLockWaiters(t, ctx, s, "ClaimAlertEventPayload", 2, done1, done2)
			mustCommit(t, holder)

			r1, r2 := <-res1, <-res2
			if r1.err != nil || r2.err != nil {
				t.Fatalf("fan-outs returned errors %v, %v", r1.err, r2.err)
			}
			if r1.val == r2.val {
				t.Errorf("fan-outs (onlyIfOpen %v, %v) returned %v and %v, want exactly one true",
					tc.onlyIfOpen1, tc.onlyIfOpen2, r1.val, r2.val)
			}
			for _, ch := range f.channels {
				assertAlertBatch(t, s, f.ruleID, ch, []json.RawMessage{p}, "after concurrent fan-outs")
			}
			assertOwed(t, s, ev, nil, "event after concurrent fan-outs")
		})
	}
}

// TestFanOutAlertEvent_SecondClaimWritesAfterFirstRollsBack holds claim A after its claim,
// at its first delivery insert, while claim B waits on the event row. Released, A's
// insert fails and A rolls back, so B finds the payload and writes it. The gate decides
// with a sequence, whose advance is not rolled back with A, so only A's insert fails.
func TestFanOutAlertEvent_SecondClaimWritesAfterFirstRollsBack(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "FanOutRollback", 2)
	const cveID = "CVE-2024-73071"
	p := fanoutPayloadFor(t, cveID, 0.41)
	ev := f.fire(t, ctx, s, cveID, "h", p)

	for _, ddl := range []string{
		`CREATE SEQUENCE test_fanout_gate_seq`,
		`GRANT USAGE ON SEQUENCE test_fanout_gate_seq TO cvert_ops_app`,
	} {
		if _, err := s.DB().ExecContext(ctx, ddl); err != nil {
			t.Fatalf("create gate sequence: %v", err)
		}
	}
	t.Cleanup(func() {
		if _, err := s.DB().ExecContext(context.Background(), `DROP SEQUENCE test_fanout_gate_seq`); err != nil {
			t.Errorf("drop gate sequence: %v", err)
		}
	})
	const failure = "test gate fails the first claim"
	installGate(t, ctx, s, "fanout_fail_first", "BEFORE INSERT", "notification_deliveries",
		fmt.Sprintf(`IF nextval('test_fanout_gate_seq') = 1 THEN RAISE EXCEPTION '%s'; END IF;`, failure))

	gate := holdGate(t, s)
	release := func() { _ = gate.Rollback() }
	resA, doneA := f.startFanOut(t, ctx, s, release, ev, false)
	s.WaitForLockWait(t, ctx, "INSERT INTO notification_deliveries", doneA)
	resB, doneB := f.startFanOut(t, ctx, s, release, ev, false)
	s.WaitForLockWait(t, ctx, "ClaimAlertEventPayload", doneB)
	mustCommit(t, gate)

	a, b := <-resA, <-resB
	if a.err == nil {
		t.Errorf("claim A returned %v and no error, want the gate's failure", a.val)
	} else {
		assert.ErrorContains(t, a.err, failure)
	}
	if b.err != nil || !b.val {
		t.Errorf("claim B = %v, err %v; want true", b.val, b.err)
	}
	for _, ch := range f.channels {
		assertAlertBatch(t, s, f.ruleID, ch, []json.RawMessage{p}, "after A rolled back and B claimed")
	}
	assertOwed(t, s, ev, nil, "event after B's claim")
}

// TestFanOutAlertEvent_ClaimAndReopen runs a claim against a reopen of the same event in
// both lock orders, and against a suppressed reopen. Each case starts from an event
// recorded with P1 and resolved, so P1 is left over; the reopen records P2.
func TestFanOutAlertEvent_ClaimAndReopen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const cveID = "CVE-2024-73081"

	// setup records P1 for a new fixture in its own database, resolves it and returns the
	// event's ID.
	setup := func(t *testing.T, name string) (*testutil.TestDB, fanoutFixture, uuid.UUID, json.RawMessage, json.RawMessage) {
		t.Helper()
		s := testutil.NewTestDB(t)
		f := newFanoutFixture(t, ctx, s, name, 1)
		p1, p2 := fanoutPayloadFor(t, cveID, 0.42), fanoutPayloadFor(t, cveID, 0.43)
		ev := f.fire(t, ctx, s, cveID, "h", p1)
		f.resolve(t, ctx, s, cveID)
		return s, f, ev, p1, p2
	}
	startRecord := func(t *testing.T, s *testutil.TestDB, f fanoutFixture, release func(), payload json.RawMessage) (<-chan callResult[recordedFire], <-chan struct{}) {
		t.Helper()
		return startHeldCall(t, ctx, release, func(ctx context.Context) (recordedFire, error) {
			id, suppressed, err := s.AppStore.RecordAlertEvent(ctx, f.orgID, f.ruleID, cveID, "h", payload, nil)
			return recordedFire{ID: id, Suppressed: suppressed}, err
		})
	}

	t.Run("claim first", func(t *testing.T) {
		t.Parallel()
		s, f, ev, p1, p2 := setup(t, "FanOutClaimFirst")
		installGate(t, ctx, s, "fanout_claim_gate", "BEFORE INSERT", "notification_deliveries", "")
		gate := holdGate(t, s)
		release := func() { _ = gate.Rollback() }

		claimRes, claimDone := f.startFanOut(t, ctx, s, release, ev, false)
		s.WaitForLockWait(t, ctx, "INSERT INTO notification_deliveries", claimDone)
		recRes, recDone := startRecord(t, s, f, release, p2)
		s.WaitForLockWait(t, ctx, "RecordAlertEvent", recDone)
		mustCommit(t, gate)

		claim, rec := <-claimRes, <-recRes
		if claim.err != nil || !claim.val {
			t.Fatalf("claim = %v, err %v; want true", claim.val, claim.err)
		}
		if rec.err != nil || rec.val.ID != ev || rec.val.Suppressed {
			t.Fatalf("reopen = %+v, err %v; want event %s with delivery enabled", rec.val, rec.err, ev)
		}
		assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{p1}, "after the claim and the reopen")
		assertOwed(t, s, ev, p2, "event after the reopen")

		if !f.fanOut(t, ctx, s, ev, false) {
			t.Fatal("later fan-out returned false, want true")
		}
		assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{p1, p2}, "after the later fan-out")
		assertOwed(t, s, ev, nil, "event after the later fan-out")
	})

	t.Run("reopen first", func(t *testing.T) {
		t.Parallel()
		s, f, ev, _, p2 := setup(t, "FanOutReopenFirst")
		installGate(t, ctx, s, "fanout_record_gate", "AFTER INSERT OR UPDATE", "alert_events", "")
		gate := holdGate(t, s)
		release := func() { _ = gate.Rollback() }

		recRes, recDone := startRecord(t, s, f, release, p2)
		s.WaitForLockWait(t, ctx, "RecordAlertEvent", recDone)
		claimRes, claimDone := f.startFanOut(t, ctx, s, release, ev, false)
		s.WaitForLockWait(t, ctx, "ClaimAlertEventPayload", claimDone)
		mustCommit(t, gate)

		rec, claim := <-recRes, <-claimRes
		if rec.err != nil || rec.val.ID != ev || rec.val.Suppressed {
			t.Fatalf("reopen = %+v, err %v; want event %s with delivery enabled", rec.val, rec.err, ev)
		}
		if claim.err != nil || !claim.val {
			t.Fatalf("claim = %v, err %v; want true", claim.val, claim.err)
		}
		assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{p2}, "after the reopen and the claim")
		assertOwed(t, s, ev, nil, "event after the claim")

		if f.fanOut(t, ctx, s, ev, false) {
			t.Error("later fan-out returned true, want false")
		}
		assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{p2}, "after the later fan-out")
	})

	t.Run("suppressed reopen while a claim waits", func(t *testing.T) {
		t.Parallel()
		s := testutil.NewTestDB(t)
		f := newFanoutFixture(t, ctx, s, "FanOutSuppressedReopen", 1)
		const otherCVE = "CVE-2024-73082"
		hash := newCVEVersions(t, s, cveID).at(5.0)
		p1, pOther := fanoutPayloadFor(t, cveID, 0.44), fanoutPayloadFor(t, otherCVE, 0.45)
		ev := f.fire(t, ctx, s, cveID, hash, p1)
		f.resolve(t, ctx, s, cveID)
		other := f.fire(t, ctx, s, otherCVE, "h", pOther)
		installGate(t, ctx, s, "fanout_record_gate", "AFTER INSERT OR UPDATE", "alert_events", "")
		gate := holdGate(t, s)
		release := func() { _ = gate.Rollback() }

		pageRes, pageDone := startHeldCall(t, ctx, release, func(ctx context.Context) (int64, error) {
			return s.AppStore.RecordActivationAlertEvents(ctx, f.orgID, f.ruleID,
				[]store.AlertEventMatch{{CVEID: cveID, MaterialHash: hash}})
		})
		s.WaitForLockWait(t, ctx, "RecordActivationAlertEvents", pageDone)
		claimRes, claimDone := f.startFanOut(t, ctx, s, release, ev, false)
		s.WaitForLockWait(t, ctx, "ClaimAlertEventPayload", claimDone)
		mustCommit(t, gate)

		page, claim := <-pageRes, <-claimRes
		if page.err != nil || page.val != 1 {
			t.Fatalf("activation page = %d, err %v; want 1 event reopened", page.val, page.err)
		}
		if claim.err != nil || claim.val {
			t.Fatalf("claim = %v, err %v; want false", claim.val, claim.err)
		}
		assertNoDeliveries(t, s, f.ruleID, "claim after a suppressed reopen")
		if e := readAlertEventState(t, s, ev); !e.LastMatchState || !e.SuppressDelivery {
			t.Errorf("event after the page = %+v, want open and suppressed", e)
		}
		assertFanoutPayload(t, s, ev, nil, "event after the suppressed reopen")

		// Control: another owed event of the rule is still sent.
		if !f.fanOut(t, ctx, s, other, false) {
			t.Fatal("fan-out of the other event returned false, want true")
		}
		assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{pOther}, "fan-out of the other event")
	})
}

// TestFanOutAlertEvent_DelayedFanoutAfterReopen runs the evaluator's fan-out for a fire
// after its event resolved and reopened with a second fire, whose payload replaced the
// first's. The call names the event, not the fire, so it sends the second fire's payload:
// once, with its own content, whether the event is still open or resolved again. The
// second fire's own fan-out and recovery then find nothing.
func TestFanOutAlertEvent_DelayedFanoutAfterReopen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for i, resolvedAgain := range []bool{false, true} {
		t.Run(fmt.Sprintf("resolved again=%v", resolvedAgain), func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			f := newFanoutFixture(t, ctx, s, "FanOutDelayed", 1)
			cveID := fmt.Sprintf("CVE-2024-7308%d", i+5)
			first, second := fanoutPayloadFor(t, cveID, 0.48), fanoutPayloadFor(t, cveID, 0.49)
			ev := f.fire(t, ctx, s, cveID, "h", first)
			f.resolve(t, ctx, s, cveID)
			reopened, suppressed, err := s.AppStore.RecordAlertEvent(ctx, f.orgID, f.ruleID, cveID, "h", second, nil)
			if err != nil || reopened != ev || suppressed {
				t.Fatalf("reopen = %s, suppressed %v, err %v; want event %s with delivery enabled", reopened, suppressed, err, ev)
			}
			if resolvedAgain {
				f.resolve(t, ctx, s, cveID)
			}

			if !f.fanOut(t, ctx, s, ev, false) {
				t.Fatal("the first fire's delayed fan-out returned false, want true")
			}
			assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{second}, "the first fire's delayed fan-out")
			assertFanoutPayload(t, s, ev, nil, "event after the delayed fan-out")

			for _, onlyIfOpen := range []bool{false, true} {
				if f.fanOut(t, ctx, s, ev, onlyIfOpen) {
					t.Errorf("fan-out with onlyIfOpen=%v after the delayed one returned true, want false", onlyIfOpen)
				}
			}
			assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{second}, "after the later fan-outs")
		})
	}
}

// TestFanOutAlertEvent_LeftoverSupersededBeforeDelayedFanout resolves an event at hash A,
// leaving its payload over, and records a fire at the CVE's newer hash B, which retires
// it. A delayed fan-out for A then writes nothing; B's fan-out sends B.
func TestFanOutAlertEvent_LeftoverSupersededBeforeDelayedFanout(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "FanOutSuperseded", 1)
	const cveID = "CVE-2024-73091"
	v := newCVEVersions(t, s, cveID)
	pA, pB := fanoutPayloadFor(t, cveID, 0.46), fanoutPayloadFor(t, cveID, 0.47)

	a := f.fire(t, ctx, s, cveID, v.at(5.0), pA)
	f.resolve(t, ctx, s, cveID)
	assertFanoutPayload(t, s, a, pA, "precondition: A's leftover payload")
	b := f.fire(t, ctx, s, cveID, v.at(6.0), pB)
	assertFanoutPayload(t, s, a, nil, "precondition: A's payload after the fire at B")

	if f.fanOut(t, ctx, s, a, false) {
		t.Error("delayed fan-out for A returned true, want false")
	}
	assertNoDeliveries(t, s, f.ruleID, "delayed fan-out for A")

	if !f.fanOut(t, ctx, s, b, false) {
		t.Fatal("fan-out for B returned false, want true")
	}
	assertAlertBatch(t, s, f.ruleID, f.channels[0], []json.RawMessage{pB}, "fan-out for B")
}

// TestFanOutAlertEvent_TwoEventsOneRuleConcurrent fans out two events of one rule with two
// channels at once, while a transaction of the test holds the lower-ID channel's open
// batch. Both wait in the delivery upsert; released, both commit, since both take the
// batches in channel-ID order. Each channel's batch holds the three payloads once each.
func TestFanOutAlertEvent_TwoEventsOneRuleConcurrent(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "FanOutTwoEvents", 2)
	p0 := fanoutPayloadFor(t, "CVE-2024-73100", 0.50)
	p1 := fanoutPayloadFor(t, "CVE-2024-73101", 0.51)
	p2 := fanoutPayloadFor(t, "CVE-2024-73102", 0.52)
	e0 := f.fire(t, ctx, s, "CVE-2024-73100", "h", p0)
	e1 := f.fire(t, ctx, s, "CVE-2024-73101", "h", p1)
	e2 := f.fire(t, ctx, s, "CVE-2024-73102", "h", p2)

	if !f.fanOut(t, ctx, s, e0, false) {
		t.Fatal("fan-out of the third event returned false, want true")
	}
	var batch uuid.UUID
	if err := s.DB().QueryRowContext(ctx, `
		SELECT id FROM notification_deliveries
		WHERE rule_id = $1 AND channel_id = $2 AND kind = 'alert' AND status = 'pending' AND batch_open`,
		f.ruleID, f.channels[0]).Scan(&batch); err != nil {
		t.Fatalf("read the lower-ID channel's open batch: %v", err)
	}

	holder := mustBegin(t, s.DB())
	var locked uuid.UUID
	if err := holder.QueryRowContext(ctx, `SELECT id FROM notification_deliveries WHERE id = $1 FOR UPDATE`, batch).Scan(&locked); err != nil {
		t.Fatalf("lock open batch: %v", err)
	}
	release := func() { _ = holder.Rollback() }
	res1, done1 := f.startFanOut(t, ctx, s, release, e1, false)
	res2, done2 := f.startFanOut(t, ctx, s, release, e2, false)
	waitForStatementLockWaiters(t, ctx, s, "INSERT INTO notification_deliveries", 2, done1, done2)
	mustCommit(t, holder)

	r1, r2 := <-res1, <-res2
	if r1.err != nil || !r1.val || r2.err != nil || !r2.val {
		t.Fatalf("fan-outs = (%v, %v), (%v, %v); want both true with no error", r1.val, r1.err, r2.val, r2.err)
	}
	want := canonicalEntries(t, []json.RawMessage{p0, p1, p2})
	slices.Sort(want)
	for _, ch := range f.channels {
		batches := pendingBatches(t, s, f.ruleID, ch, "alert")
		if len(batches) != 1 {
			t.Errorf("channel %s has %d pending alert deliveries %v, want one", ch, len(batches), batches)
			continue
		}
		got := canonicalEntries(t, batches[0])
		slices.Sort(got)
		assert.Equal(t, want, got, "channel %s batch entries", ch)
	}
	for _, ev := range []uuid.UUID{e1, e2} {
		assertOwed(t, s, ev, nil, "event after the concurrent fan-outs")
	}
}

// TestFanOutAlertEvent_WorkerClaimsBatchDuringFanOut starts a fan-out while a delivery
// worker's claim of one channel's open batch is not yet committed. The claim has already
// read that batch's payload to send it, so an entry appended to it would be lost. The
// fan-out waits for the claim and then opens another batch on that channel. On the other
// channel, whose batch is still open, it appends.
func TestFanOutAlertEvent_WorkerClaimsBatchDuringFanOut(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "FanOutWorkerClaim", 2)
	const cve1, cve2 = "CVE-2024-73111", "CVE-2024-73112"
	p1, p2 := fanoutPayloadFor(t, cve1, 0.41), fanoutPayloadFor(t, cve2, 0.42)
	ev1, ev2 := f.fire(t, ctx, s, cve1, "h", p1), f.fire(t, ctx, s, cve2, "h", p2)
	if !f.fanOut(t, ctx, s, ev1, false) {
		t.Fatal("first fan-out returned false, want true")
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
	fanOutRes, fanOutDone := f.startFanOut(t, ctx, s, release, ev2, false)
	s.WaitForLockWait(t, ctx, "INSERT INTO notification_deliveries", fanOutDone)
	mustCommit(t, gate)

	worker, fanOut := <-workerRes, <-fanOutRes
	if worker.err != nil || len(worker.val) != 1 {
		t.Fatalf("worker claimed %d deliveries, err %v; want the due batch", len(worker.val), worker.err)
	}
	if fanOut.err != nil || !fanOut.val {
		t.Fatalf("fan-out = %v, err %v; want true", fanOut.val, fanOut.err)
	}
	var stored json.RawMessage
	if err := s.DB().QueryRowContext(ctx,
		`SELECT payload FROM notification_deliveries WHERE id = $1`, worker.val[0].ID).Scan(&stored); err != nil {
		t.Fatalf("read the claimed batch: %v", err)
	}
	assert.JSONEq(t, "["+string(p1)+"]", string(worker.val[0].Payload), "payload the worker sends")
	assert.JSONEq(t, "["+string(p1)+"]", string(stored), "claimed batch after the fan-out")
	assertAlertBatch(t, s, f.ruleID, claimedChannel, []json.RawMessage{p2}, "channel whose batch the worker claimed")
	assertAlertBatch(t, s, f.ruleID, openChannel, []json.RawMessage{p1, p2}, "channel whose batch is open")
	assertOwed(t, s, ev2, nil, "event after the fan-out")
}
