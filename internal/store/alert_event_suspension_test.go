// ABOUTME: Tests that the org's suspension when an alert event is written decides whether its fire or resolution is delivered.
// ABOUTME: Forces the interleavings of event writers with suspends, unsuspends and other org updates using row locks.
package store_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// setOrgSuspended suspends or unsuspends the org through the admin API's store method.
func setOrgSuspended(t *testing.T, s *testutil.TestDB, orgID uuid.UUID, suspended bool) {
	t.Helper()
	if _, err := s.AdminPatchOrg(context.Background(), orgID, store.AdminPatchOrgParams{Suspend: &suspended}); err != nil {
		t.Fatalf("set org suspended=%v: %v", suspended, err)
	}
}

// orgIsSuspended reads whether the org is suspended.
func orgIsSuspended(t *testing.T, s *testutil.TestDB, orgID uuid.UUID) bool {
	t.Helper()
	var suspended bool
	if err := s.DB().QueryRowContext(context.Background(),
		`SELECT suspended_at IS NOT NULL FROM organizations WHERE id = $1`, orgID).Scan(&suspended); err != nil {
		t.Fatalf("read org suspension: %v", err)
	}
	return suspended
}

// TestAlertEvent_SuspendedOrgSuppressesFireAndResolution records a fire and resolves a
// delivered event while the org is suspended: the fire is recorded with delivery
// suppressed, and the resolution is not reported as one to send.
func TestAlertEvent_SuspendedOrgSuppressesFireAndResolution(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SuspendedWriteOrg")
	r := mustCreateAlertRule(t, s, ctx, org.ID, "SuspendedWriteRule")
	const deliveredCVE, suspendedCVE = "CVE-2024-87001", "CVE-2024-87002"

	delivered := mustRecordMatch(t, ctx, s, org.ID, r.ID, deliveredCVE, "h", false)
	if e := readAlertEventState(t, s, delivered); e.SuppressDelivery {
		t.Fatalf("fire while the org is active = %+v, want delivery enabled", e)
	}

	setOrgSuspended(t, s, org.ID, true)

	fire, err := recordMatch(ctx, s, org.ID, r.ID, suspendedCVE, "h")
	if err != nil || fire.ID == uuid.Nil {
		t.Fatalf("record of a new key while suspended: %+v, err %v; want a new event", fire, err)
	}
	if !fire.Suppressed {
		t.Error("record of a new key while suspended reported delivery enabled, want suppressed")
	}
	if e := readAlertEventState(t, s, fire.ID); !e.SuppressDelivery {
		t.Errorf("fire while the org is suspended = %+v, want delivery suppressed", e)
	}

	notify, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, deliveredCVE)
	if err != nil {
		t.Fatalf("ResolveAlertEvent: %v", err)
	}
	if notify {
		t.Error("resolve of a delivered event while the org is suspended reported a resolution to send, want none")
	}
	if e := readAlertEventState(t, s, delivered); e.LastMatchState {
		t.Errorf("event after the resolve = %+v, want it resolved", e)
	}
}

// TestRecordAlertEvent_SuspendWaitsForRecording holds an event's row lock so that a
// record of its key waits inside its transaction, then suspends the org. The suspend
// must wait for the recording transaction, so the fire is decided by the suspension
// read in that transaction: delivery enabled.
func TestRecordAlertEvent_SuspendWaitsForRecording(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SuspendWaitsOrg")
	r := mustCreateAlertRule(t, s, ctx, org.ID, "SuspendWaitsRule")
	const cveID = "CVE-2024-87101"

	id := mustSeedResolvedEvent(t, ctx, s, org.ID, r.ID, cveID, "h", false)

	rowHolder := mustBegin(t, s.DB())
	mustExec(t, rowHolder, "SET LOCAL app.bypass_rls = 'on'")
	mustExec(t, rowHolder, `SELECT id FROM alert_events WHERE id = $1 FOR UPDATE`, id)
	release := func() { _ = rowHolder.Rollback() }

	recorded, recordDone := startRecordMatch(t, ctx, s, release, org.ID, r.ID, cveID, "h")
	s.WaitForLockWait(t, ctx, "alert_events", recordDone)

	suspended, suspendDone := startHeldCall(t, ctx, release, func(ctx context.Context) (*store.AdminOrgRow, error) {
		suspend := true
		return s.AdminPatchOrg(ctx, org.ID, store.AdminPatchOrgParams{Suspend: &suspend})
	})
	s.WaitForLockWait(t, ctx, "UPDATE organizations SET suspended_at", suspendDone)

	mustCommit(t, rowHolder)

	rec := <-recorded
	sus := <-suspended
	if rec.err != nil || rec.val.ID != id {
		t.Fatalf("recordMatch: id %v, err %v; want %v, nil", rec.val.ID, rec.err, id)
	}
	if rec.val.Suppressed {
		t.Error("record that finished before the suspend committed reported delivery suppressed, want enabled")
	}
	if sus.err != nil {
		t.Fatalf("AdminPatchOrg (suspend): %v", sus.err)
	}
	if e := readAlertEventState(t, s, id); !e.LastMatchState || e.SuppressDelivery {
		t.Errorf("event recorded before the suspend committed = %+v, want open with delivery enabled", e)
	}
	if !orgIsSuspended(t, s, org.ID) {
		t.Error("org is not suspended after the suspend returned")
	}
}

// TestRecordAlertEvent_WaitsForUncommittedSuspensionChange starts a record while a
// suspend or an unsuspend of the org is uncommitted. The record must wait for it and
// decide the fire by the committed result.
func TestRecordAlertEvent_WaitsForUncommittedSuspensionChange(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "UncommittedChangeOrg")
	r := mustCreateAlertRule(t, s, ctx, org.ID, "UncommittedChangeRule")

	for _, tc := range []struct {
		name           string
		cveID          string
		suspendedFirst bool
		change         string
		wantSuppressed bool
	}{
		{"Suspend", "CVE-2024-87201", false, `UPDATE organizations SET suspended_at = now() WHERE id = $1`, true},
		{"Unsuspend", "CVE-2024-87202", true, `UPDATE organizations SET suspended_at = NULL WHERE id = $1`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setOrgSuspended(t, s, org.ID, tc.suspendedFirst)

			changer := mustBegin(t, s.DB())
			mustExec(t, changer, tc.change, org.ID)

			recorded, done := startRecordMatch(t, ctx, s, func() { _ = changer.Rollback() }, org.ID, r.ID, tc.cveID, "h")
			s.WaitForLockWait(t, ctx, "GetOrgSuspendedForShare", done)
			mustCommit(t, changer)

			rec := <-recorded
			if rec.err != nil || rec.val.ID == uuid.Nil {
				t.Fatalf("recordMatch: id %v, err %v; want a new event", rec.val.ID, rec.err)
			}
			if rec.val.Suppressed != tc.wantSuppressed {
				t.Errorf("fire after the %s committed reported suppressed %v, want %v", tc.name, rec.val.Suppressed, tc.wantSuppressed)
			}
			if e := readAlertEventState(t, s, rec.val.ID); e.SuppressDelivery != tc.wantSuppressed {
				t.Errorf("fire after the %s committed = %+v, want suppress_delivery %v", tc.name, e, tc.wantSuppressed)
			}
		})
	}
}

// TestAlertEvent_FireTimesFollowWriteOrder has writer A wait on the org row, held by an
// unrelated update, while it holds the org's feed lock, and writer B wait on the feed
// lock behind A. B's transaction starts before A's recording statement, but B writes
// after A commits, so B's fire must have the later times and the later feed position.
// B inserts through the single-match writer and through the page writer, since each
// sets a new event's times in its own statement.
func TestAlertEvent_FireTimesFollowWriteOrder(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "FireOrderOrg")

	for _, tc := range []struct {
		name   string
		cveID  string
		writeB func(ctx context.Context, ruleID uuid.UUID, cveID string) error
	}{
		{"RecordAlertEvent", "CVE-2024-87301", func(ctx context.Context, ruleID uuid.UUID, cveID string) error {
			_, err := recordMatch(ctx, s, org.ID, ruleID, cveID, "b")
			return err
		}},
		{"PageWriter", "CVE-2024-87302", func(ctx context.Context, ruleID uuid.UUID, cveID string) error {
			_, err := s.RecordActivationAlertEvents(ctx, org.ID, ruleID, []store.AlertEventMatch{{CVEID: cveID, MaterialHash: "b"}})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := mustCreateAlertRule(t, s, ctx, org.ID, "FireOrderRule "+tc.name)
			ingestCVEs(t, s, tc.cveID)
			idA := mustSeedResolvedEvent(t, ctx, s, org.ID, r.ID, tc.cveID, "a", false)

			orgUpdate := mustBegin(t, s.DB())
			mustExec(t, orgUpdate, `UPDATE organizations SET tier = tier WHERE id = $1`, org.ID)
			release := func() { _ = orgUpdate.Rollback() }

			resA, doneA := startRecordMatch(t, ctx, s, release, org.ID, r.ID, tc.cveID, "a")
			s.WaitForLockWait(t, ctx, "GetOrgSuspendedForShare", doneA)

			resB, _ := startHeldCall(t, ctx, release, func(ctx context.Context) (struct{}, error) {
				return struct{}{}, tc.writeB(ctx, r.ID, tc.cveID)
			})
			waitForFeedLockWaiters(t, s, org.ID, 1)

			mustCommit(t, orgUpdate)

			a := <-resA
			b := <-resB
			if a.err != nil || a.val.ID != idA {
				t.Fatalf("writer A: id %v, err %v; want the reopen of %v", a.val.ID, a.err, idA)
			}
			if b.err != nil {
				t.Fatalf("writer B: %v", b.err)
			}

			stateA := readAlertEventState(t, s, idA)
			var idB uuid.UUID
			if err := s.DB().QueryRowContext(ctx,
				`SELECT id FROM alert_events WHERE rule_id = $1 AND cve_id = $2 AND material_hash = 'b'`,
				r.ID, tc.cveID).Scan(&idB); err != nil {
				t.Fatalf("read writer B's event: %v", err)
			}
			stateB := readAlertEventState(t, s, idB)

			if stateB.FeedSeq <= stateA.FeedSeq {
				t.Errorf("feed_seq: A %d, B %d; want B after A", stateA.FeedSeq, stateB.FeedSeq)
			}
			if !stateB.LastFiredAt.After(stateA.LastFiredAt) {
				t.Errorf("last_fired_at: A %v, B %v; want B after A", stateA.LastFiredAt, stateB.LastFiredAt)
			}
			if !stateB.FirstFiredAt.After(stateA.LastFiredAt) {
				t.Errorf("B's first_fired_at %v, want after A's last_fired_at %v", stateB.FirstFiredAt, stateA.LastFiredAt)
			}
		})
	}
}
