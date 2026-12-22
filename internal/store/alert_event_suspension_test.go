// ABOUTME: Tests that the org's suspension when an alert event is written decides whether its fire or resolution is delivered.
// ABOUTME: Forces the interleavings of event writers with suspends, unsuspends and other org updates using row locks.
package store_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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

	suspended, suspendDone := startHeldCall(t, ctx, release, func(ctx context.Context) (*store.AdminPatchedOrg, error) {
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

// readEventByKey reads the rule's event for cveID at hash, and whether there is one.
func readEventByKey(t *testing.T, s *testutil.TestDB, ruleID uuid.UUID, cveID, hash string) (alertEventState, bool) {
	t.Helper()
	var id uuid.UUID
	err := s.DB().QueryRowContext(context.Background(),
		`SELECT id FROM alert_events WHERE rule_id = $1 AND cve_id = $2 AND material_hash = $3`,
		ruleID, cveID, hash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return alertEventState{}, false
	}
	if err != nil {
		t.Fatalf("read event %s/%s: %v", cveID, hash, err)
	}
	return readAlertEventState(t, s, id), true
}

// TestEventWriters_WaitForUncommittedSuspensionChange runs each writer that reads the
// org's suspension (RecordAlertEvent, ResolveAlertEvent, RecordSuspendedOrgAlertEvents)
// while the org's feed lock is held and a suspend or an unsuspend of the org is
// uncommitted. The writer must wait for the feed lock first, then for the org row, and
// decide by the committed suspension.
func TestEventWriters_WaitForUncommittedSuspensionChange(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "UncommittedChangeOrg")

	writers := []struct {
		name string
		// seed prepares cveID for the write while the org is active.
		seed func(t *testing.T, ruleID uuid.UUID, cveID string)
		// write runs the writer and returns whether it decided that the org is suspended.
		write func(ctx context.Context, ruleID uuid.UUID, cveID string) (bool, error)
		// check verifies the events left by a write that decided suspended.
		check func(t *testing.T, ruleID uuid.UUID, cveID string, suspended bool)
	}{
		{
			name: "RecordAlertEvent",
			seed: func(*testing.T, uuid.UUID, string) {},
			write: func(ctx context.Context, ruleID uuid.UUID, cveID string) (bool, error) {
				fire, err := recordMatch(ctx, s, org.ID, ruleID, cveID, "h")
				if err == nil && fire.ID == uuid.Nil {
					err = errors.New("record of a new key returned uuid.Nil")
				}
				return fire.Suppressed, err
			},
			check: func(t *testing.T, ruleID uuid.UUID, cveID string, suspended bool) {
				if e, ok := readEventByKey(t, s, ruleID, cveID, "h"); !ok || !e.LastMatchState || e.SuppressDelivery != suspended {
					t.Errorf("event = %+v (found %v), want open with suppress_delivery %v", e, ok, suspended)
				}
			},
		},
		{
			name: "ResolveAlertEvent",
			seed: func(t *testing.T, ruleID uuid.UUID, cveID string) {
				mustRecordMatch(t, ctx, s, org.ID, ruleID, cveID, "h", false)
			},
			write: func(ctx context.Context, ruleID uuid.UUID, cveID string) (bool, error) {
				notify, err := s.ResolveAlertEvent(ctx, ruleID, org.ID, cveID)
				return !notify, err
			},
			check: func(t *testing.T, ruleID uuid.UUID, cveID string, _ bool) {
				if e, ok := readEventByKey(t, s, ruleID, cveID, "h"); !ok || e.LastMatchState {
					t.Errorf("event = %+v (found %v), want it resolved", e, ok)
				}
			},
		},
		{
			name: "RecordSuspendedOrgAlertEvents",
			seed: func(t *testing.T, _ uuid.UUID, cveID string) { ingestCVEs(t, s, cveID) },
			write: func(ctx context.Context, ruleID uuid.UUID, cveID string) (bool, error) {
				written, suspended, err := s.RecordSuspendedOrgAlertEvents(ctx, org.ID, ruleID,
					[]store.AlertEventMatch{{CVEID: cveID, MaterialHash: "h"}})
				var want int64
				if suspended {
					want = 1
				}
				if err == nil && written != want {
					err = fmt.Errorf("written = %d with orgSuspended %v, want %d", written, suspended, want)
				}
				return suspended, err
			},
			check: func(t *testing.T, ruleID uuid.UUID, cveID string, suspended bool) {
				e, ok := readEventByKey(t, s, ruleID, cveID, "h")
				if suspended && (!ok || !e.LastMatchState || !e.SuppressDelivery) {
					t.Errorf("event = %+v (found %v), want open and suppressed", e, ok)
				}
				if !suspended && ok {
					t.Errorf("event = %+v, want none: the page writes nothing for an active org", e)
				}
			},
		},
	}
	changes := []struct {
		name           string
		suspendedFirst bool
		change         string
		wantSuspended  bool
	}{
		{"Suspend", false, `UPDATE organizations SET suspended_at = now() WHERE id = $1`, true},
		{"Unsuspend", true, `UPDATE organizations SET suspended_at = NULL WHERE id = $1`, false},
	}

	n := 0
	for _, w := range writers {
		for _, tc := range changes {
			n++
			cveID := fmt.Sprintf("CVE-2024-872%02d", n)
			t.Run(w.name+"/"+tc.name, func(t *testing.T) {
				setOrgSuspended(t, s, org.ID, false)
				r := mustCreateAlertRule(t, s, ctx, org.ID, "UncommittedChangeRule "+w.name+" "+tc.name)
				w.seed(t, r.ID, cveID)
				setOrgSuspended(t, s, org.ID, tc.suspendedFirst)

				feedHolder := mustBegin(t, s.DB())
				mustExec(t, feedHolder, lockFeedSQL, org.ID)
				changer := mustBegin(t, s.DB())
				mustExec(t, changer, tc.change, org.ID)
				release := func() {
					_ = feedHolder.Rollback()
					_ = changer.Rollback()
				}

				res, done := startHeldCall(t, ctx, release, func(ctx context.Context) (bool, error) {
					return w.write(ctx, r.ID, cveID)
				})
				// The feed lock comes before the org row.
				s.WaitForLockWait(t, ctx, "LockAlertEventFeed", done)
				mustCommit(t, feedHolder)
				s.WaitForLockWait(t, ctx, "GetOrgSuspendedForShare", done)
				mustCommit(t, changer)

				got := <-res
				if got.err != nil {
					t.Fatalf("%s: %v", w.name, got.err)
				}
				if got.val != tc.wantSuspended {
					t.Errorf("%s after the %s committed decided suspended %v, want %v", w.name, tc.name, got.val, tc.wantSuspended)
				}
				w.check(t, r.ID, cveID, tc.wantSuspended)
			})
		}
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
