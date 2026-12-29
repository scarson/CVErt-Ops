// ABOUTME: Integration tests for how a digest run holds its report: no row lock while its CVEs are read, then a claim.
// ABOUTME: The claim refuses a report that changed meanwhile, so no digest is sent twice or with an outdated scope.
package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestDigestRun_HoldsNoRowBeforeClaim changes everything a digest run reads between its
// query and its claim: none of the changes may wait for the run.
func TestDigestRun_HoldsNoRowBeforeClaim(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestFreeOrg")
	report := mustCreateDueScheduledReport(t, s, ctx, org.ID, "Free")
	channel, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "FreeChan")

	claimed, err := s.AppStore.RunDueDigest(ctx, nil, func(run *store.DigestRun) error {
		if _, err := run.CVEs(ctx, store.DigestQuery{Since: time.Now().Add(-time.Hour)}, digestTestTimeoutMS); err != nil {
			return err
		}
		waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if _, _, err := s.UpdateScheduledReport(waitCtx, org.ID, report.ID, func(r *store.ScheduledReportRow) error {
			r.Name = "Renamed"
			return nil
		}); err != nil {
			t.Errorf("update the report: %v", err)
		}
		if _, err := s.BindChannelToReport(waitCtx, org.ID, report.ID, channel); err != nil {
			t.Errorf("bind a channel to the report: %v", err)
		}
		if _, err := s.DB().ExecContext(waitCtx, `UPDATE organizations SET name = 'Renamed too' WHERE id = $1`, org.ID); err != nil {
			t.Errorf("update the org: %v", err)
		}
		if err := s.SoftDeleteScheduledReport(waitCtx, org.ID, report.ID); err != nil {
			t.Errorf("delete the report: %v", err)
		}
		return nil
	})
	if err != nil || claimed == nil {
		t.Fatalf("RunDueDigest = %v, %v, want the report run", claimed, err)
	}
}

// TestDigestRun_Claim changes the report between a run's read of it and its claim. A
// change that the CVEs already read depend on, or that makes the report not due, refuses
// the claim, and the failed run leaves no delivery. Any other change is in the claimed
// report.
func TestDigestRun_Claim(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		before  string // columns set before the run
		change  string // columns set during it
		refused bool
	}{
		{name: "nothing", change: `updated_at = now()`},
		{name: "name, empty digests and time", change: `name = 'Other', send_on_empty = false, scheduled_time = '07:15'`},
		{name: "watchlist added", change: `watchlist_ids = ARRAY[gen_random_uuid()]`, refused: true},
		{name: "watchlist removed", before: `watchlist_ids = ARRAY[gen_random_uuid()]`, change: `watchlist_ids = '{}'`, refused: true},
		{name: "watchlist replaced", before: `watchlist_ids = ARRAY[gen_random_uuid()]`, change: `watchlist_ids = ARRAY[gen_random_uuid()]`, refused: true},
		{name: "severity set", change: `severity_threshold = 'high'`, refused: true},
		{name: "severity cleared", before: `severity_threshold = 'high'`, change: `severity_threshold = NULL`, refused: true},
		{name: "paused", change: `status = 'paused'`, refused: true},
		{name: "deleted", change: `deleted_at = now()`, refused: true},
		{name: "rescheduled", change: `next_run_at = now() + interval '1 hour'`, refused: true},
		{name: "run by another", change: `last_run_at = now()`, refused: true},
		{name: "run again by another", before: `last_run_at = now() - interval '1 day'`, change: `last_run_at = now()`, refused: true},
		{name: "other versions sent", change: `rescan_sent_cves = '[{"cve_id":"CVE-2026-1","date_modified_canonical":"2026-12-01T00:00:00Z"}]'`, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			org := s.MustCreateOrg(t, ctx, uuid.NewString())
			report := mustCreateDueScheduledReport(t, s, ctx, org.ID, "Claimed")
			channel, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "ClaimChan")
			set := func(columns string) error {
				waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				_, err := s.DB().ExecContext(waitCtx, `UPDATE scheduled_reports SET `+columns+` WHERE id = $1`, report.ID)
				return err
			}
			if tc.before != "" {
				if err := set(tc.before); err != nil {
					t.Fatalf("set %s: %v", tc.before, err)
				}
			}

			ran, err := s.AppStore.RunDueDigest(ctx, nil, func(run *store.DigestRun) error {
				if err := run.InsertDelivery(ctx, channel, json.RawMessage(`{}`)); err == nil {
					t.Error("InsertDelivery before Claim succeeded")
				}
				if err := run.Advance(ctx, time.Now(), time.Now().Add(time.Hour), nil); err == nil {
					t.Error("Advance before Claim succeeded")
				}
				if err := set(tc.change); err != nil {
					return fmt.Errorf("set %s: %w", tc.change, err)
				}
				if err := run.Claim(ctx); err != nil {
					return err
				}
				stored, err := s.GetScheduledReport(ctx, org.ID, report.ID)
				if err != nil {
					return err
				}
				if got := run.Report; got.Name != stored.Name || got.SendOnEmpty != stored.SendOnEmpty || got.ScheduledTime != stored.ScheduledTime {
					t.Errorf("claimed report = %q %v %s, want the stored %q %v %s",
						got.Name, got.SendOnEmpty, got.ScheduledTime, stored.Name, stored.SendOnEmpty, stored.ScheduledTime)
				}
				if err := run.InsertDelivery(ctx, channel, json.RawMessage(`{}`)); err != nil {
					return err
				}
				return run.Advance(ctx, time.Now(), time.Now().Add(time.Hour), nil)
			})
			if ran == nil || ran.ID != report.ID {
				t.Fatalf("RunDueDigest ran %v, want report %v (error %v)", ran, report.ID, err)
			}
			wantDeliveries := 1
			if tc.refused {
				wantDeliveries = 0
				if !errors.Is(err, store.ErrDigestReportChanged) {
					t.Errorf("RunDueDigest error = %v, want %v", err, store.ErrDigestReportChanged)
				}
			} else if err != nil {
				t.Errorf("RunDueDigest: %v", err)
			}
			var deliveries int
			if err := s.DB().QueryRowContext(ctx, `SELECT count(*) FROM notification_deliveries WHERE report_id = $1`, report.ID).Scan(&deliveries); err != nil {
				t.Fatalf("count deliveries: %v", err)
			}
			if deliveries != wantDeliveries {
				t.Errorf("deliveries = %d, want %d", deliveries, wantDeliveries)
			}
			if err := set(`status = 'paused'`); err != nil { // out of the next case's way
				t.Fatalf("pause the report: %v", err)
			}
		})
	}
}

// TestDigestRun_ClaimReadsSuspension suspends or unsuspends the org between a run's start
// and its claim. A suspension decides the claimed run. A run that skipped its query because
// the org was suspended cannot go on once it is not.
func TestDigestRun_ClaimReadsSuspension(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestClaimSuspendOrg")
	mustCreateDueScheduledReport(t, s, ctx, org.ID, "Suspended")
	suspend := func(value string) error {
		waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_, err := s.DB().ExecContext(waitCtx, `UPDATE organizations SET suspended_at = `+value+` WHERE id = $1`, org.ID)
		return err
	}

	run := func(wantBefore bool, during string) (after bool, err error) {
		t.Helper()
		ran, err := s.AppStore.RunDueDigest(ctx, nil, func(run *store.DigestRun) error {
			if run.OrgSuspended != wantBefore {
				t.Errorf("OrgSuspended at the start = %v, want %v", run.OrgSuspended, wantBefore)
			}
			if err := suspend(during); err != nil {
				return fmt.Errorf("set suspended_at: %w", err)
			}
			err := run.Claim(ctx)
			after = run.OrgSuspended
			return err
		})
		if ran == nil {
			t.Fatalf("no report ran (error %v)", err)
		}
		return after, err
	}
	if after, err := run(false, `now()`); err != nil || !after {
		t.Errorf("suspended during the run: OrgSuspended = %v, error %v, want true and none", after, err)
	}
	if after, err := run(true, `now()`); err != nil || !after {
		t.Errorf("suspended all along: OrgSuspended = %v, error %v, want true and none", after, err)
	}
	if _, err := run(true, `NULL`); !errors.Is(err, store.ErrDigestReportChanged) {
		t.Errorf("unsuspended during the run: error = %v, want %v", err, store.ErrDigestReportChanged)
	}
}

// TestDigestRun_ClaimRestoresStatementTimeout checks that the long timeout of a digest's
// query ends with it: the claim holds the report's and the org's rows, so a statement of it
// that waits must not wait that long.
func TestDigestRun_ClaimRestoresStatementTimeout(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestClaimTimeoutOrg")
	report := mustCreateDueScheduledReport(t, s, ctx, org.ID, "Timeout")

	var before, during, after string
	read := func(run *store.DigestRun, into *string) error {
		return run.Tx().QueryRowContext(ctx, `SHOW statement_timeout`).Scan(into)
	}
	if _, err := s.AppStore.RunDueDigest(ctx, nil, func(run *store.DigestRun) error {
		if err := read(run, &before); err != nil {
			return err
		}
		if _, err := run.CVEs(ctx, store.DigestQuery{Since: time.Now()}, digestTestTimeoutMS); err != nil {
			return err
		}
		if err := read(run, &during); err != nil {
			return err
		}
		if err := run.Claim(ctx); err != nil {
			return err
		}
		return read(run, &after)
	}); err != nil {
		t.Fatalf("RunDueDigest of %v: %v", report.ID, err)
	}
	if during != "1min" || after != before {
		t.Errorf("statement_timeout before, during and after the query = %s, %s, %s, want it restored by the claim", before, during, after)
	}
}

// TestDigestRun_OneConnection: a run holds one connection at a time, so it ends on a pool of
// one.
func TestDigestRun_OneConnection(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	org := s.MustCreateOrg(t, ctx, "OneConnectionOrg")
	mustCreateDueScheduledReport(t, s, ctx, org.ID, "OneConnection")
	s.AppStore.DB().SetMaxOpenConns(1)
	ran, err := s.AppStore.RunDueDigest(ctx, nil, func(run *store.DigestRun) error {
		if _, err := run.CVEs(ctx, store.DigestQuery{Since: time.Now().Add(-time.Hour)}, digestTestTimeoutMS); err != nil {
			return err
		}
		if err := run.Claim(ctx); err != nil {
			return err
		}
		return run.Advance(ctx, time.Now(), time.Now().Add(time.Hour), nil)
	})
	if err != nil || ran == nil {
		t.Errorf("RunDueDigest = %v, %v; want the report", ran, err)
	}
}

// TestDigestRun_OnlyOneOfTwoRunsClaims starts a second run of the report between the reads and
// the writes of the first, when no run lock holds it back.
func TestDigestRun_OnlyOneOfTwoRunsClaims(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "TwoRunsOrg")
	report := mustCreateDueScheduledReport(t, s, ctx, org.ID, "TwoRuns")
	advance := func(run *store.DigestRun) error {
		if err := run.Claim(ctx); err != nil {
			return err
		}
		return run.Advance(ctx, time.Now(), time.Now().Add(time.Hour), nil)
	}
	_, err := s.AppStore.RunDueDigest(ctx, nil, func(first *store.DigestRun) error {
		if err := first.Tx().Commit(); err != nil { // as Claim does, which then begins the next one
			return err
		}
		second, err := s.AppStore.RunDueDigest(ctx, nil, advance)
		if err != nil || second == nil || second.ID != report.ID {
			t.Errorf("second run = %v, %v; want the report", second, err)
		}
		return first.ClaimAfterReads(ctx)
	})
	if !errors.Is(err, store.ErrDigestReportChanged) {
		t.Errorf("the run that claims last: %v, want ErrDigestReportChanged", err)
	}
}
