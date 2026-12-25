// ABOUTME: Runs merges, EPSS updates, realtime, batch and EPSS evaluations and retention at the same time over a few CVEs.
// ABOUTME: Checks that a CVE that matched throughout never got a resolution, and that the events left agree with the CVEs.
package alert_test

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/worker"
)

// changingCVE is a CVE whose two scores move through steps. Both are at or above their rules'
// thresholds in the steps where it matches.
type changingCVE struct {
	id      string
	matches func(step int) bool
}

// change writes the CVE's scores for a step through the merge pipeline and the EPSS adapter's
// statement. Every step gives another material_hash.
func (f *resolutionFixture) change(ctx context.Context, c changingCVE, step int) error {
	cvss, epss := 7.0+float64(step%30)/10, 0.9+float64(step%90)/1000
	if !c.matches(step) {
		cvss, epss = 1.0+float64(step%30)/10, 0.1+float64(step%90)/1000
	}
	if err := merge.Ingest(ctx, f.tdb.Store, feed.CanonicalPatch{CVEID: c.id, Status: "Analyzed", CVSSv3Score: &cvss}, "nvd"); err != nil {
		return fmt.Errorf("merge %s: %w", c.id, err)
	}
	if err := generated.New(f.tdb.DB()).UpdateCVEEPSS(ctx, generated.UpdateCVEEPSSParams{
		CveID: c.id, EpssScore: sql.NullFloat64{Float64: epss, Valid: true},
	}); err != nil {
		return fmt.Errorf("epss %s: %w", c.id, err)
	}
	return nil
}

// TestConcurrentEvaluation_EventsAgreeWithCVEs changes CVEs while every evaluation path and
// retention run. Retention's cutoff lies in the future, so it deletes every event that it may
// delete at any age.
func TestConcurrentEvaluation_EventsAgreeWithCVEs(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	f := newResolutionFixture(t)
	ev, logBuf := f.evaluatorOver(f.tdb.Store)
	ev.SetChunkSize(3)
	ev.SetRunSlice(0)

	const (
		steps  = 15 // each CVE changes at least this often
		rounds = 3  // and until each job has run this often
	)
	var cves []changingCVE
	for i := range 4 {
		cves = append(cves,
			changingCVE{fmt.Sprintf("CVE-2026-9610%d", i), func(int) bool { return true }},
			changingCVE{fmt.Sprintf("CVE-2026-9620%d", i), func(step int) bool { return (step+i)%2 == 0 }},
			changingCVE{fmt.Sprintf("CVE-2026-9630%d", i), func(int) bool { return false }})
	}
	scoreRules := []uuid.UUID{f.activeBoundRule(t, ctx, highScoreCondition).ID, f.activeBoundRule(t, ctx, highScoreCondition).ID}
	epssRule := f.activeBoundEPSSRule(t, ctx).ID

	// batch runs a pass and the runs that continue it, as the batch job does.
	batch := func(ctx context.Context) error {
		for {
			if err := ev.EvaluateBatch(ctx); err == nil || err.Error() != worker.ContinueWith(nil).Error() {
				return err
			}
		}
	}
	epss := func(ctx context.Context) error {
		for {
			if err := ev.EvaluateEPSS(ctx); err == nil || err.Error() != worker.ContinueWith(nil).Error() {
				return err
			}
		}
	}
	retention := func(ctx context.Context) error {
		_, err := f.tdb.AppStore.CleanupAlertEvents(ctx, []uuid.UUID{f.orgID}, time.Now().Add(time.Hour), 5)
		return err
	}

	var changes, jobs sync.WaitGroup
	changed := make(chan struct{})
	var ran [3]atomic.Int64
	allRan := func() bool { return min(ran[0].Load(), ran[1].Load(), ran[2].Load()) >= rounds }
	for i, job := range []func(context.Context) error{batch, epss, retention} {
		jobs.Go(func() {
			for {
				select {
				case <-changed:
					return
				default:
				}
				if err := job(ctx); err != nil {
					t.Errorf("job %d: %v", i, err)
					cancel()
					return
				}
				ran[i].Add(1)
			}
		})
	}
	last := make([]int, len(cves)) // each CVE's last step
	for i, c := range cves {
		changes.Go(func() {
			for step := 0; step < steps || !allRan(); step++ {
				last[i] = step
				if err := f.change(ctx, c, step); err != nil {
					t.Error(err)
					return
				}
				// An ingest evaluates in realtime. Every third step leaves the CVE to the batch,
				// as an ingest that was stopped after the merge does.
				if step%3 != 2 {
					if err := ev.EvaluateRealtime(ctx, c.id); err != nil {
						t.Errorf("realtime %s: %v", c.id, err)
						return
					}
				}
			}
		})
	}
	changes.Wait()
	close(changed)
	jobs.Wait()
	if t.Failed() {
		return
	}
	t.Logf("batch, EPSS and retention ran %d, %d and %d times; last steps %v", ran[0].Load(), ran[1].Load(), ran[2].Load(), last)

	// What the changes left is evaluated by the next runs, and retention then has nothing
	// left to wait for.
	for name, job := range map[string]func(context.Context) error{"batch": batch, "EPSS": epss} {
		if err := job(ctx); err != nil {
			t.Fatalf("last %s: %v", name, err)
		}
	}
	for {
		n, err := f.tdb.AppStore.CleanupAlertEvents(ctx, []uuid.UUID{f.orgID}, time.Now().Add(time.Hour), 100)
		if err != nil {
			t.Fatalf("last retention: %v", err)
		}
		if n == 0 {
			break
		}
	}
	assertNoErrorLog(t, logBuf)

	matching := map[string]bool{}
	steady := map[string]bool{}
	for i, c := range cves {
		matching[c.id] = c.matches(last[i])
		steady[c.id] = c.matches(0) && c.matches(1)
	}
	for _, ruleID := range append(scoreRules, epssRule) {
		for _, c := range cves {
			var total, open, current int
			if err := f.tdb.DB().QueryRowContext(ctx, `
				SELECT count(*), count(*) FILTER (WHERE ae.last_match_state),
				       count(*) FILTER (WHERE ae.last_match_state AND ae.material_hash = c.material_hash)
				FROM alert_events ae JOIN cves c USING (cve_id) WHERE ae.rule_id = $1 AND ae.cve_id = $2`, ruleID, c.id).Scan(&total, &open, &current); err != nil {
				t.Fatalf("read events: %v", err)
			}
			switch {
			case !matching[c.id] && total != 0:
				t.Errorf("rule %s, %s: %d events, %d of them open, want none: it does not match", ruleID, c.id, total, open)
			case matching[c.id] && open == 0:
				t.Errorf("rule %s, %s: no open event, but it matches", ruleID, c.id)
			case matching[c.id] && ruleID != epssRule && (total != 1 || current != 1):
				t.Errorf("rule %s, %s: %d events, %d of them open at its hash, want one", ruleID, c.id, total, current)
			}
		}
		for _, n := range f.resolutionsForRule(t, ctx, ruleID) {
			if steady[n.CVEID] {
				t.Errorf("rule %s: resolution for %s, which matched throughout", ruleID, n.CVEID)
			}
		}
	}
}
