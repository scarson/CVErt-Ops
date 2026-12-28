// ABOUTME: Tests that an activation scan accounts for CVEs that change after it read their page.
// ABOUTME: Changes run between the page's candidate read and its write, through the merge pipeline and the store.
package alert_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const (
	matchesHighEPSS       = `[{"field":"epss_score","operator":"gte","value":0.5}]`
	matchesHighAndEPSS    = `[{"field":"cvss_v3_score","operator":"gte","value":7.0},{"field":"epss_score","operator":"gte","value":0.5}]`
	matchesAnyFixtureCVSS = `[{"field":"cvss_v3_score","operator":"gte","value":1.0}]`
)

// useRule replaces the fixture's rule with an activating one that has the given conditions
// and watchlists.
func (f *midScanFixture) useRule(t *testing.T, ctx context.Context, conditions string, watchlists ...uuid.UUID) {
	t.Helper()
	rule, err := f.tdb.AppStore.CreateAlertRule(ctx, f.orgID, store.CreateAlertRuleParams{
		Name:             "changes during the scan",
		Logic:            "and",
		Conditions:       json.RawMessage(conditions),
		WatchlistIds:     watchlists,
		HasEpssCondition: strings.Contains(conditions, "epss_score"),
		IsEpssOnly:       conditions == matchesHighEPSS,
		Status:           "activating",
	})
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}
	f.ruleID = rule.ID
}

// newCVEList creates a watchlist that holds cveIDs.
func (f *midScanFixture) newCVEList(t *testing.T, ctx context.Context, cveIDs ...string) uuid.UUID {
	t.Helper()
	wl, err := f.tdb.CreateWatchlist(ctx, f.orgID, uuid.NullUUID{}, "scanner findings", sql.NullString{})
	if err != nil {
		t.Fatalf("CreateWatchlist: %v", err)
	}
	f.list(t, ctx, wl.ID, cveIDs...)
	return wl.ID
}

// list makes the watchlist hold exactly cveIDs.
func (f *midScanFixture) list(t *testing.T, ctx context.Context, watchlistID uuid.UUID, cveIDs ...string) {
	t.Helper()
	items := make([]store.CreateWatchlistItemParams, len(cveIDs))
	for i := range cveIDs {
		items[i] = store.CreateWatchlistItemParams{ItemType: "cve", CveID: &cveIDs[i]}
	}
	if result, err := f.tdb.AppStore.ReplaceWatchlistItems(ctx, f.orgID, watchlistID, items); err != nil || result == nil {
		t.Fatalf("ReplaceWatchlistItems = %v, %v; want the counts", result, err)
	}
}

// assertBaseline checks that the CVEs with an open event of the rule are exactly want and
// that every event of the rule is suppressed.
func (f *midScanFixture) assertBaseline(t *testing.T, ctx context.Context, want ...string) {
	t.Helper()
	var open string
	var unsuppressed int
	if err := f.tdb.DB().QueryRowContext(ctx, `
		SELECT COALESCE(string_agg(DISTINCT cve_id, ' ' ORDER BY cve_id) FILTER (WHERE last_match_state), ''),
		       count(*) FILTER (WHERE NOT suppress_delivery)
		FROM alert_events WHERE rule_id = $1`, f.ruleID).Scan(&open, &unsuppressed); err != nil {
		t.Fatalf("read events: %v", err)
	}
	if w := strings.Join(want, " "); open != w {
		t.Errorf("CVEs with an open event: %q, want %q", open, w)
	}
	if unsuppressed != 0 {
		t.Errorf("%d events are not suppressed, want 0", unsuppressed)
	}
}

// TestEvaluateActivation_CVEChangesAfterItsPageWasRead changes a CVE, or the watchlist that
// holds it, once the scan has read the CVE's page. The rule's baseline follows the change
// when the rule becomes active, with delivery suppressed, so the batch and EPSS runs that
// evaluate the whole corpus afterwards find nothing to record or send.
func TestEvaluateActivation_CVEChangesAfterItsPageWasRead(t *testing.T) {
	t.Parallel()
	type testCase struct {
		name       string
		conditions string
		listed     []string           // CVEs on the rule's watchlist; nil for a rule with none
		epss       map[string]float64 // EPSS scores before the scan
		change     func(t *testing.T, ctx context.Context, f *midScanFixture, watchlistID uuid.UUID)
		want       []string
	}
	rejectHigh := func(t *testing.T, ctx context.Context, f *midScanFixture, _ uuid.UUID) {
		f.tdb.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{{ID: highScoreCVE, Status: "Rejected", Description: "** REJECT **"}})
	}
	score := func(cveID string, cvssV3 float64) func(*testing.T, context.Context, *midScanFixture, uuid.UUID) {
		return func(t *testing.T, ctx context.Context, f *midScanFixture, _ uuid.UUID) {
			ingestAnalyzed(t, ctx, f.tdb, cveID, "changed during the scan", cvssV3)
		}
	}
	// stamped makes the low-scoring CVE match, in a change dated by a clock that differs.
	stamped := func(difference time.Duration) func(*testing.T, context.Context, *midScanFixture, uuid.UUID) {
		return func(t *testing.T, ctx context.Context, f *midScanFixture, wl uuid.UUID) {
			score(lowScoreCVE, 8.0)(t, ctx, f, wl)
			setChangeDates(t, ctx, f.tdb.DB(), lowScoreCVE, time.Now().Add(difference))
		}
	}
	epss := func(cveID string, value float64) func(*testing.T, context.Context, *midScanFixture, uuid.UUID) {
		return func(t *testing.T, ctx context.Context, f *midScanFixture, _ uuid.UUID) {
			f.tdb.ApplyEPSSScores(t, ctx, time.Now(), map[string]float64{cveID: value})
		}
	}
	list := func(cveIDs ...string) func(*testing.T, context.Context, *midScanFixture, uuid.UUID) {
		return func(t *testing.T, ctx context.Context, f *midScanFixture, watchlistID uuid.UUID) {
			f.list(t, ctx, watchlistID, cveIDs...)
		}
	}
	for _, tt := range []testCase{
		{name: "starts to match", conditions: matchesHigh, change: score(lowScoreCVE, 8.0),
			want: []string{highScoreCVE, lowScoreCVE}},
		{name: "matches with other content", conditions: matchesHigh, change: score(highScoreCVE, 9.5),
			want: []string{highScoreCVE}},
		{name: "stops matching", conditions: matchesHigh, change: score(highScoreCVE, 2.0)},
		{name: "rejected", conditions: matchesHigh, change: rejectHigh},
		{name: "only a match input outside the material hash is dated", conditions: matchesHigh,
			change: func(t *testing.T, ctx context.Context, f *midScanFixture, wl uuid.UUID) {
				score(lowScoreCVE, 8.0)(t, ctx, f, wl)
				if _, err := f.tdb.DB().ExecContext(ctx, `UPDATE cves SET date_modified_canonical = now() - interval '1 hour' WHERE cve_id = $1`, lowScoreCVE); err != nil {
					t.Errorf("date the change: %v", err)
				}
			},
			want: []string{highScoreCVE, lowScoreCVE}},
		{name: "stamped by a clock behind the one that dated the rule", conditions: matchesHigh, change: stamped(-90 * time.Second),
			want: []string{highScoreCVE, lowScoreCVE}},
		{name: "stamped by a clock ahead of the evaluator's", conditions: matchesHigh, change: stamped(90 * time.Second),
			want: []string{highScoreCVE, lowScoreCVE}},
		{name: "EPSS score starts to match", conditions: matchesHighEPSS,
			epss: map[string]float64{highScoreCVE: 0.9, lowScoreCVE: 0.1}, change: epss(lowScoreCVE, 0.8),
			want: []string{highScoreCVE, lowScoreCVE}},
		{name: "EPSS score stops matching", conditions: matchesHighEPSS,
			epss: map[string]float64{highScoreCVE: 0.9}, change: epss(highScoreCVE, 0.1)},
		{name: "rejected, EPSS rule", conditions: matchesHighEPSS,
			epss: map[string]float64{highScoreCVE: 0.9}, change: rejectHigh},
		{name: "EPSS score of a rule with other conditions", conditions: matchesHighAndEPSS,
			epss: map[string]float64{highScoreCVE: 0.1}, change: epss(highScoreCVE, 0.9),
			want: []string{highScoreCVE}},
		{name: "score of a rule with an EPSS condition", conditions: matchesHighAndEPSS,
			epss: map[string]float64{highScoreCVE: 0.9}, change: score(highScoreCVE, 2.0)},
		{name: "added to the watchlist", conditions: matchesAnyFixtureCVSS, listed: []string{highScoreCVE},
			change: list(highScoreCVE, lowScoreCVE), want: []string{highScoreCVE, lowScoreCVE}},
		{name: "added to the watchlist of an EPSS rule", conditions: matchesHighEPSS, listed: []string{highScoreCVE},
			epss: map[string]float64{highScoreCVE: 0.9, lowScoreCVE: 0.9}, change: list(highScoreCVE, lowScoreCVE),
			want: []string{highScoreCVE, lowScoreCVE}},
		{name: "removed from the watchlist", conditions: matchesAnyFixtureCVSS, listed: []string{highScoreCVE, lowScoreCVE},
			change: list(lowScoreCVE), want: []string{lowScoreCVE}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newMidScanFixture(t, ctx)
			if tt.epss != nil {
				f.tdb.ApplyEPSSScores(t, ctx, time.Now(), tt.epss)
			}
			var watchlistID uuid.UUID
			var watchlists []uuid.UUID
			if tt.listed != nil {
				watchlistID = f.newCVEList(t, ctx, tt.listed...)
				watchlists = append(watchlists, watchlistID)
			}
			ageCorpus(t, ctx, f.tdb.DB())
			f.useRule(t, ctx, tt.conditions, watchlists...)

			if err := f.scan(t, ctx, func() error {
				tt.change(t, ctx, f, watchlistID)
				return nil
			}); err != nil {
				t.Fatalf("scan: %v", err)
			}
			f.assertStatus(t, "active")
			f.assertBaseline(t, ctx, tt.want...)

			if err := f.ev.EvaluateBatch(ctx); err != nil {
				t.Fatalf("EvaluateBatch: %v", err)
			}
			if err := f.ev.EvaluateEPSS(ctx); err != nil {
				t.Fatalf("EvaluateEPSS: %v", err)
			}
			f.assertBaseline(t, ctx, tt.want...)
			if n := len(f.disp.calls); n != 0 {
				t.Errorf("%d fires fanned out, want 0", n)
			}
		})
	}
}

// TestEvaluateActivation_ResolutionOfChangedCVE lowers a CVE's score below the rule's
// condition once the scan has read the CVE's page, with the real dispatcher and a bound
// channel. The rule's event is resolved in both cases. The channel is told only if the alert
// was sent, which it was when the rule fired while it was active, before the edit that had it
// scanned again. An event recorded by the scan was never sent, so its end is not either.
func TestEvaluateActivation_ResolutionOfChangedCVE(t *testing.T) {
	t.Parallel()
	const cveID = "CVE-2098-7201"
	for _, tt := range []struct {
		name      string
		alertSent bool
	}{
		{"recorded by the scan", false},
		{"sent before the rule was edited", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newResolutionFixture(t)
			f.ingestScore(t, ctx, cveID, 9.8)
			rule := f.activeBoundRule(t, ctx, highScoreCondition)
			if tt.alertSent {
				f.runBatch(t, ctx)
				assertEventOpen(t, f.tdb.DB(), rule.ID, cveID)
			}
			ageCorpus(t, ctx, f.tdb.DB())
			if _, _, err := f.tdb.AppStore.UpdateAlertRule(ctx, f.orgID, rule.ID, func(r *store.AlertRuleRow) error {
				r.Status = "activating"
				return nil
			}); err != nil {
				t.Fatalf("UpdateAlertRule: %v", err)
			}

			st := &pagesStore{AlertRuleStore: f.tdb.AppStore, afterRead: func(page int) {
				if page == 1 {
					f.ingestScore(t, ctx, cveID, 4.3)
				}
			}}
			log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
			ev := alert.New(f.tdb.AppStore.DB(), st, alert.NewRuleCache(), log, 0)
			ev.SetDispatcher(notify.NewDispatcher(f.tdb.AppStore, 300))
			if err := ev.EvaluateActivation(ctx, rule.ID, f.orgID); err != nil {
				t.Fatalf("EvaluateActivation: %v", err)
			}
			if s := getRuleStatus(t, f.tdb.DB(), rule.ID); s != "active" {
				t.Errorf("rule status = %q, want active", s)
			}

			// The batch run looks back over the change, and adds nothing.
			f.runBatch(t, ctx)
			var events, open int
			if err := f.tdb.DB().QueryRowContext(ctx, `
				SELECT count(*), count(*) FILTER (WHERE last_match_state)
				FROM alert_events WHERE rule_id = $1 AND cve_id = $2`, rule.ID, cveID).Scan(&events, &open); err != nil {
				t.Fatalf("read events: %v", err)
			}
			if events != 1 || open != 0 {
				t.Errorf("%d events, %d of them open; want one resolved event", events, open)
			}
			if tt.alertSent {
				f.assertOneResolution(t, ctx, rule.ID, cveID, noMatchReason)
			} else if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 0 {
				t.Errorf("resolutions = %+v, want none for an alert that was not sent", got)
			}
		})
	}
}

// pagesStore records the CVEs of each page of matches that a scan writes and runs
// afterRead, when set, before each write, which is after the page's candidates were read.
// resolveErr fails the read of the rule's open events that precedes resolving them.
type pagesStore struct {
	store.AlertRuleStore
	afterRead  func(page int)
	pages      [][]string
	resolveErr error
}

func (s *pagesStore) RecordActivationAlertEvents(ctx context.Context, orgID, ruleID uuid.UUID, matches []store.AlertEventMatch) (int64, error) {
	var ids []string
	for _, m := range matches {
		ids = append(ids, m.CVEID)
	}
	slices.Sort(ids)
	s.pages = append(s.pages, ids)
	if s.afterRead != nil {
		s.afterRead(len(s.pages))
	}
	return s.AlertRuleStore.RecordActivationAlertEvents(ctx, orgID, ruleID, matches)
}

func (s *pagesStore) GetOpenAlertEvents(ctx context.Context, ruleID, orgID uuid.UUID, cveIDs []string) ([]store.AlertEventMatch, error) {
	if s.resolveErr != nil {
		return nil, s.resolveErr
	}
	return s.AlertRuleStore.GetOpenAlertEvents(ctx, ruleID, orgID, cveIDs)
}

// scanClock is a clock that a test moves.
type scanClock struct{ at time.Time }

func (c *scanClock) now() time.Time { return c.at }

// TestEvaluateActivation_ReadsUnchangedCVEsOnce checks that the CVEs that did not change
// since the rule was saved are evaluated by the corpus scan alone.
func TestEvaluateActivation_ReadsUnchangedCVEsOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newMidScanFixture(t, ctx)
	ageCorpus(t, ctx, f.tdb.DB())
	st := &pagesStore{AlertRuleStore: f.tdb.AppStore}
	if err := f.evaluator(st).EvaluateActivation(ctx, f.ruleID, f.orgID); err != nil {
		t.Fatalf("EvaluateActivation: %v", err)
	}
	if want := [][]string{{highScoreCVE}}; !slices.EqualFunc(st.pages, want, slices.Equal[[]string]) {
		t.Errorf("pages of matches = %v, want %v", st.pages, want)
	}
	if candidates, matches := latestRunCounts(t, f.tdb.DB(), f.ruleID); candidates != 2 || matches != 1 {
		t.Errorf("run candidates_evaluated %d, matches_found %d; want 2 and 1", candidates, matches)
	}
}

// TestEvaluateActivation_ReadsChangesInChunks checks that a pass over the changed CVEs
// evaluates all of them, a chunk of the evaluator's size at a time. Each chunk reads all the
// rule's open events, so the chunks are as large as the candidate cap allows.
func TestEvaluateActivation_ReadsChangesInChunks(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name      string
		chunkSize int // 0 for the evaluator's own
		wantPages int // the corpus scan's and one of each chunk
	}{
		{"one chunk", 0, 2},
		{"a chunk per CVE", 1, 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newMidScanFixture(t, ctx)
			ageCorpus(t, ctx, f.tdb.DB())
			st := &pagesStore{AlertRuleStore: f.tdb.AppStore}
			st.afterRead = func(page int) {
				if page == 1 {
					ingestAnalyzed(t, ctx, f.tdb, highScoreCVE, "changed during the scan", 2.0)
					ingestAnalyzed(t, ctx, f.tdb, lowScoreCVE, "changed during the scan", 8.0)
				}
			}
			ev := f.evaluator(st)
			if tt.chunkSize > 0 {
				ev.SetChunkSize(tt.chunkSize)
			}
			if err := ev.EvaluateActivation(ctx, f.ruleID, f.orgID); err != nil {
				t.Fatalf("EvaluateActivation: %v", err)
			}
			if len(st.pages) != tt.wantPages {
				t.Errorf("%d pages of matches %v, want %d", len(st.pages), st.pages, tt.wantPages)
			}
			f.assertStatus(t, "active")
			f.assertBaseline(t, ctx, lowScoreCVE)
		})
	}
}

// TestEvaluateActivation_RepeatsLongPassOverChanges changes a CVE after a pass over the
// changed CVEs has read it. The evaluation runs that follow the activation select a change
// made in a pass that ends soon after it, so the scan ends. They can miss one made in a
// longer pass, so the scan makes another.
func TestEvaluateActivation_RepeatsLongPassOverChanges(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name      string
		passTime  time.Duration
		wantPages int
		want      []string
	}{
		{"short pass", time.Minute, 2, []string{highScoreCVE, lowScoreCVE}},
		{"long pass", time.Minute + time.Second, 3, []string{lowScoreCVE}},
		{"pass longer than the window", 10 * time.Minute, 3, []string{lowScoreCVE}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newMidScanFixture(t, ctx)
			ageCorpus(t, ctx, f.tdb.DB())
			clock := &scanClock{at: time.Now()}
			st := &pagesStore{AlertRuleStore: f.tdb.AppStore}
			st.afterRead = func(page int) {
				switch page {
				case 1: // the corpus scan
					ingestAnalyzed(t, ctx, f.tdb, highScoreCVE, "changed during the scan", 9.5)
					ingestAnalyzed(t, ctx, f.tdb, lowScoreCVE, "changed during the scan", 8.0)
				case 2: // the first pass over the changed CVEs
					ingestAnalyzed(t, ctx, f.tdb, highScoreCVE, "changed during the pass", 2.0)
					// Stamped before the pass began, by a writer that committed during it.
					setChangeDates(t, ctx, f.tdb.DB(), highScoreCVE, clock.at.Add(-30*time.Second))
					clock.at = clock.at.Add(tt.passTime)
				}
			}
			ev := f.evaluator(st)
			ev.SetClock(clock.now)
			if err := ev.EvaluateActivation(ctx, f.ruleID, f.orgID); err != nil {
				t.Fatalf("EvaluateActivation: %v", err)
			}
			if len(st.pages) != tt.wantPages {
				t.Errorf("%d pages of matches %v, want %d", len(st.pages), st.pages, tt.wantPages)
			}
			f.assertStatus(t, "active")
			f.assertBaseline(t, ctx, tt.want...)
		})
	}
}

// TestEvaluateActivation_FailedResolveIsRetried fails the resolve of an event whose CVE
// stopped matching during the scan. The rule stays activating instead of becoming active
// with the event open, and the job's next attempt resolves it.
func TestEvaluateActivation_FailedResolveIsRetried(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newMidScanFixture(t, ctx)
	ageCorpus(t, ctx, f.tdb.DB())
	st := &resolveFailingStore{AlertRuleStore: &pagesStore{AlertRuleStore: f.tdb.AppStore, afterRead: func(page int) {
		if page == 1 {
			ingestAnalyzed(t, ctx, f.tdb, highScoreCVE, "changed during the scan", 2.0)
		}
	}}}
	st.failuresLeft.Store(1)
	ev := f.evaluator(st)
	if err := ev.EvaluateActivation(ctx, f.ruleID, f.orgID); err == nil || !strings.Contains(err.Error(), "simulated resolve failure") {
		t.Fatalf("first attempt = %v, want the resolve's error", err)
	}
	f.assertStatus(t, "activating")
	f.assertBaseline(t, ctx, highScoreCVE)

	if err := ev.EvaluateActivation(ctx, f.ruleID, f.orgID); err != nil {
		t.Fatalf("second attempt: %v", err)
	}
	f.assertStatus(t, "active")
	f.assertBaseline(t, ctx)
}

// TestEvaluateActivation_StopsWhenChangesOutrunIt checks that a scan whose passes over the
// changed CVEs all take too long gives up with an error after a fixed number of them, and
// leaves the rule activating for the job's next attempt.
func TestEvaluateActivation_StopsWhenChangesOutrunIt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newMidScanFixture(t, ctx) // the CVEs changed just before the rule was saved, so every pass has them
	clock := &scanClock{at: time.Now()}
	const maxPages = 50
	st := &pagesStore{AlertRuleStore: f.tdb.AppStore}
	st.afterRead = func(page int) {
		if page == maxPages {
			t.Errorf("the scan wrote %d pages and has not ended", page)
			st.resolveErr = errors.New("stop the scan")
		}
		if page > 1 {
			clock.at = clock.at.Add(61 * time.Second)
		}
		if _, err := f.tdb.DB().ExecContext(ctx, `UPDATE cves SET date_modified_canonical = $1`, clock.at); err != nil {
			t.Errorf("change the CVEs: %v", err)
		}
	}
	ev := f.evaluator(st)
	ev.SetClock(clock.now)
	err := ev.EvaluateActivation(ctx, f.ruleID, f.orgID)
	if err == nil || !strings.Contains(err.Error(), "changed CVEs") {
		t.Fatalf("EvaluateActivation = %v, want an error about the changed CVEs", err)
	}
	if n := len(st.pages); n != 1+5 {
		t.Errorf("%d pages of matches, want 6: the corpus scan's and one of each of 5 passes", n)
	}
	f.assertStatus(t, "activating")
	if s := getLatestRunStatus(t, f.tdb.DB(), f.ruleID); s != "error" {
		t.Errorf("run status = %q, want error", s)
	}
}

// TestEvaluateActivation_ChangeAfterAnEarlierAttempt checks a CVE that an earlier attempt of
// the job recorded and that stopped matching long before the attempt that finishes: its
// event is resolved, since the changes considered are those since the rule was saved.
func TestEvaluateActivation_ChangeAfterAnEarlierAttempt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newMidScanFixture(t, ctx)
	errResolve := errors.New("simulated read failure")
	st := &pagesStore{AlertRuleStore: f.tdb.AppStore, resolveErr: errResolve}
	if err := f.evaluator(st).EvaluateActivation(ctx, f.ruleID, f.orgID); !errors.Is(err, errResolve) {
		t.Fatalf("first attempt = %v, want %v", err, errResolve)
	}
	f.assertStatus(t, "activating")
	f.assertBaseline(t, ctx, highScoreCVE)

	ingestAnalyzed(t, ctx, f.tdb, highScoreCVE, "changed between the attempts", 2.0)
	backdateModified(t, f.tdb.DB(), highScoreCVE, 10*time.Minute)
	if _, err := f.tdb.DB().ExecContext(ctx, `UPDATE alert_rules SET updated_at = now() - interval '20 minutes' WHERE id = $1`, f.ruleID); err != nil {
		t.Fatalf("date the rule's save: %v", err)
	}
	if err := f.ev.EvaluateActivation(ctx, f.ruleID, f.orgID); err != nil {
		t.Fatalf("second attempt: %v", err)
	}
	f.assertStatus(t, "active")
	f.assertBaseline(t, ctx)
}
