// ABOUTME: Tests of an evaluation whose CVE, watchlist or rule changes between its read of the candidates and its writes.
// ABOUTME: Such an evaluation neither closes a newer fire nor records a match that ended, on every path that delivers alerts.
package alert_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/store"
)

// stalePath is a path that evaluates one CVE, and how a test makes the CVE match its rule.
type stalePath struct {
	name     string
	rule     func(t *testing.T, ctx context.Context, f *resolutionFixture) *store.AlertRuleRow
	setMatch func(t *testing.T, ctx context.Context, f *resolutionFixture, cveID string, matches bool)
	evaluate func(ctx context.Context, ev *alert.Evaluator, cveID string) error
}

func stalePaths() []stalePath {
	score := func(t *testing.T, ctx context.Context, f *resolutionFixture, cveID string, matches bool) {
		if matches {
			f.ingestScore(t, ctx, cveID, 9.0)
		} else {
			f.ingestScore(t, ctx, cveID, 4.0)
		}
	}
	scoreRule := func(t *testing.T, ctx context.Context, f *resolutionFixture) *store.AlertRuleRow {
		return f.activeBoundRule(t, ctx, highScoreCondition)
	}
	return []stalePath{
		{"Realtime", scoreRule, score, func(ctx context.Context, ev *alert.Evaluator, cveID string) error {
			return ev.EvaluateRealtime(ctx, cveID)
		}},
		{"Batch", scoreRule, score, func(ctx context.Context, ev *alert.Evaluator, _ string) error {
			return ev.EvaluateBatch(ctx)
		}},
		// The EPSS score is no part of material_hash.
		{"EPSS", func(t *testing.T, ctx context.Context, f *resolutionFixture) *store.AlertRuleRow {
			return f.activeBoundEPSSRule(t, ctx)
		}, func(t *testing.T, ctx context.Context, f *resolutionFixture, cveID string, matches bool) {
			if matches {
				f.ingestEPSS(t, ctx, cveID, 0.95)
			} else {
				f.ingestEPSS(t, ctx, cveID, 0.1)
			}
		}, func(ctx context.Context, ev *alert.Evaluator, _ string) error {
			return ev.EvaluateEPSS(ctx)
		}},
	}
}

// evaluateWithChange evaluates cveID on path p with an evaluator of its own, and runs change
// after that evaluation has read its candidates and before it writes anything.
func (f *resolutionFixture) evaluateWithChange(t *testing.T, ctx context.Context, p stalePath, cveID string, change func()) {
	t.Helper()
	ran := false
	ev, logBuf := f.evaluatorOver(&candidateReadHookStore{AlertRuleStore: f.tdb.Store, afterCandidateRead: func() {
		ran = true
		change()
	}})
	if err := p.evaluate(ctx, ev, cveID); err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !ran {
		t.Fatal("the evaluation read no candidates")
	}
	assertNoErrorLog(t, logBuf)
}

// TestStaleEvaluation_KeepsNewerFire has a CVE match again after an evaluation read it as
// not matching. The evaluation leaves the event open and sends no resolution, whether the
// event was opened after its read or was open before the CVE stopped matching.
func TestStaleEvaluation_KeepsNewerFire(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, p := range stalePaths() {
		for _, openBefore := range []bool{false, true} {
			name := p.name + "/FiresAfterRead"
			if openBefore {
				name = p.name + "/OpenBeforeRead"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				f := newResolutionFixture(t)
				rule := p.rule(t, ctx, f)
				const cveID = "CVE-2026-95001"
				if openBefore {
					p.setMatch(t, ctx, f, cveID, true)
					if err := p.evaluate(ctx, f.ev, cveID); err != nil {
						t.Fatalf("first evaluation: %v", err)
					}
				}
				p.setMatch(t, ctx, f, cveID, false)

				f.evaluateWithChange(t, ctx, p, cveID, func() {
					p.setMatch(t, ctx, f, cveID, true)
					if err := p.evaluate(ctx, f.ev, cveID); err != nil {
						t.Errorf("newer evaluation: %v", err)
					}
				})

				if open, _ := eventStates(t, f.tdb.DB(), rule.ID, cveID); open != 1 {
					t.Errorf("%d open events, want 1: the CVE matches", open)
				}
				if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 0 {
					t.Errorf("resolutions = %+v, want none: the CVE matches", got)
				}
				if got := queuedCVEs(t, f.tdb.DB(), rule.ID, "alert"); len(got) != 1 {
					t.Errorf("alerts = %v, want one", got)
				}

				// Once the CVE does stop matching, its resolution is sent.
				p.setMatch(t, ctx, f, cveID, false)
				if err := p.evaluate(ctx, f.ev, cveID); err != nil {
					t.Fatalf("last evaluation: %v", err)
				}
				f.assertOneResolution(t, ctx, rule.ID, cveID, noMatchReason)
			})
		}
	}
}

// TestStaleEvaluation_RecordsNoEndedMatch has a CVE stop matching after an evaluation read
// it as matching, for an org that is suspended or not. The evaluation neither opens an event
// nor reopens the one that the newer evaluation resolved, and sends nothing.
func TestStaleEvaluation_RecordsNoEndedMatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, p := range stalePaths() {
		for _, suspended := range []bool{false, true} {
			name := p.name
			if suspended {
				name += "/SuspendedOrg"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				f := newResolutionFixture(t)
				db := f.tdb.DB()
				rule := p.rule(t, ctx, f)
				setSuspended(t, db, f.orgID, suspended)
				const cveID = "CVE-2026-95002"
				p.setMatch(t, ctx, f, cveID, true)

				f.evaluateWithChange(t, ctx, p, cveID, func() {
					p.setMatch(t, ctx, f, cveID, false)
				})
				if n := countAlertEvents(t, db, rule.ID, cveID); n != 0 {
					t.Errorf("%d events for a match that ended before it was recorded, want 0", n)
				}

				p.setMatch(t, ctx, f, cveID, true)
				if err := p.evaluate(ctx, f.ev, cveID); err != nil {
					t.Fatalf("evaluate the match: %v", err)
				}
				p.setMatch(t, ctx, f, cveID, false)
				if err := p.evaluate(ctx, f.ev, cveID); err != nil {
					t.Fatalf("evaluate the end of the match: %v", err)
				}
				p.setMatch(t, ctx, f, cveID, true)
				f.evaluateWithChange(t, ctx, p, cveID, func() {
					p.setMatch(t, ctx, f, cveID, false)
					if err := p.evaluate(ctx, f.ev, cveID); err != nil {
						t.Errorf("newer evaluation: %v", err)
					}
				})
				if open, _ := eventStates(t, db, rule.ID, cveID); open != 0 {
					t.Errorf("%d open events, want 0: the CVE does not match", open)
				}
				_, fired, _ := eventFireState(t, db, rule.ID, cveID)
				if fired != 1 {
					t.Errorf("times_fired = %d, want 1", fired)
				}
				want := 1
				if suspended {
					want = 0
				}
				if a, r := queuedCVEs(t, db, rule.ID, "alert"), f.resolutionsForRule(t, ctx, rule.ID); len(a) != want || len(r) != want {
					t.Errorf("sent %d alerts and %d resolutions, want %d of each", len(a), len(r), want)
				}
			})
		}
	}
}

// editRule changes the rule through the store, as a PATCH does.
func (f *resolutionFixture) editRule(t *testing.T, ctx context.Context, ruleID uuid.UUID, edit func(r *store.AlertRuleRow)) {
	t.Helper()
	if _, after, err := f.tdb.UpdateAlertRule(ctx, f.orgID, ruleID, func(r *store.AlertRuleRow) error {
		edit(r)
		return nil
	}); err != nil || after == nil {
		t.Fatalf("UpdateAlertRule = %v, %v", after, err)
	}
}

// TestStaleEvaluation_EditedRule changes the rule after an evaluation read the CVEs for its
// former definition. The evaluation writes nothing: it does not fire for the former
// definition, or for a rule that is disabled or deleted, and does not close an event that
// the edited rule's CVE has. A rename does not stop it.
func TestStaleEvaluation_EditedRule(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const cveID = "CVE-2026-95004"
	higherScore := func(r *store.AlertRuleRow) {
		r.Conditions = json.RawMessage(`[{"field":"cvss_v3_score","operator":"gte","value":9.5}]`)
	}
	for _, tc := range []struct {
		name       string
		edit       func(t *testing.T, f *resolutionFixture, ruleID uuid.UUID)
		wantEvents int
	}{
		{"Conditions", func(t *testing.T, f *resolutionFixture, id uuid.UUID) { f.editRule(t, ctx, id, higherScore) }, 0},
		{"Disabled", func(t *testing.T, f *resolutionFixture, id uuid.UUID) {
			f.editRule(t, ctx, id, func(r *store.AlertRuleRow) { r.Status = "disabled" })
		}, 0},
		{"Deleted", func(t *testing.T, f *resolutionFixture, id uuid.UUID) {
			if err := f.tdb.SoftDeleteAlertRule(ctx, f.orgID, id); err != nil {
				t.Fatalf("SoftDeleteAlertRule: %v", err)
			}
		}, 0},
		{"Renamed", func(t *testing.T, f *resolutionFixture, id uuid.UUID) {
			f.editRule(t, ctx, id, func(r *store.AlertRuleRow) { r.Name = "another name" })
		}, 1},
	} {
		for _, p := range stalePaths()[:2] {
			for _, suspended := range []bool{false, true} {
				name := "Fire/" + tc.name + "/" + p.name
				if suspended {
					name += "/SuspendedOrg"
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					f := newResolutionFixture(t)
					rule := p.rule(t, ctx, f)
					setSuspended(t, f.tdb.DB(), f.orgID, suspended)
					p.setMatch(t, ctx, f, cveID, true)
					f.evaluateWithChange(t, ctx, p, cveID, func() { tc.edit(t, f, rule.ID) })
					if n := countAlertEvents(t, f.tdb.DB(), rule.ID, cveID); n != tc.wantEvents {
						t.Errorf("%d events, want %d", n, tc.wantEvents)
					}
				})
			}
		}
	}

	t.Run("Resolve", func(t *testing.T) {
		t.Parallel()
		f := newResolutionFixture(t)
		p := stalePaths()[1]
		rule := p.rule(t, ctx, f)
		p.setMatch(t, ctx, f, cveID, true)
		f.runBatch(t, ctx)
		p.setMatch(t, ctx, f, cveID, false)
		f.evaluateWithChange(t, ctx, p, cveID, func() {
			f.editRule(t, ctx, rule.ID, func(r *store.AlertRuleRow) {
				r.Conditions = json.RawMessage(matchesAnyFixtureCVSS)
			})
		})
		if open, _ := eventStates(t, f.tdb.DB(), rule.ID, cveID); open != 1 {
			t.Errorf("%d open events, want 1: the edited rule matches the CVE", open)
		}
		if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 0 {
			t.Errorf("resolutions = %+v, want none", got)
		}
	})
}

// TestStaleEvaluation_WatchlistChange adds a CVE to the rule's watchlist, or removes it,
// after an evaluation read the candidates. No column of the CVE changes with it.
func TestStaleEvaluation_WatchlistChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const cveID, other = "CVE-2026-95005", "CVE-2026-95006"
	p := stalePaths()[1]
	newRule := func(t *testing.T, f *resolutionFixture, listed ...string) (*store.AlertRuleRow, func(cveIDs ...string)) {
		t.Helper()
		wl, err := f.tdb.CreateWatchlist(ctx, f.orgID, uuid.NullUUID{}, "listed CVEs", sql.NullString{})
		if err != nil {
			t.Fatalf("CreateWatchlist: %v", err)
		}
		list := func(cveIDs ...string) {
			items := make([]store.CreateWatchlistItemParams, len(cveIDs))
			for i := range cveIDs {
				items[i] = store.CreateWatchlistItemParams{ItemType: "cve", CveID: &cveIDs[i]}
			}
			if result, err := f.tdb.ReplaceWatchlistItems(ctx, f.orgID, wl.ID, items); err != nil || result == nil {
				t.Errorf("ReplaceWatchlistItems = %v, %v; want the counts", result, err)
			}
		}
		list(listed...)
		rule := mustRule(t, ctx, f.tdb.Store, f.orgID, "and", highScoreCondition, []uuid.UUID{wl.ID})
		f.bindChannel(t, ctx, rule.ID)
		activateRule(t, ctx, f.tdb.Store, f.orgID, rule.ID)
		f.ingestScore(t, ctx, cveID, 9.0)
		return rule, list
	}

	t.Run("RemovedAfterRead", func(t *testing.T) {
		t.Parallel()
		f := newResolutionFixture(t)
		rule, list := newRule(t, f, cveID)
		f.evaluateWithChange(t, ctx, p, cveID, func() { list(other) })
		if n := countAlertEvents(t, f.tdb.DB(), rule.ID, cveID); n != 0 {
			t.Errorf("%d events for a CVE taken off the watchlist, want 0", n)
		}
	})
	t.Run("ListedAgainAfterRead", func(t *testing.T) {
		t.Parallel()
		f := newResolutionFixture(t)
		rule, list := newRule(t, f, cveID)
		f.runBatch(t, ctx)
		list(other)
		f.evaluateWithChange(t, ctx, p, cveID, func() { list(cveID) })
		if open, _ := eventStates(t, f.tdb.DB(), rule.ID, cveID); open != 1 {
			t.Errorf("%d open events, want 1: the CVE is on the watchlist", open)
		}
		if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 0 {
			t.Errorf("resolutions = %+v, want none", got)
		}
	})
}

// TestStaleEvaluation_ActivationKeepsNewerFire edits a rule that has alerted for a CVE, which
// starts an activation scan. The CVE stops matching, the scan's evaluation of the changed
// CVEs reads that, and the CVE matches again before the scan resolves its event.
func TestStaleEvaluation_ActivationKeepsNewerFire(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newResolutionFixture(t)
	rule := f.activeBoundRule(t, ctx, highScoreCondition)
	const cveID = "CVE-2026-95007"
	f.ingestScore(t, ctx, cveID, 9.0)
	f.runBatch(t, ctx)
	f.editRule(t, ctx, rule.ID, func(r *store.AlertRuleRow) { r.Status = "activating" })
	f.ingestScore(t, ctx, cveID, 4.0)

	activation := stalePath{evaluate: func(ctx context.Context, ev *alert.Evaluator, _ string) error {
		return ev.EvaluateActivation(ctx, rule.ID, f.orgID)
	}}
	f.evaluateWithChange(t, ctx, activation, cveID, func() { f.ingestScore(t, ctx, cveID, 9.0) })

	if got := getRuleStatus(t, f.tdb.DB(), rule.ID); got != "active" {
		t.Errorf("rule status = %s, want active", got)
	}
	if open, _ := eventStates(t, f.tdb.DB(), rule.ID, cveID); open != 1 {
		t.Errorf("%d open events, want 1: the CVE matches", open)
	}
	if got := f.resolutionsForRule(t, ctx, rule.ID); len(got) != 0 {
		t.Errorf("resolutions = %+v, want none: the CVE matches", got)
	}
}
