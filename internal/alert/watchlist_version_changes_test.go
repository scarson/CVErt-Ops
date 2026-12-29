// ABOUTME: Integration tests of a change to the versions on a watchlist that a rule already uses, with no change to any CVE.
// ABOUTME: An upgrade closes the alerts it fixes, a downgrade reopens them, and a package's history never floods.
package alert_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// versionListFixture is a cveListFixture over ingestVersionCVEs' CVEs, whose list's items a
// test replaces. No CVE is inside an evaluator's change window.
func newVersionListFixture(t *testing.T, ctx context.Context) *cveListFixture {
	t.Helper()
	tdb := testutil.NewTestDB(t)
	ingestVersionCVEs(t, ctx, tdb)
	ageCorpus(t, ctx, tdb.DB())
	f := newCVEListFixture(t, ctx, tdb, everyCVECondition)
	f.evaluateBatch(t, ctx)
	return f
}

func (f *cveListFixture) replace(t *testing.T, ctx context.Context, items ...store.CreateWatchlistItemParams) {
	t.Helper()
	if result, err := f.tdb.AppStore.ReplaceWatchlistItems(ctx, f.orgID, f.watchlist, items); err != nil || result == nil {
		t.Fatalf("ReplaceWatchlistItems = %v, %v; want the counts", result, err)
	}
}

func (f *cveListFixture) assertOpen(t *testing.T, ctx context.Context, step string, want ...string) {
	t.Helper()
	open := queryCVEIDs(t, ctx, f.db, `SELECT cve_id FROM alert_events WHERE rule_id = $1 AND last_match_state ORDER BY cve_id`, f.rule.ID)
	if !slices.Equal(open, want) {
		t.Errorf("%s: open events for %v, want %v", step, open, want)
	}
}

func verWidget(version string) store.CreateWatchlistItemParams {
	return versionItem("npm", "ver-widget", version)
}

// TestWatchlistVersionChange_UpgradeAndDowngrade: filling the list of an active rule alerts on
// the vulnerabilities already there, an upgrade resolves the ones it fixes, and the old version
// reopens them. An advisory that cannot clear a version stays open throughout.
func TestWatchlistVersionChange_UpgradeAndDowngrade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)

	f.replace(t, ctx, verWidget("1.0.0"))
	assertRuleStillActive(t, ctx, f)
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "filled", cveVerBelow2, cveVerNoOrder, cveVerCNA)
	if n := f.fanouts(cveVerBelow2); n != 1 {
		t.Errorf("%d fan-outs after the list was filled, want 1", n)
	}

	f.replace(t, ctx, verWidget("2.1.0"))
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "upgraded", cveVerFrom2, cveVerNoOrder, cveVerCNA)

	f.replace(t, ctx, verWidget("3.0.0"))
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "upgraded past every fix", cveVerNoOrder, cveVerCNA)

	f.replace(t, ctx, verWidget("1.0.0"))
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "downgraded", cveVerBelow2, cveVerNoOrder, cveVerCNA)
	f.evaluateBatch(t, ctx)
	for id, want := range map[string]int{cveVerBelow2: 2, cveVerFrom2: 1, cveVerNoOrder: 1, cveVerCNA: 1} {
		if n := f.fanouts(id); n != want {
			t.Errorf("%s: %d fan-outs, want %d", id, n, want)
		}
	}

	f.replace(t, ctx)
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "emptied")
}

func TestWatchlistVersionChange_OneOfTwoVersionsRemoved(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	f.replace(t, ctx, verWidget("1.0.0"), verWidget("2.1.0"))
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "two versions", cveVerBelow2, cveVerFrom2, cveVerNoOrder, cveVerCNA)
	f.replace(t, ctx, verWidget("2.1.0"))
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "one version", cveVerFrom2, cveVerNoOrder, cveVerCNA)
}

// TestWatchlistVersionChange_ItemWithoutVersion: an item without a version alerts on nothing
// already in the corpus, also when it replaces one with a version or stands beside one. A
// version put on such an item resolves the alerts that do not apply to it.
func TestWatchlistVersionChange_ItemWithoutVersion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	plain := packageItem("npm", "ver-widget")

	f.replace(t, ctx, plain)
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "no version")

	f.replace(t, ctx, plain, verWidget("2.1.0"))
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "a version added beside none", cveVerFrom2, cveVerNoOrder, cveVerCNA)

	f.replace(t, ctx, plain)
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "the version removed", cveVerFrom2, cveVerNoOrder, cveVerCNA)

	ingestSeverityChange(t, ctx, f.tdb, cveVerBelow2)
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "a CVE changed", cveVerBelow2, cveVerFrom2, cveVerNoOrder, cveVerCNA)
	ageCorpus(t, ctx, f.db)

	f.replace(t, ctx, verWidget("3.0.0"))
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "a version put on the item", cveVerNoOrder, cveVerCNA)
}

func TestWatchlistVersionChange_EPSSOnlyRule(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	applyEPSSScore(t, ctx, f.tdb, cveVerBelow2, 0.9)
	ageCorpus(t, ctx, f.db)
	rule, err := f.tdb.CreateAlertRule(ctx, f.orgID, store.CreateAlertRuleParams{Name: "epss", Logic: "and", Conditions: []byte(matchesHighEPSS),
		WatchlistIds: []uuid.UUID{f.watchlist}, HasEpssCondition: true, IsEpssOnly: true, Status: "active"})
	if err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}
	f.rule = rule
	evaluate := func() {
		if err := f.evaluator.EvaluateEPSS(ctx); err != nil {
			t.Fatalf("EvaluateEPSS: %v", err)
		}
	}
	evaluate()
	f.replace(t, ctx, verWidget("1.0.0"))
	evaluate()
	f.assertOpen(t, ctx, "filled", cveVerBelow2)
	f.replace(t, ctx, verWidget("2.0.0"))
	evaluate()
	f.assertOpen(t, ctx, "upgraded")
}

// TestWatchlistVersionChange_OtherListsAreLeftAlone: a change of one org's list has no effect
// on a rule of another org or of another list.
func TestWatchlistVersionChange_OtherListsAreLeftAlone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	other := newCVEListFixture(t, ctx, f.tdb, everyCVECondition)
	sibling := mustRule(t, ctx, f.tdb.Store, f.orgID, "and", everyCVECondition, []uuid.UUID{watchlistOf(t, ctx, f.tdb, f.orgID, packageItem("npm", "ver-widget"))})
	activateRule(t, ctx, f.tdb.Store, f.orgID, sibling.ID)

	f.replace(t, ctx, verWidget("1.0.0"))
	f.evaluateBatch(t, ctx)
	f.assertOpen(t, ctx, "changed list", cveVerBelow2, cveVerNoOrder, cveVerCNA)
	for name, id := range map[string]uuid.UUID{"another org's rule": other.rule.ID, "a rule of another list": sibling.ID} {
		if n := countAllAlertEventsForRule(t, f.db, id); n != 0 {
			t.Errorf("%s has %d events, want 0", name, n)
		}
	}
}

// TestWatchlistVersionChange_ReadForTheRulesThatUseIt: deciding what a list changed can take
// long, so a pass does it once for the rules bound to the list, and not for a list of no rule.
func TestWatchlistVersionChange_ReadForTheRulesThatUseIt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	unused := newCVEListFixture(t, ctx, f.tdb, everyCVECondition)
	if _, err := f.db.ExecContext(ctx, `UPDATE alert_rules SET status = 'disabled' WHERE id = $1`, unused.rule.ID); err != nil {
		t.Fatalf("disable rule: %v", err)
	}
	changesRead := func() int {
		const many = 1000
		hook := &statementHook{text: ") changed", nth: many}
		if err := hookedEvaluator(f.hookedStore(t, ctx, hook)).EvaluateBatch(ctx); err != nil {
			t.Fatalf("EvaluateBatch: %v", err)
		}
		return many - hook.nth
	}

	unused.replace(t, ctx, verWidget("1.0.0"))
	if n := changesRead(); n != 0 {
		t.Errorf("the changes of a list without an active rule were read %d times, want 0", n)
	}
	sibling := mustRule(t, ctx, f.tdb.Store, f.orgID, "and", everyCVECondition, []uuid.UUID{f.watchlist})
	activateRule(t, ctx, f.tdb.Store, f.orgID, sibling.ID)
	f.replace(t, ctx, verWidget("1.0.0"))
	if n := changesRead(); n != 1 {
		t.Errorf("the changes of a list of two rules were read %d times, want 1", n)
	}
	for _, id := range []uuid.UUID{f.rule.ID, sibling.ID} {
		if n := countAlertEvents(t, f.db, id, cveVerBelow2); n != 1 {
			t.Errorf("%d events for rule %s, want 1", n, id)
		}
	}
}

// TestWatchlistVersionChange_ForeignReference: a rule that holds the ID of another org's list,
// which the API refuses to store, gets nothing from it and takes nothing from the list's org.
func TestWatchlistVersionChange_ForeignReference(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	first := newVersionListFixture(t, ctx)
	owner := newCVEListFixture(t, ctx, first.tdb, everyCVECondition)
	if first.rule.ID.String() > owner.rule.ID.String() { // a pass takes the rules by ID
		first, owner = owner, first
	}
	if _, _, err := first.tdb.AppStore.UpdateAlertRule(ctx, first.orgID, first.rule.ID, func(r *store.AlertRuleRow) error {
		r.WatchlistIds = []uuid.UUID{owner.watchlist}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAlertRule: %v", err)
	}
	owner.replace(t, ctx, verWidget("1.0.0"))
	owner.evaluateBatch(t, ctx)
	first.assertOpen(t, ctx, "rule of another org")
	owner.assertOpen(t, ctx, "rule of the list's org", cveVerBelow2, cveVerNoOrder, cveVerCNA)
}

// TestWatchlistVersionChange_SliceEndsAtTheRead: a read of what a list changed that uses up the
// run's slice leaves the rule to the next run, once the run has done some work.
func TestWatchlistVersionChange_SliceEndsAtTheRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	before := newCVEListFixture(t, ctx, f.tdb, everyCVECondition)
	if f.rule.ID.String() < before.rule.ID.String() {
		f, before = before, f
	}
	f.replace(t, ctx, verWidget("1.0.0"))
	// The slice is over only because of the wait: no run without it takes nearly that long.
	const slice = 5 * time.Second
	hook := &statementHook{text: ") changed", nth: 1, run: func() { time.Sleep(slice) }}
	ev := hookedEvaluator(f.hookedStore(t, ctx, hook))
	ev.SetRunSlice(slice)
	if more := runBatchJob(t, ev, ctx); !more || hook.nth > 0 {
		t.Fatalf("the run continues = %t, hook %d; want it to stop after the read", more, hook.nth)
	}
	f.assertOpen(t, ctx, "run whose slice ended")
	if runBatchJob(t, ev, ctx) {
		t.Fatal("the second run did not end the pass")
	}
	f.assertOpen(t, ctx, "next run", cveVerBelow2, cveVerNoOrder, cveVerCNA)
}

// TestStaleEvaluation_VersionChangesBeforeTheWrite upgrades and downgrades a package between
// an evaluation's read of its candidates and its writes. The write judges the version again.
func TestStaleEvaluation_VersionChangesBeforeTheWrite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		name          string
		before, after string
		openBefore    bool
		want          int
	}{
		{"upgraded: no fire", "1.0.0", "3.0.0", false, 0},
		{"downgraded: no resolution", "3.0.0", "1.0.0", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newResolutionFixture(t)
			ingestVersionCVEs(t, ctx, f.tdb)
			list := watchlistOf(t, ctx, f.tdb, f.orgID, verWidget("1.0.0"))
			rule := mustRule(t, ctx, f.tdb.Store, f.orgID, "and", `[{"field":"cve_id","operator":"eq","value":"`+cveVerBelow2+`"}]`, []uuid.UUID{list})
			activateRule(t, ctx, f.tdb.Store, f.orgID, rule.ID)
			setVersion := func(v string) {
				if _, err := f.tdb.ReplaceWatchlistItems(ctx, f.orgID, list, []store.CreateWatchlistItemParams{verWidget(v)}); err != nil {
					t.Errorf("ReplaceWatchlistItems: %v", err)
				}
			}
			p := stalePaths()[0]
			if tc.openBefore {
				if err := p.evaluate(ctx, f.ev, cveVerBelow2); err != nil {
					t.Fatalf("first evaluation: %v", err)
				}
			}
			setVersion(tc.before)
			f.evaluateWithChange(t, ctx, p, cveVerBelow2, func() { setVersion(tc.after) })
			if open, _ := eventStates(t, f.tdb.DB(), rule.ID, cveVerBelow2); open != tc.want {
				t.Errorf("%d open events, want %d", open, tc.want)
			}
		})
	}
}

// TestEvaluateActivation_VersionChangesAfterItsPageWasRead changes a version once the scan
// has read the CVE's page. The baseline follows, with delivery suppressed.
func TestEvaluateActivation_VersionChangesAfterItsPageWasRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct{ from, to, want string }{
		{"1.0.0", "2.1.0", cveVerFrom2 + " " + cveVerNoOrder + " " + cveVerCNA},
		{"3.0.0", "1.0.0", cveVerBelow2 + " " + cveVerNoOrder + " " + cveVerCNA},
	} {
		t.Run(tc.from+" to "+tc.to, func(t *testing.T) {
			t.Parallel()
			f := newMidScanFixture(t, ctx)
			ingestVersionCVEs(t, ctx, f.tdb)
			list := watchlistOf(t, ctx, f.tdb, f.orgID, verWidget(tc.from))
			ageCorpus(t, ctx, f.tdb.DB())
			f.useRule(t, ctx, everyCVECondition, list)
			if err := f.scan(t, ctx, func() error {
				_, err := f.tdb.AppStore.ReplaceWatchlistItems(ctx, f.orgID, list, []store.CreateWatchlistItemParams{verWidget(tc.to)})
				return err
			}); err != nil {
				t.Fatalf("scan: %v", err)
			}
			f.assertStatus(t, "active")
			f.assertBaseline(t, ctx, strings.Fields(tc.want)...)
		})
	}
}

// ageItems moves the fixture's list changes out of the evaluators' change window.
func (f *cveListFixture) ageItems(t *testing.T, ctx context.Context) {
	t.Helper()
	if _, err := f.db.ExecContext(ctx, `UPDATE watchlist_items SET created_at = now() - interval '1 hour'`); err != nil {
		t.Fatalf("age watchlist items: %v", err)
	}
}

const cveVerCorrected = "CVE-2026-36010"

// TestWatchlistVersion_CNACorrection: a CNA that adds or removes a package URL changes
// what an item with a version matches, though nothing else in the CVE changed.
func TestWatchlistVersion_CNACorrection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	f.replace(t, ctx, versionItem("npm", "cna-widget", "1.0.0"))
	for _, step := range []struct {
		name, key string
		want      []string
	}{
		{name: "no package URL"},
		{name: "package URL added", key: "npm/cna-widget", want: []string{cveVerCorrected}},
		{name: "package URL removed"},
	} {
		f.tdb.MustIngest(t, ctx, feed.CanonicalPatch{
			CVEID: cveVerCorrected, SourceID: cveVerCorrected, Status: "Published",
			CNAAffected: []feed.CNAAffected{{Vendor: "acme", Product: "widget", PackageKey: step.key,
				Versions: []feed.CNAVersion{{Version: "0", LessThan: "2.0.0", Status: "affected", VersionType: "semver"}}}},
		}, "mitre")
		f.evaluateBatch(t, ctx)
		f.assertOpen(t, ctx, step.name, step.want...)
		ageCorpus(t, ctx, f.db)
		f.ageItems(t, ctx)
		f.evaluateBatch(t, ctx)
	}
}

// TestWatchlistVersion_EPSSOnlyRule: a corrected range changes what the list of an EPSS-only
// rule matches, though the CVE's EPSS score stays as it is.
func TestWatchlistVersion_EPSSOnlyRule(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, activating := range []bool{false, true} {
		t.Run(map[bool]string{false: "daily run", true: "activation"}[activating], func(t *testing.T) {
			t.Parallel()
			f := newVersionListFixture(t, ctx)
			f.replace(t, ctx, verWidget("2.0.0"))
			rule, err := f.tdb.CreateAlertRule(ctx, f.orgID, store.CreateAlertRuleParams{
				Name: "high EPSS", Logic: "and", Conditions: []byte(matchesHighEPSS), WatchlistIds: []uuid.UUID{f.watchlist},
				HasEpssCondition: true, IsEpssOnly: true, Status: "active",
			})
			if err != nil {
				t.Fatalf("create rule: %v", err)
			}
			f.rule = rule
			ingest := func(fixed string) {
				f.tdb.MustIngest(t, ctx, feed.CanonicalPatch{
					CVEID: cveVerCorrected, SourceID: cveVerCorrected, Status: "Published",
					AffectedPackages: []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "ver-widget", RangeType: "SEMVER", Introduced: "0", Fixed: fixed}},
				}, "mitre")
			}
			run := func() {
				if err := f.evaluator.EvaluateEPSS(ctx); err != nil {
					t.Fatalf("EvaluateEPSS: %v", err)
				}
			}
			ingest("1.5.0")
			applyEPSSScore(t, ctx, f.tdb, cveVerCorrected, 0.9)
			run()
			f.assertOpen(t, ctx, "not affected")
			ageCorpus(t, ctx, f.db)
			f.ageItems(t, ctx)

			if !activating {
				ingest("3.0.0")
				run()
				f.assertOpen(t, ctx, "range corrected", cveVerCorrected)
				return
			}
			if _, err := f.db.ExecContext(ctx, `UPDATE alert_rules SET status = 'activating' WHERE id = $1`, rule.ID); err != nil {
				t.Fatalf("set activating: %v", err)
			}
			// The first scan of a change date follows the scan of the corpus.
			hook := &statementHook{text: ", cve_id FROM cves", nth: 1, run: func() { ingest("3.0.0") }}
			if err := hookedEvaluator(f.hookedStore(t, ctx, hook)).EvaluateActivation(ctx, rule.ID, f.orgID); err != nil {
				t.Fatalf("EvaluateActivation: %v", err)
			}
			if hook.nth > 0 {
				t.Fatal("the range was not corrected during the scan")
			}
			f.assertOpen(t, ctx, "range corrected during activation", cveVerCorrected)
		})
	}
}

// TestWatchlistVersion_RejectedCVEHasNoMatchedItem: the event of a CVE that was rejected names
// no item with a version, though another source's package range is still stored.
func TestWatchlistVersion_RejectedCVEHasNoMatchedItem(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	f.replace(t, ctx, verWidget("1.0.0"))
	f.evaluateBatch(t, ctx)
	matchedItems := func() int {
		t.Helper()
		events, err := f.tdb.AppStore.ListAlertEvents(ctx, f.orgID, store.ListAlertEventsParams{
			RuleID: &f.rule.ID, CveID: new(cveVerBelow2), ExpandRule: true, Limit: 10,
		})
		if err != nil || len(events) != 1 {
			t.Fatalf("ListAlertEvents = %d events, %v; want 1", len(events), err)
		}
		return len(events[0].Rule.WatchlistMatches)
	}
	if n := matchedItems(); n != 1 {
		t.Errorf("%d matched items before the rejection, want 1", n)
	}
	f.tdb.MustIngest(t, ctx, feed.CanonicalPatch{
		CVEID: cveVerBelow2, SourceID: cveVerBelow2, Status: "Published",
		AffectedPackages: []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "ver-widget", RangeType: "SEMVER", Introduced: "0", Fixed: "2.0.0"}},
	}, "osv")
	f.tdb.MustIngest(t, ctx, feed.CanonicalPatch{CVEID: cveVerBelow2, SourceID: cveVerBelow2, Status: "Rejected", IsWithdrawn: true}, "mitre")
	if n := matchedItems(); n != 0 {
		t.Errorf("%d matched items after the rejection, want none", n)
	}
}

// TestAlertEventMatches_RejectedCVE: no item of any kind matches a rejected CVE any more, also when
// a source still names its package.
func TestAlertEventMatches_RejectedCVE(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	const cveID = "CVE-2026-36020"
	const cpe = "cpe:2.3:a:acme:ver-rejected:1.0:*:*:*:*:*:*:*"
	cna := []feed.CNAAffected{{Vendor: "acme", Product: "widget", PackageKey: "npm/ver-rejected"}}
	f.replace(t, ctx, cveItem(cveID), packageItem("npm", "ver-rejected"), versionItem("npm", "ver-rejected", "1.0.0"), cpeItem("cpe:2.3:a:acme:ver-rejected:"))
	f.tdb.MustIngest(t, ctx, feed.CanonicalPatch{CVEID: cveID, SourceID: cveID, Status: "Analyzed", CNAAffected: cna,
		AffectedPackages: []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "ver-rejected", RangeType: "SEMVER", Introduced: "0"}},
		AffectedCPEs:     []feed.AffectedCPE{{CPE: cpe, CPENormalized: cpe}}}, "nvd")

	matches := func(step string, want int, open bool) {
		t.Helper()
		f.evaluateBatch(t, ctx)
		events, err := f.tdb.AppStore.ListAlertEvents(ctx, f.orgID, store.ListAlertEventsParams{RuleID: &f.rule.ID, ExpandRule: true})
		if err != nil || len(events) != 1 {
			t.Fatalf("%s: %d events (%v), want 1", step, len(events), err)
		}
		if got := len(events[0].Rule.WatchlistMatches); got != want || events[0].LastMatchState != open {
			t.Errorf("%s: %d matched items, open %v; want %d, open %v", step, got, events[0].LastMatchState, want, open)
		}
	}
	matches("in force", 4, true)
	f.tdb.MustIngest(t, ctx, feed.CanonicalPatch{CVEID: cveID, SourceID: cveID, Status: "Rejected"}, "mitre")
	matches("rejected", 0, false)
}

func TestWatchlistVersion_StatementChange(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newVersionListFixture(t, ctx)
	f.replace(t, ctx, versionItem("PyPI", "django", "3.2.25"))
	p := testutil.DjangoAdvisory()
	f.tdb.MustIngest(t, ctx, feed.CanonicalPatch{CVEID: p.CVEID, SourceID: p.CVEID, DescriptionPrimary: new("Primary text.")}, "mitre")
	for _, step := range []struct {
		text string
		want []string
	}{
		{"No statement.", nil},
		{*p.DescriptionPrimary, []string{p.CVEID}},
		{"No statement.", nil},
	} {
		p.DescriptionPrimary = &step.text
		f.tdb.MustIngest(t, ctx, p, "osv")
		f.evaluateBatch(t, ctx)
		f.assertOpen(t, ctx, step.text, step.want...)
		ageCorpus(t, ctx, f.db)
		f.ageItems(t, ctx)
		f.evaluateBatch(t, ctx)
	}
}
