// ABOUTME: Integration tests that a watchlist item with a version matches the CVEs the version check lists for it,
// ABOUTME: in all five places that match a watchlist: evaluation, dry run, look-back, digest and an event's matched items.
package alert_test

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const everyCVECondition = `[{"field":"cve_id","operator":"neq","value":"CVE-1999-0001"}]`

func versionItem(eco, name, version string) store.CreateWatchlistItemParams {
	item := packageItem(eco, name)
	item.Version = &version
	return item
}

// checkAnswer is what the version check says of one item and one CVE.
type checkAnswer struct{ verdict, reason string }

// checkAnswers returns the CVEs that the version check lists for a package at a version.
func checkAnswers(t *testing.T, ctx context.Context, tdb *testutil.TestDB, orgID uuid.UUID, eco, name, version string) map[string]checkAnswer {
	t.Helper()
	items := []check.Item{check.ParseItem(0, check.RawItem{Ecosystem: eco, Name: name, Version: version})}
	candidates, enrichment, _, err := tdb.ReadCheckCandidates(ctx, orgID, check.KeysFor(items))
	if err != nil {
		t.Fatalf("ReadCheckCandidates: %v", err)
	}
	results, err := check.Evaluate(ctx, items, candidates, nil, enrichment)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	res := results.Results[0]
	if res.Error != nil || res.AdvisoriesTruncated {
		t.Fatalf("check of %s %s@%s: error %v, truncated %v", eco, name, version, res.Error, res.AdvisoriesTruncated)
	}
	answers := map[string]checkAnswer{}
	for _, adv := range res.Advisories {
		answer := checkAnswer{verdict: adv.Verdict}
		if adv.Reason != nil {
			answer.reason = string(*adv.Reason)
		}
		answers[adv.AdvisoryID] = answer
	}
	return answers
}

// versionCorpus is the seeded corpus and CVEs for what it lacks. Every crafted CVE is
// published, so that a look-back counts it.
const (
	cveVerBelow2   = "CVE-2026-36001" // npm ver-widget below 2.0.0
	cveVerFrom2    = "CVE-2026-36002" // npm ver-widget from 2.0.0 to 2.5.0
	cveVerNoOrder  = "CVE-2026-36003" // npm ver-widget, commit ranges only
	cveVerCNA      = "CVE-2026-36004" // npm ver-widget below 2.0.0, from the CNA alone
	cveVerDrupal   = "CVE-2026-36005" // drupal/ver_form filed under Drupal's repository
	cveVerPackag   = "CVE-2026-36006" // drupal/ver_form filed under Packagist
	cveVerPyPI     = "CVE-2026-36007" // PyPI Ver_Widget up to 1.0
	cveVerDrupalCN = "CVE-2026-36008" // drupal/ver_form from the CNA alone
	cveVerRejected = "CVE-2026-36009" // npm ver-widget, every version, rejected
)

func ingestVersionCVEs(t *testing.T, ctx context.Context, tdb *testutil.TestDB) {
	t.Helper()
	published := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	cna := func(key string) []feed.CNAAffected {
		return []feed.CNAAffected{{Vendor: "acme", Product: "widget", PackageKey: key,
			Versions: []feed.CNAVersion{{Version: "0", LessThan: "2.0.0", Status: "affected", VersionType: "semver"}}}}
	}
	for _, patch := range []feed.CanonicalPatch{
		{CVEID: cveVerBelow2, AffectedPackages: []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "ver-widget", RangeType: "SEMVER", Introduced: "0", Fixed: "2.0.0"}}},
		{CVEID: cveVerFrom2, AffectedPackages: []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "Ver-Widget", RangeType: "SEMVER", Introduced: "2.0.0", Fixed: "2.5.0"}}},
		{CVEID: cveVerNoOrder, AffectedPackages: []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "ver-widget", RangeType: "GIT", Introduced: "0"}}},
		{CVEID: cveVerCNA, CNAAffected: cna("npm/ver-widget")},
		{CVEID: cveVerDrupal, AffectedPackages: []feed.AffectedPackage{{Ecosystem: ecosystem.DrupalPackages, PackageName: "drupal/ver_form", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.0.0"}}},
		{CVEID: cveVerPackag, AffectedPackages: []feed.AffectedPackage{{Ecosystem: "Packagist", PackageName: "drupal/ver_form", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.0.0"}}},
		{CVEID: cveVerPyPI, AffectedPackages: []feed.AffectedPackage{{Ecosystem: "PyPI", PackageName: "Ver_Widget", RangeType: "ECOSYSTEM", Introduced: "0", LastAffected: "1.0"}}},
		{CVEID: cveVerDrupalCN, CNAAffected: cna("Packagist/drupal/ver_form")},
		{CVEID: cveVerRejected, Status: "Rejected", AffectedPackages: []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "ver-widget", RangeType: "SEMVER", Introduced: "0"}}},
	} {
		patch.SourceID, patch.DatePublished = patch.CVEID, &published
		patch.DescriptionPrimary = new("description of " + patch.CVEID)
		if patch.Status == "" {
			patch.Status = "Published"
		}
		tdb.MustIngest(t, ctx, patch, "mitre")
	}
}

// wantedMatches returns what lists hold by definition: for each CVE, the items that match it
// and, for an item with a version, the check's answer. Items without a version match as
// watchlistMatchesSQL says.
func wantedMatches(t *testing.T, ctx context.Context, tdb *testutil.TestDB, orgID uuid.UUID, items []store.CreateWatchlistItemParams) map[string]map[string]checkAnswer {
	t.Helper()
	want := map[string]map[string]checkAnswer{}
	add := func(cveID, item string, answer checkAnswer) {
		if want[cveID] == nil {
			want[cveID] = map[string]checkAnswer{}
		}
		want[cveID][item] = answer
	}
	for _, item := range items {
		if item.Version == nil {
			list := watchlistOf(t, ctx, tdb, orgID, item)
			for _, id := range queryCVEIDs(t, ctx, tdb.DB(), watchlistMatchesSQL, pq.Array([]uuid.UUID{list}), orgID) {
				add(id, itemLabel(item.Ecosystem, item.PackageName, item.Version, item.CveID, item.CpeNormalized), checkAnswer{})
			}
			continue
		}
		for id, answer := range checkAnswers(t, ctx, tdb, orgID, *item.Ecosystem, *item.PackageName, *item.Version) {
			add(id, itemLabel(item.Ecosystem, item.PackageName, item.Version, nil, nil), answer)
		}
	}
	return want
}

func itemLabel(parts ...*string) string {
	var label []string
	for _, p := range parts {
		if p != nil {
			label = append(label, *p)
		}
	}
	return strings.Join(label, " ")
}

func TestWatchlistVersion_FivePlacesAgreeWithCheck(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewCorpusDB(t)
	ingestVersionCVEs(t, ctx, tdb)
	django := testutil.DjangoAdvisory()
	tdb.MustIngest(t, ctx, django, "osv")
	orgID := tdb.MustCreateOrg(t, ctx, "VersionPlaces").ID
	ev, logBuf := newLoggedEvaluator(tdb, tdb.AppStore)
	ev.SetRunSlice(time.Hour)

	// Every language package of the corpus, at versions around each of its bounds.
	var corpusItems []store.CreateWatchlistItemParams
	seen := map[string]bool{}
	for _, row := range queryCVEIDs(t, ctx, tdb.DB(), `
		SELECT DISTINCT ecosystem || E'\t' || package_name || E'\t' || v
		FROM cve_affected_packages, unnest(ARRAY[introduced, fixed, last_affected, '0.0.1', '99999.0.0', 'banana']) AS v
		WHERE ecosystem = ANY('{npm,PyPI,Packagist,Maven,crates.io}') AND v <> '' ORDER BY 1`) {
		parts := strings.Split(row, "\t")
		if !seen[row] {
			seen[row] = true
			corpusItems = append(corpusItems, versionItem(parts[0], parts[1], parts[2]))
		}
	}
	corpusItems = append(corpusItems, versionItem("npm", "fastify", "5.12.3"), versionItem("npm", "fastify", "99.0.0"))
	if len(corpusItems) < 50 {
		t.Fatalf("the corpus gave %d items, want at least 50", len(corpusItems))
	}

	widget := func(version string) store.CreateWatchlistItemParams { return versionItem("npm", "ver-widget", version) }
	type matchCase struct {
		name              string
		items             []store.CreateWatchlistItemParams
		logic, conditions string
		include, exclude  []string
	}
	tests := []matchCase{
		{name: "affected version", items: []store.CreateWatchlistItemParams{widget("1.0.0")},
			include: []string{cveVerBelow2, cveVerNoOrder, cveVerCNA}, exclude: []string{cveVerFrom2, cveVerRejected}},
		{name: "past every fix", items: []store.CreateWatchlistItemParams{widget("3.0.0")},
			include: []string{cveVerNoOrder, cveVerCNA}, exclude: []string{cveVerBelow2, cveVerFrom2}},
		{name: "unreadable version", items: []store.CreateWatchlistItemParams{widget("banana")},
			include: []string{cveVerBelow2, cveVerFrom2, cveVerNoOrder, cveVerCNA}},
		{name: "two versions", items: []store.CreateWatchlistItemParams{widget("1.0.0"), widget("2.1.0")},
			include: []string{cveVerBelow2, cveVerFrom2}},
		{name: "a version beside none", items: []store.CreateWatchlistItemParams{widget("3.0.0"), packageItem("npm", "ver-widget")},
			include: []string{cveVerBelow2, cveVerFrom2, cveVerNoOrder, cveVerCNA}},
		{name: "no version", items: []store.CreateWatchlistItemParams{packageItem("npm", "ver-widget")},
			include: []string{cveVerBelow2, cveVerFrom2, cveVerNoOrder, cveVerCNA}, exclude: []string{cveVerRejected}},
		// The version makes every CVE a candidate that is confirmed, by an item without one here.
		{name: "no version, beside another package's version", items: []store.CreateWatchlistItemParams{packageItem("npm", "ver-widget"), versionItem("npm", "absent", "1.0.0")},
			include: []string{cveVerBelow2, cveVerFrom2, cveVerNoOrder, cveVerCNA}},
		{name: "no version, Packagist", items: []store.CreateWatchlistItemParams{packageItem("Packagist", "drupal/ver_form")},
			include: []string{cveVerDrupal, cveVerPackag, cveVerDrupalCN}},
		{name: "no version, known from a CNA alone", items: []store.CreateWatchlistItemParams{packageItem("npm", "fastify")}, include: []string{"CVE-2026-107832"}},
		{name: "beside a CVE item and another package", items: []store.CreateWatchlistItemParams{widget("3.0.0"), cveItem(cveVerBelow2), packageItem("PyPI", "ver.widget")},
			include: []string{cveVerBelow2, cveVerPyPI, cveVerCNA}, exclude: []string{cveVerFrom2}},
		{name: "PyPI name with other separators", items: []store.CreateWatchlistItemParams{versionItem("PyPI", "ver.widget", "1.0+local")}, include: []string{cveVerPyPI}},
		{name: "Packagist item", items: []store.CreateWatchlistItemParams{versionItem("Packagist", "drupal/ver_form", "1.0.0")},
			include: []string{cveVerDrupal, cveVerPackag, cveVerDrupalCN}},
		{name: "Drupal item", items: []store.CreateWatchlistItemParams{versionItem(ecosystem.DrupalPackages, "Drupal/Ver_Form", "1.0.0")},
			include: []string{cveVerDrupal, cveVerPackag, cveVerDrupalCN}},
		{name: "or", items: []store.CreateWatchlistItemParams{widget("1.0.0")}, logic: "or",
			conditions: `[{"field":"cve_id","operator":"eq","value":"` + cveVerFrom2 + `"},{"field":"cve_id","operator":"in","value":["` + cveVerBelow2 + `","` + cveVerCNA + `"]}]`,
			include:    []string{cveVerBelow2, cveVerCNA}, exclude: []string{cveVerFrom2, cveVerNoOrder}},
		{name: "regex", items: []store.CreateWatchlistItemParams{widget("1.0.0")},
			conditions: `[{"field":"description_primary","operator":"regex","value":"36001$|36002$"}]`,
			include:    []string{cveVerBelow2}, exclude: []string{cveVerFrom2, cveVerNoOrder, cveVerCNA}},
		{name: "the corpus at many versions", items: corpusItems, include: []string{"CVE-2026-107832"}},
	}
	for _, tc := range testutil.DjangoVersions {
		var include, exclude []string
		if tc.Verdict == "not_affected" {
			exclude = []string{django.CVEID}
		} else {
			include = []string{django.CVEID}
		}
		tests = append(tests, matchCase{name: "Django " + tc.Version, items: []store.CreateWatchlistItemParams{versionItem("PyPI", "django", tc.Version)}, include: include, exclude: exclude})
	}
	for i := 0; i < len(corpusItems); i += 7 {
		item := corpusItems[i]
		tests = append(tests, matchCase{name: "one of the corpus: " + itemLabel(item.Ecosystem, item.PackageName, item.Version), items: []store.CreateWatchlistItemParams{item}})
	}

	rules := make([]uuid.UUID, len(tests))
	lists := make([]uuid.UUID, len(tests))
	for i, tc := range tests {
		lists[i] = watchlistOf(t, ctx, tdb, orgID, tc.items...)
		logic, conditions := "and", everyCVECondition
		if tc.logic != "" {
			logic = tc.logic
		}
		if tc.conditions != "" {
			conditions = tc.conditions
		}
		rules[i] = mustRule(t, ctx, tdb.Store, orgID, logic, conditions, []uuid.UUID{lists[i]}).ID
		activateRule(t, ctx, tdb.Store, orgID, rules[i])
	}
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}
	if logBuf.Len() > 0 {
		t.Errorf("evaluation logged errors:\n%s", logBuf)
	}

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			byItem := wantedMatches(t, ctx, tdb, orgID, tc.items)
			inList := slices.Sorted(maps.Keys(byItem))
			ruleWant := inList
			if tc.conditions != "" {
				ruleWant = tc.include
			}
			for _, id := range tc.include {
				if !slices.Contains(inList, id) {
					t.Errorf("the definition does not match %s", id)
				}
			}
			if tc.conditions == "" {
				for _, id := range tc.exclude {
					if slices.Contains(inList, id) {
						t.Errorf("the definition matches %s", id)
					}
				}
			}

			open := queryCVEIDs(t, ctx, tdb.DB(), `SELECT cve_id FROM alert_events WHERE rule_id = $1 AND last_match_state ORDER BY cve_id`, rules[i])
			if !slices.Equal(open, ruleWant) {
				t.Errorf("open events for %v, want %v", open, ruleWant)
			}

			dry, err := ev.DryRun(ctx, rules[i], orgID, alert.DryRunOptions{LookbackDays: 20000})
			if err != nil {
				t.Fatalf("DryRun: %v", err)
			}
			if dry.MatchCount != len(ruleWant) {
				t.Errorf("a dry run matches %d, want %d", dry.MatchCount, len(ruleWant))
			}
			for _, id := range slices.Concat(dry.SampleCVEs, dry.Lookback.Counts.Samples) {
				if !slices.Contains(ruleWant, id) {
					t.Errorf("a dry run's samples hold %s, which must not match", id)
				}
			}
			published := queryCVEIDs(t, ctx, tdb.DB(), `SELECT cve_id FROM cves WHERE cve_id = ANY($1) AND date_published <= now()`, pq.Array(ruleWant))
			if dry.Lookback.Counts.Total != len(published) {
				t.Errorf("the look-back counts %d, want %d", dry.Lookback.Counts.Total, len(published))
			}

			digest, err := tdb.DigestCVEs(ctx, store.DigestQuery{OrgID: orgID, WatchlistIDs: []uuid.UUID{lists[i]}})
			if err != nil {
				t.Fatalf("DigestCVEs: %v", err)
			}
			var inDigest []string
			for _, row := range digest {
				inDigest = append(inDigest, row.CveID)
				if row.TotalCount != int64(len(inList)) {
					t.Errorf("the digest's total is %d, want %d", row.TotalCount, len(inList))
				}
			}
			slices.Sort(inDigest)
			if !slices.Equal(inDigest, inList) {
				t.Errorf("the digest lists %v, want %v", inDigest, inList)
			}

			events, err := tdb.AppStore.ListAlertEvents(ctx, orgID, store.ListAlertEventsParams{RuleID: &rules[i], ExpandRule: true, Limit: 1000})
			if err != nil {
				t.Fatalf("ListAlertEvents: %v", err)
			}
			if len(events) != len(ruleWant) {
				t.Errorf("%d events listed, want %d", len(events), len(ruleWant))
			}
			for _, e := range events {
				got := map[string]checkAnswer{}
				for _, m := range e.Rule.WatchlistMatches {
					var answer checkAnswer
					if m.Verdict != nil {
						answer.verdict = *m.Verdict
					}
					if m.Reason != nil {
						answer.reason = *m.Reason
					}
					got[itemLabel(m.Ecosystem, m.PackageName, m.Version, m.CveID, m.CPE)] = answer
				}
				if !maps.Equal(got, byItem[e.CveID]) {
					t.Errorf("%s: matched items %v, want %v", e.CveID, got, byItem[e.CveID])
				}
			}
		})
	}
}

// TestWatchlistVersion_OnlyLiveItemsOfTheOrg: an item with a version that was removed, whose
// list was deleted, or that belongs to another org matches nothing.
func TestWatchlistVersion_OnlyLiveItemsOfTheOrg(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	ingestVersionCVEs(t, ctx, tdb)
	orgID := tdb.MustCreateOrg(t, ctx, "VersionOrg").ID
	otherOrgID := tdb.MustCreateOrg(t, ctx, "VersionOtherOrg").ID
	item := versionItem("npm", "ver-widget", "1.0.0")

	emptied := watchlistOf(t, ctx, tdb, orgID, item)
	if _, err := tdb.ReplaceWatchlistItems(ctx, orgID, emptied, nil); err != nil {
		t.Fatalf("ReplaceWatchlistItems: %v", err)
	}
	deleted := watchlistOf(t, ctx, tdb, orgID, item)
	if err := tdb.DeleteWatchlist(ctx, orgID, deleted); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}
	foreign := watchlistOf(t, ctx, tdb, otherOrgID, item)
	own := watchlistOf(t, ctx, tdb, orgID, item)

	ev := newTestEvaluator(t, tdb)
	for name, tc := range map[string]struct {
		list uuid.UUID
		want int
	}{"removed item": {emptied, 0}, "deleted list": {deleted, 0}, "another org's list": {foreign, 0}, "live item": {own, 3}} {
		rule := mustRule(t, ctx, tdb.Store, orgID, "and", everyCVECondition, []uuid.UUID{tc.list})
		activateRule(t, ctx, tdb.Store, orgID, rule.ID)
		if err := ev.EvaluateRealtime(ctx, cveVerBelow2); err != nil {
			t.Fatalf("EvaluateRealtime: %v", err)
		}
		if got := countAlertEvents(t, tdb.DB(), rule.ID, cveVerBelow2); got != min(tc.want, 1) {
			t.Errorf("%s: %d events, want %d", name, got, min(tc.want, 1))
		}
		digest, err := tdb.DigestCVEs(ctx, store.DigestQuery{OrgID: orgID, WatchlistIDs: []uuid.UUID{tc.list}})
		if err != nil {
			t.Fatalf("DigestCVEs: %v", err)
		}
		if len(digest) != tc.want {
			t.Errorf("%s: a digest lists %d CVEs, want %d", name, len(digest), tc.want)
		}
	}
}

// TestWatchlistVersion_CandidatesCountTowardTheCap: a dry run counts the CVEs of the package
// toward its cap before versions are compared, and reports nothing over it.
func TestWatchlistVersion_CandidatesCountTowardTheCap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	orgID := tdb.MustCreateOrg(t, ctx, "VersionCap").ID
	for i := range 4 {
		id := fmt.Sprintf("CVE-2026-3700%d", i)
		tdb.MustIngest(t, ctx, feed.CanonicalPatch{CVEID: id, SourceID: id, Status: "Published",
			AffectedPackages: []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "capped", RangeType: "SEMVER", Introduced: "0", Fixed: fmt.Sprintf("%d.0.0", i+1)}}}, "osv")
	}
	list := watchlistOf(t, ctx, tdb, orgID, versionItem("npm", "capped", "3.0.0"))
	rule := mustRule(t, ctx, tdb.Store, orgID, "and", everyCVECondition, []uuid.UUID{list})
	ev := alert.New(tdb.DB(), tdb.Store, alert.NewRuleCache(), slog.New(slog.DiscardHandler), 0)
	for _, tc := range []struct {
		cap, matches int
		partial      bool
	}{{4, 1, false}, {3, 0, true}} {
		ev.SetCandidateCap(tc.cap)
		dry, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{})
		if err != nil {
			t.Fatalf("DryRun: %v", err)
		}
		if dry.MatchCount != tc.matches || dry.Partial != tc.partial || dry.CandidatesEvaluated != 4 {
			t.Errorf("cap %d: %+v, want %d matches, partial %v and 4 candidates", tc.cap, *dry, tc.matches, tc.partial)
		}
	}
}
