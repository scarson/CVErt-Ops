// ABOUTME: Integration tests that a rule's package watchlist condition selects the CVEs a comparison of every item with every package selects,
// ABOUTME: and that it finds the items by hash, so a statement's work does not grow with the number of items or of their ecosystems.
package alert_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	sq "github.com/Masterminds/squirrel"
	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// Ecosystems and names that packages and items are drawn from. They differ from each other
// in letter case, in releases and in the characters that the comparison folds or could
// mistake for a pattern or a separator.
var (
	drawnEcosystems = []string{
		"PyPI", "PyPI", "pypi", "PyPI:x", "npm", "NPM", "Debian", "debian", "Debian:12", "DEBIAN:12", "Debian:1", "Debian:",
		"Debian:12:x", "Debian::12", "Deb", "Debianish", "Ubuntu:22.04:LTS", "Ubuntu:22.04", "Ubuntu:Pro:22.04:LTS", "Ubuntu",
		"Red Hat:enterprise_linux:9", "Red Hat", "Red%", "Red_Hat", `Red\Hat`, ":", ":12", "İ:1", "İ", "i",
	}
	drawnNames = []string{
		"foo-bar", "foo_bar", "Foo.Bar", "foo-_.bar", "foobar", "foo", "foo-", "-foo", "@scope/foo-bar", "@Scope/foo_bar",
		"org.example:foo", "a%b", "a_b", "a.b", `a\b`, "a b", " a b", "a'b", "İzmir", "izmir", "ß", "名前", "%", "_",
	}
)

func TestWatchlistPackage_MatchesPairwiseComparison(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "PackageRuleOrg").ID
	otherOrgID := tdb.MustCreateOrg(t, ctx, "PackageRuleOtherOrg").ID
	rng := rand.New(rand.NewSource(1)) //nolint:gosec // G404: a fixed seed makes the drawn data the same in every run

	draw := func() (eco, name string) {
		return drawnEcosystems[rng.Intn(len(drawnEcosystems))], drawnNames[rng.Intn(len(drawnNames))]
	}
	const cveCount = 80
	allIDs := make([]string, cveCount)
	for i := range allIDs {
		allIDs[i] = fmt.Sprintf("CVE-2026-%d", 34000+i)
		patch := feed.CanonicalPatch{CVEID: allIDs[i], SourceID: allIDs[i], Status: "Analyzed"}
		for range rng.Intn(5) {
			eco, name := draw()
			patch.AffectedPackages = append(patch.AffectedPackages, feed.AffectedPackage{Ecosystem: eco, PackageName: name, Introduced: "0"})
		}
		for range rng.Intn(3) {
			eco, name := []string{"PyPI", "npm"}[rng.Intn(2)], drawnNames[rng.Intn(len(drawnNames))]
			patch.CNAAffected = append(patch.CNAAffected, feed.CNAAffected{Vendor: "v", Product: name, PackageKey: ecosystem.PackageKeyFor(eco, name)})
		}
		tdb.MustIngest(t, ctx, patch, "osv")
	}

	drawList := func(org uuid.UUID, size int) uuid.UUID {
		seen := map[[2]string]bool{}
		var items []store.CreateWatchlistItemParams
		for range size {
			eco, name := draw()
			if key := [2]string{eco, name}; !seen[key] {
				seen[key] = true
				items = append(items, packageItem(eco, name))
			}
		}
		return watchlistOf(t, ctx, tdb, org, items...)
	}
	var lists []uuid.UUID
	for _, size := range []int{0, 1, 1, 2, 3, 5, 8, 20, 60} {
		lists = append(lists, drawList(orgID, size))
	}
	emptied := drawList(orgID, 60)
	if _, err := tdb.ReplaceWatchlistItems(ctx, orgID, emptied, []store.CreateWatchlistItemParams{packageItem("npm", "foo-bar")}); err != nil {
		t.Fatalf("remove items: %v", err)
	}
	deleted := drawList(orgID, 60)
	if err := tdb.DeleteWatchlist(ctx, orgID, deleted); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}
	foreign := drawList(otherOrgID, 60)
	lists = append(lists, emptied, deleted, foreign)

	sets := [][]uuid.UUID{{deleted}, {foreign}, {deleted, foreign}}
	for _, list := range lists {
		sets = append(sets, []uuid.UUID{list})
	}
	for range 25 {
		set := make([]uuid.UUID, 0, 3)
		for _, i := range rng.Perm(len(lists))[:1+rng.Intn(3)] {
			set = append(set, lists[i])
		}
		sets = append(sets, set)
	}

	matched, partly := 0, 0
	for i, set := range sets {
		want := queryCVEIDs(t, ctx, tdb.DB(), watchlistMatchesSQL, pq.Array(set), orgID)
		if !slices.ContainsFunc(set, func(id uuid.UUID) bool { return id != deleted && id != foreign }) && len(want) != 0 {
			t.Fatalf("set %d: a deleted list or another org's list matched %v", i, want)
		}
		matched += len(want)
		if len(want) > 0 && len(want) < cveCount {
			partly++
		}

		compiled := compileWatchlistRule(t, orgID, set...)
		if got := ruleMatches(t, ctx, tdb, compiled, nil); !slices.Equal(got, want) {
			t.Errorf("set %d: rule with no candidate IDs matched %v, want %v", i, got, want)
		}
		for _, size := range []int{cveCount, 7, 1} {
			var got []string
			for page := range slices.Chunk(allIDs, size) {
				got = append(got, ruleMatches(t, ctx, tdb, compiled, page)...)
			}
			if !slices.Equal(got, want) {
				t.Errorf("set %d: rule over pages of %d matched %v, want %v", i, size, got, want)
			}
		}
		query, args := watchlistSetQuery(t, orgID, set, nil)
		if got := queryCVEIDs(t, ctx, tdb.DB(), query, args...); !slices.Equal(got, want) {
			t.Errorf("set %d: the CVE set holds %v, want %v", i, got, want)
		}
	}
	if matched < 200 || partly < 25 {
		t.Errorf("the comparison matched %d CVEs, and some but not all CVEs for %d sets, want at least 200 and 25", matched, partly)
	}
}

// TestWatchlistPackage_CoversPyPIInAnyLetterCase checks that an item whose ecosystem is PyPI in
// other letter case matches a package stored as PyPI by its name with separators collapsed,
// and one stored in the item's own spelling by its letters alone.
func TestWatchlistPackage_CoversPyPIInAnyLetterCase(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "PackageRuleOrg").ID

	const pypi, pypiLower, npm = "CVE-2026-36001", "CVE-2026-36002", "CVE-2026-36003"
	for id, eco := range map[string]string{pypi: "PyPI", pypiLower: "pypi", npm: "npm"} {
		tdb.MustIngest(t, ctx, feed.CanonicalPatch{CVEID: id, SourceID: id, Status: "Analyzed", AffectedPackages: []feed.AffectedPackage{
			{Ecosystem: eco, PackageName: "Foo_Bar", Introduced: "0"},
		}}, "osv")
	}
	for _, tc := range []struct {
		eco, name string
		want      []string
	}{
		{"pypi", "foo-.bar", []string{pypi}},
		{"PYPI", "foo_bar", []string{pypi, pypiLower}},
	} {
		t.Run(tc.eco+" "+tc.name, func(t *testing.T) {
			set := []uuid.UUID{watchlistOf(t, ctx, tdb, orgID, packageItem(tc.eco, tc.name))}
			if got := queryCVEIDs(t, ctx, tdb.DB(), watchlistMatchesSQL, pq.Array(set), orgID); !slices.Equal(got, tc.want) {
				t.Errorf("pairwise comparison matched %v, want %v", got, tc.want)
			}
			compiled := compileWatchlistRule(t, orgID, set...)
			for _, candidates := range [][]string{nil, {pypi, pypiLower, npm}} {
				if got := ruleMatches(t, ctx, tdb, compiled, candidates); !slices.Equal(got, tc.want) {
					t.Errorf("candidates %v: rule matched %v, want %v", candidates, got, tc.want)
				}
			}
			query, args := watchlistSetQuery(t, orgID, set, nil)
			if got := queryCVEIDs(t, ctx, tdb.DB(), query, args...); !slices.Equal(got, tc.want) {
				t.Errorf("the CVE set holds %v, want %v", got, tc.want)
			}
		})
	}
}

// packageRuleWork is what a rule statement did for its package condition: the stored
// package rows and the watchlist item rows it read, and the rows and row pairs that its
// joins and its scans of values other than tables compared and refused.
type packageRuleWork struct{ packageRows, itemRows, refused float64 }

func (w *packageRuleWork) add(n planNode) {
	switch n.Relation {
	case "cve_affected_packages":
		w.packageRows += (n.Rows + n.Filtered) * n.Loops
	case "watchlist_items":
		w.itemRows += (n.Rows + n.Filtered) * n.Loops
	case "":
		w.refused += n.Filtered * n.Loops
	}
	w.refused += n.JoinFiltered * n.Loops
	for _, child := range n.Plans {
		w.add(child)
	}
}

// parsePackageRuleWork returns the packageRuleWork of an EXPLAIN (ANALYZE, FORMAT JSON) plan.
func parsePackageRuleWork(t *testing.T, plan []byte) packageRuleWork {
	t.Helper()
	var plans []struct{ Plan planNode }
	if err := json.Unmarshal(plan, &plans); err != nil || len(plans) != 1 {
		t.Fatalf("parse plan: %v\n%s", err, plan)
	}
	var w packageRuleWork
	w.add(plans[0].Plan)
	return w
}

// TestWatchlistPackage_WorkDoesNotGrowWithItems counts the rows a rule statement handles for
// watchlists of 1,000 package items that match nothing: of one ecosystem, and of 40, as
// distributions with their releases have. It must read the packages of the candidate CVEs
// alone and the items a fixed number of times, whatever the planner expects of the list's
// size, and look each package up instead of comparing it with the items or with their
// ecosystems (implementation-pitfalls.md DB-30).
func TestWatchlistPackage_WorkDoesNotGrowWithItems(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "PackageRuleOrg").ID

	const items = 1000
	common := queryCVEIDs(t, ctx, tdb.DB(),
		`SELECT split_part(ecosystem, ':', 1) FROM cve_affected_packages GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT 1`)
	if len(common) != 1 {
		t.Fatalf("corpus holds the ecosystems %v, want one or more", common)
	}
	list := func(ecosystems int) uuid.UUID {
		params := make([]store.CreateWatchlistItemParams, items)
		for i := range params {
			eco := common[0]
			if n := i % ecosystems; n > 0 {
				eco = fmt.Sprintf("%s:absent-%d", common[0], n)
			}
			params[i] = packageItem(eco, fmt.Sprintf("absent-%d", i))
		}
		return watchlistOf(t, ctx, tdb, orgID, params...)
	}
	lists := []struct {
		name string
		id   uuid.UUID
	}{{"one ecosystem", list(1)}, {"40 ecosystems", list(40)}}
	if _, err := tdb.DB().ExecContext(ctx, `ANALYZE watchlist_items, cves, cve_affected_packages`); err != nil {
		t.Fatalf("analyze: %v", err)
	}

	withPackages := queryCVEIDs(t, ctx, tdb.DB(), `
		SELECT cve_id FROM cve_affected_packages JOIN cves USING (cve_id)
		WHERE COALESCE(lower(status), '') NOT IN ('rejected', 'withdrawn')
		GROUP BY cve_id ORDER BY count(*), cve_id`)
	for _, l := range lists {
		compiled := compileWatchlistRule(t, orgID, l.id)
		for _, tc := range []struct {
			name       string
			candidates []string
		}{
			{"one candidate", withPackages[len(withPackages)-1:]},
			{"half the CVEs as candidates", everySecond(withPackages)},
			{"no candidate IDs", nil},
		} {
			t.Run(l.name+", "+tc.name, func(t *testing.T) {
				var stored, parts float64 // the candidates' packages, and the parts of their ecosystems between colons
				if err := tdb.DB().QueryRowContext(ctx, `
					SELECT count(*), sum(cardinality(string_to_array(ecosystem, ':')))
					FROM cve_affected_packages WHERE $1::text[] IS NULL OR cve_id = ANY($1)`, pq.Array(tc.candidates)).Scan(&stored, &parts); err != nil {
					t.Fatalf("count packages: %v", err)
				}

				_, _, plan := watchlistRuleWork(t, ctx, tdb, compiled, tc.candidates)
				work := parsePackageRuleWork(t, plan)
				// A node reports its rows as a rounded average over its loops, so the
				// limits leave room: twice the expected number, against 1,000 items.
				if most := 2 * stored; work.packageRows == 0 || work.packageRows > most {
					t.Errorf("read %v stored packages, want about the %v of the candidates", work.packageRows, stored)
				}
				// Whether there are any package items, their keys, their names, and the
				// CVE and CPE items, which are none.
				if most := float64(5 * items); work.itemRows < items || work.itemRows > most {
					t.Errorf("read %v item rows, want from %d to %v", work.itemRows, items, most)
				}
				if most := 2*parts + stored; work.refused > most {
					t.Errorf("refused %v rows and row pairs, want at most %v: one for each part of a package's ecosystem", work.refused, most)
				}
				if t.Failed() {
					t.Logf("plan:\n%s", plan)
				}
			})
		}
	}
}

// TestWatchlistPackage_CorpusRulesPackagesOutByName checks that a statement over every CVE,
// a rule's or a digest's, takes apart the ecosystems of those packages alone that have the
// name of some item (implementation-pitfalls.md DB-30).
func TestWatchlistPackage_CorpusRulesPackagesOutByName(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "PackageRuleOrg").ID
	list := watchlistOf(t, ctx, tdb, orgID, packageItem("npm", "absent"), packageItem("PyPI", "absent"), packageItem("Debian", "absent"))

	_, _, rulePlan := watchlistRuleWork(t, ctx, tdb, compileWatchlistRule(t, orgID, list), nil)
	_, _, setPlan := watchlistSetWork(t, ctx, tdb, orgID, list, nil)
	for name, plan := range map[string][]byte{"rule": rulePlan, "digest set": setPlan} {
		work := parsePackageRuleWork(t, plan)
		if work.packageRows == 0 {
			t.Errorf("%s: read no stored package, so the statement shows nothing", name)
		}
		if work.refused != 0 {
			t.Errorf("%s: refused %v parts of ecosystems, want none; plan:\n%s", name, work.refused, plan)
		}
	}
}

// TestWatchlistPackage_CorpusSetJoinsMatchesByHash checks that a digest over every CVE finds
// the CVEs of the matching packages without comparing each CVE with each matching package.
// The planner does compare them when it expects the match itself to cost so much that no way
// to join makes a difference (implementation-pitfalls.md DB-30).
func TestWatchlistPackage_CorpusSetJoinsMatchesByHash(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "PackageRuleOrg").ID

	var items []store.CreateWatchlistItemParams
	for _, row := range queryCVEIDs(t, ctx, tdb.DB(), `SELECT DISTINCT ecosystem || E'\t' || package_name FROM cve_affected_packages`) {
		eco, name, _ := strings.Cut(row, "\t")
		items = append(items, packageItem(eco, name))
	}
	list := watchlistOf(t, ctx, tdb, orgID, items...)
	if _, err := tdb.DB().ExecContext(ctx, `ANALYZE watchlist_items, cves, cve_affected_packages`); err != nil {
		t.Fatalf("analyze: %v", err)
	}
	var stored, parts, cves float64
	if err := tdb.DB().QueryRowContext(ctx, `
		SELECT count(*), sum(cardinality(string_to_array(ecosystem, ':'))), (SELECT count(*) FROM cves)
		FROM cve_affected_packages`).Scan(&stored, &parts, &cves); err != nil {
		t.Fatalf("count packages: %v", err)
	}
	if pairs := stored * cves; pairs < 10*(2*parts+stored) {
		t.Fatalf("corpus gives %v pairs of a CVE and a package, too few to tell from %v parts of ecosystems", pairs, parts)
	}

	_, _, plan := watchlistSetWork(t, ctx, tdb, orgID, list, nil)
	work := parsePackageRuleWork(t, plan)
	if work.packageRows < stored {
		t.Errorf("read %v stored packages, want all %v", work.packageRows, stored)
	}
	if most := 2*parts + stored; work.refused > most {
		t.Errorf("refused %v rows and row pairs, want at most %v; plan:\n%s", work.refused, most, plan)
	}
}

// TestWatchlistPackage_ListWithoutPackageItemsReadsNoPackages checks that a watchlist of CVE
// items alone costs a rule no read of the package table.
func TestWatchlistPackage_ListWithoutPackageItemsReadsNoPackages(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "PackageRuleOrg").ID

	ids := queryCVEIDs(t, ctx, tdb.DB(), `
		SELECT DISTINCT cve_id FROM cve_affected_packages JOIN cves USING (cve_id)
		WHERE COALESCE(lower(status), '') NOT IN ('rejected', 'withdrawn') ORDER BY cve_id LIMIT 2`)
	if len(ids) != 2 {
		t.Fatalf("corpus holds the CVEs with packages %v, want 2", ids)
	}
	compiled := compileWatchlistRule(t, orgID, watchlistOf(t, ctx, tdb, orgID, cveItem(ids[0])))

	for _, candidates := range [][]string{nil, ids} {
		if got := ruleMatches(t, ctx, tdb, compiled, candidates); !slices.Equal(got, ids[:1]) {
			t.Errorf("candidates %v: rule matched %v, want %s alone", candidates, got, ids[0])
		}
		_, _, plan := watchlistRuleWork(t, ctx, tdb, compiled, candidates)
		if work := parsePackageRuleWork(t, plan); work.packageRows != 0 {
			t.Errorf("candidates %v: read %v stored packages, want none; plan:\n%s", candidates, work.packageRows, plan)
		}
	}
}

// rowsReturned is the number of rows that node and its children returned. A subquery that is
// kept in memory and read again for every outer row returns its rows each time.
func (n planNode) rowsReturned() float64 {
	rows := n.Rows * n.Loops
	for _, child := range n.Plans {
		rows += child.rowsReturned()
	}
	return rows
}

// TestWatchlistPackage_LooksUpItemsWhateverTheirEstimate checks that the items are looked up
// by hash when the planner expects many of them. It hashes a subquery only when it expects
// the rows to fit in memory, and otherwise reads every item for every package. The app
// role's policy lowers its estimate, so the statements run as a superuser, with little
// memory (implementation-pitfalls.md DB-30).
func TestWatchlistPackage_LooksUpItemsWhateverTheirEstimate(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "PackageRuleOrg").ID

	const items = 1000
	params := make([]store.CreateWatchlistItemParams, items)
	for i := range params {
		params[i] = packageItem("npm", fmt.Sprintf("absent-%d", i))
	}
	list := watchlistOf(t, ctx, tdb, orgID, params...)
	if _, err := tdb.DB().ExecContext(ctx, `ANALYZE watchlist_items, cves, cve_affected_packages`); err != nil {
		t.Fatalf("analyze: %v", err)
	}
	compiled := compileWatchlistRule(t, orgID, list)
	corpusRule, corpusRuleArgs, err := sq.Select("cve_id").From("cves").Where(compiled.Where(nil)).PlaceholderFormat(sq.Dollar).ToSql()
	if err != nil {
		t.Fatalf("build rule query: %v", err)
	}
	all := queryCVEIDs(t, ctx, tdb.DB(), `SELECT cve_id FROM cves`)
	candidateRule, candidateRuleArgs, err := sq.Select("cve_id").From("cves").Where(compiled.Where(all)).PlaceholderFormat(sq.Dollar).ToSql()
	if err != nil {
		t.Fatalf("build rule query with candidates: %v", err)
	}
	set, setArgs := watchlistSetQuery(t, orgID, []uuid.UUID{list}, nil)
	var stored float64 // the CVEs and their packages
	if err := tdb.DB().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM cves) + (SELECT count(*) FROM cve_affected_packages)`).Scan(&stored); err != nil {
		t.Fatalf("count CVEs and packages: %v", err)
	}

	for _, tc := range []struct {
		name, query string
		args        []any
	}{
		{"rule with no candidate IDs", corpusRule, corpusRuleArgs},
		{"rule with candidates", candidateRule, candidateRuleArgs},
		{"digest set", set, setArgs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := tdb.DB().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer func() { _ = tx.Rollback() }()
			if err := dsl.PrepareRuleQueryTx(ctx, tx); err != nil {
				t.Fatalf("PrepareRuleQueryTx: %v", err)
			}
			if _, err := tx.ExecContext(ctx, `SET LOCAL work_mem = '64kB'`); err != nil {
				t.Fatalf("set work_mem: %v", err)
			}
			var plan []byte
			if err := tx.QueryRowContext(ctx, "EXPLAIN (ANALYZE, FORMAT JSON) "+tc.query, tc.args...).Scan(&plan); err != nil {
				t.Fatalf("explain: %v", err)
			}
			var plans []struct{ Plan planNode }
			if err := json.Unmarshal(plan, &plans); err != nil || len(plans) != 1 {
				t.Fatalf("parse plan: %v\n%s", err, plan)
			}
			if got, most := plans[0].Plan.rowsReturned(), 10*(items+stored); got < items || got > most {
				t.Errorf("the plan's nodes returned %v rows, want from %d to %v; plan:\n%s", got, items, most, plan)
			}
		})
	}
}

// TestWatchlistPackage_LongEcosystemIsTakenApartOnlySoFar checks that a stored ecosystem with
// thousands of colons still matches an item of its first part, and that no more of its parts
// are tried than an item's ecosystem can have. Each part costs as much as the text before it.
func TestWatchlistPackage_LongEcosystemIsTakenApartOnlySoFar(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "PackageRuleOrg").ID

	// The second ecosystem has no colon near its start, so its first part is longer than
	// any item's ecosystem and starts as an item's does.
	const colons, matching, longPart = "CVE-2026-35001", "CVE-2026-35002", "CVE-2026-35003"
	longest := strings.Repeat("e", 64)
	for id, pkg := range map[string]feed.AffectedPackage{
		colons:   {Ecosystem: "npm" + strings.Repeat(":", 2000), PackageName: "other"},
		matching: {Ecosystem: "npm" + strings.Repeat(":", 2000), PackageName: "widget"},
		longPart: {Ecosystem: strings.Repeat("e", 2000), PackageName: "widget"},
	} {
		// The merge does not store an ecosystem this long, so the row gets it after the
		// merge. A row stored before the merge had that bound keeps its ecosystem until its
		// CVE is next merged.
		long := pkg.Ecosystem
		pkg.Ecosystem, pkg.Introduced = "npm", "0"
		tdb.MustIngest(t, ctx, feed.CanonicalPatch{CVEID: id, SourceID: id, Status: "Analyzed", AffectedPackages: []feed.AffectedPackage{pkg}}, "osv")
		res, err := tdb.DB().ExecContext(ctx, `UPDATE cve_affected_packages SET ecosystem = $2 WHERE cve_id = $1`, id, long)
		if err != nil {
			t.Fatalf("set the ecosystem of %s: %v", id, err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			t.Fatalf("set the ecosystem of %d rows of %s (error %v), want 1", n, id, err)
		}
	}
	list := watchlistOf(t, ctx, tdb, orgID, packageItem("npm", "widget"), packageItem(longest, "widget"))
	compiled := compileWatchlistRule(t, orgID, list)

	all := []string{colons, matching, longPart}
	for _, candidates := range [][]string{nil, all} {
		if got := ruleMatches(t, ctx, tdb, compiled, candidates); !slices.Equal(got, []string{matching}) {
			t.Errorf("candidates %v: rule matched %v, want %s alone", candidates, got, matching)
		}
	}
	query, args := watchlistSetQuery(t, orgID, []uuid.UUID{list}, nil)
	if got := queryCVEIDs(t, ctx, tdb.DB(), query, args...); !slices.Equal(got, []string{matching}) {
		t.Errorf("the CVE set holds %v, want %s alone", got, matching)
	}

	_, _, plan := watchlistRuleWork(t, ctx, tdb, compiled, []string{colons})
	if work := parsePackageRuleWork(t, plan); work.refused < 2 || work.refused > 300 {
		t.Errorf("refused %v parts of an ecosystem with 2,000 colons, want from 2 to 300; plan:\n%s", work.refused, plan)
	}
}

// TestWatchlistPackage_CoversAnEcosystemTooLongToStore checks that an entry whose ecosystem
// the merge cannot store still matches the items that cover it. It replaces the default
// logger, so it does not run in parallel.
func TestWatchlistPackage_CoversAnEcosystemTooLongToStore(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "PackageRuleOrg").ID

	const cveID = "CVE-2026-35004"
	tdb.MustIngest(t, ctx, feed.CanonicalPatch{CVEID: cveID, SourceID: cveID, Status: "Analyzed", AffectedPackages: []feed.AffectedPackage{
		{Ecosystem: "Debian:12:" + testutil.RandomText(t, 4096, 'a', 26), PackageName: "openssl", Introduced: "0"},
	}}, "osv")

	for item, want := range map[string][]string{"Debian": {cveID}, "Debian:12": {cveID}, "Debian:13": nil} {
		list := watchlistOf(t, ctx, tdb, orgID, packageItem(item, "openssl"))
		if got := ruleMatches(t, ctx, tdb, compileWatchlistRule(t, orgID, list), nil); !slices.Equal(got, want) {
			t.Errorf("an item for %s matched %v, want %v", item, got, want)
		}
	}
}
