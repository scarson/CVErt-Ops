// ABOUTME: Integration tests that the set of CVEs a digest's watchlists match is the set a rule with the same watchlists matches,
// ABOUTME: and that building it looks the items up by hash, so its work does not grow with items times packages or CPEs.
package alert_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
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
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// watchlistMatchesSQL compares every live item of the lists $1 in org $2 with every CVE,
// stored package, stored CNA package key and stored CPE: the definition of a match of an item
// without a version (PLAN.md section 9.2), written out.
const watchlistMatchesSQL = `
	SELECT cves.cve_id FROM cves
	WHERE COALESCE(lower(cves.status), '') NOT IN ('rejected', 'withdrawn')
	  AND EXISTS (
	    SELECT 1 FROM watchlist_items wi
	    WHERE wi.watchlist_id = ANY($1) AND wi.org_id = $2 AND wi.deleted_at IS NULL
	      AND CASE wi.item_type
	          WHEN 'cve' THEN wi.cve_id = cves.cve_id
	          WHEN 'cpe' THEN EXISTS (
	              SELECT 1 FROM cve_affected_cpes cac
	              WHERE cac.cve_id = cves.cve_id AND starts_with(cac.cpe_normalized, lower(wi.cpe_normalized)))
	          ELSE EXISTS (
	              SELECT 1 FROM cve_affected_packages cap
	              WHERE cap.cve_id = cves.cve_id
	                AND (lower(cap.ecosystem) = lower(wi.ecosystem) OR starts_with(lower(cap.ecosystem), lower(wi.ecosystem) || ':'))
	                AND CASE WHEN cap.ecosystem = 'PyPI'
	                    THEN regexp_replace(lower(cap.package_name), '[-_.]+', '-', 'g') = regexp_replace(lower(wi.package_name), '[-_.]+', '-', 'g')
	                    ELSE lower(cap.package_name) = lower(wi.package_name) END)
	            OR EXISTS (
	              SELECT 1 FROM cve_cna_affected cna
	              WHERE cna.cve_id = cves.cve_id
	                AND cna.package_key = CASE wi.ecosystem
	                    WHEN 'PyPI' THEN 'PyPI/' || regexp_replace(lower(wi.package_name), '[-_.]+', '-', 'g')
	                    WHEN 'Packagist:https://packages.drupal.org/8' THEN 'Packagist/' || lower(wi.package_name)
	                    ELSE wi.ecosystem || '/' || lower(wi.package_name) END)
	          END)
	ORDER BY cves.cve_id`

func packageItem(eco, name string) store.CreateWatchlistItemParams {
	return store.CreateWatchlistItemParams{ItemType: generated.WatchlistItemTypePackage, Ecosystem: &eco, PackageName: &name}
}

func cpeItem(cpe string) store.CreateWatchlistItemParams {
	return store.CreateWatchlistItemParams{ItemType: generated.WatchlistItemTypeCpe, CpeNormalized: &cpe}
}

func cveItem(id string) store.CreateWatchlistItemParams {
	return store.CreateWatchlistItemParams{ItemType: generated.WatchlistItemTypeCve, CveID: &id}
}

// watchlistOf creates a watchlist holding items and returns its ID.
func watchlistOf(t *testing.T, ctx context.Context, tdb *testutil.TestDB, orgID uuid.UUID, items ...store.CreateWatchlistItemParams) uuid.UUID {
	t.Helper()
	wl, err := tdb.CreateWatchlist(ctx, orgID, uuid.NullUUID{}, uuid.NewString(), sql.NullString{})
	if err != nil {
		t.Fatalf("CreateWatchlist: %v", err)
	}
	if _, err := tdb.ReplaceWatchlistItems(ctx, orgID, wl.ID, items); err != nil {
		t.Fatalf("ReplaceWatchlistItems: %v", err)
	}
	return wl.ID
}

// watchlistSetQuery selects the CVEs of candidates, or of the corpus when nil, that
// dsl.WatchlistCVESetSQL finds for the watchlists.
func watchlistSetQuery(t *testing.T, orgID uuid.UUID, watchlistIDs []uuid.UUID, candidates []string) (string, []any) {
	t.Helper()
	set, setArgs := dsl.WatchlistCVESetSQL("changed", watchlistIDs, orgID)
	query, args, err := sq.Expr(`WITH changed AS MATERIALIZED (
			SELECT cve_id FROM cves
			WHERE COALESCE(lower(status), '') NOT IN ('rejected', 'withdrawn') AND (?::text[] IS NULL OR cve_id = ANY(?))
		)
		SELECT cve_id FROM changed WHERE cve_id IN (`+set+`) ORDER BY cve_id`,
		append([]any{pq.Array(candidates), pq.Array(candidates)}, setArgs...)...).ToSql()
	if err != nil {
		t.Fatalf("build query: %v", err)
	}
	query, err = sq.Dollar.ReplacePlaceholders(query)
	if err != nil {
		t.Fatalf("number placeholders: %v", err)
	}
	return query, args
}

func TestWatchlistCVESetSQL_MatchesRuleCondition(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "WatchlistSetOrg").ID
	otherOrgID := tdb.MustCreateOrg(t, ctx, "WatchlistSetOtherOrg").ID

	const (
		cvePyPI       = "CVE-2026-33001"
		cvePyPIOther  = "CVE-2026-33002" // an ecosystem name that is not PyPI's exact spelling folds letters only
		cveNpmHyphen  = "CVE-2026-33003"
		cveNpmUnder   = "CVE-2026-33004"
		cveDebian12   = "CVE-2026-33005"
		cveDebianish  = "CVE-2026-33006"
		cveUbuntu     = "CVE-2026-33007"
		cveEscapedCPE = "CVE-2026-33008"
		cveNoProducts = "CVE-2026-33009"
		cveKeyPyPI    = "CVE-2026-33010" // these two name a package by the CNA's package URL alone
		cveKeyDrupal  = "CVE-2026-33011"
	)
	for id, pkg := range map[string]feed.AffectedPackage{
		cvePyPI:       {Ecosystem: "PyPI", PackageName: "Foo_Bar.baz"},
		cvePyPIOther:  {Ecosystem: "pypi", PackageName: "Foo_Bar.baz"},
		cveNpmHyphen:  {Ecosystem: "npm", PackageName: "scope-Widget"},
		cveNpmUnder:   {Ecosystem: "npm", PackageName: "scope_widget"},
		cveDebian12:   {Ecosystem: "Debian:12", PackageName: "Widgetlib"},
		cveDebianish:  {Ecosystem: "Debianish", PackageName: "widgetlib"},
		cveUbuntu:     {Ecosystem: "Ubuntu:22.04:LTS", PackageName: "widgetlib"},
		cveEscapedCPE: {},
		cveNoProducts: {},
	} {
		patch := feed.CanonicalPatch{CVEID: id, Status: "Analyzed"}
		if pkg.PackageName != "" {
			pkg.Introduced = "0"
			patch.AffectedPackages = []feed.AffectedPackage{pkg}
		}
		if id == cveEscapedCPE {
			cpe := `cpe:2.3:a:gnu:g\+\+:9.1:*:*:*:*:*:*:*`
			patch.AffectedCPEs = []feed.AffectedCPE{{CPE: cpe, CPENormalized: cpe}}
		}
		tdb.MustIngest(t, ctx, patch, "nvd")
	}
	for id, key := range map[string]string{cveKeyPyPI: "PyPI/foo-bar-baz", cveKeyDrupal: "Packagist/drupal/widget"} {
		tdb.MustIngest(t, ctx, feed.CanonicalPatch{CVEID: id, Status: "Published", CNAAffected: []feed.CNAAffected{
			{Vendor: "acme", Product: "widget", PackageKey: key},
			{Vendor: "acme", Product: "another product", PackageKey: ""},
		}}, "mitre")
	}

	// Items of every type made from the corpus itself.
	var packages []store.CreateWatchlistItemParams
	for _, row := range queryCVEIDs(t, ctx, tdb.DB(),
		`SELECT DISTINCT ecosystem || E'\t' || package_name FROM cve_affected_packages ORDER BY 1`) {
		eco, name, _ := strings.Cut(row, "\t")
		base, _, _ := strings.Cut(eco, ":")
		packages = append(packages, packageItem(eco, name), packageItem(base, name), packageItem(eco, strings.ToUpper(name)))
		if eco == "PyPI" {
			packages = append(packages, packageItem(eco, strings.ReplaceAll(name, "-", ".")), packageItem(eco, strings.ReplaceAll(name, "-", "_")))
		}
	}
	var cpes []store.CreateWatchlistItemParams
	for _, cpe := range queryCVEIDs(t, ctx, tdb.DB(), `SELECT DISTINCT cpe_normalized FROM cve_affected_cpes ORDER BY 1`) {
		cpes = append(cpes, cpeItem(cpe), cpeItem(cpe[:9]))
		if parts := strings.SplitN(cpe, ":", 6); len(parts) == 6 {
			cpes = append(cpes, cpeItem(strings.Join(parts[:5], ":")+":"))
		}
	}
	allIDs := queryCVEIDs(t, ctx, tdb.DB(), `SELECT cve_id FROM cves ORDER BY cve_id`)
	var cves []store.CreateWatchlistItemParams
	for i := 0; i < len(allIDs); i += 10 {
		cves = append(cves, cveItem(allIDs[i]))
	}
	if len(packages) < 60 || len(cpes) < 100 || len(cves) < 5 {
		t.Fatalf("the corpus gave %d package, %d CPE and %d CVE items, want at least 60, 100 and 5", len(packages), len(cpes), len(cves))
	}
	all := slices.Concat(packages, cpes, cves)

	list := func(items ...store.CreateWatchlistItemParams) []uuid.UUID {
		return []uuid.UUID{watchlistOf(t, ctx, tdb, orgID, items...)}
	}
	deletedItem := list(packageItem("npm", "scope_widget"), cpeItem(`cpe:2.3:a:gnu:g\+\+:`), cveItem(cveNoProducts))
	if _, err := tdb.ReplaceWatchlistItems(ctx, orgID, deletedItem[0], []store.CreateWatchlistItemParams{packageItem("Ubuntu", "widgetlib")}); err != nil {
		t.Fatalf("remove items: %v", err)
	}
	deletedList := list(packageItem("npm", "scope_widget"), cpeItem(`cpe:2.3:a:gnu:g\+\+:`), cveItem(cveNoProducts))
	if err := tdb.DeleteWatchlist(ctx, orgID, deletedList[0]); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}
	foreign := watchlistOf(t, ctx, tdb, otherOrgID, packageItem("npm", "scope_widget"), cpeItem(`cpe:2.3:a:gnu:g\+\+:`), cveItem(cveNoProducts))

	tests := []struct {
		name       string
		watchlists []uuid.UUID
		include    []string // CVEs the lists must match
		exclude    []string // CVEs the lists must not match
		none       bool     // the lists must match nothing
	}{
		{name: "PyPI name with other separators", watchlists: list(packageItem("PyPI", "foo-bar__baz")),
			include: []string{cvePyPI, cveKeyPyPI}, exclude: []string{cvePyPIOther}},
		{name: "PyPI name as stored", watchlists: list(packageItem("PyPI", "foo_bar.baz")),
			include: []string{cvePyPI, cvePyPIOther}},
		{name: "Packagist package of a CNA", watchlists: list(packageItem("Packagist", "Drupal/Widget")), include: []string{cveKeyDrupal}},
		{name: "Drupal package of a CNA", watchlists: list(packageItem(ecosystem.DrupalPackages, "drupal/widget")), include: []string{cveKeyDrupal}},
		{name: "a CNA's package in another ecosystem", watchlists: list(packageItem("npm", "foo-bar-baz"), packageItem("Debian", "drupal/widget"), packageItem("PyPI", "foo-bar")), none: true},
		{name: "npm name keeps its separators", watchlists: list(packageItem("npm", "Scope_Widget")),
			include: []string{cveNpmUnder}, exclude: []string{cveNpmHyphen}},
		{name: "distribution without a release", watchlists: list(packageItem("Debian", "widgetlib")),
			include: []string{cveDebian12}, exclude: []string{cveDebianish, cveUbuntu}},
		{name: "part of a release", watchlists: list(packageItem("Ubuntu:22.04", "widgetlib")), include: []string{cveUbuntu}},
		{name: "ecosystem cut before a colon", watchlists: list(packageItem("Deb", "widgetlib"), packageItem("Debian:1", "widgetlib"), packageItem("Debian:", "widgetlib")), none: true},
		{name: "name and ecosystem of two items", watchlists: list(packageItem("npm", "widgetlib"), packageItem("Debian", "scope_widget")), none: true},
		{name: "escaped CPE", watchlists: list(cpeItem(`cpe:2.3:a:gnu:g\+\+:`)), include: []string{cveEscapedCPE}},
		{name: "CVE", watchlists: list(cveItem(cveNoProducts), cveItem("CVE-1999-0001")), include: []string{cveNoProducts}},
		{name: "two lists", watchlists: slices.Concat(list(packageItem("Debian", "widgetlib")), list(cveItem(cveNoProducts))),
			include: []string{cveDebian12, cveNoProducts}, exclude: []string{cveUbuntu}},
		{name: "no list", watchlists: nil, none: true},
		{name: "empty list", watchlists: list(), none: true},
		{name: "deleted items", watchlists: deletedItem, include: []string{cveUbuntu}, exclude: []string{cveNpmUnder, cveEscapedCPE, cveNoProducts}},
		{name: "deleted list", watchlists: deletedList, none: true},
		{name: "another org's list", watchlists: []uuid.UUID{foreign}, none: true},
		{name: "another org's list beside the org's own", watchlists: append(list(packageItem("Debian", "widgetlib")), foreign),
			include: []string{cveDebian12}, exclude: []string{cveNpmUnder, cveEscapedCPE, cveNoProducts}},
		{name: "one package of the corpus", watchlists: list(packages[0])},
		{name: "20 packages of the corpus", watchlists: list(packages[:20]...)},
		{name: "every package of the corpus", watchlists: list(packages...), include: []string{cvePyPI, cveDebian12}, exclude: []string{cveNoProducts}},
		{name: "one CPE of the corpus", watchlists: list(cpes[0])},
		{name: "20 CPEs of the corpus", watchlists: list(cpes[:20]...)},
		{name: "every CPE of the corpus", watchlists: list(cpes...), include: []string{cveEscapedCPE}, exclude: []string{cveNoProducts}},
		{name: "every tenth CVE", watchlists: list(cves...)},
		{name: "items of every type", watchlists: list(slices.Concat(packages[:7], cpes[:7], cves[:6])...)},
		{name: "every item", watchlists: list(all...)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			want := queryCVEIDs(t, ctx, tdb.DB(), watchlistMatchesSQL, pq.Array(tc.watchlists), orgID)
			if (len(want) == 0) != tc.none {
				t.Fatalf("the definition matched %v, want nothing: %v", want, tc.none)
			}
			if len(want) == len(allIDs) {
				t.Fatal("the definition matched every CVE, so the comparison shows nothing")
			}
			for _, id := range tc.include {
				if !slices.Contains(want, id) {
					t.Errorf("the definition does not match %s", id)
				}
			}
			for _, id := range tc.exclude {
				if slices.Contains(want, id) {
					t.Errorf("the definition matches %s", id)
				}
			}

			// A rule without watchlists has no watchlist condition.
			if len(tc.watchlists) > 0 {
				if got := ruleMatches(t, ctx, tdb, compileWatchlistRule(t, orgID, tc.watchlists...), nil); !slices.Equal(got, want) {
					t.Errorf("rule matched %v, want %v", got, want)
				}
			}
			query, args := watchlistSetQuery(t, orgID, tc.watchlists, nil)
			if got := queryCVEIDs(t, ctx, tdb.DB(), query, args...); !slices.Equal(got, want) {
				t.Errorf("set holds %v, want %v", got, want)
			}

			half := everySecond(allIDs)
			wantHalf := slices.DeleteFunc(slices.Clone(want), func(id string) bool { return !slices.Contains(half, id) })
			query, args = watchlistSetQuery(t, orgID, tc.watchlists, half)
			if got := queryCVEIDs(t, ctx, tdb.DB(), query, args...); !slices.Equal(got, wantHalf) {
				t.Errorf("set over half of the CVEs holds %v, want %v", got, wantHalf)
			}
		})
	}
}

// itemWork returns the watchlist item rows that node and its children read, and the row
// pairs their joins compared and refused.
func itemWork(n planNode) (itemRows, refusedPairs float64) {
	if n.Relation == "watchlist_items" {
		itemRows = n.Rows * n.Loops
	}
	refusedPairs = n.JoinFiltered * n.Loops
	for _, child := range n.Plans {
		r, p := itemWork(child)
		itemRows, refusedPairs = itemRows+r, refusedPairs+p
	}
	return itemRows, refusedPairs
}

// watchlistSetWork runs the statement of the set that list matches among candidates, or
// among every CVE without them, as the digest runner does: as the application role with RLS
// bypassed. It returns the itemWork of its plan, and the plan.
func watchlistSetWork(t *testing.T, ctx context.Context, tdb *testutil.TestDB, orgID, list uuid.UUID, candidates []string) (itemRows, refusedPairs float64, plan []byte) {
	t.Helper()
	tx, err := tdb.AppStore.DB().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		t.Fatalf("set bypass_rls: %v", err)
	}
	if err := dsl.PrepareRuleQueryTx(ctx, tx); err != nil {
		t.Fatalf("PrepareRuleQueryTx: %v", err)
	}
	query, args := watchlistSetQuery(t, orgID, []uuid.UUID{list}, candidates)
	if err := tx.QueryRowContext(ctx, "EXPLAIN (ANALYZE, FORMAT JSON) "+query, args...).Scan(&plan); err != nil {
		t.Fatalf("explain: %v", err)
	}
	var plans []struct{ Plan planNode }
	if err := json.Unmarshal(plan, &plans); err != nil || len(plans) != 1 {
		t.Fatalf("parse plan: %v\n%s", err, plan)
	}
	itemRows, refusedPairs = itemWork(plans[0].Plan)
	return itemRows, refusedPairs, plan
}

// TestWatchlistCVESetSQL_WorkDoesNotGrowWithItems counts the rows the set's statement
// handles for lists of 1,000 items that match nothing. It must read the items a fixed number
// of times and compare each stored package and CPE with the items' ecosystems and lengths,
// not with the items, whatever the planner expects of the list's size
// (implementation-pitfalls.md DB-30).
func TestWatchlistCVESetSQL_WorkDoesNotGrowWithItems(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "WatchlistSetOrg").ID

	const items, groups = 1000, 2 // groups: the ecosystems of the package items and the lengths of the CPE items
	ecosystems := queryCVEIDs(t, ctx, tdb.DB(),
		`SELECT split_part(ecosystem, ':', 1) FROM cve_affected_packages GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT 2`)
	if len(ecosystems) != groups {
		t.Fatalf("corpus holds the ecosystems %v, want %d", ecosystems, groups)
	}
	packages := make([]store.CreateWatchlistItemParams, items)
	cpes := make([]store.CreateWatchlistItemParams, items)
	for i := range items {
		packages[i] = packageItem(ecosystems[i%groups], fmt.Sprintf("absent-%d", i))
		cpes[i] = cpeItem(fmt.Sprintf("cpe:2.3:a:acme:%0*d:", 5+i%groups, i))
	}
	lists := map[string]uuid.UUID{
		"cve_affected_packages": watchlistOf(t, ctx, tdb, orgID, packages...),
		"cve_affected_cpes":     watchlistOf(t, ctx, tdb, orgID, cpes...),
	}
	if _, err := tdb.DB().ExecContext(ctx, `ANALYZE watchlist_items, cves, cve_affected_packages, cve_affected_cpes`); err != nil {
		t.Fatalf("analyze: %v", err)
	}

	// The statement's reads of the items: whether there are any, their ecosystems and their
	// names for packages; for CPEs also the shortest length, twice, and the starts.
	itemReads := map[string]int{"cve_affected_packages": 3, "cve_affected_cpes": 6}

	allIDs := queryCVEIDs(t, ctx, tdb.DB(), `SELECT cve_id FROM cves ORDER BY cve_id`)
	for table, list := range lists {
		for name, candidates := range map[string][]string{"every CVE": nil, "half the CVEs": everySecond(allIDs)} {
			t.Run(table+", "+name, func(t *testing.T) {
				var stored float64
				if err := tdb.DB().QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&stored); err != nil {
					t.Fatalf("count %s: %v", table, err)
				}

				itemRows, refused, plan := watchlistSetWork(t, ctx, tdb, orgID, list, candidates)
				if most := float64(itemReads[table] * items); itemRows < items || itemRows > most {
					t.Errorf("read %v item rows, want from %d to %v", itemRows, items, most)
				}
				// A node reports its rows as a rounded average over its loops, so the
				// limit leaves room: twice the expected number, against 1,000 items.
				if most := 2 * stored * groups; refused > most {
					t.Errorf("joins refused %v row pairs, want at most %v: one for each stored row and group of items", refused, most)
				}
				if t.Failed() {
					t.Logf("plan:\n%s", plan)
				}
			})
		}
	}
}

// TestWatchlistCVESetSQL_WorkDoesNotGrowWithItemLengths counts the row pairs the set's
// statement compares for CPE items of 40 different lengths, as the product names of a real
// list have. A CPE that starts as no item does must be ruled out by one lookup and not by
// one for each length (implementation-pitfalls.md DB-30).
func TestWatchlistCVESetSQL_WorkDoesNotGrowWithItemLengths(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "WatchlistSetOrg").ID

	items := make([]store.CreateWatchlistItemParams, 40)
	for i := range items {
		items[i] = cpeItem("cpe:2.3:a:acme:" + strings.Repeat("x", i+1) + ":")
	}
	list := watchlistOf(t, ctx, tdb, orgID, items...)
	if _, err := tdb.DB().ExecContext(ctx, `ANALYZE watchlist_items, cves, cve_affected_cpes`); err != nil {
		t.Fatalf("analyze: %v", err)
	}
	var stored float64
	if err := tdb.DB().QueryRowContext(ctx, `SELECT count(*) FROM cve_affected_cpes`).Scan(&stored); err != nil {
		t.Fatalf("count CPEs: %v", err)
	}

	_, refused, plan := watchlistSetWork(t, ctx, tdb, orgID, list, nil)
	if refused > stored {
		t.Errorf("joins refused %v row pairs for %v stored CPEs, want at most one each\n%s", refused, stored, plan)
	}
}
