// ABOUTME: Integration tests that a rule's CPE watchlist condition selects the CVEs a plain prefix comparison selects,
// ABOUTME: and that it finds the items by hash, so a statement's work does not grow with items times CPEs.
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
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// cpePrefixMatchesSQL compares every live CPE item of the lists $1 in org $2 with every
// stored CPE: the definition of a CPE watchlist match (PLAN.md section 9.2), written out.
const cpePrefixMatchesSQL = `
	SELECT DISTINCT cves.cve_id
	FROM watchlist_items wi
	JOIN cve_affected_cpes cac ON starts_with(cac.cpe_normalized, lower(wi.cpe_normalized COLLATE "C"))
	JOIN cves ON cves.cve_id = cac.cve_id
	WHERE wi.watchlist_id = ANY($1) AND wi.org_id = $2 AND wi.item_type = 'cpe' AND wi.deleted_at IS NULL
	  AND COALESCE(lower(cves.status), '') NOT IN ('rejected', 'withdrawn')
	ORDER BY cves.cve_id`

// cpeWatchlist creates a watchlist of CPE items and returns its ID.
func cpeWatchlist(t *testing.T, ctx context.Context, tdb *testutil.TestDB, orgID uuid.UUID, cpes ...string) uuid.UUID {
	t.Helper()
	wl, err := tdb.CreateWatchlist(ctx, orgID, uuid.NullUUID{}, uuid.NewString(), sql.NullString{})
	if err != nil {
		t.Fatalf("CreateWatchlist: %v", err)
	}
	items := make([]store.CreateWatchlistItemParams, 0, len(cpes))
	for _, cpe := range cpes {
		items = append(items, store.CreateWatchlistItemParams{ItemType: "cpe", CpeNormalized: &cpe})
	}
	if _, err := tdb.ReplaceWatchlistItems(ctx, orgID, wl.ID, items); err != nil {
		t.Fatalf("ReplaceWatchlistItems: %v", err)
	}
	return wl.ID
}

// compileWatchlistRule compiles a rule that every CVE satisfies but for its watchlists.
func compileWatchlistRule(t *testing.T, orgID uuid.UUID, watchlistIDs ...uuid.UUID) *dsl.CompiledRule {
	t.Helper()
	rule, err := dsl.Parse([]byte(`{"logic":"and","conditions":[{"field":"cve_id","operator":"neq","value":"CVE-1900-0001"}]}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	compiled, err := dsl.Compile(rule, uuid.New(), 1, orgID, watchlistIDs)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return compiled
}

func TestWatchlistCPE_SelectsPrefixMatches(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID
	otherOrgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID

	const (
		cveEscaped    = "CVE-2026-32001"
		cveUnderscore = "CVE-2026-32002"
		cveHyphen     = "CVE-2026-32003"
		cveShort      = "CVE-2026-32004"
		cveAccent     = "CVE-2026-32005"
		cvePercent    = "CVE-2026-32006"
	)
	for id, cpe := range map[string]string{
		cveEscaped:    `cpe:2.3:a:gnu:g\+\+:9.1:*:*:*:*:*:*:*`,
		cveUnderscore: `cpe:2.3:a:acme:foo_bar:1.0:*:*:*:*:*:*:*`,
		cveHyphen:     `cpe:2.3:a:acme:foo-bar:1.0:*:*:*:*:*:*:*`,
		cveShort:      `cpe:2.3:a:acme:foo`,
		cveAccent:     "cpe:2.3:a:caf\u00e9:menu:1.0:*:*:*:*:*:*:*", // more bytes than characters
		cvePercent:    `cpe:2.3:a:acme:100%25:1.0:*:*:*:*:*:*:*`,
	} {
		if err := merge.Ingest(ctx, tdb.Store, feed.CanonicalPatch{
			CVEID: id, Status: "Analyzed", AffectedCPEs: []feed.AffectedCPE{{CPE: cpe, CPENormalized: cpe}},
		}, "nvd"); err != nil {
			t.Fatalf("Ingest %s: %v", id, err)
		}
	}

	// Every CPE of the corpus as an item: whole, cut after the product, and its first
	// nine characters, which every CPE has in common.
	stored := queryCVEIDs(t, ctx, tdb.DB(), `SELECT DISTINCT cpe_normalized FROM cve_affected_cpes ORDER BY 1`)
	var products []string
	for _, cpe := range stored {
		if parts := strings.SplitN(cpe, ":", 6); len(parts) == 6 {
			products = append(products, strings.Join(parts[:5], ":")+":")
		}
	}
	slices.Sort(products)
	products = slices.Compact(products)
	if len(stored) < 100 || len(products) < 50 {
		t.Fatalf("corpus holds %d CPEs of %d products, want at least 100 of 50", len(stored), len(products))
	}

	deleted := cpeWatchlist(t, ctx, tdb, orgID, `cpe:2.3:a:gnu:g\+\+:`, `cpe:2.3:a:acme:foo_bar:`)
	if _, err := tdb.ReplaceWatchlistItems(ctx, orgID, deleted, []store.CreateWatchlistItemParams{
		{ItemType: "cpe", CpeNormalized: new(`cpe:2.3:a:acme:foo_bar:`)},
	}); err != nil {
		t.Fatalf("remove an item: %v", err)
	}

	tests := []struct {
		name       string
		watchlists []uuid.UUID
		include    []string // CVEs the rule must match
		exclude    []string // CVEs the rule must not match
		none       bool     // the rule must match nothing
	}{
		{name: "item equal to a stored CPE", watchlists: []uuid.UUID{cpeWatchlist(t, ctx, tdb, orgID, `cpe:2.3:a:gnu:g\+\+:9.1:*:*:*:*:*:*:*`)},
			include: []string{cveEscaped}},
		{name: "item longer than every CPE it starts with", watchlists: []uuid.UUID{cpeWatchlist(t, ctx, tdb, orgID, `cpe:2.3:a:gnu:g\+\+:9.1:*:*:*:*:*:*:*:`)},
			none: true},
		{name: "short stored CPE, items of its length and longer", watchlists: []uuid.UUID{cpeWatchlist(t, ctx, tdb, orgID, `cpe:2.3:a:acme:foo:`, `cpe:2.3:a:acme:foo_`)},
			include: []string{cveUnderscore}, exclude: []string{cveShort, cveHyphen}},
		{name: "one item a prefix of another", watchlists: []uuid.UUID{cpeWatchlist(t, ctx, tdb, orgID, `cpe:2.3:a:acme:foo`, `cpe:2.3:a:acme:foo_bar:`)},
			include: []string{cveShort, cveUnderscore, cveHyphen}, exclude: []string{cveEscaped}},
		{name: "backslash, underscore and percent sign", watchlists: []uuid.UUID{cpeWatchlist(t, ctx, tdb, orgID, `cpe:2.3:a:gnu:g\+\+:`, `cpe:2.3:a:gnu:g++:`, `cpe:2.3:a:acme:100%25:`, `cpe:2.3:a:%:`)},
			include: []string{cveEscaped, cvePercent}, exclude: []string{cveShort, cveAccent}},
		{name: "mixed case", watchlists: []uuid.UUID{cpeWatchlist(t, ctx, tdb, orgID, `CPE:2.3:a:Acme:Foo_Bar:`)},
			include: []string{cveUnderscore}, exclude: []string{cveHyphen}},
		{name: "letter outside ASCII", watchlists: []uuid.UUID{cpeWatchlist(t, ctx, tdb, orgID, "cpe:2.3:a:caf\u00e9:menu:")},
			include: []string{cveAccent}},
		{name: "empty list", watchlists: []uuid.UUID{cpeWatchlist(t, ctx, tdb, orgID)}, none: true},
		{name: "several lists, one of them empty", watchlists: []uuid.UUID{
			cpeWatchlist(t, ctx, tdb, orgID, `cpe:2.3:a:gnu:g\+\+:`), cpeWatchlist(t, ctx, tdb, orgID), cpeWatchlist(t, ctx, tdb, orgID, `cpe:2.3:a:acme:foo-bar:`)},
			include: []string{cveEscaped, cveHyphen}, exclude: []string{cveUnderscore}},
		{name: "another org's list", watchlists: []uuid.UUID{cpeWatchlist(t, ctx, tdb, otherOrgID, `cpe:2.3:a:gnu:g\+\+:`)}, none: true},
		{name: "another org's list beside the org's own", watchlists: []uuid.UUID{
			cpeWatchlist(t, ctx, tdb, otherOrgID, `cpe:2.3:a:gnu:g\+\+:`), cpeWatchlist(t, ctx, tdb, orgID, `cpe:2.3:a:acme:foo_bar:`)},
			include: []string{cveUnderscore}, exclude: []string{cveEscaped}},
		{name: "deleted item", watchlists: []uuid.UUID{deleted},
			include: []string{cveUnderscore}, exclude: []string{cveEscaped}},
		{name: "every stored CPE", watchlists: []uuid.UUID{cpeWatchlist(t, ctx, tdb, orgID, stored...)}, include: []string{cveShort, cveAccent}},
		{name: "every second product", watchlists: []uuid.UUID{cpeWatchlist(t, ctx, tdb, orgID, everySecond(products)...)}, exclude: []string{cveShort}},
		{name: "the start all CPEs share", watchlists: []uuid.UUID{cpeWatchlist(t, ctx, tdb, orgID, "cpe:2.3:a")}, include: []string{cveShort, cveEscaped}},
	}

	allIDs := queryCVEIDs(t, ctx, tdb.DB(), `SELECT cve_id FROM cves ORDER BY cve_id`)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			want := queryCVEIDs(t, ctx, tdb.DB(), cpePrefixMatchesSQL, pq.Array(tc.watchlists), orgID)
			if (len(want) == 0) != tc.none {
				t.Fatalf("prefix comparison matched %v, want nothing: %v", want, tc.none)
			}
			for _, id := range tc.include {
				if !slices.Contains(want, id) {
					t.Errorf("prefix comparison does not match %s", id)
				}
			}
			for _, id := range tc.exclude {
				if slices.Contains(want, id) {
					t.Errorf("prefix comparison matches %s", id)
				}
			}

			compiled := compileWatchlistRule(t, orgID, tc.watchlists...)
			if got := ruleMatches(t, ctx, tdb, compiled, nil); !slices.Equal(got, want) {
				t.Errorf("rule with no candidate IDs matched %v, want %v", got, want)
			}
			if got := ruleMatches(t, ctx, tdb, compiled, allIDs); !slices.Equal(got, want) {
				t.Errorf("rule over all IDs matched %v, want %v", got, want)
			}
			var paged []string
			for page := range slices.Chunk(allIDs, 2) {
				paged = append(paged, ruleMatches(t, ctx, tdb, compiled, page)...)
			}
			if !slices.Equal(paged, want) {
				t.Errorf("rule over pages of 2 matched %v, want %v", paged, want)
			}
		})
	}
}

// everySecond returns every second value of s.
func everySecond(s []string) []string {
	var out []string
	for i := 0; i < len(s); i += 2 {
		out = append(out, s[i])
	}
	return out
}

// planNode is the part of an EXPLAIN (ANALYZE, FORMAT JSON) node that says how many rows it handled.
type planNode struct {
	Relation     string     `json:"Relation Name"`
	Rows         float64    `json:"Actual Rows"`
	Loops        float64    `json:"Actual Loops"`
	Filtered     float64    `json:"Rows Removed by Filter"`
	JoinFiltered float64    `json:"Rows Removed by Join Filter"`
	Plans        []planNode `json:"Plans"`
}

// work returns the stored CPE rows node and its children read for a CVE, and the row
// pairs their joins compared and refused.
func (n planNode) work() (cpeRows, refusedPairs float64) {
	if n.Relation == "cve_affected_cpes" {
		cpeRows = (n.Rows + n.Filtered) * n.Loops
	}
	refusedPairs = n.JoinFiltered * n.Loops
	for _, child := range n.Plans {
		r, p := child.work()
		cpeRows, refusedPairs = cpeRows+r, refusedPairs+p
	}
	return cpeRows, refusedPairs
}

// watchlistRuleWork runs a rule's statement under EXPLAIN ANALYZE, over candidates or, when
// nil, over every CVE. It returns planNode.work and the plan. The statement runs as the
// batch evaluator runs it, as the application role with RLS bypassed by the policy: the
// policy's condition lowers the planner's estimate of the list's items.
func watchlistRuleWork(t *testing.T, ctx context.Context, tdb *testutil.TestDB, compiled *dsl.CompiledRule, candidates []string) (cpeRows, refusedPairs float64, plan []byte) {
	t.Helper()
	scope := sq.And{compiled.Where(candidates)}
	if candidates != nil {
		scope = append(scope, sq.Expr("cves.cve_id = ANY(?)", pq.Array(candidates)))
	}
	query, args, err := sq.Select("cves.cve_id").From("cves").Where(scope).PlaceholderFormat(sq.Dollar).ToSql()
	if err != nil {
		t.Fatalf("build query: %v", err)
	}
	tx, err := tdb.AppStore.DB().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // read-only
	if _, err := tx.ExecContext(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		t.Fatalf("set bypass_rls: %v", err)
	}
	if err := dsl.PrepareRuleQueryTx(ctx, tx); err != nil {
		t.Fatalf("PrepareRuleQueryTx: %v", err)
	}
	if err := tx.QueryRowContext(ctx, "EXPLAIN (ANALYZE, FORMAT JSON) "+query, args...).Scan(&plan); err != nil {
		t.Fatalf("explain: %v", err)
	}
	var plans []struct{ Plan planNode }
	if err := json.Unmarshal(plan, &plans); err != nil || len(plans) != 1 {
		t.Fatalf("parse plan: %v\n%s", err, plan)
	}
	cpeRows, refusedPairs = plans[0].Plan.work()
	return cpeRows, refusedPairs, plan
}

// TestWatchlistCPE_WorkDoesNotGrowWithItems counts the rows a rule statement handles for a
// watchlist of 1,000 CPE items that match nothing. It must read the CPEs of the candidate
// CVEs alone, whatever the planner expects of the list's size, and compare each with the
// item lengths, not with the items (implementation-pitfalls.md DB-30).
func TestWatchlistCPE_WorkDoesNotGrowWithItems(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID

	const items, lengths = 1000, 2
	cpes := make([]string, items)
	for i := range cpes {
		cpes[i] = fmt.Sprintf("cpe:2.3:a:acme:%0*d:", 5+i%lengths, i)
	}
	compiled := compileWatchlistRule(t, orgID, cpeWatchlist(t, ctx, tdb, orgID, cpes...))
	if _, err := tdb.DB().ExecContext(ctx, `ANALYZE watchlist_items, cves, cve_affected_cpes`); err != nil {
		t.Fatalf("analyze: %v", err)
	}

	withCPEs := queryCVEIDs(t, ctx, tdb.DB(), `
		SELECT cve_id FROM cve_affected_cpes JOIN cves USING (cve_id)
		WHERE COALESCE(lower(status), '') NOT IN ('rejected', 'withdrawn')
		GROUP BY cve_id ORDER BY count(*), cve_id`)
	for _, tc := range []struct {
		name       string
		candidates []string
	}{
		{"one candidate", withCPEs[:1]},
		{"half the CVEs as candidates", everySecond(withCPEs)},
		{"no candidate IDs", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wantRows float64
			if err := tdb.DB().QueryRowContext(ctx,
				`SELECT count(*) FROM cve_affected_cpes WHERE $1::text[] IS NULL OR cve_id = ANY($1)`, pq.Array(tc.candidates)).Scan(&wantRows); err != nil {
				t.Fatalf("count CPEs: %v", err)
			}

			cpeRows, refused, plan := watchlistRuleWork(t, ctx, tdb, compiled, tc.candidates)
			// A node reports its rows as a rounded average over its loops, so the
			// limits leave room: twice the expected number, against 1,000 items.
			if most := 2 * wantRows; cpeRows == 0 || cpeRows > most {
				t.Errorf("read %v stored CPEs, want about the %v of the candidates", cpeRows, wantRows)
			}
			if most := 2 * wantRows * lengths; refused > most {
				t.Errorf("joins refused %v row pairs, want about %v: one for each CPE and item length", refused, wantRows*lengths)
			}
			if t.Failed() {
				t.Logf("plan:\n%s", plan)
			}
		})
	}
}

// TestWatchlistCPE_CorpusWorkDoesNotGrowWithItemLengths counts the row pairs a rule
// statement without candidate IDs compares for items of 40 different lengths, as the
// product names of a real list have. A CPE that starts as no item does must be ruled out
// by one lookup and not by one for each length (implementation-pitfalls.md DB-30).
func TestWatchlistCPE_CorpusWorkDoesNotGrowWithItemLengths(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID

	const lengths = 40
	cpes := make([]string, lengths)
	for i := range cpes {
		cpes[i] = "cpe:2.3:a:acme:" + strings.Repeat("x", i+1) + ":"
	}
	compiled := compileWatchlistRule(t, orgID, cpeWatchlist(t, ctx, tdb, orgID, cpes...))
	if _, err := tdb.DB().ExecContext(ctx, `ANALYZE watchlist_items, cves, cve_affected_cpes`); err != nil {
		t.Fatalf("analyze: %v", err)
	}
	var stored float64
	if err := tdb.DB().QueryRowContext(ctx, `SELECT count(*) FROM cve_affected_cpes`).Scan(&stored); err != nil {
		t.Fatalf("count CPEs: %v", err)
	}

	cpeRows, refused, plan := watchlistRuleWork(t, ctx, tdb, compiled, nil)
	if cpeRows == 0 || cpeRows > 2*stored {
		t.Errorf("read %v stored CPEs, want about %v", cpeRows, stored)
	}
	if refused > stored {
		t.Errorf("joins refused %v row pairs for %v stored CPEs, want at most one each", refused, stored)
	}
	if t.Failed() {
		t.Logf("plan:\n%s", plan)
	}
}

// TestWatchlistCPE_ListWithoutCPEItemsReadsNoCPEs checks that a watchlist of CVE items
// alone costs a rule no read of the CPE table.
func TestWatchlistCPE_ListWithoutCPEItemsReadsNoCPEs(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID
	wl, err := tdb.CreateWatchlist(ctx, orgID, uuid.NullUUID{}, "CVE items", sql.NullString{})
	if err != nil {
		t.Fatalf("CreateWatchlist: %v", err)
	}
	if _, err := tdb.ReplaceWatchlistCVEItems(ctx, orgID, wl.ID, []string{"CVE-2026-27962"}); err != nil {
		t.Fatalf("ReplaceWatchlistCVEItems: %v", err)
	}
	compiled := compileWatchlistRule(t, orgID, wl.ID)

	for _, candidates := range [][]string{nil, {"CVE-2025-14174", "CVE-2026-27962"}} {
		if got := ruleMatches(t, ctx, tdb, compiled, candidates); !slices.Equal(got, []string{"CVE-2026-27962"}) {
			t.Errorf("candidates %v: rule matched %v, want CVE-2026-27962 alone", candidates, got)
		}
		if cpeRows, _, plan := watchlistRuleWork(t, ctx, tdb, compiled, candidates); cpeRows != 0 {
			t.Errorf("candidates %v: read %v stored CPEs, want none; plan:\n%s", candidates, cpeRows, plan)
		}
	}
}
