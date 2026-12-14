// ABOUTME: Tests that NewCorpusDB databases hold exactly what a direct SeedCorpus stores.
// ABOUTME: Compares every corpus table, row by row, inside PostgreSQL, and checks clone privacy and RLS.
package testutil_test

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// generatedColumns are the columns whose values differ between two seeds of the
// same fixtures, by table: written from the clock or a random UUID. The
// comparison keeps only whether each is NULL. Every other column must match.
//
//   - cves: date_modified_canonical, date_first_seen (migrations/000002_create_cve_core.up.sql:17-18);
//     date_match_inputs_changed (the merge's clock, internal/merge/pipeline.go, migration 000063);
//     date_epss_updated (internal/store/queries/cves.sql, the EPSS update)
//   - cve_sources.ingested_at, cve_raw_payloads.id and .ingested_at, cve_references.id,
//     cve_affected_packages.id, cve_affected_cpes.id, epss_staging.ingested_at (migration 000002)
//   - cve_vendor_enrichment id, created_at, updated_at (migration 000029)
//   - cve_cpe_matches.id, cve_cna_affected.id (migration 000053)
//   - cve_fix_first_seen.first_seen_at (migration 000069); its fix_key is deterministic
var generatedColumns = map[string][]string{
	"cves":                  {"date_modified_canonical", "date_first_seen", "date_match_inputs_changed", "date_epss_updated"},
	"cve_sources":           {"ingested_at"},
	"cve_raw_payloads":      {"id", "ingested_at"},
	"cve_references":        {"id"},
	"cve_affected_packages": {"id"},
	"cve_affected_cpes":     {"id"},
	"epss_staging":          {"ingested_at"},
	"cve_vendor_enrichment": {"id", "created_at", "updated_at"},
	"cve_cpe_matches":       {"id"},
	"cve_cna_affected":      {"id"},
	"cve_fix_first_seen":    {"first_seen_at"},
}

// clockColumnsWithoutDefault are generated columns that application code sets
// from the clock; the catalog shows no default for them.
var clockColumnsWithoutDefault = map[string]bool{
	"cves.date_match_inputs_changed": true,
	"cves.date_epss_updated":         true,
}

// baseTables lists the base tables of schema public, schema_migrations excluded.
func baseTables(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(),
		`SELECT table_name FROM information_schema.tables
		 WHERE table_schema = 'public' AND table_type = 'BASE TABLE' AND table_name <> 'schema_migrations'
		 ORDER BY table_name`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read table names: %v", err)
	}
	return tables
}

// tableRows returns every row of table as jsonb text, sorted, built inside
// PostgreSQL so numbers keep their exact text. Each column in normalized is
// replaced by whether it is NULL.
func tableRows(t *testing.T, db *sql.DB, table string, normalized []string) []string {
	t.Helper()
	ident := pgx.Identifier{table}.Sanitize()
	query := fmt.Sprintf("SELECT to_jsonb(t)::text AS r FROM %s t ORDER BY r", ident) //nolint:gosec // G201: table name from the catalog, sanitized with pgx.Identifier
	var args []any
	if len(normalized) > 0 {
		// A table with nothing to normalize uses the query above: subtracting an
		// empty array parameter can encode as NULL, and jsonb - NULL is NULL.
		pairs := make([]string, 0, len(normalized))
		for _, col := range normalized {
			pairs = append(pairs, fmt.Sprintf("'%s', t.%s IS NULL", col, pgx.Identifier{col}.Sanitize()))
		}
		query = fmt.Sprintf("SELECT ((to_jsonb(t) - $1::text[]) || jsonb_build_object(%s))::text AS r FROM %s t ORDER BY r",
			strings.Join(pairs, ", "), ident)
		args = append(args, normalized)
	}
	rows, err := db.QueryContext(context.Background(), query, args...)
	if err != nil {
		t.Fatalf("read %s: %v", table, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			t.Fatalf("scan %s row: %v", table, err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read %s rows: %v", table, err)
	}
	return out
}

// compareRows reports the first difference between two tables' sorted rows.
func compareRows(t *testing.T, table string, want, got []string) {
	t.Helper()
	if len(want) != len(got) {
		t.Errorf("%s: %d rows in the direct seed, %d in the clone", table, len(want), len(got))
		return
	}
	for i := range want {
		if want[i] != got[i] {
			t.Errorf("%s: row %d differs\n direct seed: %s\n clone:       %s", table, i, want[i], got[i])
			return
		}
	}
}

// checkGeneratedColumnsAgainstCatalog fails if a listed column no longer exists,
// or if a table that has a listed column or holds rows has a clock or random
// default the list does not name.
func checkGeneratedColumnsAgainstCatalog(t *testing.T, db *sql.DB, tables []string) {
	t.Helper()
	ctx := context.Background()
	columnExists := func(table, column string) bool {
		var exists bool
		if err := db.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM information_schema.columns
			 WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2)`, table, column,
		).Scan(&exists); err != nil {
			t.Fatalf("look up %s.%s: %v", table, column, err)
		}
		return exists
	}
	for table, cols := range generatedColumns {
		for _, col := range cols {
			if !columnExists(table, col) {
				t.Errorf("listed generated column %s.%s does not exist", table, col)
			}
		}
	}

	for _, table := range tables {
		var hasRows bool
		if err := db.QueryRowContext(ctx,
			fmt.Sprintf("SELECT EXISTS (SELECT 1 FROM %s)", pgx.Identifier{table}.Sanitize()),
		).Scan(&hasRows); err != nil {
			t.Fatalf("check rows of %s: %v", table, err)
		}
		if _, listed := generatedColumns[table]; !listed && !hasRows {
			continue // an empty tenant table: not part of the corpus
		}
		withDefault := columnsWithGeneratedDefault(t, db, table)
		var want []string
		for _, col := range generatedColumns[table] {
			if !clockColumnsWithoutDefault[table+"."+col] {
				want = append(want, col)
			}
		}
		sort.Strings(want)
		if !slices.Equal(withDefault, want) {
			t.Errorf("%s: columns with a clock or random default %v, generated-column list %v: classify the difference",
				table, withDefault, want)
		}
	}
}

// columnsWithGeneratedDefault lists, sorted, the columns of table whose default
// reads the clock or makes a random UUID.
func columnsWithGeneratedDefault(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(),
		`SELECT column_name FROM information_schema.columns
		 WHERE table_schema = 'public' AND table_name = $1
		   AND (column_default LIKE '%now()%' OR column_default LIKE '%gen_random_uuid()%')
		 ORDER BY column_name`, table)
	if err != nil {
		t.Fatalf("read defaults of %s: %v", table, err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var col string
		if err := rows.Scan(&col); err != nil {
			t.Fatalf("scan column of %s: %v", table, err)
		}
		cols = append(cols, col)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read columns of %s: %v", table, err)
	}
	return cols
}

// TestNewCorpusDB_MatchesSeedCorpus compares a clone of the corpus template with
// a database seeded directly: the same tables, and in every table the same rows
// once the columns that differ between any two seeds are reduced to whether
// they are NULL.
func TestNewCorpusDB_MatchesSeedCorpus(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("requires testcontainer")
	}
	direct := testutil.NewTestDB(t)
	testutil.SeedCorpus(t, direct)
	clone := testutil.NewCorpusDB(t)

	tables := baseTables(t, direct.DB())
	if cloneTables := baseTables(t, clone.DB()); !slices.Equal(tables, cloneTables) {
		t.Fatalf("tables differ: direct seed %v, clone %v", tables, cloneTables)
	}
	checkGeneratedColumnsAgainstCatalog(t, direct.DB(), tables)

	for _, table := range tables {
		cols := generatedColumns[table]
		compareRows(t, table, tableRows(t, direct.DB(), table, cols), tableRows(t, clone.DB(), table, cols))
	}

	// The template holds the corpus only: no feed cursors or fetch history, which
	// tests that read feed state depend on.
	for _, table := range []string{"feed_sync_state", "feed_fetch_log"} {
		var n int
		if err := clone.DB().QueryRowContext(context.Background(),
			fmt.Sprintf("SELECT count(*) FROM %s", pgx.Identifier{table}.Sanitize()),
		).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if n != 0 {
			t.Errorf("%s has %d rows in a clone, want 0", table, n)
		}
	}
}

// TestNewCorpusDB_SiblingClonesAreIdentical compares two clones with no
// normalization at all: both are copies of one template.
func TestNewCorpusDB_SiblingClonesAreIdentical(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("requires testcontainer")
	}
	a := testutil.NewCorpusDB(t)
	b := testutil.NewCorpusDB(t)

	tables := baseTables(t, a.DB())
	if bTables := baseTables(t, b.DB()); !slices.Equal(tables, bTables) {
		t.Fatalf("tables differ: clone a %v, clone b %v", tables, bTables)
	}
	for _, table := range tables {
		compareRows(t, table, tableRows(t, a.DB(), table, nil), tableRows(t, b.DB(), table, nil))
	}
}

// corpusProbe is three corpus values, one from each of three tables' rows.
type corpusProbe struct {
	description sql.NullString
	epss        sql.NullString // epss_score as text, so it compares exactly
	url         sql.NullString
}

// probeKeys names the rows a corpusProbe reads: the smallest CVE, the smallest
// CVE with an EPSS score, and the smallest reference.
type probeKeys struct{ cveID, scoredCVEID, referenceID string }

func readProbe(t *testing.T, db *sql.DB, k probeKeys) corpusProbe {
	t.Helper()
	var p corpusProbe
	if err := db.QueryRowContext(context.Background(),
		`SELECT (SELECT description_primary FROM cves WHERE cve_id = $1),
		        (SELECT epss_score::text FROM cves WHERE cve_id = $2),
		        (SELECT url FROM cve_references WHERE id = $3::uuid)`,
		k.cveID, k.scoredCVEID, k.referenceID,
	).Scan(&p.description, &p.epss, &p.url); err != nil {
		t.Fatalf("read probe values: %v", err)
	}
	return p
}

func countRows(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(),
		fmt.Sprintf("SELECT count(*) FROM %s", pgx.Identifier{table}.Sanitize()),
	).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// TestNewCorpusDB_ClonesArePrivate writes to one clone and checks that neither a
// sibling clone, a clone made afterwards, nor a plain test database sees it.
func TestNewCorpusDB_ClonesArePrivate(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("requires testcontainer")
	}
	ctx := context.Background()
	a := testutil.NewCorpusDB(t)
	b := testutil.NewCorpusDB(t)

	var k probeKeys
	if err := a.DB().QueryRowContext(ctx,
		`SELECT (SELECT min(cve_id) FROM cves),
		        (SELECT min(cve_id) FROM cves WHERE epss_score IS NOT NULL),
		        (SELECT id::text FROM cve_references ORDER BY id LIMIT 1)`,
	).Scan(&k.cveID, &k.scoredCVEID, &k.referenceID); err != nil {
		t.Fatalf("choose probe rows: %v", err)
	}
	original := readProbe(t, a.DB(), k)
	if !original.epss.Valid || !original.url.Valid {
		t.Fatalf("probe rows missing values: %+v", original)
	}
	if got := readProbe(t, b.DB(), k); got != original {
		t.Fatalf("sibling clone starts with %+v, want %+v", got, original)
	}

	changed := corpusProbe{
		description: sql.NullString{String: "changed in clone a", Valid: true},
		epss:        sql.NullString{String: "0.987654", Valid: true},
		url:         sql.NullString{String: "https://example.invalid/changed-in-clone-a", Valid: true},
	}
	if changed.epss == original.epss {
		t.Fatalf("the probe's EPSS score already is %s; pick another", original.epss.String)
	}
	for _, w := range []struct {
		query string
		arg   string
	}{
		{"UPDATE cves SET description_primary = 'changed in clone a' WHERE cve_id = $1", k.cveID},
		{"UPDATE cves SET epss_score = 0.987654 WHERE cve_id = $1", k.scoredCVEID},
		{"UPDATE cve_references SET url = 'https://example.invalid/changed-in-clone-a' WHERE id = $1::uuid", k.referenceID},
	} {
		res, err := a.DB().ExecContext(ctx, w.query, w.arg)
		if err != nil {
			t.Fatalf("%s: %v", w.query, err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			t.Fatalf("%s changed %d rows (err %v), want 1", w.query, n, err)
		}
	}
	if got := readProbe(t, a.DB(), k); got != changed {
		t.Fatalf("clone a reads %+v after its writes, want %+v", got, changed)
	}
	a.MustCreateOrg(t, ctx, "only in clone a")
	if n := countRows(t, a.DB(), "organizations"); n != 1 {
		t.Fatalf("clone a has %d organizations after creating one, want 1", n)
	}

	if got := readProbe(t, b.DB(), k); got != original {
		t.Errorf("sibling clone reads %+v after a's writes, want the original %+v", got, original)
	}
	if n := countRows(t, b.DB(), "organizations"); n != 0 {
		t.Errorf("sibling clone has %d organizations, want 0", n)
	}

	// A clone made after the writes shows the template itself stayed clean.
	c := testutil.NewCorpusDB(t)
	if got := readProbe(t, c.DB(), k); got != original {
		t.Errorf("later clone reads %+v, want the original %+v", got, original)
	}
	if n := countRows(t, c.DB(), "organizations"); n != 0 {
		t.Errorf("later clone has %d organizations, want 0", n)
	}

	if n := countRows(t, testutil.NewTestDB(t).DB(), "cves"); n != 0 {
		t.Errorf("a plain NewTestDB database holds %d CVEs, want 0", n)
	}
}

// TestNewCorpusDB_AppRoleReadsCorpusAndRLSHolds checks the app-role store of a
// clone: it reaches the same database, reads the global corpus, and sees an
// org's rows only inside that org's scope.
func TestNewCorpusDB_AppRoleReadsCorpusAndRLSHolds(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("requires testcontainer")
	}
	ctx := context.Background()
	db := testutil.NewCorpusDB(t)

	var superDB, appDB, appUser string
	if err := db.DB().QueryRowContext(ctx, "SELECT current_database()").Scan(&superDB); err != nil {
		t.Fatalf("superuser database: %v", err)
	}
	if err := db.AppStore.DB().QueryRowContext(ctx, "SELECT current_database(), current_user").Scan(&appDB, &appUser); err != nil {
		t.Fatalf("app-role database: %v", err)
	}
	if appDB != superDB {
		t.Fatalf("app store is on %s, superuser store on %s; want one clone", appDB, superDB)
	}
	if appUser != "cvert_ops_app" {
		t.Errorf("app store connects as %s, want cvert_ops_app", appUser)
	}
	if n := countRows(t, db.AppStore.DB(), "cves"); n != 71 {
		t.Errorf("app role reads %d CVEs, want the corpus's 71", n)
	}

	org := db.MustCreateOrg(t, ctx, "rls in a corpus clone")
	wl, err := db.CreateWatchlist(ctx, org.ID, uuid.NullUUID{}, "w", sql.NullString{})
	if err != nil {
		t.Fatalf("CreateWatchlist: %v", err)
	}
	if n := countRows(t, db.DB(), "watchlists"); n != 1 {
		t.Fatalf("superuser counts %d watchlists, want 1", n)
	}
	if n := countRows(t, db.AppStore.DB(), "watchlists"); n != 0 {
		t.Errorf("app role counts %d watchlists with no org set, want 0 (RLS fails closed)", n)
	}
	got, err := db.AppStore.GetWatchlist(ctx, org.ID, wl.ID)
	if err != nil {
		t.Fatalf("GetWatchlist in the org's scope: %v", err)
	}
	if got == nil || got.ID != wl.ID {
		t.Errorf("GetWatchlist in the org's scope = %+v, want watchlist %s", got, wl.ID)
	}
}
