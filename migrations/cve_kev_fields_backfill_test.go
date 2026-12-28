// ABOUTME: Upgrade test for migration 000066 from 000065: a database ingested by the KEV adapter without the KEV fields
// ABOUTME: gets them on the next KEV run through the ingest handler, and another feed's merge keeps them.
package migrations_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	migratepg "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/kev"
	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/migrations"
)

// adapterWithoutKEVFields is the KEV adapter as it was before it emitted
// ransomware use and the two dates: the same patches without them, and a
// cursor without a patch version.
type adapterWithoutKEVFields struct {
	inner feed.Adapter
}

func (a adapterWithoutKEVFields) Fetch(ctx context.Context, cursor json.RawMessage) (*feed.FetchResult, error) {
	res, err := a.inner.Fetch(ctx, cursor)
	if err != nil {
		return nil, err
	}
	for i := range res.Patches {
		res.Patches[i].KEVRansomwareUse = nil
		res.Patches[i].KEVDateAdded = nil
		res.Patches[i].KEVDueDate = nil
	}
	var next kev.Cursor
	if err := json.Unmarshal(res.NextCursor, &next); err != nil {
		return nil, err
	}
	next.PatchVersion = 0
	if res.NextCursor, err = json.Marshal(next); err != nil {
		return nil, err
	}
	return res, nil
}

// goldenKEVClient returns an HTTP client that serves the KEV golden catalogue
// for CISA's feed URL.
func goldenKEVClient(t *testing.T) *http.Client {
	t.Helper()
	catalog, err := os.ReadFile(filepath.Join("..", "internal", "feed", "kev", "testdata", "golden", "catalog.json"))
	if err != nil {
		t.Fatalf("read KEV golden catalogue: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(catalog)
	}))
	t.Cleanup(srv.Close)
	return &http.Client{Transport: testutil.NewURLRewriteTransport("https://www.cisa.gov", srv.URL, http.DefaultTransport)}
}

// cveKEVState is the KEV part of a cves row, dates as "YYYY-MM-DD HH:MI" in
// UTC, or "" for NULL.
type cveKEVState struct {
	InKEV      bool
	Ransomware bool
	DateAdded  string
	DueDate    string
}

func readCVEKEVState(t *testing.T, ctx context.Context, tdb *testutil.TestDB, cveID string) cveKEVState {
	t.Helper()
	var st cveKEVState
	err := tdb.DB().QueryRowContext(ctx, `SELECT in_cisa_kev, kev_ransomware_use,
			coalesce(to_char(kev_date_added AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI'), ''),
			coalesce(to_char(kev_due_date AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI'), '')
		FROM cves WHERE cve_id = $1`, cveID).Scan(&st.InKEV, &st.Ransomware, &st.DateAdded, &st.DueDate)
	if err != nil {
		t.Fatalf("read %s KEV state: %v", cveID, err)
	}
	return st
}

func runKEVIngest(t *testing.T, ctx context.Context, tdb *testutil.TestDB, factory ingest.AdapterFactory) {
	t.Helper()
	handler := ingest.HandlerWithFactory(tdb.Store, goldenKEVClient(t), merge.Ingest, factory)
	payload, err := json.Marshal(ingest.Payload{FeedName: "kev"})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	if err := handler(ctx, payload); err != nil {
		t.Fatalf("KEV ingest: %v", err)
	}
}

// readKEVCursor returns the stored KEV cursor, as stored and decoded.
func readKEVCursor(t *testing.T, ctx context.Context, tdb *testutil.TestDB) (json.RawMessage, kev.Cursor) {
	t.Helper()
	var raw []byte
	if err := tdb.DB().QueryRowContext(ctx, `SELECT cursor_json FROM feed_sync_state WHERE feed_name = 'kev'`).Scan(&raw); err != nil {
		t.Fatalf("read KEV cursor: %v", err)
	}
	var cur kev.Cursor
	if err := json.Unmarshal(raw, &cur); err != nil {
		t.Fatalf("decode KEV cursor %s: %v", raw, err)
	}
	return raw, cur
}

// kevSourceHasKEVFields reports whether the CVE's KEV source row holds any KEV
// field key. It fails the test if the CVE has no KEV source row.
func kevSourceHasKEVFields(t *testing.T, ctx context.Context, tdb *testutil.TestDB, cveID string) bool {
	t.Helper()
	var hasKeys bool
	if err := tdb.DB().QueryRowContext(ctx, `SELECT normalized_json ?| array['kev_ransomware_use', 'kev_date_added', 'kev_due_date']
		FROM cve_sources WHERE cve_id = $1 AND source_name = 'kev'`, cveID).Scan(&hasKeys); err != nil {
		t.Fatalf("read KEV source row: %v", err)
	}
	return hasKeys
}

// newMigrator returns golang-migrate over the embedded migrations for the
// test's database, configured as `cvert-ops migrate` configures it (simple
// query protocol, multi-statement files).
func newMigrator(t *testing.T, tdb *testutil.TestDB) *migrate.Migrate {
	t.Helper()
	m := openMigrator(t, tdb)
	t.Cleanup(func() {
		if srcErr, dbErr := m.Close(); srcErr != nil || dbErr != nil {
			t.Errorf("close migrator: source %v, database %v", srcErr, dbErr)
		}
	})
	return m
}

// openMigrator returns golang-migrate configured as newMigrator configures it,
// which the caller must close.
func openMigrator(t *testing.T, tdb *testutil.TestDB) *migrate.Migrate {
	t.Helper()
	connCfg, err := pgx.ParseConfig(tdb.URL)
	if err != nil {
		t.Fatalf("parse test database URL: %v", err)
	}
	connCfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	db := stdlib.OpenDB(*connCfg)
	src, err := iofs.New(migrations.FS, ".")
	if err != nil {
		_ = db.Close()
		t.Fatalf("migration source: %v", err)
	}
	driver, err := migratepg.WithInstance(db, &migratepg.Config{MultiStatementEnabled: true})
	if err != nil {
		_ = db.Close()
		t.Fatalf("migration driver: %v", err)
	}
	m, err := migrate.NewWithInstance("iofs", src, "postgres", driver)
	if err != nil {
		_ = db.Close()
		t.Fatalf("migrate init: %v", err)
	}
	return m
}

// requireSchemaVersion fails the test unless golang-migrate's schema_migrations
// table records want as the database's version, not dirty.
func requireSchemaVersion(t *testing.T, ctx context.Context, tdb *testutil.TestDB, want int64) {
	t.Helper()
	var version int64
	var dirty bool
	if err := tdb.DB().QueryRowContext(ctx, `SELECT version, dirty FROM schema_migrations`).Scan(&version, &dirty); err != nil {
		t.Fatalf("read schema_migrations: %v", err)
	}
	if version != want || dirty {
		t.Fatalf("schema_migrations = version %d, dirty %v; want version %d, not dirty", version, dirty, want)
	}
}

// upgradeFromBeforeKEVFields builds a database that the KEV adapter ingested
// before it emitted the KEV fields, takes it down to 000065 and applies 000066,
// with golang-migrate, checking the recorded version and the data after each
// step. It returns the KEV cursor the previous binary stored. The merge cannot
// write to a schema without the KEV columns, so the ingest runs at 000066 with
// an adapter that omits the fields, and the step down then removes the columns.
func upgradeFromBeforeKEVFields(t *testing.T, ctx context.Context, tdb *testutil.TestDB, cveID string) json.RawMessage {
	t.Helper()
	notBackfilled := cveKEVState{InKEV: true}

	// The source row has no KEV keys, the cves columns hold their defaults,
	// and the cursor holds the catalogue's version and no patch version.
	runKEVIngest(t, ctx, tdb, func(_ string, client *http.Client) (feed.Adapter, error) {
		return adapterWithoutKEVFields{inner: kev.New(client)}, nil
	})
	if kevSourceHasKEVFields(t, ctx, tdb, cveID) {
		t.Fatal("setup: the KEV source row holds KEV field keys")
	}
	if got := readCVEKEVState(t, ctx, tdb, cveID); got != notBackfilled {
		t.Fatalf("setup: KEV state = %+v, want %+v", got, notBackfilled)
	}
	previousCursor, cur := readKEVCursor(t, ctx, tdb)
	if cur.CatalogVersion != "2026.03.18" || cur.PatchVersion != 0 {
		t.Fatalf("setup: KEV cursor = %+v, want catalog version 2026.03.18 and no patch version", cur)
	}

	latest, err := migrations.LatestVersion()
	if err != nil {
		t.Fatalf("latest migration version: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, int64(latest))

	// At 000065 the columns are gone, and the KEV source row, the cves row and
	// the cursor are as the previous binary left them. The database starts at
	// the latest migration, so it migrates to explicit versions: later
	// migrations come down first.
	m := newMigrator(t, tdb)
	if err := m.Migrate(65); err != nil {
		t.Fatalf("migrate down to 000065: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 65)
	if cols := readKEVColumns(t, ctx, tdb.DB()); len(cols) != 0 {
		t.Fatalf("at 000065: columns %v remain, want none", cols)
	}
	if kevSourceHasKEVFields(t, ctx, tdb, cveID) {
		t.Error("at 000065: the KEV source row holds KEV field keys")
	}
	var inKEV bool
	if err := tdb.DB().QueryRowContext(ctx, `SELECT in_cisa_kev FROM cves WHERE cve_id = $1`, cveID).Scan(&inKEV); err != nil {
		t.Fatalf("at 000065: read %s: %v", cveID, err)
	}
	if !inKEV {
		t.Errorf("at 000065: %s in_cisa_kev = false, want true", cveID)
	}
	assertFeedCursor(t, ctx, tdb.DB(), "kev", string(previousCursor))

	// Applying 000066 adds the columns at their defaults on the existing row
	// and removes the cursor's catalog version.
	if err := m.Migrate(66); err != nil {
		t.Fatalf("migrate up to 000066: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 66)
	if cols := readKEVColumns(t, ctx, tdb.DB()); len(cols) != 3 {
		t.Fatalf("after up: columns %v, want the three KEV columns", cols)
	}
	if got := readCVEKEVState(t, ctx, tdb, cveID); got != notBackfilled {
		t.Errorf("after up: KEV state = %+v, want %+v", got, notBackfilled)
	}
	if _, reset := readKEVCursor(t, ctx, tdb); reset != (kev.Cursor{DateReleased: cur.DateReleased}) {
		t.Errorf("after up: KEV cursor = %+v, want only date released %q", reset, cur.DateReleased)
	}
	return previousCursor
}

// TestCveKevFieldsMigration_BackfillThroughKEVIngest exercises the data path of
// migration 000066 from a database at 000065 that the KEV adapter ingested
// before it emitted the KEV fields: the next KEV run through the ingest handler
// fills the columns, and a later merge from another feed keeps them.
// cve_kev_fields_test.go covers the column definitions and the cursor reset SQL.
func TestCveKevFieldsMigration_BackfillThroughKEVIngest(t *testing.T) {
	t.Parallel()
	const cveID = "CVE-2021-44228" // ransomware use "Known", added 2021-12-10, due 2021-12-24
	backfilled := cveKEVState{InKEV: true, Ransomware: true, DateAdded: "2021-12-10 00:00", DueDate: "2021-12-24 00:00"}

	for _, tc := range []struct {
		name string
		// previousCursorAfterMigration stores the previous binary's cursor over
		// the reset one before the KEV run. During a rolling upgrade, a KEV job
		// of the previous binary can finish after the migration and store its
		// cursor, catalog version included. The upgraded adapter still emits the
		// unchanged catalogue, because that cursor has no patch version.
		previousCursorAfterMigration bool
	}{
		{name: "cursor reset by the migration"},
		{name: "previous binary's cursor stored after the migration", previousCursorAfterMigration: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tdb := testutil.NewTestDB(t)
			ctx := context.Background()

			previousCursor := upgradeFromBeforeKEVFields(t, ctx, tdb, cveID)
			if tc.previousCursorAfterMigration {
				if _, err := tdb.DB().ExecContext(ctx, `UPDATE feed_sync_state SET cursor_json = $1::jsonb WHERE feed_name = 'kev'`, string(previousCursor)); err != nil {
					t.Fatalf("store the previous binary's KEV cursor: %v", err)
				}
			}
			runKEVIngest(t, ctx, tdb, ingest.BuiltInAdapters())

			if got := readCVEKEVState(t, ctx, tdb, cveID); got != backfilled {
				t.Errorf("after a KEV run: KEV state = %+v, want %+v", got, backfilled)
			}
			if !kevSourceHasKEVFields(t, ctx, tdb, cveID) {
				t.Error("after a KEV run: the KEV source row holds no KEV field keys")
			}
			if _, cur := readKEVCursor(t, ctx, tdb); cur.CatalogVersion != "2026.03.18" || cur.PatchVersion == 0 {
				t.Errorf("after the KEV run: cursor = %+v, want catalog version 2026.03.18 and a patch version", cur)
			}

			// A merge from another feed recomputes the row from every source row
			// and keeps the KEV values.
			if err := merge.Ingest(ctx, tdb.Store, testutil.GoldenPatch(t, "mitre", cveID), merge.SourceMITRE); err != nil {
				t.Fatalf("merge MITRE record: %v", err)
			}
			if got := readCVEKEVState(t, ctx, tdb, cveID); got != backfilled {
				t.Errorf("after a MITRE merge: KEV state = %+v, want %+v", got, backfilled)
			}
			var sources int
			if err := tdb.DB().QueryRowContext(ctx, `SELECT count(*) FROM cve_sources WHERE cve_id = $1`, cveID).Scan(&sources); err != nil {
				t.Fatalf("count source rows: %v", err)
			}
			if sources != 2 {
				t.Errorf("%s has %d source rows, want the KEV and MITRE rows", cveID, sources)
			}
		})
	}
}
