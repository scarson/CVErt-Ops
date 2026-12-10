// ABOUTME: Upgrade test for migration 000066: a database ingested by the KEV adapter without the KEV fields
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

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/kev"
	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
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

// TestCveKevFieldsMigration_BackfillThroughKEVIngest exercises the data path of
// migration 000066. The test database is already at 000066, so re-applying the
// up file leaves the columns as they are (ADD COLUMN IF NOT EXISTS); the test
// covers the backfill when the previous binary's KEV cursor is stored after the
// migration, and cve_kev_fields_test.go covers the column changes.
func TestCveKevFieldsMigration_BackfillThroughKEVIngest(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID = "CVE-2021-44228" // ransomware use "Known", added 2021-12-10, due 2021-12-24
	notBackfilled := cveKEVState{InKEV: true}
	backfilled := cveKEVState{InKEV: true, Ransomware: true, DateAdded: "2021-12-10 00:00", DueDate: "2021-12-24 00:00"}

	// A database the KEV adapter ingested before it emitted the KEV fields: the
	// source row has no KEV keys, the cves columns hold their defaults, and the
	// cursor holds the catalogue's version.
	runKEVIngest(t, ctx, tdb, func(_ string, client *http.Client) (feed.Adapter, error) {
		return adapterWithoutKEVFields{inner: kev.New(client)}, nil
	})
	var hasKeys bool
	if err := tdb.DB().QueryRowContext(ctx, `SELECT normalized_json ?| array['kev_ransomware_use', 'kev_date_added', 'kev_due_date']
		FROM cve_sources WHERE cve_id = $1 AND source_name = 'kev'`, cveID).Scan(&hasKeys); err != nil {
		t.Fatalf("read KEV source row: %v", err)
	}
	if hasKeys {
		t.Fatal("setup: the KEV source row holds KEV field keys")
	}
	if got := readCVEKEVState(t, ctx, tdb, cveID); got != notBackfilled {
		t.Fatalf("setup: KEV state = %+v, want %+v", got, notBackfilled)
	}
	readCursor := func() (json.RawMessage, kev.Cursor) {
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
	previousCursor, cur := readCursor()
	if cur.CatalogVersion != "2026.03.18" || cur.PatchVersion != 0 {
		t.Fatalf("setup: KEV cursor = %+v, want catalog version 2026.03.18 and no patch version", cur)
	}

	runMigrationFile(t, ctx, tdb.DB(), "000066_cve_kev_fields.up.sql")

	// During a rolling upgrade, a KEV job of the previous binary can finish
	// after the migration and store its cursor, catalog version included, over
	// the reset one. The upgraded adapter still emits the unchanged catalogue,
	// because that cursor has no patch version.
	if _, err := tdb.DB().ExecContext(ctx, `UPDATE feed_sync_state SET cursor_json = $1::jsonb WHERE feed_name = 'kev'`, string(previousCursor)); err != nil {
		t.Fatalf("store the previous binary's KEV cursor: %v", err)
	}
	runKEVIngest(t, ctx, tdb, ingest.NewAdapter)

	if got := readCVEKEVState(t, ctx, tdb, cveID); got != backfilled {
		t.Errorf("after a KEV run: KEV state = %+v, want %+v", got, backfilled)
	}
	if _, cur := readCursor(); cur.CatalogVersion != "2026.03.18" || cur.PatchVersion == 0 {
		t.Errorf("after the KEV run: cursor = %+v, want catalog version 2026.03.18 and a patch version", cur)
	}

	// A merge from another feed recomputes the row from every source row and
	// keeps the KEV values.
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
}
