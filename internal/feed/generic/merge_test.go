// ABOUTME: Integration tests merging vendor preset patches into Postgres through the real merge pipeline.
// ABOUTME: Includes a live check of every preset against its vendor, run only when CVERTOPS_LIVE_PRESETS=1.
package generic

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestMain(m *testing.M) { os.Exit(testutil.Run(m)) }

// mergeWalk pages through one run of a and merges every patch.
func mergeWalk(t *testing.T, ctx context.Context, db *testutil.TestDB, a *Adapter, cursor json.RawMessage) (int, json.RawMessage) {
	t.Helper()
	merged := 0
	for i := 0; ; i++ {
		require.Less(t, i, 50, "walk did not finish")
		res, err := a.Fetch(ctx, cursor)
		require.NoError(t, err)
		for _, p := range res.Patches {
			require.NoError(t, merge.Ingest(ctx, db.Store, p, res.SourceMeta.SourceName), "merge %s", p.CVEID)
			merged++
		}
		cursor = res.NextCursor
		if res.LastPage {
			return merged, cursor
		}
	}
}

func TestMerge_PaloAltoGolden(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	preset, ok := Preset("paloalto")
	require.True(t, ok)
	srv, cfg := goldenVendor(t, preset)
	a := NewAdapter(&cfg, srv.Client())

	merged, _ := mergeWalk(t, ctx, db, a, nil)
	require.Equal(t, 14, merged)

	// One cve_sources row per CVE per document. The PAN-SA bulletin names 12
	// CVEs; merge must keep each under its own CVE, not move one row between
	// them (bindAdvisoryToCVE moves a (source_name, source_id) pair found under
	// another CVE).
	rows, err := db.DB().QueryContext(ctx,
		`SELECT cve_id, source_id FROM cve_sources WHERE source_name = 'paloalto' ORDER BY cve_id`)
	require.NoError(t, err)
	defer rows.Close() //nolint:errcheck
	got := map[string]string{}
	for rows.Next() {
		var cveID, sourceID string
		require.NoError(t, rows.Scan(&cveID, &sourceID))
		got[cveID] = sourceID
	}
	require.NoError(t, rows.Err())
	assert.Len(t, got, 14)
	assert.Equal(t, "PAN-SA-2026-0005:CVE-2024-2961", got["CVE-2024-2961"])
	assert.Equal(t, "CVE-2026-0250:CVE-2026-0250", got["CVE-2026-0250"])

	// The vendor's description and score reach the canonical record.
	var desc string
	var score *float64
	require.NoError(t, db.DB().QueryRowContext(ctx,
		`SELECT description_primary, COALESCE(cvss_v4_score, cvss_v3_score) FROM cves WHERE cve_id = 'CVE-2026-0250'`).Scan(&desc, &score))
	assert.NotEmpty(t, desc)
	assert.NotNil(t, score)
}

// assertRawPayloadStored checks that the merge stored the raw payload for
// cveID, with the unstorable text's surroundings, rather than dropping it.
func assertRawPayloadStored(t *testing.T, ctx context.Context, db *testutil.TestDB, cveID string) {
	t.Helper()
	var payload string
	require.NoError(t, db.DB().QueryRowContext(ctx,
		"SELECT payload::text FROM cve_raw_payloads WHERE cve_id = $1", cveID).Scan(&payload),
		"raw payload row for %s", cveID)
	assert.Contains(t, payload, "bad")
	assert.Contains(t, payload, "value")
}

// unstorableText are JSON string contents Go decodes without error and
// Postgres jsonb rejects; a raw payload holding one would fail the merge and
// stop the feed at that page.
var unstorableText = map[string]string{
	"escaped NUL":         `bad\u0000value`,
	"invalid UTF-8":       "bad\xff\xfevalue",
	"unpaired surrogate":  `bad\ud800value`,
	"reversed surrogates": `bad\udc00\ud800value`,
}

func TestMerge_UnstorableTextInCSAFDoesNotStopTheFeed(t *testing.T) {
	t.Parallel()
	for name, text := range unstorableText {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			db := testutil.NewTestDB(t)
			site := newVendorSite(t)
			site.set("a.json,2026-12-01T00:00:00Z\n", map[string]string{"/csaf/a.json": `{
				"document": {"tracking": {"id": "A", "status": "final"}},
				"vulnerabilities": [{"cve": "CVE-2026-0001", "x_vendor": "` + text + `",
					"notes": [{"category": "description", "text": "about ` + text + `"}]}]}`})
			merged, _ := mergeWalk(t, ctx, db, site.adapter(csafIndexChangesCSV, nil), nil)
			assert.Equal(t, 1, merged)
			assertRawPayloadStored(t, ctx, db, "CVE-2026-0001")
		})
	}
}

func TestMerge_UnstorableTextInJSONRawPayloadDoesNotStopTheFeed(t *testing.T) {
	t.Parallel()
	for name, text := range unstorableText {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			db := testutil.NewTestDB(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"items": [{"cve": "CVE-2026-0001", "note": "`+text+`"}]}`)
			}))
			t.Cleanup(srv.Close)
			cfg := &Config{
				Name: "scanner", URL: srv.URL, Format: "json", RateLimit: 1000, Timeout: "5s",
				Mapping: MappingConfig{Root: "items", Fields: map[string]string{"cve_id": "cve", "description": "note", "raw_payload": "@this"}},
			}
			require.NoError(t, cfg.Validate())
			merged, _ := mergeWalk(t, ctx, db, NewAdapter(cfg, srv.Client()), nil)
			assert.Equal(t, 1, merged)
			assertRawPayloadStored(t, ctx, db, "CVE-2026-0001")
		})
	}
}

// TestLive_PresetsAgainstVendors fetches the first page of every preset from
// its vendor and merges it. It needs network access and is skipped unless
// CVERTOPS_LIVE_PRESETS=1.
func TestLive_PresetsAgainstVendors(t *testing.T) {
	if os.Getenv("CVERTOPS_LIVE_PRESETS") != "1" {
		t.Skip("set CVERTOPS_LIVE_PRESETS=1 to fetch from the vendors")
	}
	presets, err := Presets()
	require.NoError(t, err)
	client, err := feed.BuildFeedClient(2*time.Minute, 0)
	require.NoError(t, err)

	for _, preset := range presets {
		t.Run(preset.Name, func(t *testing.T) {
			ctx := context.Background()
			db := testutil.NewTestDB(t)
			cfg := preset
			cfg.CSAF.DocumentsPerPage = 3
			cfg.CSAF.PatchesPerPage = 50
			a := NewAdapter(&cfg, client)

			res, err := a.Fetch(ctx, nil)
			require.NoError(t, err)
			require.NotEmpty(t, res.Patches, "first page holds patches")
			described, scored := 0, 0
			for _, p := range res.Patches {
				require.NoError(t, merge.Ingest(ctx, db.Store, p, cfg.Name), "merge %s", p.CVEID)
				if p.DescriptionPrimary != nil && *p.DescriptionPrimary != "" {
					described++
				}
				if p.CVSSv3Score != nil || p.CVSSv4Score != nil {
					scored++
				}
			}
			t.Logf("%s: %d patches, %d described, %d scored, last page %v, cursor %d bytes",
				cfg.Name, len(res.Patches), described, scored, res.LastPage, len(res.NextCursor))
			assert.Positive(t, described)
		})
	}
}
