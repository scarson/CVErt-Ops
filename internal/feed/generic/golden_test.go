// ABOUTME: Golden tests for the vendor feed presets: each replays a captured index and documents from the vendor.
// ABOUTME: Catches upstream format drift (index layout, CSAF fields) that hand-written fixtures cannot.
package generic

import (
	"context"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/feed"
)

// Captured 2026-12-10 (Cisco 2026-12-12) from each preset's URL with the
// project User-Agent. Each index is trimmed to a few entries; docs/ mirrors the
// vendor's paths for the documents those entries list.
const goldenDir = "testdata/golden"

// goldenAdvisory is what one captured document must produce.
type goldenAdvisory struct {
	cves   []string
	scored bool // every CVE carries a CVSS score
	// descriptionHas, when set, is text every CVE's description contains:
	// it shows which of the document's texts became the description.
	descriptionHas string
}

var goldenPresets = map[string]map[string]goldenAdvisory{
	"paloalto": {
		"CVE-2026-0250": {cves: []string{"CVE-2026-0250"}, scored: true},
		"CVE-2026-0331": {cves: []string{"CVE-2026-0331"}, scored: true},
		// A PAN-SA bulletin lists third-party CVEs without scores.
		"PAN-SA-2026-0005": {cves: []string{
			"CVE-2022-32149", "CVE-2023-36661", "CVE-2024-2961", "CVE-2024-33599", "CVE-2024-33600", "CVE-2024-33601",
			"CVE-2024-33602", "CVE-2025-49844", "CVE-2026-31431", "CVE-2026-35385", "CVE-2026-43284", "CVE-2026-98432",
		}},
	},
	// Cisco's vulnerabilities carry no description note: a one-CVE advisory
	// takes the document summary, and a bulletin's CVEs their own titles.
	// An informational notice names no CVEs and yields nothing.
	"cisco": {
		"cisco-sa-vmanage-xss-ZqkhP9W9": {cves: []string{"CVE-2026-20108"}, scored: true,
			descriptionHas: "A vulnerability in the web-based management interface of Cisco Catalyst SD-WAN Manager"},
		"cisco-sa-nginx-nov-2026-e8jska2s": {cves: []string{
			"CVE-2026-123633", "CVE-2026-113425", "CVE-2026-121810", "CVE-2026-123007", "CVE-2026-123634",
		}, scored: true},
		"cisco-sa-notice-j8koP0jH": {},
	},
	"schneider": {
		"SEVD-2026-341-01": {cves: []string{"CVE-2026-127148"}, scored: true},
		"SEVD-2026-342-01": {cves: []string{"CVE-2026-111497"}, scored: true},
	},
	"hpe-aruba": {
		"HPESBNW05198": {cves: []string{"CVE-2026-114938"}, scored: true},
		"HPESBNW05199": {cves: []string{"CVE-2026-123007", "CVE-2026-123633"}, scored: true},
	},
	"siemens": {
		"SSA-008010": {cves: []string{"CVE-2026-137897"}, scored: true},
		"SSA-100665": {cves: []string{"CVE-2026-136161", "CVE-2026-136162"}, scored: true},
	},
	"cisa-ics": {
		"ICSA-26-342-08": {cves: []string{"CVE-2026-124981"}, scored: true},
		"ICSA-26-342-09": {cves: []string{"CVE-2026-135278"}, scored: true},
	},
	"oracle": {
		"CVE-2026-35273csaf": {cves: []string{"CVE-2026-35273"}, scored: true},
		"cve-2026-91403csaf": {cves: []string{"CVE-2026-91403"}, scored: true},
	},
	// Fortinet repeats each CVE once per product; each document is one patch.
	"fortinet": {
		"FG-IR-26-290": {cves: []string{"CVE-2026-147577"}, scored: true},
		"FG-IR-26-292": {cves: []string{"CVE-2026-149134"}, scored: true},
	},
}

// goldenVendor serves a preset's captured index and documents over TLS,
// rewriting the vendor's origin in the index to the test server's.
func goldenVendor(t *testing.T, preset Config) (*httptest.Server, Config) {
	t.Helper()
	dir := filepath.Join(goldenDir, preset.Name)
	indexes, err := filepath.Glob(filepath.Join(dir, "index.*"))
	require.NoError(t, err)
	require.Len(t, indexes, 1, "one captured index per preset")
	indexBody, err := os.ReadFile(indexes[0])
	require.NoError(t, err)

	vendorURL, err := url.Parse(preset.URL)
	require.NoError(t, err)
	vendorOrigin := "https://" + vendorURL.Host

	// fs.FS rejects names outside its root, so a request path cannot leave docs/.
	docs := os.DirFS(filepath.Join(dir, "docs"))
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == vendorURL.Path {
			_, _ = io.WriteString(w, strings.ReplaceAll(string(indexBody), vendorOrigin, srv.URL))
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		if !fs.ValidPath(name) {
			http.NotFound(w, r)
			return
		}
		http.ServeFileFS(w, r, docs, name) //nolint:gosec // G703: name passed fs.ValidPath and docs is an os.DirFS root, which cannot reach outside testdata

	}))
	t.Cleanup(srv.Close)

	cfg := preset
	cfg.URL = strings.Replace(preset.URL, vendorOrigin, srv.URL, 1)
	cfg.CSAF.DocumentPrefix = strings.Replace(preset.CSAF.DocumentPrefix, vendorOrigin, srv.URL, 1)
	cfg.RateLimit = 1000
	require.NoError(t, cfg.Validate())
	return srv, cfg
}

func TestGolden_Presets(t *testing.T) {
	t.Parallel()
	presets, err := Presets()
	require.NoError(t, err)
	require.Len(t, presets, len(goldenPresets), "every preset has a golden test")

	for _, preset := range presets {
		want, ok := goldenPresets[preset.Name]
		require.True(t, ok, "no golden expectations for preset %s", preset.Name)
		t.Run(preset.Name, func(t *testing.T) {
			t.Parallel()
			srv, cfg := goldenVendor(t, preset)
			a := NewAdapter(&cfg, srv.Client())

			var patches []feed.CanonicalPatch
			var cursor []byte
			for i := 0; ; i++ {
				require.Less(t, i, 20, "walk did not finish")
				res, err := a.Fetch(context.Background(), cursor)
				require.NoError(t, err)
				assert.Equal(t, preset.Name, res.SourceMeta.SourceName)
				patches = append(patches, res.Patches...)
				cursor = res.NextCursor
				if res.LastPage {
					break
				}
			}

			wantCount := 0
			for trackingID, adv := range want {
				for _, cve := range adv.cves {
					wantCount++
					var p *feed.CanonicalPatch
					for i := range patches {
						if patches[i].SourceID == trackingID+":"+cve {
							p = &patches[i]
						}
					}
					if !assert.NotNil(t, p, "no patch for %s in %s", cve, trackingID) {
						continue
					}
					assert.Equal(t, cve, p.CVEID)
					if assert.NotNil(t, p.DescriptionPrimary, "%s: description", cve) {
						assert.NotEmpty(t, strings.TrimSpace(*p.DescriptionPrimary), "%s: description", cve)
						assert.Contains(t, *p.DescriptionPrimary, adv.descriptionHas, "%s: description", cve)
					}
					if adv.scored {
						assert.True(t, p.CVSSv3Score != nil || p.CVSSv4Score != nil, "%s: CVSS score", cve)
					}
					assert.NotNil(t, p.DateModified, "%s: date modified", cve)
					assert.NotEmpty(t, p.RawPayload, "%s: raw payload", cve)
				}
			}
			assert.Len(t, patches, wantCount, "one patch per CVE per document")

			// The documents are now in the ledger: a second run fetches none.
			res, err := a.Fetch(context.Background(), cursor)
			require.NoError(t, err)
			assert.Empty(t, res.Patches)
			assert.True(t, res.LastPage)
		})
	}
}
