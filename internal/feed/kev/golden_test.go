// ABOUTME: Golden file test for the KEV adapter using captured real CISA catalog.
// ABOUTME: Catches upstream schema drift and verifies KEV-specific patch fields.
package kev_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/kev"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestFetch_GoldenFiles(t *testing.T) {
	goldenDir := filepath.Join("testdata", "golden")
	if _, err := os.Stat(filepath.Join(goldenDir, "catalog.json")); err != nil {
		t.Fatalf("golden fixture missing: %v", err)
	}

	catalogData, err := os.ReadFile(filepath.Join(goldenDir, "catalog.json"))
	if err != nil {
		t.Fatalf("read catalog fixture: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(catalogData)
	}))
	t.Cleanup(srv.Close)

	client := &http.Client{
		Transport: testutil.NewURLRewriteTransport(
			"https://www.cisa.gov",
			srv.URL,
			http.DefaultTransport,
		),
	}

	adapter := kev.New(client)

	result, err := adapter.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}

	if !result.LastPage {
		t.Error("KEV should always return LastPage=true")
	}

	if len(result.Patches) == 0 {
		t.Fatal("expected non-zero patches from golden catalog")
	}

	// Verify KEV-specific fields on every patch.
	for i, p := range result.Patches {
		if p.CVEID == "" {
			t.Errorf("patch[%d]: empty CVEID", i)
		}
		if p.InCISAKEV == nil || !*p.InCISAKEV {
			t.Errorf("patch[%d] (%s): InCISAKEV should be true (got nil=%v)", i, p.CVEID, p.InCISAKEV == nil)
		}
		if p.VendorEnrichment == nil {
			t.Errorf("patch[%d] (%s): VendorEnrichment should be non-nil", i, p.CVEID)
		} else if len(p.VendorEnrichment.Data) == 0 {
			t.Errorf("patch[%d] (%s): VendorEnrichment.Data should be non-empty", i, p.CVEID)
		}
	}

	assertGoldenKEVFields(t, result.Patches)

	t.Logf("parsed %d KEV patches from golden catalog", len(result.Patches))
}

// assertGoldenKEVFields checks ransomware use, date added and due date on every
// patch against the values in testdata/golden/catalog.json.
func assertGoldenKEVFields(t *testing.T, patches []feed.CanonicalPatch) {
	t.Helper()

	type kevFields struct {
		ransomware bool
		added      string
		due        string
	}
	want := map[string]kevFields{
		"CVE-2026-3909":  {false, "2026-03-13", "2026-03-27"},
		"CVE-2026-21510": {false, "2026-02-10", "2026-03-03"},
		"CVE-2025-14174": {false, "2025-12-12", "2026-01-02"},
		"CVE-2024-23897": {true, "2024-08-19", "2024-09-09"},
		"CVE-2024-27198": {true, "2024-03-07", "2024-03-28"},
		"CVE-2023-23752": {false, "2024-01-08", "2024-01-29"},
		"CVE-2022-46169": {false, "2023-02-16", "2023-03-09"},
		"CVE-2021-44228": {true, "2021-12-10", "2021-12-24"},
		"CVE-2017-5638":  {true, "2021-11-03", "2022-05-03"},
		"CVE-2018-7600":  {true, "2021-11-03", "2022-05-03"},
	}
	if len(patches) != len(want) {
		t.Fatalf("got %d patches, want %d", len(patches), len(want))
	}

	utcMidnight := func(date string) time.Time {
		d, err := time.Parse(time.DateOnly, date)
		if err != nil {
			t.Fatalf("bad expected date %q: %v", date, err)
		}
		return d
	}

	for _, p := range patches {
		w, ok := want[p.CVEID]
		if !ok {
			t.Errorf("%s: unexpected CVE in golden output", p.CVEID)
			continue
		}
		if p.KEVRansomwareUse == nil || *p.KEVRansomwareUse != w.ransomware {
			t.Errorf("%s: KEVRansomwareUse = %v, want %v", p.CVEID, p.KEVRansomwareUse, w.ransomware)
		}
		for _, f := range []struct {
			name string
			got  *time.Time
			want string
		}{
			{"KEVDateAdded", p.KEVDateAdded, w.added},
			{"KEVDueDate", p.KEVDueDate, w.due},
		} {
			if f.got == nil {
				t.Errorf("%s: %s = nil, want %s", p.CVEID, f.name, f.want)
				continue
			}
			if !f.got.Equal(utcMidnight(f.want)) || f.got.Location() != time.UTC {
				t.Errorf("%s: %s = %v, want %s 00:00 UTC", p.CVEID, f.name, *f.got, f.want)
			}
		}
	}
}
