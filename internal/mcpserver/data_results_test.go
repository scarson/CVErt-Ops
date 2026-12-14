// ABOUTME: Tests of the search, advisory and fix-status results: projections, nulls, cleaning, links,
// ABOUTME: the fixed order of list cuts, and the fix-status inventory cut that keeps every release.
package mcpserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// jsonOK answers every request with v as a 200 JSON body.
func jsonOK(t *testing.T, v any) http.Handler {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return jsonResponse(http.StatusOK, string(b))
}

func testDataResults(t *testing.T) {
	t.Run("search entry projection", func(t *testing.T) {
		t.Parallel()
		desc := "[click](https://evil.example) <b>Heap</b> overflow\u202e"
		v3, epss := 9.8, 0.42
		body := gen.ListCVEsBody{Items: []gen.CVEItem{{CveId: "CVE-2026-0001", DescriptionPrimary: &desc, CvssV3Score: &v3,
			EpssScore: &epss, InCisaKev: true, DateModified: time.Date(2026, 12, 1, 8, 0, 0, 0, time.FixedZone("x", 3600))}}}
		c, _ := newTestCatalog(t)
		got := decodeObject(t, resultText(t, callToolArgs(t, connect(t, c, dataCall(t, jsonOK(t, body))), ToolSearchAdvisories, nil)))
		e := got["items"].([]any)[0].(map[string]any)
		want := map[string]any{"id": "CVE-2026-0001", "url": "https://cvert.example.test/cves/CVE-2026-0001", "status": nil,
			"severity": nil, "cvss_v3": 9.8, "cvss_v4": nil, "epss": 0.42, "in_cisa_kev": true, "exploit_available": false,
			"modified": "2026-12-01T07:00:00Z", "summary": "click Heap overflow", "summary_truncated": false}
		for k, w := range want {
			if v, present := e[k]; !present || v != w {
				t.Errorf("%s = %v (present %v), want %v", k, v, present, w)
			}
		}
		if _, present := got["next_cursor"]; present {
			t.Error("next_cursor present on the last page")
		}
	})

	t.Run("advisory projection and an ID that is not a CVE ID", func(t *testing.T) {
		t.Parallel()
		var path string
		la := "1.2.1.2-jre17"
		desc := "<script>x</script>Bad"
		added := gen.CVEDetail{CveId: "GHSA-jfh8-c2jp-5v3q", DescriptionPrimary: &desc, CweIds: []string{"CWE-502"},
			AffectedPackages: []gen.AffectedPackageResponse{{Ecosystem: "Maven", PackageName: "com.example:core", Introduced: strPtr("0"), LastAffected: &la}},
			DateModified:     time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			jsonOK(t, added).ServeHTTP(w, r)
		})
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, h)), ToolGetAdvisory, map[string]any{"id": "GHSA-jfh8-c2jp-5v3q"})
		got := decodeObject(t, resultText(t, res))
		if path != "/api/v1/cves/GHSA-jfh8-c2jp-5v3q" || res.IsError {
			t.Fatalf("requested %s (error %v)", path, res.IsError)
		}
		if _, present := got["cve_ids"]; present {
			t.Error("the result has cve_ids, which the detail endpoint does not give")
		}
		if got["description"] != "xBad" || got["kev_date_added"] != nil || got["published"] != nil {
			t.Errorf("description %v, kev_date_added %v, published %v", got["description"], got["kev_date_added"], got["published"])
		}
		pkg := got["affected_packages"].([]any)[0].(map[string]any)
		if pkg["package"] != "com.example:core" || pkg["last_affected"] != "1.2.1.2-jre17" || pkg["fixed"] != nil || pkg["introduced"] != "0" {
			t.Errorf("package range = %v", pkg)
		}
	})

	t.Run("advisory lists are capped, then cut references first", func(t *testing.T) {
		t.Parallel()
		d := gen.CVEDetail{CveId: "CVE-2026-0002", DateModified: time.Now()}
		for i := range 60 {
			d.AffectedPackages = append(d.AffectedPackages, gen.AffectedPackageResponse{Ecosystem: "npm", PackageName: fmt.Sprintf("p%d", i)})
			d.AffectedCpeMatches = append(d.AffectedCpeMatches, gen.CPEMatchResponse{Cpe: fmt.Sprintf("cpe:2.3:a:v:p%d:*:*:*:*:*:*:*:*", i)})
		}
		for i := range 25 {
			d.CnaAffected = append(d.CnaAffected, gen.CNAAffectedResponse{Vendor: strPtr("v"), Versions: make([]gen.CNAVersionResponse, 30)})
			// References large enough that not all twenty fit.
			d.References = append(d.References, gen.ReferenceResponse{Url: fmt.Sprintf("https://example.test/%d/%s", i, strings.Repeat("r", 4_000)), Tags: []string{}})
		}
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, jsonOK(t, d))), ToolGetAdvisory, map[string]any{"id": "CVE-2026-0002"})
		text := resultText(t, res)
		got := decodeObject(t, text)
		count := func(list string) int { return len(got[list].([]any)) }
		if count("affected_packages") != 50 || got["affected_packages_omitted"] != float64(10) ||
			count("cpe_matches") != 50 || got["cpe_matches_omitted"] != float64(10) ||
			count("cna_affected") != 20 || got["cna_affected_omitted"] != float64(5) {
			t.Errorf("lists %d/%v, %d/%v, %d/%v; want 50/10, 50/10, 20/5", count("affected_packages"), got["affected_packages_omitted"],
				count("cpe_matches"), got["cpe_matches_omitted"], count("cna_affected"), got["cna_affected_omitted"])
		}
		if cna := got["cna_affected"].([]any)[0].(map[string]any); len(cna["versions"].([]any)) != 20 || cna["versions_omitted"] != float64(10) {
			t.Errorf("CNA entry versions %d, omitted %v; want 20, 10", len(cna["versions"].([]any)), cna["versions_omitted"])
		}
		refs := count("references")
		if refs == 0 || refs >= 20 || int(got["references_omitted"].(float64))+refs != 25 {
			t.Errorf("references %d, omitted %v; want only some of 25 kept", refs, got["references_omitted"])
		}
		if n := utf16Len(text); res.IsError || n > ResultBudget {
			t.Errorf("error %v, %d characters", res.IsError, n)
		}
	})

	t.Run("fix status keeps every release, an explaining entry and whole packages", func(t *testing.T) {
		t.Parallel()
		fs := gen.CVEFixStatus{CveId: "CVE-2026-0003", SourcesUnavailable: []gen.CVEFixStatusSourcesUnavailable{}}
		long := strings.Repeat("n", 300)
		for r := range 12 {
			rel := gen.CVEFixStatusRelease{Ecosystem: fmt.Sprintf("Ubuntu:Pro:FIPS-updates:%02d.04:LTS", r),
				Status: gen.CVEFixStatusReleaseStatusAffectedNoFix, ListsFixesOnly: r%2 == 0}
			// Fixed packages first by name; the entry that explains the status comes last.
			for p := range 30 {
				rel.Packages = append(rel.Packages, gen.CVEFixStatusPackage{Name: fmt.Sprintf("a%02d-%s", p, long),
					PackageKind: gen.CVEFixStatusPackagePackageKindSource, Source: gen.CVEFixStatusPackageSourceOsv,
					Status: gen.CVEFixStatusPackageStatusFixed, FixedVersion: strPtr("1.0"), AdvisoryIds: []string{}})
			}
			// One package with statements from two sources.
			for _, src := range []gen.CVEFixStatusPackageSource{gen.CVEFixStatusPackageSourceOsv, gen.CVEFixStatusPackageSourceRedhat} {
				rel.Packages = append(rel.Packages, gen.CVEFixStatusPackage{Name: "zz-two-sources", PackageKind: gen.CVEFixStatusPackagePackageKindUnknown,
					Source: src, Status: gen.CVEFixStatusPackageStatusFixed, FixedVersion: strPtr("2.0"), AdvisoryIds: []string{}})
			}
			rel.Packages = append(rel.Packages, gen.CVEFixStatusPackage{Name: "zzz-unfixed", PackageKind: gen.CVEFixStatusPackagePackageKindSource,
				Source: gen.CVEFixStatusPackageSourceOsv, Status: gen.CVEFixStatusPackageStatusAffectedNoFix, AdvisoryIds: []string{}})
			fs.Releases = append(fs.Releases, rel)
		}
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, jsonOK(t, fs))), ToolGetFixStatus, map[string]any{"cve_id": "CVE-2026-0003"})
		text := resultText(t, res)
		got := decodeObject(t, text)
		if res.IsError || utf16Len(text) > ResultBudget {
			t.Fatalf("error %v, %d characters: %.300s", res.IsError, utf16Len(text), text)
		}
		releases := got["releases"].([]any)
		if len(releases) != 12 {
			t.Fatalf("%d releases, want all 12", len(releases))
		}
		omittedTotal := 0
		for i, e := range releases {
			rel := e.(map[string]any)
			pkgs := rel["packages"].([]any)
			if rel["ecosystem"] != fmt.Sprintf("Ubuntu:Pro:FIPS-updates:%02d.04:LTS", i) || rel["package_entry_count"] != float64(33) ||
				rel["lists_fixes_only"] != (i%2 == 0) {
				t.Errorf("release %d summary = %v", i, rel)
			}
			if int(rel["packages_omitted"].(float64))+len(pkgs) != 33 {
				t.Errorf("release %d: %d kept + %v omitted != 33", i, len(pkgs), rel["packages_omitted"])
			}
			omittedTotal += int(rel["packages_omitted"].(float64))
			explained, twoSources := false, 0
			for _, p := range pkgs {
				pkg := p.(map[string]any)
				if pkg["package_kind"] == nil || pkg["source"] == nil {
					t.Errorf("release %d: entry without package_kind or source: %v", i, pkg)
				}
				if pkg["status"] == "affected_no_fix" {
					explained = true
				}
				if pkg["name"] == "zz-two-sources" {
					twoSources++
				}
			}
			if !explained {
				t.Errorf("release %d: no entry explains its status affected_no_fix", i)
			}
			if twoSources == 1 {
				t.Errorf("release %d: one of a package's two statements kept alone", i)
			}
		}
		if omittedTotal == 0 || got["packages_omitted_total"] != float64(omittedTotal) {
			t.Errorf("packages_omitted_total %v, sum %d; want a cut counted at the root", got["packages_omitted_total"], omittedTotal)
		}
	})

	t.Run("fix status whose release summaries alone do not fit", func(t *testing.T) {
		t.Parallel()
		fs := gen.CVEFixStatus{CveId: "CVE-2026-0004", SourcesUnavailable: []gen.CVEFixStatusSourcesUnavailable{}}
		for r := range 400 {
			fs.Releases = append(fs.Releases, gen.CVEFixStatusRelease{Ecosystem: fmt.Sprintf("Debian:%d-%s", r, strings.Repeat("x", 60)),
				Status: gen.CVEFixStatusReleaseStatusFixed, Packages: []gen.CVEFixStatusPackage{}})
		}
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, jsonOK(t, fs))), ToolGetFixStatus, map[string]any{"cve_id": "CVE-2026-0004"})
		got := decodeObject(t, resultText(t, res))
		if !res.IsError || got["kind"] != kindResultTooLarge || !strings.Contains(got["message"].(string), "400 releases") {
			t.Errorf("result %v, want result_too_large naming 400 releases", got)
		}
		if _, present := got["releases"]; present {
			t.Error("a partial inventory was returned")
		}
	})
}
