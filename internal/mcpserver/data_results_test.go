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

	"github.com/modelcontextprotocol/go-sdk/mcp"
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

	t.Run("a CNA entry cut past its default keeps the omitted count the description warns on", func(t *testing.T) {
		t.Parallel()
		unaffected, affected := "unaffected", "affected"
		versions := make([]gen.CNAVersionResponse, 0, 25)
		for i := range 24 {
			v := fmt.Sprintf("1.%d", i)
			versions = append(versions, gen.CNAVersionResponse{Version: &v, Status: &unaffected})
		}
		// The one affected version is past the 20 the tool shows.
		last := "9.9"
		versions = append(versions, gen.CNAVersionResponse{Version: &last, Status: &affected})
		d := gen.CVEDetail{CveId: "CVE-2026-0005", DateModified: time.Now(),
			CnaAffected: []gen.CNAAffectedResponse{{Vendor: strPtr("v"), Product: strPtr("p"), DefaultStatus: &unaffected, Versions: versions}}}
		c, _ := newTestCatalog(t)
		got := decodeObject(t, resultText(t, callToolArgs(t, connect(t, c, dataCall(t, jsonOK(t, d))), ToolGetAdvisory, map[string]any{"id": "CVE-2026-0005"})))
		cna := got["cna_affected"].([]any)[0].(map[string]any)
		if cna["default_status"] != "unaffected" || len(cna["versions"].([]any)) != advisoryMaxCNAVersions || cna["versions_omitted"] != float64(5) {
			t.Fatalf("CNA entry = %v, want the default, 20 versions and 5 omitted", cna)
		}
		if strings.Contains(fmt.Sprint(cna["versions"]), "9.9") {
			t.Fatal("the affected version past the cut is shown; the test no longer covers the cut")
		}
		desc := findTool(t, c.Offered(Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "full"}), ToolGetAdvisory).Description
		if !strings.Contains(desc, "When versions_omitted is greater than 0, this tool left versions out, and a version not shown must never be classified from default_status") {
			t.Error("the description does not forbid classifying an unlisted version from default_status after a cut")
		}
	})

	t.Run("an advisory ID of the schema's longest length is read", func(t *testing.T) {
		t.Parallel()
		id := strings.Repeat("A", advisoryMaxID)
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, jsonOK(t, gen.CVEDetail{CveId: id, DateModified: time.Now()}))), ToolGetAdvisory, map[string]any{"id": id})
		if got := decodeObject(t, resultText(t, res)); res.IsError || got["id"] != id {
			t.Errorf("result %v (error %v), want the record", got, res.IsError)
		}
	})

	t.Run("a single search entry that fits whole is not marked cut", func(t *testing.T) {
		t.Parallel()
		page := searchResult{Items: []searchEntry{{ID: "CVE-2026-0006", Summary: "short", Modified: "2026-12-01T00:00:00Z"}}}
		got := decodeObject(t, resultText(t, func() *mcp.CallToolResult { r, _ := fitOneSearchEntry(page); return r }()))
		e := got["items"].([]any)[0].(map[string]any)
		if e["summary"] != "short" || e["summary_truncated"] != false {
			t.Errorf("entry = %v, want the whole summary and summary_truncated false", e)
		}
		// A page with no entry that is over the budget is a bounded error, not an index panic.
		huge := strings.Repeat("c", ResultBudget)
		if r, _ := fitOneSearchEntry(searchResult{Items: []searchEntry{}, NextCursor: &huge}); !r.IsError {
			t.Error("an over-budget page with no entry was not refused")
		}
	})

	t.Run("an ordinary empty search page is returned unchanged", func(t *testing.T) {
		t.Parallel()
		next := "at-1"
		page := searchResult{Items: []searchEntry{}, NextCursor: &next}
		res, out := fitOneSearchEntry(page)
		want, _ := json.Marshal(page)
		if res.IsError || out != outcomeOK || resultText(t, res) != string(want) {
			t.Errorf("error %v, outcome %v, text %s; want %s", res.IsError, out, resultText(t, res), want)
		}
	})

	t.Run("one entry that fits whole only with the shorter flag gets a shortened summary", func(t *testing.T) {
		t.Parallel()
		entry := searchEntry{ID: "CVE-2026-0011", URL: "https://cvert.example.test/cves/CVE-2026-0011", Modified: "2026-12-01T00:00:00Z", Summary: "a"}
		entry.Summary += strings.Repeat("a", ResultBudget+1-encodedLen(searchResult{Items: []searchEntry{entry}}))
		page := searchResult{Items: []searchEntry{entry}}
		marked := entry
		marked.SummaryTruncated = true
		if n, m := encodedLen(page), encodedLen(searchResult{Items: []searchEntry{marked}}); n != ResultBudget+1 || m != ResultBudget {
			t.Fatalf("page is %d characters, %d with summary_truncated true; want %d and %d", n, m, ResultBudget+1, ResultBudget)
		}
		res, _ := fitOneSearchEntry(page)
		text := resultText(t, res)
		e := decodeObject(t, text)["items"].([]any)[0].(map[string]any)
		summary, _ := e["summary"].(string)
		if res.IsError || e["summary_truncated"] != true || summary != entry.Summary[:len(entry.Summary)-1] || utf16Len(text) != ResultBudget-1 {
			t.Errorf("error %v, summary_truncated %v, summary of %d characters (whole is %d), result %d characters; want the summary one shorter and marked cut",
				res.IsError, e["summary_truncated"], len(summary), len(entry.Summary), utf16Len(text))
		}
	})

	t.Run("a single search entry that fits the budget exactly without its summary is returned", func(t *testing.T) {
		t.Parallel()
		entry := searchEntry{ID: "", URL: "https://cvert.example.test/cves/x", Modified: "2026-12-01T00:00:00Z", SummaryTruncated: true}
		base := encodedLen(searchResult{Items: []searchEntry{entry}})
		entry.ID = strings.Repeat("A", ResultBudget-base)
		if n := encodedLen(searchResult{Items: []searchEntry{entry}}); n != ResultBudget {
			t.Fatalf("summary-free page is %d characters, want exactly %d", n, ResultBudget)
		}
		entry.Summary, entry.SummaryTruncated = "a summary that cannot fit", false
		res, _ := fitOneSearchEntry(searchResult{Items: []searchEntry{entry}})
		text := resultText(t, res)
		got := decodeObject(t, text)
		if res.IsError || utf16Len(text) != ResultBudget {
			t.Fatalf("error %v, %d characters: %.200s", res.IsError, utf16Len(text), text)
		}
		e := got["items"].([]any)[0].(map[string]any)
		if _, present := e["summary"]; present || e["summary_truncated"] != true {
			t.Errorf("summary present %v, summary_truncated %v; want the summary left out and marked", present, e["summary_truncated"])
		}
	})

	t.Run("an oversized search entry names get_advisory only for an ID it takes", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name, id string
			advised  bool
		}{
			{"a short ID", "CVE-2026-0010", true},
			{"an ID of get_advisory's longest length", strings.Repeat("A", advisoryMaxID), true},
			{"an ID longer than get_advisory takes", strings.Repeat("A", 25_000), false},
			// get_advisory's schema requires at least one character.
			{"an empty ID", "", false},
			{"an ID with a slash", "CVE-2026-0010/sources", false},
			{"an ID that is a path segment", "..", false},
		} {
			// The URL carries the size, so that the entry is too large whatever its ID.
			entry := searchEntry{ID: tc.id, URL: "https://cvert.example.test/cves/" + strings.Repeat("u", ResultBudget), Modified: "2026-12-01T00:00:00Z"}
			res, _ := fitOneSearchEntry(searchResult{Items: []searchEntry{entry}})
			got := decodeObject(t, resultText(t, res))
			msg, _ := got["message"].(string)
			if !res.IsError || got["kind"] != kindResultTooLarge {
				t.Errorf("%s: result %v, want result_too_large", tc.name, got)
			}
			if strings.Contains(msg, "read it with get_advisory") != tc.advised {
				t.Errorf("%s: message %q; get_advisory advised %v, want %v", tc.name, msg, !tc.advised, tc.advised)
			}
			if !tc.advised && !strings.Contains(msg, "cannot be read with get_advisory") {
				t.Errorf("%s: message %q, want it to say the record cannot be read with get_advisory", tc.name, msg)
			}
		}
	})

	t.Run("a server cursor longer than the tool accepts is not returned", func(t *testing.T) {
		t.Parallel()
		long := strings.Repeat("c", searchMaxCursor+1)
		accepted := strings.Repeat("c", searchMaxCursor)
		for _, tc := range []struct {
			name   string
			cursor string
			items  int
		}{{"with entries", long, 1}, {"with no entry and a cursor over the budget", strings.Repeat("c", 60_000), 0}, {"at the bound", accepted, 1}} {
			body := gen.ListCVEsBody{Items: []gen.CVEItem{}, NextCursor: &tc.cursor}
			for range tc.items {
				body.Items = append(body.Items, corpusEntry("CVE-2026-0007"))
			}
			c, _ := newTestCatalog(t)
			session := connect(t, c, dataCall(t, jsonOK(t, body)))
			res := callToolArgs(t, session, ToolSearchAdvisories, nil)
			got := decodeObject(t, resultText(t, res))
			if res.IsError {
				t.Errorf("%s: error %v", tc.name, got)
				continue
			}
			next, present := got["next_cursor"]
			if tc.cursor == accepted {
				// A cursor the tool returns is one it accepts.
				if !present || next != accepted || got["continuation_unavailable"] != nil {
					t.Errorf("%s: next_cursor present %v, continuation_unavailable %v", tc.name, present, got["continuation_unavailable"])
				}
				if res := callToolArgs(t, session, ToolSearchAdvisories, map[string]any{"cursor": next}); res.IsError {
					t.Errorf("%s: the returned cursor was refused: %s", tc.name, resultText(t, res))
				}
				continue
			}
			if present || got["continuation_unavailable"] != true || len(got["items"].([]any)) != tc.items {
				t.Errorf("%s: next_cursor present %v, continuation_unavailable %v, %d items", tc.name, present, got["continuation_unavailable"], len(got["items"].([]any)))
			}
		}
	})

	t.Run("fix status keeps a package's statements together across case", func(t *testing.T) {
		t.Parallel()
		// OSV "OpenSSL" and Red Hat "openssl" sit together in the server's order. The entry that
		// explains the release takes most of the budget; across the paddings below, the room
		// left goes from none to more than both statements, so it passes the sizes where one
		// statement fits and the pair does not.
		ssl := []gen.CVEFixStatusPackage{
			{Name: "OpenSSL", PackageKind: gen.CVEFixStatusPackagePackageKindUnknown, Source: gen.CVEFixStatusPackageSourceOsv,
				Status: gen.CVEFixStatusPackageStatusFixed, FixedVersion: strPtr("3.0.7"), AdvisoryIds: []string{}},
			{Name: "openssl", PackageKind: gen.CVEFixStatusPackagePackageKindSource, Source: gen.CVEFixStatusPackageSourceRedhat,
				Status: gen.CVEFixStatusPackageStatusFixed, FixedVersion: strPtr("1:3.0.7-27.el9"), AdvisoryIds: []string{}},
		}
		outcomes := map[int]int{}
		for pad := 47_000; pad < 47_900; pad += 7 {
			rel := gen.CVEFixStatusRelease{Ecosystem: "Red Hat:enterprise_linux:9", Status: gen.CVEFixStatusReleaseStatusAffectedNoFix,
				Packages: append([]gen.CVEFixStatusPackage{{Name: "aaa-" + strings.Repeat("u", pad), PackageKind: gen.CVEFixStatusPackagePackageKindSource,
					Source: gen.CVEFixStatusPackageSourceRedhat, Status: gen.CVEFixStatusPackageStatusAffectedNoFix, AdvisoryIds: []string{}}}, ssl...)}
			out, ok := fitFixStatus(gen.CVEFixStatus{CveId: "CVE-2026-0008", Releases: []gen.CVEFixStatusRelease{rel}}, 0)
			if !ok {
				t.Fatalf("pad %d: the summary did not fit", pad)
			}
			if len(out.Releases[0].Packages) == 0 {
				break // the explaining entry no longer fits: the room left has passed zero
			}
			kept := 0
			for _, p := range out.Releases[0].Packages {
				if strings.EqualFold(p.Name, "openssl") {
					kept++
				}
			}
			outcomes[kept]++
		}
		if outcomes[1] != 0 || outcomes[0] == 0 || outcomes[2] == 0 {
			t.Errorf("OpenSSL statements kept, by count over the paddings: %v; want only none or both", outcomes)
		}
	})

	t.Run("fix status when the summaries fit and some explaining entries do not", func(t *testing.T) {
		t.Parallel()
		fs := gen.CVEFixStatus{CveId: "CVE-2026-0009"}
		for r := range 40 {
			fs.Releases = append(fs.Releases, gen.CVEFixStatusRelease{Ecosystem: fmt.Sprintf("Debian:%d", r), Status: gen.CVEFixStatusReleaseStatusAffectedNoFix,
				Packages: []gen.CVEFixStatusPackage{{Name: fmt.Sprintf("explains-%02d-%s", r, strings.Repeat("e", 2_000)),
					PackageKind: gen.CVEFixStatusPackagePackageKindSource, Source: gen.CVEFixStatusPackageSourceOsv,
					Status: gen.CVEFixStatusPackageStatusAffectedNoFix, AdvisoryIds: []string{}}}})
		}
		out, ok := fitFixStatus(fs, 0)
		if !ok || len(out.Releases) != 40 {
			t.Fatalf("ok %v, %d releases; want every summary kept", ok, len(out.Releases))
		}
		first, last := out.Releases[0], out.Releases[39]
		if len(first.Packages) != 1 || len(last.Packages) != 0 || last.PackagesOmitted != 1 || out.PackagesOmittedTotal == 0 {
			t.Errorf("first release keeps %d, last %d (omitted %d), total omitted %d; want explaining entries kept in release order while they fit",
				len(first.Packages), len(last.Packages), last.PackagesOmitted, out.PackagesOmittedTotal)
		}
		if n := encodedLen(out); n > ResultBudget {
			t.Errorf("result is %d characters", n)
		}
	})
}
