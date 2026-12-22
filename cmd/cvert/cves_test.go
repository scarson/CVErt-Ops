// ABOUTME: Tests of the cves commands against a scripted server: raw output, lookups' 404, search filters,
// ABOUTME: --all with its 10,000-item stop, empty pages and part-way failures, and table output.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

const cveItemFields = `"cvss_score_diverges":false,"cwe_ids":[],"date_first_seen":"2026-01-02T03:04:05Z",` +
	`"date_modified":"2026-02-03T04:05:06Z","exploit_available":false,"in_cisa_kev":false,"kev_ransomware_use":false`

func cveItem(id string) string {
	return `{"cve_id":"` + id + `",` + cveItemFields + `}`
}

func TestCvesLookupsPrintTheServerBytes(t *testing.T) {
	// Spacing and member order that a re-encoding would change.
	body := `{ "cve_id" : "CVE-2024-0001",   "x_unknown": [1, 2],` + cveItemFields +
		`, "affected_cpe_matches":[], "affected_cpes":[], "affected_packages":[], "cna_affected":[], "references":[] }`
	cases := []struct {
		args []string
		path string
		body string
	}{
		{[]string{"cves", "get", "CVE-2024-0001"}, "/api/v1/cves/CVE-2024-0001", body},
		{[]string{"cves", "sources", "CVE-2024-0001"}, "/api/v1/cves/CVE-2024-0001/sources", `{"sources" : []}`},
		{[]string{"cves", "fix-status", "CVE-2024-0001"}, "/api/v1/cves/CVE-2024-0001/fix-status",
			`{"cve_id":"CVE-2024-0001","cve_status":null,"published":null,"releases":[],"sources_unavailable":[]}`},
	}
	for _, tc := range cases {
		t.Run(tc.args[1], func(t *testing.T) {
			srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { writeJSON(w, 200, tc.body) })
			res := runCLI(t, srv.URL, "", tc.args...)
			if res.code != exitOK || res.stdout != tc.body+"\n" || res.stderr != "" {
				t.Errorf("exit %d, stdout %q, stderr %q; want 0 and the body unchanged", res.code, res.stdout, res.stderr)
			}
			if reqs := srv.recorded(); len(reqs) != 1 || reqs[0].method != http.MethodGet || reqs[0].path != tc.path {
				t.Errorf("requests = %+v, want one GET %s", reqs, tc.path)
			}
		})
	}
}

func TestCvesLookupNotFoundExitsThree(t *testing.T) {
	for _, sub := range []string{"get", "sources", "fix-status"} {
		t.Run(sub, func(t *testing.T) {
			srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
				writeProblem(w, 404, "", "Not Found", "CVE not found")
			})
			res := runCLI(t, srv.URL, "", "cves", sub, "CVE-1999-0001")
			if res.code != exitNotFound {
				t.Errorf("exit %d, want %d", res.code, exitNotFound)
			}
			if res.stdout != "" || !strings.Contains(res.stderr, "HTTP 404") || !strings.Contains(res.stderr, "detail: CVE not found") ||
				!strings.Contains(res.stderr, "request-id: req-1") {
				t.Errorf("stdout %q, stderr %q; want no output and the problem's fields on stderr", res.stdout, res.stderr)
			}
		})
	}
}

func TestCvesSearchSendsFiltersAndPrintsTheEnvelope(t *testing.T) {
	body := `{"items":[` + cveItem("CVE-2024-0001") + `],"next_cursor":"abc"}`
	srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { writeJSON(w, 200, body) })
	res := runCLI(t, srv.URL, "", "cves", "search", "--q", "log4j", "--severity", "critical", "--severity", "high",
		"--date-from", "2026-01-01", "--date-to", "2026-02-01", "--cwe", "CWE-79", "--ecosystem", "npm", "--package", "left-pad",
		"--kev", "--kev-ransomware=false", "--kev-added-since", "2025-01-01", "--exploit", "--cvss-min", "7", "--cvss-max", "9.5",
		"--epss-min", "0.1", "--epss-max", "0.9", "--limit", "5", "--cursor", "c0")
	if res.code != exitOK || res.stdout != body+"\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q; want 0 and the envelope unchanged", res.code, res.stdout, res.stderr)
	}
	reqs := srv.recorded()
	if len(reqs) != 1 || reqs[0].path != "/api/v1/cves" {
		t.Fatalf("requests = %+v, want one GET /api/v1/cves", reqs)
	}
	got, _ := url.ParseQuery(reqs[0].query)
	want := url.Values{
		"q": {"log4j"}, "severity": {"critical,high"}, "date_from": {"2026-01-01"}, "date_to": {"2026-02-01"},
		"cwe_id": {"CWE-79"}, "ecosystem": {"npm"}, "package_name": {"left-pad"}, "in_cisa_kev": {"true"},
		"kev_ransomware_use": {"false"}, "kev_added_since": {"2025-01-01"}, "exploit_available": {"true"},
		"cvss_min": {"7"}, "cvss_max": {"9.5"}, "epss_min": {"0.1"}, "epss_max": {"0.9"}, "limit": {"5"}, "cursor": {"c0"},
	}
	if got.Encode() != want.Encode() {
		t.Errorf("query = %s\nwant    %s", got.Encode(), want.Encode())
	}
}

func TestCvesSearchUsageErrorsSendNothing(t *testing.T) {
	srv := unusedServer(t)
	for name, args := range map[string][]string{
		"--package without --ecosystem":       {"--package", "left-pad"},
		"--limit with --all":                  {"--limit", "5", "--all"},
		"an argument":                         {"log4j"},
		"one empty severity of several":       {"--severity", "high", "--severity="},
		"an empty severity in a list":         {"--severity", "high,"},
		"--package with an empty --ecosystem": {"--package", "left-pad", "--ecosystem="},
	} {
		t.Run(name, func(t *testing.T) {
			res := runCLI(t, srv.URL, "", append([]string{"cves", "search"}, args...)...)
			if res.code != exitUsage || res.stdout != "" || !strings.HasPrefix(res.stderr, "cvert: ") {
				t.Errorf("exit %d, stdout %q, stderr %q; want 2 and a cvert: line", res.code, res.stdout, res.stderr)
			}
		})
	}
}

// An empty value, as an unset shell variable expands, would otherwise drop the
// filter and search every CVE.
func TestCvesSearchRefusesEmptyFilters(t *testing.T) {
	srv := unusedServer(t)
	for _, flag := range []string{"--q", "--severity", "--date-from", "--date-to", "--cwe", "--ecosystem", "--package",
		"--kev-added-since", "--cvss-min", "--cvss-max", "--epss-min", "--epss-max"} {
		t.Run(flag, func(t *testing.T) {
			res := runCLI(t, srv.URL, "", "cves", "search", flag+"=")
			want := "cvert: " + flag + " is empty: give a value, or leave the flag out\n"
			if res.code != exitUsage || res.stdout != "" || res.stderr != want {
				t.Errorf("exit %d, stdout %q, stderr %q; want 2 and %q", res.code, res.stdout, res.stderr, want)
			}
		})
	}
}

func TestCvesSearchEmptyCursorStartsFromTheFirstPage(t *testing.T) {
	srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { writeJSON(w, 200, `{"items":[]}`) })
	res := runCLI(t, srv.URL, "", "cves", "search", "--kev", "--cursor=")
	if reqs := srv.recorded(); res.code != exitOK || len(reqs) != 1 || reqs[0].query != "in_cisa_kev=true" {
		t.Errorf("exit %d, stderr %q, requests %+v; want 0 and one request without a cursor", res.code, res.stderr, reqs)
	}
}

// pagingServer answers GET /cves with as many items as each request asks for,
// numbered on from the cursor, always with a next cursor.
func pagingServer(t *testing.T) *apiServer {
	return newAPIServer(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		start, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		items := make([]string, limit)
		for i := range items {
			items[i] = cveItem(fmt.Sprintf("CVE-2026-%d", start+i))
		}
		writeJSON(w, 200, `{"items":[`+strings.Join(items, ",")+`],"next_cursor":"`+strconv.Itoa(start+limit)+`"}`)
	})
}

// walkOutput is what --all prints.
type walkOutput struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor *string           `json:"next_cursor"`
	Truncated  *bool             `json:"truncated"`
}

func decodeWalk(t *testing.T, stdout string) walkOutput {
	t.Helper()
	var out walkOutput
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("stdout is not one JSON envelope: %v\n%s", err, stdout)
	}
	return out
}

func TestCvesSearchAllStopsAtTenThousand(t *testing.T) {
	srv := pagingServer(t)
	res := runCLI(t, srv.URL, "", "cves", "search", "--all")
	if res.code != exitOK {
		t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
	}
	out := decodeWalk(t, res.stdout)
	if len(out.Items) != maxWalkItems || out.Truncated == nil || !*out.Truncated || out.NextCursor == nil || *out.NextCursor != "10000" {
		t.Errorf("items %d, truncated %v, next_cursor %v; want 10000 items, truncated, cursor 10000", len(out.Items), out.Truncated, out.NextCursor)
	}
	reqs := srv.recorded()
	if len(reqs) != maxWalkItems/maxCVEPage {
		t.Errorf("%d requests, want %d", len(reqs), maxWalkItems/maxCVEPage)
	}
	for _, r := range reqs {
		if r.path != "/api/v1/cves" {
			t.Errorf("request to %s while paging, want only /api/v1/cves: the /cves routes need no whoami", r.path)
			break
		}
		if q, _ := url.ParseQuery(r.query); q.Get("limit") != strconv.Itoa(maxCVEPage) {
			t.Errorf("request %s asks for limit %s, want %d", r.query, q.Get("limit"), maxCVEPage)
			break
		}
	}
}

func TestWalkAllAsksForWhatIsLeftAndPrintsTheLastCursor(t *testing.T) {
	var limits []int
	fetch := func(cursor *string, limit int) (listPage, error) {
		limits = append(limits, limit)
		start := 0
		if cursor != nil {
			start, _ = strconv.Atoi(*cursor)
		}
		next := strconv.Itoa(start + limit)
		items := make([]json.RawMessage, limit)
		for i := range items {
			items[i] = json.RawMessage(strconv.Itoa(start + i))
		}
		return listPage{Items: items, NextCursor: &next}, nil
	}
	out, err := walkAll(nil, walkBounds{pageLimit: 3, maxItems: 7, maxBytes: 1 << 20}, fetch)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(limits) != "[3 3 1]" || len(out.Items) != 7 || !out.Truncated || out.NextCursor == nil || *out.NextCursor != "7" {
		t.Errorf("limits %v, %d items, truncated %v, cursor %v; want [3 3 1], 7, true, 7", limits, len(out.Items), out.Truncated, out.NextCursor)
	}
}

func TestWalkAllCompleteAtExactlyTheStopIsNotTruncated(t *testing.T) {
	pages := []listPage{
		{Items: []json.RawMessage{json.RawMessage("1"), json.RawMessage("2"), json.RawMessage("3")}, NextCursor: ptr("c1")},
		{Items: []json.RawMessage{json.RawMessage("4"), json.RawMessage("5"), json.RawMessage("6")}},
	}
	n := 0
	out, err := walkAll(nil, walkBounds{pageLimit: 3, maxItems: 6, maxBytes: 1 << 20}, func(_ *string, _ int) (listPage, error) { n++; return pages[n-1], nil })
	if err != nil || len(out.Items) != 6 || out.Truncated || out.NextCursor != nil {
		t.Errorf("err %v, %d items, truncated %v, cursor %v; want 6 items, complete, no cursor", err, len(out.Items), out.Truncated, out.NextCursor)
	}
}

func TestCvesSearchAllEmptyPageWithCursorStops(t *testing.T) {
	srv := newAPIServer(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		if r.URL.Query().Get("cursor") == "" {
			writeJSON(w, 200, `{"items":[`+cveItem("CVE-2026-1")+`,`+cveItem("CVE-2026-2")+`],"next_cursor":"c1"}`)
			return
		}
		writeJSON(w, 200, `{"items":[],"next_cursor":"c2"}`)
	})
	res := runCLI(t, srv.URL, "", "cves", "search", "--all")
	out := decodeWalk(t, res.stdout)
	if res.code != exitOK || len(out.Items) != 2 || out.Truncated != nil || out.NextCursor == nil || *out.NextCursor != "c2" {
		t.Errorf("exit %d, %d items, truncated %v, cursor %v; want 0, 2 items, not truncated, cursor c2", res.code, len(out.Items), out.Truncated, out.NextCursor)
	}
	if n := len(srv.recorded()); n != 2 {
		t.Errorf("%d requests, want 2", n)
	}
}

func TestCvesSearchAllFailurePartWayPrintsWhatItHas(t *testing.T) {
	srv := newAPIServer(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		if r.URL.Query().Get("cursor") == "" {
			writeJSON(w, 200, `{"items":[`+cveItem("CVE-2026-1")+`],"next_cursor":"c1"}`)
			return
		}
		writeProblem(w, 500, "", "Internal Server Error", "boom")
	})
	res := runCLI(t, srv.URL, "", "cves", "search", "--all")
	if res.code != exitServerError {
		t.Errorf("exit %d, want %d", res.code, exitServerError)
	}
	out := decodeWalk(t, res.stdout)
	if len(out.Items) != 1 || out.NextCursor == nil || *out.NextCursor != "c1" || out.Truncated != nil {
		t.Errorf("%d items, cursor %v, truncated %v; want the first page's item and cursor c1", len(out.Items), out.NextCursor, out.Truncated)
	}
	if !strings.Contains(res.stderr, "HTTP 500") {
		t.Errorf("stderr = %q, want the failure", res.stderr)
	}
}

func TestWalkAllFirstPageFailureReturnsTheError(t *testing.T) {
	boom := errors.New("boom")
	out, err := walkAll(ptr("start"), walkBounds{pageLimit: 100, maxItems: maxWalkItems, maxBytes: 1 << 20}, func(_ *string, _ int) (listPage, error) { return listPage{}, boom })
	if !errors.Is(err, boom) || out.pages != 0 || out.NextCursor == nil || *out.NextCursor != "start" {
		t.Errorf("err %v, pages %d, cursor %v; want the error, no page, the starting cursor", err, out.pages, out.NextCursor)
	}
}

func TestCvesTablesReplaceControlCharacters(t *testing.T) {
	search := `{"items":[{"cve_id":"CVE-2026-1\u001b[31m","severity":"HIGH","cvss_v3_score":7.5,"epss_score":0.25,` + cveItemFields + `}]}`
	get := `{"cve_id":"CVE-2026-1",` + cveItemFields + `,"affected_cpes":[],"cna_affected":[],"references":[],` +
		`"affected_packages":[{"ecosystem":"npm","package_name":"evil\u0007pkg","introduced":"1.0.0","fixed":"1.2.0"}],` +
		`"affected_cpe_matches":[{"cpe":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*","cpe_normalized":"acme:widget","version_start_including":"2.0","version_end_excluding":"2.4"}]}`
	srv := newAPIServer(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		if r.URL.Path == "/api/v1/cves" {
			writeJSON(w, 200, search)
			return
		}
		writeJSON(w, 200, get)
	})
	res := runCLI(t, srv.URL, "", "--output", "table", "cves", "search")
	if res.code != exitOK || strings.ContainsRune(res.stdout, 0x1b) || !strings.Contains(res.stdout, "CVE-2026-1?[31m") ||
		!strings.Contains(res.stdout, "HIGH") || !strings.Contains(res.stdout, "7.5") || !strings.Contains(res.stdout, "2026-02-03T04:05:06Z") {
		t.Errorf("search table: exit %d, stdout:\n%s", res.code, res.stdout)
	}
	res = runCLI(t, srv.URL, "", "--output", "table", "cves", "get", "CVE-2026-1")
	if res.code != exitOK || strings.ContainsRune(res.stdout, 0x07) || !strings.Contains(res.stdout, "evil?pkg") ||
		!strings.Contains(res.stdout, "widget") || !strings.Contains(res.stdout, "1.2.0") || !strings.Contains(res.stdout, "2.4") {
		t.Errorf("get table: exit %d, stdout:\n%s", res.code, res.stdout)
	}
}

func TestJSONOnlyCommandsNoteTableOutput(t *testing.T) {
	srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { writeJSON(w, 200, `{"sources":[]}`) })
	res := runCLI(t, srv.URL, "", "--output", "table", "cves", "sources", "CVE-2026-1")
	if res.code != exitOK || res.stdout != `{"sources":[]}`+"\n" || !strings.Contains(res.stderr, "prints JSON") {
		t.Errorf("exit %d, stdout %q, stderr %q; want the JSON and a note", res.code, res.stdout, res.stderr)
	}
}

func ptr[T any](v T) *T { return &v }

// tableRow returns the fields of the table line that starts with first.
func tableRow(t *testing.T, stdout, first string) []string {
	t.Helper()
	for _, line := range strings.Split(stdout, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == first {
			return f
		}
	}
	t.Fatalf("no row starts with %q in:\n%s", first, stdout)
	return nil
}

func TestCvesGetTableSeparatesTheLastAffectedVersion(t *testing.T) {
	get := `{"cve_id":"CVE-2026-1",` + cveItemFields + `,"affected_cpes":[],"cna_affected":[],"references":[],` +
		`"affected_packages":[{"ecosystem":"npm","package_name":"through","introduced":"1.0","last_affected":"2.4"},` +
		`{"ecosystem":"PyPI","package_name":"fixed","introduced":"0","fixed":"3.0"}],` +
		`"affected_cpe_matches":[{"cpe":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*","cpe_normalized":"acme:widget","version_start_excluding":"1.0","version_end_including":"3.1"}]}`
	srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { writeJSON(w, 200, get) })
	res := runCLI(t, srv.URL, "", "--output", "table", "cves", "get", "CVE-2026-1")
	if res.code != exitOK || !strings.Contains(res.stdout, "FIXED") || !strings.Contains(res.stdout, "LAST AFFECTED") {
		t.Fatalf("exit %d, stdout:\n%s", res.code, res.stdout)
	}
	for first, want := range map[string][]string{
		"npm":                                   {"npm", "through", "1.0", "-", "2.4"},
		"PyPI":                                  {"PyPI", "fixed", "0", "3.0", "-"},
		"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*": {"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", "acme:widget", ">1.0", "-", "3.1"},
	} {
		if got := tableRow(t, res.stdout, first); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("row %v, want %v", got, want)
		}
	}
}

func TestCvesGetTableShowsWhatTheCNAPublished(t *testing.T) {
	long := strings.Repeat("v", maxCellRunes+1)
	get := `{"cve_id":"CVE-2026-1",` + cveItemFields + `,"affected_cpes":[],"references":[],"affected_packages":[],"affected_cpe_matches":[],"cna_affected":[` +
		`{"vendor":"acme","product":"wid\u001bget","default_status":"unaffected","versions":[` +
		`{"version":"1.0","less_than":"1.4","status":"affected","version_type":"semver","changes":[{"at":"1.2.9","status":"unaffected"},{"at":"1.3","status":"affected"}]},` +
		`{"version":"2.0","less_than_or_equal":"2.6","status":"unaffected"},{"version":"` + long + `","status":"unknown"}]},` +
		`{"package_name":"gadget","default_status":"affected","versions":[]}]}`
	srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { writeJSON(w, 200, get) })
	res := runCLI(t, srv.URL, "", "--output", "table", "cves", "get", "CVE-2026-1")
	if res.code != exitOK || strings.ContainsRune(res.stdout, 0x1b) {
		t.Fatalf("exit %d, stdout:\n%s", res.code, res.stdout)
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(res.stdout), "\n") {
		got = append(got, strings.Join(strings.Fields(line), " "))
	}
	want := []string{
		"ECOSYSTEM/CPE PACKAGE/PRODUCT INTRODUCED FIXED LAST AFFECTED",
		"",
		"CNA PRODUCT PACKAGE VERSION LESS THAN LESS THAN OR EQUAL STATUS CHANGES OTHER VERSIONS",
		"acme:wid?get - 1.0 1.4 - affected 1.2.9 unaffected, 1.3 affected unaffected",
		"acme:wid?get - 2.0 - 2.6 unaffected - unaffected",
		"acme:wid?get - " + long[:maxCellRunes-1] + "\u2026 - - unknown - unaffected",
		"- gadget - - - - - affected",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("table:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestCPEProductSplitsOnUnescapedColons(t *testing.T) {
	for cpe, want := range map[string]string{
		`cpe:2.3:a:foo\:bar:baz_qux:1.0:*:*:*:*:*:*:*`: `foo\:bar:baz_qux`,
		`cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*`:        "acme:widget",
		`cpe:2.3:a:acme:widget`:                        "",
		`cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*:extra`:  "",
	} {
		if got := cpeProduct(cpe); got != want {
			t.Errorf("cpeProduct(%q) = %q, want %q", cpe, got, want)
		}
	}
}

func TestCvesSearchTableNotesTheCursor(t *testing.T) {
	t.Run("one page", func(t *testing.T) {
		srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
			writeJSON(w, 200, `{"items":[`+cveItem("CVE-2026-1")+`],"next_cursor":"next-page"}`)
		})
		res := runCLI(t, srv.URL, "", "--output", "table", "cves", "search")
		if res.code != exitOK || strings.Contains(res.stdout, "next-page") || res.stderr != "cvert: note: next_cursor: next-page (continue with --cursor)\n" {
			t.Errorf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
		}
	})
	t.Run("--all stopped", func(t *testing.T) {
		res := runCLI(t, pagingServer(t).URL, "", "--output", "table", "cves", "search", "--all")
		want := "cvert: note: --all stopped at 10000 items with more to read; next_cursor: 10000 (continue with --cursor)\n"
		if res.code != exitOK || res.stderr != want || strings.Count(res.stdout, "\n") != maxWalkItems+1 {
			t.Errorf("exit %d, %d stdout lines, stderr %q; want %d rows and %q", res.code, strings.Count(res.stdout, "\n"), res.stderr, maxWalkItems, want)
		}
	})
	t.Run("--all failed part-way", func(t *testing.T) {
		srv := newAPIServer(t, func(w http.ResponseWriter, r *http.Request, _ string) {
			if r.URL.Query().Get("cursor") == "" {
				writeJSON(w, 200, `{"items":[`+cveItem("CVE-2026-1")+`],"next_cursor":"c1"}`)
				return
			}
			writeProblem(w, 500, "", "Internal Server Error", "boom")
		})
		res := runCLI(t, srv.URL, "", "--output", "table", "cves", "search", "--all")
		if res.code != exitServerError || !strings.Contains(res.stdout, "CVE-2026-1") ||
			!strings.HasPrefix(res.stderr, "cvert: note: next_cursor: c1 (continue with --cursor)\n") || !strings.Contains(res.stderr, "HTTP 500") {
			t.Errorf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
		}
	})
}

func TestCvesSearchLimitIsReadInBase10(t *testing.T) {
	srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { writeJSON(w, 200, `{"items":[]}`) })
	if res := runCLI(t, srv.URL, "", "cves", "search", "--limit", "010"); res.code != exitOK {
		t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
	}
	if reqs := srv.recorded(); len(reqs) != 1 || !strings.Contains(reqs[0].query, "limit=10") || strings.Contains(reqs[0].query, "limit=8") {
		t.Errorf("requests %+v, want limit=10", reqs)
	}
}
