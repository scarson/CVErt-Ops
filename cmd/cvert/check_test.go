// ABOUTME: Tests of cvert check against a scripted server: input, the threshold, whoami, the merged output with
// ABOUTME: input_coverage and structured unanswered causes, --fail-on precedence, the exit codes of a run, and the table.
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

const checkPath = "/api/v1/orgs/" + testOrgID + "/check"

// noAdvisoryResult is an answered item with no listed advisory.
func noAdvisoryResult() map[string]any {
	return map[string]any{
		"id": nil, "status": "no_advisory_found", "reason": nil, "priority": nil,
		"component":     map[string]any{"kind": "package", "ecosystem": "npm", "name": "clean", "version": "1.0.0"},
		"data_complete": true,
		"counts":        map[string]any{"affected": 0, "cannot_evaluate": 0, "not_affected": 0, "retracted": 0, "cannot_evaluate_by_reason": map[string]any{}},
		"advisories":    []any{}, "advisories_truncated": false, "warnings": []any{}, "error": nil,
	}
}

// affectedResult is an affected item whose priority, and its one advisory's,
// is priority (nil for none).
func affectedResult(priority any, advisories ...string) map[string]any {
	if len(advisories) == 0 {
		advisories = []string{"CVE-2026-0001"}
	}
	listed := make([]any, len(advisories))
	for i, id := range advisories {
		listed[i] = map[string]any{
			"advisory_id": id, "cve_ids": []string{id}, "verdict": "affected", "reason": nil,
			"fixed_version": "1.0.1", "fix_major": "same", "fix_ecosystem": "npm",
			"matched_ranges":       []any{map[string]any{"evidence": "package_range", "ecosystem": "npm", "introduced": "0", "fixed": "1.0.1"}},
			"matched_ranges_total": 1, "severity": "HIGH", "cvss_v3_score": 7.5, "epss_score": 0.2, "in_cisa_kev": priority == "kev" || priority == "kev_ransomware", "priority": priority,
		}
	}
	return map[string]any{
		"id": nil, "status": "affected", "reason": nil, "priority": priority,
		"component":     map[string]any{"kind": "package", "ecosystem": "npm", "name": "vulnerable", "version": "1.0.0"},
		"data_complete": true,
		"counts":        map[string]any{"affected": len(advisories), "cannot_evaluate": 0, "not_affected": 0, "retracted": 0, "cannot_evaluate_by_reason": map[string]any{}},
		"advisories":    listed, "advisories_truncated": false, "warnings": []any{}, "error": nil,
	}
}

// checkAnswer is a check response with results for req's items, each from
// resultFor (by its index in the request), indexed in request order.
func checkAnswer(req gen.CheckRequest, resultFor func(i int, item gen.CheckItem) map[string]any) string {
	results := make([]map[string]any, len(req.Items))
	for i, item := range req.Items {
		r := resultFor(i, item)
		r["index"] = i
		results[i] = r
	}
	threshold := 0.1
	if req.EpssThreshold != nil {
		threshold = *req.EpssThreshold
	}
	body, _ := json.Marshal(map[string]any{
		"data_complete": true, "priority_epss_threshold": threshold, "results": results,
		"feeds":        []any{map[string]any{"name": "osv", "complete": true, "last_success_at": "2026-12-01T00:00:00Z"}},
		"exploit_data": map[string]any{"kev_last_success_at": "2026-12-10T00:00:00Z", "epss_last_success_at": "2026-12-10T00:00:00Z", "epss_score_date": "2026-12-10", "stale": false},
	})
	return string(body)
}

// checkServer answers whoami with whoamiBody and each check with respond.
func checkServer(t *testing.T, respond func(w http.ResponseWriter, req gen.CheckRequest)) *apiServer {
	t.Helper()
	return newAPIServer(t, func(w http.ResponseWriter, r *http.Request, body string) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/whoami":
			writeJSON(w, 200, whoamiBody)
		case r.Method == http.MethodPost && r.URL.Path == checkPath:
			var req gen.CheckRequest
			if err := json.Unmarshal([]byte(body), &req); err != nil {
				t.Errorf("check body does not decode: %v", err)
			}
			respond(w, req)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusTeapot)
		}
	})
}

// answering answers every check with resultFor.
func answering(resultFor func(i int, item gen.CheckItem) map[string]any) func(http.ResponseWriter, gen.CheckRequest) {
	return func(w http.ResponseWriter, req gen.CheckRequest) { writeJSON(w, 200, checkAnswer(req, resultFor)) }
}

// byPurl answers an item whose purl names a priority (pkg:npm/kev@1 is kev,
// pkg:npm/none@1 is affected with no priority) as affected with it, and any
// other item as having no advisory.
func byPurl(_ int, item gen.CheckItem) map[string]any {
	name := strings.TrimSuffix(strings.TrimPrefix(deref(item.Purl), "pkg:npm/"), "@1")
	switch name {
	case "none":
		return affectedResult(nil)
	case "kev_ransomware", "kev", "epss_high", "other", "zzz_unknown", testKey:
		return affectedResult(name)
	}
	return noAdvisoryResult()
}

// checkOutputJSON is the part of check's output the tests read.
type checkOutputJSON struct {
	Results []struct {
		Index  int    `json:"index"`
		Status string `json:"status"`
	} `json:"results"`
	Unanswered []struct {
		Index int             `json:"index"`
		ID    *string         `json:"id"`
		Sent  bool            `json:"sent"`
		Cause json.RawMessage `json:"cause"`
	} `json:"unanswered"`
	DataComplete  bool `json:"data_complete"`
	InputCoverage struct {
		EntriesSeen   int   `json:"entries_seen"`
		Usable        int   `json:"usable"`
		Skipped       int   `json:"skipped"`
		Submitted     int   `json:"submitted"`
		Answered      int   `json:"answered"`
		Unanswered    int   `json:"unanswered"`
		FullInventory *bool `json:"full_inventory"`
	} `json:"input_coverage"`
}

func decodeCheck(t *testing.T, stdout string) checkOutputJSON {
	t.Helper()
	var out checkOutputJSON
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("stdout is not check output: %v\n%s", err, stdout)
	}
	if !strings.Contains(stdout, `"full_inventory":null`) {
		t.Errorf("input_coverage.full_inventory is not null:\n%s", stdout)
	}
	return out
}

func purlLines(names ...string) string {
	var b strings.Builder
	for _, n := range names {
		b.WriteString("pkg:npm/" + n + "@1\n")
	}
	return b.String()
}

func TestCheckPurlsPrintsTheMergedResultWithCoverage(t *testing.T) {
	srv := checkServer(t, answering(byPurl))
	res := runCLI(t, srv.URL, "# inventory\n\n"+purlLines("a", "kev", "b"), "check")
	if res.code != exitOK {
		t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
	}
	out := decodeCheck(t, res.stdout)
	if len(out.Results) != 3 || out.Results[0].Index != 0 || out.Results[1].Index != 1 || out.Results[1].Status != "affected" ||
		out.Results[2].Index != 2 || len(out.Unanswered) != 0 || !out.DataComplete {
		t.Errorf("output = %+v", out)
	}
	c := out.InputCoverage
	if c.EntriesSeen != 3 || c.Usable != 3 || c.Skipped != 0 || c.Submitted != 3 || c.Answered != 3 || c.Unanswered != 0 {
		t.Errorf("input_coverage = %+v", c)
	}
	reqs := srv.recorded()
	if len(reqs) != 2 || reqs[0].path != "/api/v1/whoami" || reqs[1].path != checkPath ||
		!strings.Contains(reqs[1].body, `"purl":"pkg:npm/kev@1"`) || strings.Contains(reqs[1].body, "epss_threshold") {
		t.Errorf("requests = %+v, want whoami then one check of the purls with no threshold", reqs)
	}
}

func TestCheckRecognizesVersionNotAssessed(t *testing.T) {
	srv := checkServer(t, answering(func(_ int, _ gen.CheckItem) map[string]any {
		result := affectedResult(nil)
		result["status"] = "unresolved"
		counts := result["counts"].(map[string]any)
		counts["affected"], counts["cannot_evaluate"] = 0, 1
		counts["cannot_evaluate_by_reason"] = map[string]int{"version_not_assessed": 1}
		advisory := result["advisories"].([]any)[0].(map[string]any)
		advisory["verdict"], advisory["reason"] = "cannot_evaluate", "version_not_assessed"
		advisory["fixed_version"], advisory["fix_major"], advisory["fix_ecosystem"] = nil, nil, nil
		advisory["matched_ranges"], advisory["matched_ranges_total"] = []any{}, 0
		return result
	}))
	res := runCLI(t, srv.URL, purlLines("vulnerable"), "check")
	if res.code != exitOK || res.stderr != "" || !strings.Contains(res.stdout, `"reason":"version_not_assessed"`) {
		t.Errorf("exit %d, stderr %q, stdout %s", res.code, res.stderr, res.stdout)
	}
}

func TestCheckReadsAFileAndJSONInput(t *testing.T) {
	srv := checkServer(t, answering(byPurl))
	file := t.TempDir() + "/items.json"
	writeFile(t, file, `{"items":[{"purl":"pkg:npm/a@1","id":"web"},{"ecosystem":"npm","name":"b","version":"2"}]}`)
	res := runCLI(t, srv.URL, "", "check", "--input", "json", file)
	if res.code != exitOK {
		t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
	}
	if out := decodeCheck(t, res.stdout); len(out.Results) != 2 || out.InputCoverage.EntriesSeen != 2 {
		t.Errorf("output = %+v", out)
	}
	if reqs := srv.recorded(); len(reqs) != 2 || !strings.Contains(reqs[1].body, `"id":"web"`) || !strings.Contains(reqs[1].body, `"ecosystem":"npm"`) {
		t.Errorf("requests = %+v", reqs)
	}
}

// utf16Text is text in UTF-16, low byte first, as Windows PowerShell 5.1 writes it with >: after a
// byte order mark when marked.
func utf16Text(marked bool, text string) string {
	if marked {
		text = "\ufeff" + text
	}
	var out []byte
	for _, unit := range utf16.Encode([]rune(text)) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return string(out)
}

func TestCheckInputAndFlagErrorsSendNothing(t *testing.T) {
	srv := unusedServer(t)
	cases := []struct {
		name, stdin string
		args        []string
		want        string
	}{
		{"no purl", "# nothing\n\n", nil, "no purl"},
		{"strict JSON", `[{"Purl":"pkg:npm/a@1"}]`, []string{"--input", "json"}, `"Purl" is not a member`},
		{"unknown input", purlLines("a"), []string{"--input", "trivy"}, "--input"},
		{"unknown tier", purlLines("a"), []string{"--fail-on", "critical"}, "--fail-on"},
		{"threshold zero", purlLines("a"), []string{"--epss-threshold", "0"}, "--epss-threshold"},
		{"threshold negative", purlLines("a"), []string{"--epss-threshold", "-0.5"}, "--epss-threshold"},
		{"threshold above one", purlLines("a"), []string{"--epss-threshold", "1.01"}, "--epss-threshold"},
		{"threshold NaN", purlLines("a"), []string{"--epss-threshold", "NaN"}, "--epss-threshold"},
		{"threshold infinite", purlLines("a"), []string{"--epss-threshold", "+Inf"}, "--epss-threshold"},
		{"threshold not a number", purlLines("a"), []string{"--epss-threshold", "high"}, "--epss-threshold"},
		{"missing file", "", []string{t.TempDir() + "/missing.txt"}, "missing.txt"},
		{"two files", "", []string{"a.txt", "b.txt"}, "arg"},
		{"empty --fail-on", purlLines("kev"), []string{"--fail-on="}, "--fail-on"},
		{"empty --epss-threshold", purlLines("a"), []string{"--epss-threshold="}, "--epss-threshold"},
		{"invalid UTF-8 in a purl", "pkg:npm/a\xff@1\n", nil, "not valid UTF-8: byte offset 9"},
		{"invalid UTF-8 in JSON", `[{"purl":"pkg:npm/a` + "\xfe" + `@1"}]`, []string{"--input", "json"}, "not valid UTF-8: byte offset 19"},
		{"UTF-16 purls", utf16Text(true, "pkg:npm/a@1\n"), nil, "UTF-16"},
		{"UTF-16 purls without a mark", utf16Text(false, "pkg:npm/a@1\n"), nil, "UTF-16"},
		{"UTF-16 JSON", utf16Text(true, `[{"purl":"pkg:npm/a@1"}]`), []string{"--input", "json"}, "UTF-16"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runCLI(t, srv.URL, tc.stdin, append([]string{"check"}, tc.args...)...)
			if res.code != exitUsage || res.stdout != "" || !strings.HasPrefix(res.stderr, "cvert: ") || !strings.Contains(res.stderr, tc.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want 2 naming %q", res.code, res.stdout, res.stderr, tc.want)
			}
		})
	}
}

func TestCheckSendsTheThreshold(t *testing.T) {
	srv := checkServer(t, answering(byPurl))
	res := runCLI(t, srv.URL, purlLines("a"), "check", "--epss-threshold", "0.5")
	if res.code != exitOK {
		t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
	}
	if reqs := srv.recorded(); len(reqs) != 2 || !strings.Contains(reqs[1].body, `"epss_threshold":0.5`) {
		t.Errorf("requests = %+v, want the threshold in the check body", reqs)
	}
}

func TestCheckNeedsAKeyInAnOrg(t *testing.T) {
	srv := newAPIServer(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		if r.URL.Path != "/api/v1/whoami" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		writeJSON(w, 200, `{"principal":"session","user_id":"3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f","server":{"version":"1"},"orgs":[]}`)
	})
	res := runCLI(t, srv.URL, purlLines("a"), "check")
	if res.code != exitFailure || res.stdout != "" || !strings.Contains(res.stderr, "org") {
		t.Errorf("exit %d, stdout %q, stderr %q; want 1 and a message about the org", res.code, res.stdout, res.stderr)
	}
}

func TestCheckFailOnPrecedence(t *testing.T) {
	cases := []struct {
		name   string
		purls  []string
		failOn string
		want   int
		stderr string
	}{
		{"kev reaches kev", []string{"a", "kev"}, "kev", exitPriorityTier, "--fail-on kev reached by 1 of 2 answered items"},
		{"ransomware reaches kev", []string{"kev_ransomware"}, "kev", exitPriorityTier, "--fail-on kev reached by 1 of 1 answered items"},
		{"epss_high does not reach kev", []string{"epss_high", "other", "a"}, "kev", exitOK, ""},
		{"epss_high reaches epss_high", []string{"epss_high"}, "epss_high", exitPriorityTier, "--fail-on epss_high reached by 1 of 1 answered items"},
		{"kev does not reach kev_ransomware", []string{"kev"}, "kev_ransomware", exitOK, ""},
		{"a tier reached wins over an unknown value", []string{"zzz_unknown", "kev"}, "kev", exitPriorityTier, "--fail-on kev reached by 1 of 2 answered items"},
		{"an unknown value cannot be decided", []string{"a", "zzz_unknown"}, "kev", exitFailure, `item 1`},
		{"affected with no priority cannot be decided", []string{"none"}, "kev", exitFailure, "item 0"},
		{"no --fail-on leaves the code alone", []string{"kev", "zzz_unknown"}, "", exitOK, "zzz_unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := checkServer(t, answering(byPurl))
			args := []string{"check"}
			if tc.failOn != "" {
				args = append(args, "--fail-on", tc.failOn)
			}
			res := runCLI(t, srv.URL, purlLines(tc.purls...), args...)
			if res.code != tc.want {
				t.Errorf("exit %d, want %d; stderr:\n%s", res.code, tc.want, res.stderr)
			}
			if !strings.Contains(res.stderr, tc.stderr) {
				t.Errorf("stderr = %q, want it to hold %q", res.stderr, tc.stderr)
			}
			if out := decodeCheck(t, res.stdout); len(out.Results) != len(tc.purls) {
				t.Errorf("%d results, want %d", len(out.Results), len(tc.purls))
			}
		})
	}
}

// undecidedByPurl answers pkg:npm/<status>@1 with that undecided status and any
// other purl as byPurl does.
func undecidedByPurl(i int, item gen.CheckItem) map[string]any {
	r := byPurl(i, item)
	switch status := strings.TrimSuffix(strings.TrimPrefix(deref(item.Purl), "pkg:npm/"), "@1"); status {
	case "invalid":
		r["status"], r["component"], r["data_complete"] = status, nil, false
		r["error"] = map[string]any{"code": "invalid_purl", "message": "not a package URL"}
	case "cannot_evaluate":
		r["status"], r["reason"], r["data_complete"] = status, "data_incomplete", false
	case "unresolved":
		r["status"], r["reason"] = status, "distro_lists_fixes_only"
	}
	return r
}

func TestCheckFailOnNotesUndecidedItems(t *testing.T) {
	const decides = "; --fail-on does not count them, and none is cleared\n"
	cases := []struct {
		name  string
		purls []string
		args  []string
		want  int
		note  string
	}{
		{"all three, no tier reached", []string{"unresolved", "a", "invalid", "cannot_evaluate", "invalid"}, []string{"--fail-on", "kev"}, exitOK,
			"cvert: note: 4 of 5 answered items are undecided (2 invalid, 1 cannot_evaluate, 1 unresolved)" + decides},
		{"one status", []string{"other", "unresolved"}, []string{"--fail-on", "kev"}, exitOK,
			"cvert: note: 1 of 2 answered items is undecided (1 unresolved)" + decides},
		{"a tier reached", []string{"kev", "cannot_evaluate"}, []string{"--fail-on", "kev"}, exitPriorityTier,
			"cvert: note: 1 of 2 answered items is undecided (1 cannot_evaluate)" + decides},
		{"every item decided", []string{"a", "other"}, []string{"--fail-on", "kev"}, exitOK, ""},
		{"no --fail-on", []string{"invalid", "unresolved"}, nil, exitOK, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := checkServer(t, answering(undecidedByPurl))
			res := runCLI(t, srv.URL, purlLines(tc.purls...), append([]string{"check"}, tc.args...)...)
			if res.code != tc.want {
				t.Errorf("exit %d, want %d; stderr:\n%s", res.code, tc.want, res.stderr)
			}
			if !strings.HasPrefix(res.stderr, tc.note) || (strings.Contains(res.stderr, "undecided") != (tc.note != "")) {
				t.Errorf("stderr = %q, want the note %q", res.stderr, tc.note)
			}
			if out := decodeCheck(t, res.stdout); len(out.Results) != len(tc.purls) {
				t.Errorf("%d results, want %d", len(out.Results), len(tc.purls))
			}
		})
	}
}

func TestCheckUnknownPriorityEqualToTheKeyIsWithheld(t *testing.T) {
	srv := checkServer(t, answering(byPurl))
	assertWithheld(t, runCLI(t, srv.URL, purlLines(testKey), "check", "--fail-on", "kev"))
}

func TestCheckOperationalFailuresPrecedeFailOn(t *testing.T) {
	big := "pkg:npm/" + strings.Repeat("x", apiclient.MaxCheckBatchBytes) + "@1"
	srv := checkServer(t, answering(byPurl))
	res := runCLI(t, srv.URL, big+"\n"+purlLines("kev"), "check", "--fail-on", "kev")
	if res.code != exitPartial {
		t.Errorf("exit %d, want %d; stderr:\n%s", res.code, exitPartial, res.stderr)
	}
	out := decodeCheck(t, res.stdout)
	// Every input index is in exactly one of the two lists; the item never sent
	// keeps index 0 and the answered one keeps index 1.
	if len(out.Results) != 1 || out.Results[0].Index != 1 || len(out.Unanswered) != 1 || out.Unanswered[0].Index != 0 || out.Unanswered[0].Sent {
		t.Errorf("output = %+v, want index 1 answered and index 0 unanswered, not sent", out)
	}
	if c := out.InputCoverage; c.EntriesSeen != 2 || c.Submitted != 1 || c.Answered != 1 || c.Unanswered != 1 {
		t.Errorf("input_coverage = %+v, want 2 seen, 1 submitted, 1 answered, 1 unanswered", c)
	}
	var cause map[string]any
	_ = json.Unmarshal(out.Unanswered[0].Cause, &cause)
	if cause["kind"] != "input" || !strings.Contains(fmt.Sprint(cause["message"]), "request bound") {
		t.Errorf("cause = %s, want kind input naming the request bound", out.Unanswered[0].Cause)
	}
}

func TestCheckUnansweredCausesAreStructured(t *testing.T) {
	srv := checkServer(t, func(w http.ResponseWriter, req gen.CheckRequest) {
		for _, item := range req.Items {
			if strings.Contains(deref(item.Purl), "huge") {
				writeProblem(w, 422, apiclient.ProblemTypeCandidateLimit, "Unprocessable Entity", "too many candidate rows")
				return
			}
		}
		writeJSON(w, 200, checkAnswer(req, byPurl))
	})
	res := runCLI(t, srv.URL, purlLines("a", "huge"), "check", "--fail-on", "kev")
	if res.code != exitPartial {
		t.Errorf("exit %d, want %d; stderr:\n%s", res.code, exitPartial, res.stderr)
	}
	out := decodeCheck(t, res.stdout)
	if len(out.Results) != 1 || out.Results[0].Index != 0 || len(out.Unanswered) != 1 || out.Unanswered[0].Index != 1 || !out.Unanswered[0].Sent {
		t.Fatalf("output = %+v, want index 0 answered and index 1 unanswered after it was sent", out)
	}
	var cause map[string]any
	_ = json.Unmarshal(out.Unanswered[0].Cause, &cause)
	want := map[string]any{"kind": "problem", "status": float64(422), "type": apiclient.ProblemTypeCandidateLimit,
		"title": "Unprocessable Entity", "detail": "too many candidate rows", "request_id": "req-1"}
	if fmt.Sprint(cause) != fmt.Sprint(want) {
		t.Errorf("cause = %v, want %v", cause, want)
	}
	wantStderr := "cvert: 1 of 2 items unanswered\n  1 item: HTTP 422 " + apiclient.ProblemTypeCandidateLimit + " (request req-1)\n"
	if !strings.HasSuffix(res.stderr, wantStderr) || strings.Contains(res.stderr, "huge") {
		t.Errorf("stderr = %q, want it to end with %q and name no component", res.stderr, wantStderr)
	}
}

func TestCheckStoppingFailuresKeepTheirCodes(t *testing.T) {
	cases := []struct {
		name    string
		respond func(w http.ResponseWriter)
		args    []string
		want    int
	}{
		{"401", func(w http.ResponseWriter) { writeProblem(w, 401, "", "Unauthorized", "") }, nil, exitAuthentication},
		{"rate limited with no wait allowed", func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "1")
			writeProblem(w, 429, apiclient.ProblemTypeRateLimited, "Too Many Requests", "rate limit exceeded")
		}, []string{"--max-wait", "0"}, exitRateLimited},
		{"check busy with no wait allowed", func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "1")
			writeProblem(w, 503, apiclient.ProblemTypeCheckBusy, "Service Unavailable", "busy")
		}, []string{"--max-wait", "0"}, exitRateLimited},
		{"time limit on a single item", func(w http.ResponseWriter) {
			writeProblem(w, 503, apiclient.ProblemTypeCheckTimeLimit, "Service Unavailable", "time limit")
		}, nil, exitPartial},
		{"proxy 503", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(503)
		}, nil, exitServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := checkServer(t, func(w http.ResponseWriter, _ gen.CheckRequest) { tc.respond(w) })
			res := runCLI(t, srv.URL, purlLines("kev"), append([]string{"check", "--fail-on", "kev"}, tc.args...)...)
			if res.code != tc.want {
				t.Errorf("exit %d, want %d; stderr:\n%s", res.code, tc.want, res.stderr)
			}
			out := decodeCheck(t, res.stdout)
			if len(out.Results) != 0 || len(out.Unanswered) != 1 || !out.Unanswered[0].Sent {
				t.Errorf("output = %+v, want the one item unanswered after it was sent", out)
			}
		})
	}
}

func TestCheckUndecodableAnswerPrintsTheRunAndExitsOne(t *testing.T) {
	srv := checkServer(t, answering(func(i int, item gen.CheckItem) map[string]any {
		r := byPurl(i, item)
		if i == 1 {
			delete(r, "counts")
		}
		return r
	}))
	res := runCLI(t, srv.URL, purlLines("kev", "a"), "check", "--fail-on", "kev")
	if res.code != exitFailure {
		t.Errorf("exit %d, want %d; stderr:\n%s", res.code, exitFailure, res.stderr)
	}
	out := decodeCheck(t, res.stdout)
	if len(out.Results) != 1 || out.Results[0].Index != 0 || len(out.Unanswered) != 1 || out.Unanswered[0].Index != 1 {
		t.Fatalf("output = %+v, want item 0 answered and item 1 unanswered", out)
	}
	if !strings.Contains(string(out.Unanswered[0].Cause), `"kind":"undecodable"`) {
		t.Errorf("cause = %s, want kind undecodable", out.Unanswered[0].Cause)
	}
}

func TestCheckTableShowsNoAddress(t *testing.T) {
	srv := checkServer(t, func(w http.ResponseWriter, _ gen.CheckRequest) {
		writeProblem(w, http.StatusUnprocessableEntity, "urn:cvert:error:candidate_limit_exceeded", "Too many candidates", "split")
	})
	for _, purl := range []string{"pkg:npm/a@1?download_url=https://x.example/?token=hunter2", "pkg:npm/a@https:%2F%2Fx.example%2Fa.tgz%3Ftoken%3Dhunter2", "pkg:npm/a@https:%2f%2fx.example%2fhunter2"} {
		res := runCLI(t, srv.URL, purl+"\n", "--output", "table", "check")
		if res.code != exitPartial || !strings.Contains(res.stdout, "pkg:npm/a@") || strings.Contains(res.stdout, "hunter2") {
			t.Errorf("%s: exit %d, stdout %q", purl, res.code, res.stdout)
		}
	}
}

func TestCheckTableShowsNoAddressOfAnAnsweredItem(t *testing.T) {
	srv := checkServer(t, answering(func(_ int, _ gen.CheckItem) map[string]any {
		r := noAdvisoryResult()
		r["component"] = map[string]any{"kind": "package", "ecosystem": "npm", "name": "dep", "version": "https://x.example/a?token=hunter2"}
		return r
	}))
	res := runCLI(t, srv.URL, "pkg:npm/dep@https:%2F%2Fx.example%2Fa%3Ftoken%3Dhunter2\n", "--output", "table", "check")
	if res.code != exitOK || !strings.Contains(res.stdout, "npm/dep@https:") || strings.Contains(res.stdout, "hunter2") {
		t.Errorf("exit %d, stdout %q", res.code, res.stdout)
	}
}

func TestCheckTableHasARowForEveryItem(t *testing.T) {
	big := "pkg:npm/" + strings.Repeat("x", apiclient.MaxCheckBatchBytes) + "@1"
	srv := checkServer(t, answering(func(_ int, item gen.CheckItem) map[string]any {
		if deref(item.Purl) == "pkg:npm/two@1" {
			r := affectedResult("kev", "CVE-2026-0001", "CVE-2026-0002\u001b[2J")
			return r
		}
		return noAdvisoryResult()
	}))
	res := runCLI(t, srv.URL, purlLines("clean", "two")+big+"\n", "--output", "table", "check")
	if res.code != exitPartial {
		t.Errorf("exit %d, want %d; stderr:\n%s", res.code, exitPartial, res.stderr)
	}
	lines := strings.Split(strings.TrimSpace(res.stdout), "\n")
	if len(lines) != 5 {
		t.Fatalf("table has %d lines, want a header and 4 rows:\n%s", len(lines), res.stdout)
	}
	for i, want := range []string{"INDEX", "no_advisory_found", "CVE-2026-0001", "CVE-2026-0002?[2J", "unanswered"} {
		if !strings.Contains(lines[i], want) {
			t.Errorf("line %d = %q, want it to hold %q", i, lines[i], want)
		}
	}
	if strings.ContainsRune(res.stdout, 0x1b) {
		t.Error("the table holds a control character")
	}
}
