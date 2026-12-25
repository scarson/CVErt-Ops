// ABOUTME: Tests of cvert rules list, rules validate and rules dry-run against a scripted server: the local refusals,
// ABOUTME: the bounded strict input, the look-back member inserted or forwarded unchanged, the exits and the partial notes.
package main

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

const (
	rulesPath        = "/api/v1/orgs/" + testOrgID + "/alert-rules"
	validRule        = `{"logic":"and","conditions":[{"field":"cve_id","operator":"eq","value":"CVE-2018-7600"}],"watchlist_ids":[]}`
	validAnswer      = `{"valid":true,"errors":[],"warnings":[],"is_epss_only":false,"has_epss_condition":false}`
	invalidAnswer    = `{"valid":false,"errors":[{"index":0,"field":"no_such_field","message":"unknown field","severity":"error"}],"warnings":[],"is_epss_only":false,"has_epss_condition":false}`
	completeCorpus   = `"match_count":1,"candidates_evaluated":1,"partial":false,"sample_cves":["CVE-2018-7600"]`
	partialCorpus    = `"match_count":0,"candidates_evaluated":5001,"partial":true,"sample_cves":[]`
	completeLookback = `"lookback":{"days":30,"since":"2026-11-14T00:00:00Z","basis":"current_data_published_in_window","partial":false,` +
		`"total":0,"by_severity":{"critical":0,"high":0,"medium":0,"low":0,"none":0,"unknown":0},"in_cisa_kev":0,` +
		`"per_week":[{"week_start":"2026-11-09","count":0}],"samples":[]}`
	partialLookback = `"lookback":{"days":30,"since":"2026-11-14T00:00:00Z","basis":"current_data_published_in_window","partial":true}`
	// The two notes a partial dry-run writes on stderr.
	corpusPartialNote   = "the whole-corpus answer is partial"
	lookbackPartialNote = "the look-back is partial"
)

// dryRunBody is a dry-run answer from its parts.
func dryRunBody(parts ...string) string { return "{" + strings.Join(parts, ",") + "}" }

// jsonEscape is the JSON escape of a UTF-16 code unit given as four hex digits,
// built without a backslash-u sequence in this source.
func jsonEscape(hex string) string { return string(rune(92)) + "u" + hex }

// ruleEntry is one rule of a list page; name is written into its JSON string
// as given, escapes included.
func ruleEntry(id, name, conditions string) string {
	return fmt.Sprintf(`{"id":%q,"name":"%s","logic":"and","conditions":%s,"watchlist_ids":[],"has_epss_condition":false,`+
		`"is_epss_only":false,"status":"active","created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z"}`, id, name, conditions)
}

// paddedRule is validRule with spaces after its opening brace, size bytes long.
func paddedRule(size int) string {
	return "{" + strings.Repeat(" ", size-len(validRule)) + validRule[1:]
}

// answer returns a responder that answers every request with status and body.
func answer(status int, body string) func(int, http.ResponseWriter, *http.Request, string) {
	return func(_ int, w http.ResponseWriter, _ *http.Request, _ string) { writeJSON(w, status, body) }
}

func TestRulesCommands(t *testing.T) {
	t.Run("local refusals send nothing", func(t *testing.T) {
		lookbackName := `"lookback` + jsonEscape("005f") + `days":30`
		for name, tc := range map[string]struct {
			stdin string
			args  []string
		}{
			"list: an unknown --status":                             {"", []string{"rules", "list", "--status", "paused"}},
			"list: an empty --status":                               {"", []string{"rules", "list", "--status", ""}},
			"list: --status twice":                                  {"", []string{"rules", "list", "--status", "active", "--status", "active"}},
			"list: an unknown --status, then a valid one":           {"", []string{"rules", "list", "--status", "paused", "--status", "active"}},
			"list: --limit 21":                                      {"", []string{"rules", "list", "--limit", "21"}},
			"list: --limit with --all":                              {"", []string{"rules", "list", "--limit", "5", "--all"}},
			"dry-run: a rule ID that is not a UUID":                 {"", []string{"rules", "dry-run", "my-rule"}},
			"dry-run: a rule ID inside other text":                  {"", []string{"rules", "dry-run", "x" + testRuleID + "y"}},
			"dry-run: --lookback-days 0":                            {"", []string{"rules", "dry-run", testRuleID, "--lookback-days", "0"}},
			"dry-run: --lookback-days 366":                          {"", []string{"rules", "dry-run", testRuleID, "--lookback-days", "366"}},
			"dry-run: --lookback-days 1.5":                          {"", []string{"rules", "dry-run", testRuleID, "--lookback-days", "1.5"}},
			"dry-run: --lookback-days 3e1":                          {"", []string{"rules", "dry-run", testRuleID, "--lookback-days", "3e1"}},
			"dry-run: --lookback-days 0x1e":                         {"", []string{"rules", "dry-run", testRuleID, "--lookback-days", "0x1e"}},
			"dry-run: --lookback-days twice":                        {"", []string{"rules", "dry-run", testRuleID, "--lookback-days", "30", "--lookback-days", "30"}},
			"dry-run: an invalid --lookback-days, then a valid one": {"", []string{"rules", "dry-run", testRuleID, "--lookback-days", "0", "--lookback-days", "30"}},
			"dry-run: a rule ID and --file":                         {validRule, []string{"rules", "dry-run", testRuleID, "--file", "-"}},
			"dry-run: neither a rule ID nor --file":                 {"", []string{"rules", "dry-run"}},
			"dry-run: --file twice":                                 {validRule, []string{"rules", "dry-run", "--file", "-", "--file", "-"}},
			"dry-run: an empty --file":                              {validRule, []string{"rules", "dry-run", "--file", ""}},
			"dry-run: --lookback-days beside the file's own":        {`{"logic":"and","lookback_days":30}`, []string{"rules", "dry-run", "--file", "-", "--lookback-days", "30"}},
			"dry-run: --lookback-days beside the file's null":       {`{"logic":"and","lookback_days":null}`, []string{"rules", "dry-run", "--file", "-", "--lookback-days", "30"}},
			"dry-run: --lookback-days beside an escaped name":       {`{"logic":"and",` + lookbackName + `}`, []string{"rules", "dry-run", "--file", "-", "--lookback-days", "30"}},
			"dry-run: two arguments":                                {"", []string{"rules", "dry-run", testRuleID, testRuleID}},
			"validate: two arguments":                               {"", []string{"rules", "validate", "a.json", "b.json"}},
		} {
			t.Run(name, func(t *testing.T) {
				res := runCLI(t, unusedServer(t).URL, tc.stdin, tc.args...)
				if res.code != exitUsage || !strings.HasPrefix(res.stderr, "cvert: ") {
					t.Errorf("exit %d, stderr %q; want 2 and a cvert: line", res.code, res.stderr)
				}
			})
		}
	})

	t.Run("strict input refusals send nothing", func(t *testing.T) {
		for name, input := range map[string]string{
			"an empty input":               "",
			"input that is not JSON":       "logic: and",
			"a repeated member":            `{"logic":"and","logic":"or","conditions":[],"watchlist_ids":[]}`,
			"a repeated nested member":     `{"logic":"and","conditions":[{"field":"cve_id","field":"severity"}],"watchlist_ids":[]}`,
			"trailing JSON":                validRule + " {}",
			"invalid UTF-8":                `{"logic":"a` + "\xff" + `nd","conditions":[],"watchlist_ids":[]}`,
			"an unpaired surrogate escape": `{"logic":"and","conditions":[{"field":"cve_id","operator":"eq","value":"` + jsonEscape("d800") + `"}]}`,
			"a lone low surrogate escape":  `{"logic":"` + jsonEscape("dc00") + `and"}`,
			"an array":                     `[` + validRule + `]`,
			"a string":                     `"rule"`,
			"an unclosed object":           `{"logic":"and"`,
		} {
			for _, args := range [][]string{{"rules", "validate"}, {"rules", "validate", "-"}, {"rules", "dry-run", "--file", "-"}} {
				t.Run(name+" "+strings.Join(args[1:], " "), func(t *testing.T) {
					res := runCLI(t, unusedServer(t).URL, input, args...)
					if res.code != exitUsage || !strings.HasPrefix(res.stderr, "cvert: ") {
						t.Errorf("exit %d, stderr %q; want 2 and a cvert: line", res.code, res.stderr)
					}
				})
			}
		}
	})

	t.Run("an input of exactly 1 MiB is sent byte for byte, one byte more is refused", func(t *testing.T) {
		exact, over := paddedRule(1<<20), paddedRule(1<<20+1)
		dir := t.TempDir()
		exactFile, overFile := filepath.Join(dir, "exact.json"), filepath.Join(dir, "over.json")
		writeFile(t, exactFile, exact)
		writeFile(t, overFile, over)
		for _, tc := range []struct {
			name  string
			stdin string
			args  []string
		}{
			{"validate from a file", "", []string{"rules", "validate", exactFile}},
			{"validate from stdin", exact, []string{"rules", "validate"}},
			{"dry-run from a file", "", []string{"rules", "dry-run", "--file", exactFile}},
			{"dry-run from stdin", exact, []string{"rules", "dry-run", "--file", "-"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				respond := answer(200, validAnswer)
				if tc.args[1] == "dry-run" {
					respond = answer(200, dryRunBody(completeCorpus))
				}
				srv := writeServer(t, respond)
				res := runCLI(t, srv.URL, tc.stdin, tc.args...)
				if got := writes(srv); res.code != exitOK || len(got) != 1 || got[0].body != exact {
					t.Errorf("exit %d, stderr %q, %d requests; want 0 and the input sent unchanged", res.code, res.stderr, len(got))
				}
			})
		}
		for _, tc := range []struct {
			name  string
			stdin string
			args  []string
		}{
			{"validate from a file", "", []string{"rules", "validate", overFile}},
			{"validate from stdin", over, []string{"rules", "validate", "-"}},
			{"dry-run from a file", "", []string{"rules", "dry-run", "--file", overFile}},
			{"dry-run from stdin", over, []string{"rules", "dry-run", "--file", "-"}},
		} {
			t.Run(tc.name+" over the bound", func(t *testing.T) {
				res := runCLI(t, unusedServer(t).URL, tc.stdin, tc.args...)
				if res.code != exitUsage || !strings.Contains(res.stderr, "1048576") {
					t.Errorf("exit %d, stderr %q; want 2 naming the 1048576-byte bound", res.code, res.stderr)
				}
			})
		}
		t.Run("a file that fits until the look-back member is added", func(t *testing.T) {
			res := runCLI(t, unusedServer(t).URL, paddedRule(1<<20-5), "rules", "dry-run", "--file", "-", "--lookback-days", "30")
			if res.code != exitUsage || !strings.Contains(res.stderr, "1048576") {
				t.Errorf("exit %d, stderr %q; want 2 naming the 1048576-byte bound", res.code, res.stderr)
			}
		})
	})

	t.Run("a read error after a complete document sends nothing", func(t *testing.T) {
		for _, args := range [][]string{{"rules", "validate"}, {"rules", "dry-run", "--file", "-"}} {
			res := runReader(t, unusedServer(t).URL, readerFailingAfter(validRule), args...)
			if res.code != exitUsage || !strings.Contains(res.stderr, "device read failed") {
				t.Errorf("%v: exit %d, stderr %q; want 2 and the read error", args, res.code, res.stderr)
			}
		}
	})

	t.Run("validate sends the file unchanged and prints the answer unchanged", func(t *testing.T) {
		file := "{\n  \"$schema\": \"https://cvert.example.test/rule.json\",\n  \"logic\": \"and\",\n" +
			`  "conditions": [{"field": "cvss_v3_score", "operator": "gte", "value": 9007199254740993}],` + "\n  \"watchlist_ids\": []\n}\n"
		path := filepath.Join(t.TempDir(), "rule.json")
		writeFile(t, path, file)
		served := `{"valid":true,"errors":[],"warnings":[{"index":0,"field":"cvss_v3_score","message":"above 10","severity":"notice"}],` +
			`"is_epss_only":false,"has_epss_condition":false}`
		srv := writeServer(t, answer(200, served))
		res := runCLI(t, srv.URL, "", "rules", "validate", path)
		got := writes(srv)
		if res.code != exitOK || len(got) != 1 || got[0].method != http.MethodPost || got[0].path != rulesPath+"/validate" || got[0].body != file {
			t.Fatalf("exit %d, stderr %q, requests %+v; want 0 and one POST of the file unchanged", res.code, res.stderr, got)
		}
		if res.stdout != served+"\n" || !strings.Contains(res.stderr, `"notice", a value this client does not know`) {
			t.Errorf("stdout %q, stderr %q; want the answer unchanged and a note on the unfamiliar severity", res.stdout, res.stderr)
		}
	})

	t.Run("an unknown outer member is forwarded, and its 422 exits 8", func(t *testing.T) {
		file := `{"logic":"and","conditions":[],"watchlist_ids":[],"priority":1}`
		srv := writeServer(t, func(_ int, w http.ResponseWriter, _ *http.Request, _ string) {
			writeProblem(w, 422, "", "Unprocessable Entity", "unknown field \"priority\"")
		})
		res := runCLI(t, srv.URL, file, "rules", "validate")
		if got := writes(srv); res.code != exitRejected || len(got) != 1 || got[0].body != file || res.stdout != "" ||
			!strings.Contains(res.stderr, "HTTP 422") {
			t.Errorf("exit %d, stdout %q, stderr %q; want 8, the body unchanged and the problem on stderr", res.code, res.stdout, res.stderr)
		}
	})

	t.Run("valid: false exits 10 after printing", func(t *testing.T) {
		file := `{"logic":"and","conditions":[{"field":"no_such_field","operator":"eq","value":"x"}],"watchlist_ids":[]}`
		srv := writeServer(t, answer(200, invalidAnswer))
		res := runCLI(t, srv.URL, file, "rules", "validate", "-")
		if res.code != exitRuleInvalid || res.stdout != invalidAnswer+"\n" {
			t.Errorf("exit %d, stdout %q; want 10 and the answer", res.code, res.stdout)
		}
	})

	t.Run("a validation holding the key is withheld", func(t *testing.T) {
		escapedKey := "cvo_" + jsonEscape("0063") + testKeyHex[1:]
		served := strings.Replace(invalidAnswer, `"field":"no_such_field"`, `"field":"`+escapedKey+`"`, 1)
		srv := writeServer(t, answer(200, served))
		assertWithheld(t, runCLI(t, srv.URL, validRule, "rules", "validate"))
	})

	t.Run("an answer the wrapper refuses exits 1 with nothing printed", func(t *testing.T) {
		contradiction := `{"valid":true,"errors":[{"index":0,"field":"logic","message":"bad","severity":"error"}],"warnings":[],` +
			`"is_epss_only":false,"has_epss_condition":false}`
		srv := writeServer(t, answer(200, contradiction))
		res := runCLI(t, srv.URL, validRule, "rules", "validate")
		if res.code != exitFailure || res.stdout != "" {
			t.Errorf("a valid answer listing an error: exit %d, stdout %q; want 1 and nothing", res.code, res.stdout)
		}
		mismatch := strings.Replace(dryRunBody(completeCorpus, completeLookback), `"days":30`, `"days":7`, 1)
		srv = writeServer(t, answer(200, mismatch))
		res = runCLI(t, srv.URL, "", "rules", "dry-run", testRuleID, "--lookback-days", "30")
		if res.code != exitFailure || res.stdout != "" {
			t.Errorf("a 7-day look-back for 30: exit %d, stdout %q; want 1 and nothing", res.code, res.stdout)
		}
	})

	t.Run("the flag's look-back is inserted before the closing brace", func(t *testing.T) {
		nested := `{"conditions":[{"lookback_days":1}]}`
		for _, tc := range []struct{ name, file, days, want string }{
			{"an empty object", `{}`, "30", `{"lookback_days":30}`},
			{"an empty object with spaces", `{   }`, "30", `{   "lookback_days":30}`},
			{"members", validRule, "30", validRule[:len(validRule)-1] + `,"lookback_days":30}`},
			{"space before the brace and after it", "{\"logic\":\"and\"  }  \n", "30", "{\"logic\":\"and\"  ,\"lookback_days\":30}  \n"},
			{"a nested lookback_days", nested, "30", nested[:len(nested)-1] + `,"lookback_days":30}`},
			{"a flag written 030", `{"logic":"and"}`, "030", `{"logic":"and","lookback_days":30}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := writeServer(t, answer(200, dryRunBody(completeCorpus, completeLookback)))
				res := runCLI(t, srv.URL, tc.file, "rules", "dry-run", "--file", "-", "--lookback-days", tc.days)
				got := writes(srv)
				if res.code != exitOK || len(got) != 1 || got[0].path != rulesPath+"/dry-run" || got[0].body != tc.want {
					t.Errorf("exit %d, stderr %q, requests %+v; want 0 and the body %q", res.code, res.stderr, got, tc.want)
				}
			})
		}
		t.Run("a saved rule's flag written 030", func(t *testing.T) {
			srv := writeServer(t, answer(200, dryRunBody(completeCorpus, completeLookback)))
			res := runCLI(t, srv.URL, "", "rules", "dry-run", testRuleID, "--lookback-days", "030")
			got := writes(srv)
			if res.code != exitOK || len(got) != 1 || got[0].path != rulesPath+"/"+testRuleID+"/dry-run" || got[0].body != `{"lookback_days":30}` {
				t.Errorf("exit %d, stderr %q, requests %+v; want 0 and the body {\"lookback_days\":30}", res.code, res.stderr, got)
			}
		})
	})

	t.Run("the bounds of the flag's look-back are sent as asked", func(t *testing.T) {
		for _, days := range []string{"1", "365"} {
			served := strings.Replace(dryRunBody(completeCorpus, completeLookback), `"days":30`, `"days":`+days, 1)
			for _, tc := range []struct {
				name, stdin, path, want string
				args                    []string
			}{
				{"a saved rule", "", rulesPath + "/" + testRuleID + "/dry-run", `{"lookback_days":` + days + `}`,
					[]string{"rules", "dry-run", testRuleID, "--lookback-days", days}},
				{"an unsaved rule", validRule, rulesPath + "/dry-run", validRule[:len(validRule)-1] + `,"lookback_days":` + days + `}`,
					[]string{"rules", "dry-run", "--file", "-", "--lookback-days", days}},
			} {
				t.Run(tc.name+", "+days+" days", func(t *testing.T) {
					srv := writeServer(t, answer(200, served))
					res := runCLI(t, srv.URL, tc.stdin, tc.args...)
					got := writes(srv)
					if res.code != exitOK || res.stdout != served+"\n" || len(got) != 1 || got[0].path != tc.path || got[0].body != tc.want {
						t.Errorf("exit %d, stderr %q, requests %+v; want 0, the answer printed and the body %q", res.code, res.stderr, got, tc.want)
					}
				})
			}
		}
	})

	t.Run("a file's own look-back is sent unchanged", func(t *testing.T) {
		for _, tc := range []struct {
			name, file string
			respond    func(int, http.ResponseWriter, *http.Request, string)
			code       int
		}{
			{"in exponent form", `{"logic":"and","conditions":[],"watchlist_ids":[],"lookback_days":3e1}`,
				answer(200, dryRunBody(completeCorpus, completeLookback)), exitOK},
			{"under an escaped name", `{"logic":"and","lookback` + jsonEscape("005f") + `days":30}`,
				answer(200, dryRunBody(completeCorpus, completeLookback)), exitOK},
			{"as a fraction the server refuses", `{"logic":"and","lookback_days":30.000000000000000000001}`,
				func(_ int, w http.ResponseWriter, _ *http.Request, _ string) {
					writeProblem(w, 400, "", "Bad Request", "lookback_days must be an integer")
				}, exitRejected},
			{"out of range", `{"logic":"and","lookback_days":1e400}`,
				func(_ int, w http.ResponseWriter, _ *http.Request, _ string) {
					writeProblem(w, 422, "", "Unprocessable Entity", "lookback_days must be between 1 and 365")
				}, exitRejected},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := writeServer(t, tc.respond)
				res := runCLI(t, srv.URL, tc.file, "rules", "dry-run", "--file", "-")
				if got := writes(srv); res.code != tc.code || len(got) != 1 || got[0].body != tc.file {
					t.Errorf("exit %d, stderr %q, requests %+v; want %d and the file unchanged", res.code, res.stderr, got, tc.code)
				}
				if tc.code != exitOK && (res.stdout != "" || !strings.Contains(res.stderr, "lookback_days")) {
					t.Errorf("stdout %q, stderr %q; want nothing and the server's problem", res.stdout, res.stderr)
				}
			})
		}
	})

	t.Run("dry-run answers print unchanged, with a note per partial flag", func(t *testing.T) {
		for _, tc := range []struct {
			name, served string
			lookback     bool
			corpusNote   bool
			lookbackNote bool
		}{
			{"complete, no look-back asked", dryRunBody(completeCorpus), false, false, false},
			{"partial, no look-back asked", dryRunBody(partialCorpus), false, true, false},
			{"partial beside a complete look-back", dryRunBody(partialCorpus, completeLookback), true, true, false},
			{"both partial", dryRunBody(partialCorpus, partialLookback), true, true, true},
			{"both complete", dryRunBody(completeCorpus, completeLookback), true, false, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := writeServer(t, answer(200, tc.served))
				args := []string{"rules", "dry-run", testRuleID}
				if tc.lookback {
					args = append(args, "--lookback-days", "30")
				}
				res := runCLI(t, srv.URL, "", args...)
				got := writes(srv)
				if res.code != exitOK || res.stdout != tc.served+"\n" || len(got) != 1 {
					t.Fatalf("exit %d, stdout %q, stderr %q; want 0 and the answer unchanged", res.code, res.stdout, res.stderr)
				}
				if !tc.lookback && got[0].body != "" {
					t.Errorf("a saved rule's dry-run without a look-back sent the body %q, want none", got[0].body)
				}
				if strings.Contains(res.stderr, corpusPartialNote) != tc.corpusNote || strings.Contains(res.stderr, lookbackPartialNote) != tc.lookbackNote {
					t.Errorf("stderr %q; want the whole-corpus note %v and the look-back note %v", res.stderr, tc.corpusNote, tc.lookbackNote)
				}
				if !tc.corpusNote && !tc.lookbackNote && res.stderr != "" {
					t.Errorf("stderr %q, want nothing for a complete answer", res.stderr)
				}
				if strings.Contains(res.stderr, "0 match") {
					t.Errorf("stderr %q states a count", res.stderr)
				}
			})
		}
	})

	t.Run("dry-run refusals keep their exits", func(t *testing.T) {
		located := `{"type":"about:blank","title":"Unprocessable Entity","status":422,"detail":"validation failed",` +
			`"errors":[{"location":"body.watchlist_ids[0]","message":"watchlist not found in this organization","value":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b"}]}`
		for _, tc := range []struct {
			name    string
			args    []string
			stdin   string
			respond func(int, http.ResponseWriter, *http.Request, string)
			code    int
			stderr  string
		}{
			{"busy until --max-wait runs out", []string{"--max-wait", "0", "rules", "dry-run", testRuleID}, "",
				func(_ int, w http.ResponseWriter, _ *http.Request, _ string) {
					w.Header().Set("Retry-After", "1")
					writeProblem(w, 503, apiclient.ProblemTypeDryRunBusy, "Service Unavailable", "every dry-run slot is in use")
				}, exitRateLimited, apiclient.ProblemTypeDryRunBusy},
			{"past the time limit", []string{"rules", "dry-run", testRuleID}, "",
				func(_ int, w http.ResponseWriter, _ *http.Request, _ string) {
					writeProblem(w, 503, apiclient.ProblemTypeDryRunTimeLimit, "Service Unavailable", "narrow the rule")
				}, exitServerError, apiclient.ProblemTypeDryRunTimeLimit},
			{"a saved rule that is not there", []string{"rules", "dry-run", testRuleID}, "",
				func(_ int, w http.ResponseWriter, _ *http.Request, _ string) {
					writeProblem(w, 404, "", "Not Found", "alert rule not found")
				}, exitRejected, "HTTP 404"},
			{"an unsaved rule's located 422", []string{"rules", "dry-run", "--file", "-"}, validRule,
				func(_ int, w http.ResponseWriter, _ *http.Request, _ string) {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(422)
					_, _ = w.Write([]byte(located))
				}, exitRejected, "body.watchlist_ids[0]: watchlist not found in this organization"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := writeServer(t, tc.respond)
				res := runCLI(t, srv.URL, tc.stdin, tc.args...)
				if got := writes(srv); res.code != tc.code || res.stdout != "" || !strings.Contains(res.stderr, tc.stderr) || len(got) != 1 {
					t.Errorf("exit %d, stdout %q, stderr %q, %d requests; want %d, nothing printed, %q on stderr and one request",
						res.code, res.stdout, res.stderr, len(got), tc.code, tc.stderr)
				}
			})
		}
	})

	t.Run("list prints one page unchanged", func(t *testing.T) {
		page := `{"items":[` + ruleEntry(testRuleID, "Drupal", `[{"field":"cve_id","operator":"eq","value":"CVE-2018-7600"}]`) + `],"next_cursor":"C2"}`
		srv := writeServer(t, answer(200, page))
		res := runCLI(t, srv.URL, "", "rules", "list", "--status", "active", "--limit", "5")
		got := writes(srv)
		if res.code != exitOK || len(got) != 1 {
			t.Fatalf("exit %d, stderr %q, %d requests; want 0 and one list request", res.code, res.stderr, len(got))
		}
		last := srv.recorded()[len(srv.recorded())-1]
		if res.stdout != page+"\n" || last.path != rulesPath || last.query != "status=active&limit=5" {
			t.Errorf("stdout %q, request %+v; want the page unchanged and status=active&limit=5", res.stdout, last)
		}
	})

	t.Run("list --all keeps --status on every page", func(t *testing.T) {
		big := `[{"field":"cvss_v3_score","operator":"gte","value":9007199254740993}]`
		srv := writeServer(t, func(n int, w http.ResponseWriter, _ *http.Request, _ string) {
			if n == 0 {
				writeJSON(w, 200, `{"items":[`+ruleEntry(testRuleID, "first", big)+`],"next_cursor":"C2"}`)
				return
			}
			writeJSON(w, 200, `{"items":[`+ruleEntry("8b9c0d1e-2f3a-4b4c-9d5e-6f7a8b9c0d1e", "second", `[]`)+`]}`)
		})
		res := runCLI(t, srv.URL, "", "rules", "list", "--all", "--status", "disabled")
		var queries []string
		for _, r := range srv.recorded() {
			if r.path == rulesPath {
				queries = append(queries, r.query)
			}
		}
		if res.code != exitOK || len(queries) != 2 || !strings.Contains(queries[0], "status=disabled") || !strings.Contains(queries[1], "status=disabled") ||
			!strings.Contains(queries[1], "cursor=C2") {
			t.Fatalf("exit %d, stderr %q, queries %q; want two pages, each with status=disabled", res.code, res.stderr, queries)
		}
		if !strings.Contains(res.stdout, "9007199254740993") || !strings.Contains(res.stdout, `"second"`) {
			t.Errorf("stdout %q; want both pages' items, every digit kept", res.stdout)
		}
	})

	t.Run("list as a table", func(t *testing.T) {
		three := `[{"field":"cve_id","operator":"eq","value":"CVE-2018-7600"},{"field":"in_cisa_kev","operator":"eq","value":true},` +
			`{"field":"cvss_v3_score","operator":"gte","value":9007199254740993}]`
		page := `{"items":[` + ruleEntry(testRuleID, "Drupal"+jsonEscape("001b")+"[2J", three) + `]}`
		srv := writeServer(t, answer(200, page))
		res := runCLI(t, srv.URL, "", "--output", "table", "rules", "list")
		lines := strings.Split(strings.TrimSpace(res.stdout), "\n")
		if res.code != exitOK || len(lines) != 2 || strings.Join(strings.Fields(lines[0]), " ") != "ID NAME STATUS LOGIC CONDITIONS" ||
			strings.Join(strings.Fields(lines[1]), " ") != testRuleID+" Drupal?[2J active and 3" {
			t.Errorf("exit %d, stdout %q, stderr %q; want the header and one row with 3 conditions", res.code, res.stdout, res.stderr)
		}
	})

	t.Run("validate and dry-run fall back to JSON for --output table", func(t *testing.T) {
		srv := writeServer(t, answer(200, validAnswer))
		res := runCLI(t, srv.URL, validRule, "--output", "table", "rules", "validate")
		if res.code != exitOK || res.stdout != validAnswer+"\n" || !strings.Contains(res.stderr, "rules validate prints JSON") ||
			!strings.Contains(res.stderr, "rules list") {
			t.Errorf("validate: exit %d, stdout %q, stderr %q; want the JSON and the note", res.code, res.stdout, res.stderr)
		}
		srv = writeServer(t, answer(200, dryRunBody(completeCorpus)))
		res = runCLI(t, srv.URL, "", "--output", "table", "rules", "dry-run", testRuleID)
		if res.code != exitOK || res.stdout != dryRunBody(completeCorpus)+"\n" || !strings.Contains(res.stderr, "rules dry-run prints JSON") {
			t.Errorf("dry-run: exit %d, stdout %q, stderr %q; want the JSON and the note", res.code, res.stdout, res.stderr)
		}
	})

	t.Run("a watch-scoped key's list exits 5", func(t *testing.T) {
		srv := writeServer(t, func(_ int, w http.ResponseWriter, _ *http.Request, _ string) {
			writeProblem(w, 403, apiclient.ProblemTypeKeyScope, "Forbidden", "this key's scope does not allow this route")
		})
		res := runCLI(t, srv.URL, "", "rules", "list")
		if res.code != exitPermission || !strings.Contains(res.stderr, apiclient.ProblemTypeKeyScope) {
			t.Errorf("exit %d, stderr %q; want 5 and the key_scope problem", res.code, res.stderr)
		}
	})
}

// TestReadRule_NotStrictJSON requires the message for input that is not one JSON value to say
// what is wrong with the text, without the name of the parser.
func TestReadRule_NotStrictJSON(t *testing.T) {
	t.Parallel()
	for input, want := range map[string]string{
		`{"logic":"and","logic":"or"}`: `duplicate object member name "logic"`,
		`{"logic":"and"`:               `unexpected EOF after offset 14`,
		`{} {}`:                        `more data follows the value at byte 4`,
	} {
		_, err := readRule(strings.NewReader(input), "-")
		if err == nil || err.Error() != "the rule input is not one strict JSON value: "+want {
			t.Errorf("%s: error %v, want %q", input, err, want)
		}
	}
}
