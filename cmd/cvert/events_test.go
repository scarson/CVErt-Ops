// ABOUTME: Tests of cvert events list against a scripted server: both orders and every flag, the feed's empty polls,
// ABOUTME: --all's stopping rules and byte bound, each failure's exit and advice, tables, and cursors never left behind.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

const (
	eventsPath = "/api/v1/orgs/" + testOrgID + "/alert-events"
	testRuleID = "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d"
)

// eventID is the n-th scripted event's ID.
func eventID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

// eventEntry is one alert event as the feed sends it, with the CVE expansion
// when withCVE is true and the rule expansion when ruleName is not nil.
func eventEntry(n int, open bool, withCVE bool, ruleName *string) map[string]any {
	e := map[string]any{
		"id": eventID(n), "rule_id": testRuleID, "cve_id": "CVE-2026-0001", "material_hash": "hash-1",
		"last_match_state": open, "suppress_delivery": false, "first_fired_at": "2026-12-01T00:00:00Z",
		"last_fired_at": "2026-12-02T00:00:00Z", "times_fired": 1,
	}
	if withCVE {
		e["cve"] = map[string]any{"status": "PUBLISHED", "severity": "HIGH", "cvss_v3_score": 7.5, "cvss_v4_score": nil, "in_cisa_kev": true, "epss_score": 0.2}
	}
	if ruleName != nil {
		e["rule"] = map[string]any{"name": *ruleName, "deleted": false, "matched_watchlist_items": []any{}}
	}
	return e
}

// eventsPage is a page of entries with cursor as next_cursor, omitted when nil.
func eventsPage(cursor *string, entries ...map[string]any) string {
	page := map[string]any{"items": entries}
	if entries == nil {
		page["items"] = []any{}
	}
	if cursor != nil {
		page["next_cursor"] = *cursor
	}
	b, _ := json.Marshal(page)
	return string(b)
}

// openEvents are n open events numbered from first, with both expansions.
func openEvents(first, n int) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = eventEntry(first+i, true, true, ptr("Python deps"))
	}
	return out
}

// eventsServer answers whoami with whoamiBody and each events request with respond.
func eventsServer(t *testing.T, respond func(w http.ResponseWriter, q url.Values)) *apiServer {
	t.Helper()
	return newAPIServer(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		switch r.URL.Path {
		case "/api/v1/whoami":
			writeJSON(w, 200, whoamiBody)
		case eventsPath:
			respond(w, r.URL.Query())
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusTeapot)
		}
	})
}

// eventRequests returns the queries of the events requests a server received.
func eventRequests(s *apiServer) []url.Values {
	var out []url.Values
	for _, r := range s.recorded() {
		if r.path == eventsPath {
			q, _ := url.ParseQuery(r.query)
			out = append(out, q)
		}
	}
	return out
}

// runConfigured runs one invocation, as run does, after configure has set its
// fields, writing stdout to stdout (a strings.Builder when nil).
func runConfigured(t *testing.T, serverURL string, configure func(*invocation), stdout io.Writer, args ...string) cliResult {
	t.Helper()
	inv := newInvocation([]string{"CVERT_URL=" + serverURL, "CVERT_API_KEY=" + testKey}, strings.NewReader(""))
	if configure != nil {
		configure(inv)
	}
	code := inv.execute(args)
	var out, errOut strings.Builder
	if stdout == nil {
		stdout = &out
	}
	code = inv.flush(stdout, &errOut, code)
	res := cliResult{code: code, stdout: out.String(), stderr: errOut.String()}
	assertNoKey(t, testKey, res)
	return res
}

// failingWriter refuses every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestEventsList(t *testing.T) {
	t.Run("feed order sends every filter and prints the page unchanged", func(t *testing.T) {
		body := eventsPage(ptr("C2"), eventEntry(1, false, true, ptr("Python deps")))
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) { writeJSON(w, 200, body) })
		res := runCLI(t, srv.URL, "", "events", "list", "--after", "C1", "--rule", testRuleID, "--cve", "GHSA-xxxx-yyyy-zzzz",
			"--closed", "--since", "2026-12-01T00:00:00Z", "--limit", "5")
		if res.code != exitOK || res.stdout != body+"\n" {
			t.Fatalf("exit %d, stdout %q, stderr %q; want 0 and the page unchanged", res.code, res.stdout, res.stderr)
		}
		reqs := eventRequests(srv)
		if len(reqs) != 1 {
			t.Fatalf("%d events requests, want 1", len(reqs))
		}
		q := reqs[0]
		since, err := time.Parse(time.RFC3339, q.Get("since"))
		if q.Get("order") != "asc" || q.Get("expand") != "cve,rule" || q.Get("after") != "C1" || q.Get("rule_id") != testRuleID ||
			q.Get("cve_id") != "GHSA-xxxx-yyyy-zzzz" || q.Get("last_match_state") != "false" || q.Get("limit") != "5" ||
			err != nil || !since.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) || q.Has("cursor") {
			t.Errorf("query = %s", q.Encode())
		}
	})

	t.Run("--open, the default limit, and an empty --after that omits the parameter", func(t *testing.T) {
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) {
			writeJSON(w, 200, eventsPage(ptr("C1"), openEvents(0, 1)...))
		})
		if res := runCLI(t, srv.URL, "", "events", "list", "--open", "--after", ""); res.code != exitOK {
			t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
		}
		q := eventRequests(srv)[0]
		if q.Get("last_match_state") != "true" || q.Get("limit") != "100" || q.Has("after") || q.Get("order") != "asc" {
			t.Errorf("query = %s", q.Encode())
		}
	})

	t.Run("--newest pages the default order with --cursor", func(t *testing.T) {
		body := eventsPage(ptr("D2"), openEvents(0, 1)...)
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) { writeJSON(w, 200, body) })
		res := runCLI(t, srv.URL, "", "events", "list", "--newest", "--cursor", "D1", "--open")
		if res.code != exitOK || res.stdout != body+"\n" {
			t.Fatalf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
		}
		q := eventRequests(srv)[0]
		if q.Has("order") || q.Has("after") || q.Get("cursor") != "D1" || q.Get("expand") != "cve,rule" || q.Get("limit") != "100" ||
			q.Get("last_match_state") != "true" {
			t.Errorf("query = %s", q.Encode())
		}
	})

	t.Run("usage errors are refused before whoami", func(t *testing.T) {
		srv := unusedServer(t)
		for name, args := range map[string][]string{
			"--open with --closed":                                 {"--open", "--closed"},
			"--cursor in feed order":                               {"--cursor", "X"},
			"an empty --cursor in feed order":                      {"--cursor", ""},
			"--after with --newest":                                {"--newest", "--after", "A"},
			"an empty --after with --newest":                       {"--newest", "--after", ""},
			"--limit 0":                                            {"--limit", "0"},
			"--limit 101":                                          {"--limit", "101"},
			"--limit with --all":                                   {"--limit", "5", "--all"},
			"a --rule that is not a UUID":                          {"--rule", "python-deps"},
			"a --rule UUID inside other text":                      {"--rule", "x" + testRuleID + "y"},
			"a --since that is not RFC 3339":                       {"--since", "2026-12-01"},
			"an empty --cve":                                       {"--cve", ""},
			"an argument":                                          {"extra"},
			"--limit taking a flag as its value, then a valid one": {"--limit", "--closed", "--limit", "10"},
			"an invalid --limit, then a valid one":                 {"--limit", "invalid", "--limit", "10"},
		} {
			t.Run(name, func(t *testing.T) {
				res := runCLI(t, srv.URL, "", append([]string{"events", "list"}, args...)...)
				if res.code != exitUsage || res.stdout != "" || !strings.HasPrefix(res.stderr, "cvert: ") {
					t.Errorf("exit %d, stdout %q, stderr %q; want 2 and a cvert: line", res.code, res.stdout, res.stderr)
				}
			})
		}
	})

	t.Run("a first poll that matched nothing prints next_cursor null and keeps every member", func(t *testing.T) {
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) {
			writeJSON(w, 200, "{\"items\":[], \"x_extra\":{\"a\":1} }\r\n")
		})
		res := runCLI(t, srv.URL, "", "events", "list")
		// Only the member is inserted; the server's spacing and trailing line break are kept.
		if want := "{\"items\":[], \"x_extra\":{\"a\":1} ,\"next_cursor\":null}\r\n\n"; res.code != exitOK || res.stdout != want {
			t.Errorf("exit %d, stdout %q; want %q", res.code, res.stdout, want)
		}
		var page map[string]json.RawMessage
		if err := json.Unmarshal([]byte(res.stdout), &page); err != nil || string(page["next_cursor"]) != "null" || string(page["items"]) != "[]" {
			t.Errorf("stdout %q (%v) is not the page with next_cursor null", res.stdout, err)
		}
	})

	t.Run("a resumed poll that matched nothing prints the server's cursor", func(t *testing.T) {
		body := eventsPage(ptr("C1"))
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) { writeJSON(w, 200, body) })
		if res := runCLI(t, srv.URL, "", "events", "list", "--after", "C1"); res.code != exitOK || res.stdout != body+"\n" {
			t.Errorf("exit %d, stdout %q; want the page unchanged", res.code, res.stdout)
		}
	})

	t.Run("--all stops on a page shorter than its request", func(t *testing.T) {
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) {
			writeJSON(w, 200, eventsPage(ptr("C1"), openEvents(0, 2)...))
		})
		res := runCLI(t, srv.URL, "", "events", "list", "--all")
		out := decodeWalk(t, res.stdout)
		if res.code != exitOK || len(out.Items) != 2 || out.Truncated != nil || out.NextCursor == nil || *out.NextCursor != "C1" {
			t.Errorf("exit %d, %d items, truncated %v, cursor %v; want 2 items, complete, C1", res.code, len(out.Items), out.Truncated, out.NextCursor)
		}
		if n := len(eventRequests(srv)); n != 1 {
			t.Errorf("%d events requests, want 1: a short page means caught up", n)
		}
	})

	t.Run("--all keeps every occurrence of an event that moved, in order", func(t *testing.T) {
		srv := eventsServer(t, func(w http.ResponseWriter, q url.Values) {
			if q.Get("after") == "" {
				writeJSON(w, 200, eventsPage(ptr("C1"), openEvents(0, 100)...))
				return
			}
			writeJSON(w, 200, eventsPage(ptr("C2"), eventEntry(0, false, true, ptr("Python deps"))))
		})
		res := runCLI(t, srv.URL, "", "events", "list", "--all")
		out := decodeWalk(t, res.stdout)
		if res.code != exitOK || len(out.Items) != 101 || out.NextCursor == nil || *out.NextCursor != "C2" {
			t.Fatalf("exit %d, %d items, cursor %v; want 101 items and C2", res.code, len(out.Items), out.NextCursor)
		}
		var first, last struct {
			ID   string `json:"id"`
			Open bool   `json:"last_match_state"`
		}
		_ = json.Unmarshal(out.Items[0], &first)
		_ = json.Unmarshal(out.Items[100], &last)
		if first.ID != eventID(0) || !first.Open || last.ID != eventID(0) || last.Open {
			t.Errorf("first %+v, last %+v; want the same event open, then closed", first, last)
		}
	})

	t.Run("--all failing part-way prints the pages read and the last good cursor", func(t *testing.T) {
		srv := eventsServer(t, func(w http.ResponseWriter, q url.Values) {
			if q.Get("after") == "" {
				writeJSON(w, 200, eventsPage(ptr("C1"), openEvents(0, 100)...))
				return
			}
			writeProblem(w, 500, "", "Internal Server Error", "boom")
		})
		res := runCLI(t, srv.URL, "", "events", "list", "--all")
		out := decodeWalk(t, res.stdout)
		if res.code != exitServerError || len(out.Items) != 100 || out.NextCursor == nil || *out.NextCursor != "C1" || out.Truncated != nil {
			t.Errorf("exit %d, %d items, cursor %v, truncated %v; want 7, 100, C1, no truncated", res.code, len(out.Items), out.NextCursor, out.Truncated)
		}
	})

	t.Run("--all stops at the byte bound after the page that crosses it", func(t *testing.T) {
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) {
			writeJSON(w, 200, eventsPage(ptr("C1"), openEvents(0, 100)...))
		})
		res := runConfigured(t, srv.URL, func(inv *invocation) { inv.walkMaxBytes = 1000 }, nil, "events", "list", "--all")
		out := decodeWalk(t, res.stdout)
		if res.code != exitOK || len(out.Items) != 100 || out.Truncated == nil || !*out.Truncated || out.NextCursor == nil || *out.NextCursor != "C1" {
			t.Errorf("exit %d, %d items, truncated %v, cursor %v; want 100 items, truncated, C1", res.code, len(out.Items), out.Truncated, out.NextCursor)
		}
		if n := len(eventRequests(srv)); n != 1 {
			t.Errorf("%d events requests, want 1", n)
		}
	})

	t.Run("the byte bound counts the items of every page, and stops at exactly the bound", func(t *testing.T) {
		first, second := openEvents(0, 100), openEvents(100, 100)
		bound := 0
		for _, e := range append(append([]map[string]any{}, first...), second...) {
			b, _ := json.Marshal(e)
			bound += len(b)
		}
		srv := eventsServer(t, func(w http.ResponseWriter, q url.Values) {
			switch q.Get("after") {
			case "":
				writeJSON(w, 200, eventsPage(ptr("C1"), first...))
			case "C1":
				writeJSON(w, 200, eventsPage(ptr("C2"), second...))
			default:
				t.Errorf("a third request, after %q: the walk had reached its bound", q.Get("after"))
				writeJSON(w, 200, eventsPage(ptr("C3")))
			}
		})
		res := runConfigured(t, srv.URL, func(inv *invocation) { inv.walkMaxBytes = bound }, nil, "events", "list", "--all")
		out := decodeWalk(t, res.stdout)
		if res.code != exitOK || len(out.Items) != 200 || out.Truncated == nil || !*out.Truncated || out.NextCursor == nil || *out.NextCursor != "C2" {
			t.Errorf("exit %d, %d items, truncated %v, cursor %v; want both pages, truncated, C2", res.code, len(out.Items), out.Truncated, out.NextCursor)
		}
		if n := len(eventRequests(srv)); n != 2 {
			t.Errorf("%d events requests, want 2", n)
		}
	})

	t.Run("a --limit with a leading zero is read in base 10", func(t *testing.T) {
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) {
			writeJSON(w, 200, eventsPage(ptr("C1"), openEvents(0, 1)...))
		})
		if res := runCLI(t, srv.URL, "", "events", "list", "--limit", "010"); res.code != exitOK {
			t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
		}
		if q := eventRequests(srv)[0]; q.Get("limit") != "10" {
			t.Errorf("limit sent %q, want 10", q.Get("limit"))
		}
	})

	t.Run("a short page that crosses the byte bound completes the walk", func(t *testing.T) {
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) {
			writeJSON(w, 200, eventsPage(ptr("C1"), openEvents(0, 5)...))
		})
		res := runConfigured(t, srv.URL, func(inv *invocation) { inv.walkMaxBytes = 100 }, nil, "events", "list", "--all")
		out := decodeWalk(t, res.stdout)
		if res.code != exitOK || len(out.Items) != 5 || out.Truncated != nil {
			t.Errorf("exit %d, %d items, truncated %v; want 5 items and no truncated: completion comes first", res.code, len(out.Items), out.Truncated)
		}
	})

	t.Run("the byte stop names itself in table output", func(t *testing.T) {
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) {
			writeJSON(w, 200, eventsPage(ptr("C1"), openEvents(0, 100)...))
		})
		res := runConfigured(t, srv.URL, func(inv *invocation) { inv.walkMaxBytes = 1000 }, nil, "--output", "table", "events", "list", "--all")
		want := "cvert: note: --all stopped after 100 entries at the 1000-byte output bound; poll again from next_cursor to learn whether more remains; next_cursor: C1 (resume from it with --after)\n"
		if res.code != exitOK || res.stderr != want || strings.Contains(res.stdout, "C1") {
			t.Errorf("exit %d, stderr %q; want %q", res.code, res.stderr, want)
		}
	})

	t.Run("a feed table notes where to resume even when caught up", func(t *testing.T) {
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) {
			writeJSON(w, 200, eventsPage(ptr("C1"), openEvents(0, 1)...))
		})
		res := runCLI(t, srv.URL, "", "--output", "table", "events", "list")
		if res.code != exitOK || res.stderr != "cvert: note: next_cursor: C1 (resume from it with --after)\n" {
			t.Errorf("exit %d, stderr %q", res.code, res.stderr)
		}
	})

	t.Run("a cursor the server refuses exits 8 with advice and no restart", func(t *testing.T) {
		for _, tc := range []struct {
			args []string
			want string
		}{
			{[]string{"--after", "bad"}, "start again without --after and reconcile your copy by event ID"},
			{[]string{"--newest", "--cursor", "bad"}, "list again without --cursor"},
		} {
			srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) {
				writeProblem(w, 400, apiclient.ProblemTypeInvalidCursor, "Bad Request", "invalid cursor")
			})
			res := runCLI(t, srv.URL, "", append([]string{"events", "list"}, tc.args...)...)
			if res.code != exitRejected || res.stdout != "" || !strings.Contains(res.stderr, tc.want) {
				t.Errorf("%v: exit %d, stdout %q, stderr %q; want 8 and %q", tc.args, res.code, res.stdout, res.stderr, tc.want)
			}
			if n := len(eventRequests(srv)); n != 1 {
				t.Errorf("%v: %d events requests, want 1: never restart by itself", tc.args, n)
			}
		}
	})

	t.Run("a response over the size limit gives advice by the request's own limit and status", func(t *testing.T) {
		tooLarge := func(status int) *apiclient.BodyTooLargeError {
			return &apiclient.BodyTooLargeError{Operation: apiclient.OpListAlertEvents, Status: status, Limit: apiclient.MaxResponseBytes}
		}
		for _, tc := range []struct {
			name    string
			err     error
			req     eventsRequest
			want    []string
			wantNot []string
		}{
			{"a page of several events", tooLarge(200), eventsRequest{limit: 50}, []string{"from the same --after", "smaller --limit"}, []string{"--all"}},
			{"a page of several events during --all", tooLarge(200), eventsRequest{limit: 100, all: true}, []string{"Retry one page without --all", "smaller --limit"}, nil},
			{"one event", tooLarge(200), eventsRequest{limit: 1},
				[]string{"GET /api/v1/orgs/" + testOrgID + "/alert-events?order=asc", "limit=1", "no expand", "only then store a position past it"}, []string{"smaller --limit"}},
			{"one event under --newest", tooLarge(200), eventsRequest{limit: 1, newest: true},
				[]string{"GET /api/v1/orgs/" + testOrgID + "/alert-events?", "the same cursor", "limit=1", "no expand"}, []string{"order=asc"}},
			{"an error status", tooLarge(502), eventsRequest{limit: 50}, nil, []string{"--limit", "limit=1", "event"}},
		} {
			advice := eventsSizeAdvice(tc.err, tc.req, testOrgID)
			for _, w := range tc.want {
				if !strings.Contains(advice, w) {
					t.Errorf("%s: advice %q does not say %q", tc.name, advice, w)
				}
			}
			for _, w := range tc.wantNot {
				if strings.Contains(advice, w) {
					t.Errorf("%s: advice %q says %q", tc.name, advice, w)
				}
			}
			if code := exitCodeFor(tc.err, false); code != exitFailure {
				t.Errorf("%s: exit %d, want 1", tc.name, code)
			}
		}
		if advice := eventsSizeAdvice(&apiclient.Problem{Status: 400, Type: apiclient.ProblemTypeInvalidCursor}, eventsRequest{limit: 50}, testOrgID); advice != "" {
			t.Errorf("advice %q for an error that is not a size failure, want none", advice)
		}
	})

	t.Run("a table shows a resolved event and unknown expansions as -", func(t *testing.T) {
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) {
			writeJSON(w, 200, eventsPage(ptr("C1"), eventEntry(1, false, false, nil), eventEntry(2, true, true, ptr("Py\u001b[2Jdeps"))))
		})
		res := runCLI(t, srv.URL, "", "--output", "table", "events", "list")
		if res.code != exitOK {
			t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
		}
		closed := tableRow(t, res.stdout, eventID(1))
		if strings.Join(closed, " ") != eventID(1)+" closed CVE-2026-0001 - - - 2026-12-01T00:00:00Z" {
			t.Errorf("resolved row %v, want closed with an unknown rule, severity and KEV", closed)
		}
		open := tableRow(t, res.stdout, eventID(2))
		if strings.Join(open, " ") != eventID(2)+" open CVE-2026-0001 Py?[2Jdeps HIGH yes 2026-12-01T00:00:00Z" {
			t.Errorf("open row %v", open)
		}
	})

	t.Run("one wide cell does not widen the table without bound", func(t *testing.T) {
		wide := strings.Repeat("w", 100000)
		entries := openEvents(0, 200)
		entries[7] = eventEntry(7, true, true, &wide)
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) { writeJSON(w, 200, eventsPage(ptr("C1"), entries...)) })
		res := runCLI(t, srv.URL, "", "--output", "table", "events", "list", "--limit", "100")
		if res.code != exitOK {
			t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
		}
		if len(res.stdout) > 201*7*(maxCellRunes*4+2) {
			t.Errorf("the table is %d bytes, more than its rows' cells can hold", len(res.stdout))
		}
		row := tableRow(t, res.stdout, eventID(7))
		if cell := row[3]; utf8.RuneCountInString(cell) != maxCellRunes || !strings.HasSuffix(cell, "…") {
			t.Errorf("the wide cell is %d code points, want %d ending in the marker", utf8.RuneCountInString(cell), maxCellRunes)
		}
	})

	t.Run("a rule name holding the key withholds the table and its cursor", func(t *testing.T) {
		for name, ruleName := range map[string]string{
			"inside the width limit":     testKey,
			"straddling the width limit": strings.Repeat("a", maxCellRunes-20) + testKey,
		} {
			t.Run(name, func(t *testing.T) {
				srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) {
					writeJSON(w, 200, eventsPage(ptr("C1-safe"), eventEntry(1, true, true, &ruleName)))
				})
				res := runCLI(t, srv.URL, "", "--output", "table", "events", "list")
				assertWithheld(t, res)
			})
		}
	})

	t.Run("an output that cannot be written leaves no cursor behind", func(t *testing.T) {
		srv := eventsServer(t, func(w http.ResponseWriter, _ url.Values) {
			writeJSON(w, 200, eventsPage(ptr("C1-safe"), openEvents(0, 1)...))
		})
		res := runConfigured(t, srv.URL, nil, failingWriter{}, "--output", "table", "events", "list")
		if res.code != exitFailure || strings.Contains(res.stderr, "C1-safe") || !strings.Contains(res.stderr, "writing the output failed") {
			t.Errorf("exit %d, stderr %q; want 1, the write failure and no cursor", res.code, res.stderr)
		}
	})

	t.Run("a later failure that echoes a cursor from this walk is reported without it", func(t *testing.T) {
		// The second request is redirected to a location that keeps after=C1-safe,
		// which the redirect error's own message quotes.
		redirectAfterFirstPage := func(first []map[string]any) func(w http.ResponseWriter, q url.Values) {
			return func(w http.ResponseWriter, q url.Values) {
				if q.Get("after") == "" {
					writeJSON(w, 200, eventsPage(ptr("C1-safe"), first...))
					return
				}
				w.Header().Set("Location", eventsPath+"?order=asc&after=C1-safe")
				w.WriteHeader(http.StatusFound)
			}
		}
		t.Run("the first page withheld", func(t *testing.T) {
			secretRule := testKey
			first := openEvents(0, 100)
			first[3] = eventEntry(3, true, true, &secretRule)
			srv := eventsServer(t, redirectAfterFirstPage(first))
			res := runCLI(t, srv.URL, "", "events", "list", "--all")
			if res.code != exitFailure || res.stdout != "" || strings.Contains(res.stderr, "C1-safe") ||
				!strings.Contains(res.stderr, "HTTP 302") || !strings.Contains(res.stderr, withheldMessage) {
				t.Errorf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
			}
		})
		t.Run("stdout that cannot be written", func(t *testing.T) {
			srv := eventsServer(t, redirectAfterFirstPage(openEvents(0, 100)))
			res := runConfigured(t, srv.URL, nil, failingWriter{}, "events", "list", "--all")
			if res.code != exitFailure || strings.Contains(res.stderr, "C1-safe") || !strings.Contains(res.stderr, "HTTP 302") ||
				!strings.Contains(res.stderr, "writing the output failed") {
				t.Errorf("exit %d, stderr %q", res.code, res.stderr)
			}
		})
	})

	t.Run("a size failure's report and advice reach stderr through flush", func(t *testing.T) {
		report := func(err error, requested int64, resume *string, stdout string) cliResult {
			inv := newInvocation([]string{"CVERT_API_KEY=" + testKey}, strings.NewReader(""))
			inv.stdout.WriteString(stdout)
			code := inv.reportListFailure(err, eventsAdvice(true, false, testOrgID), requested, resume)
			var out, errOut strings.Builder
			var exit exitCodeError
			if !errors.As(code, &exit) {
				t.Fatalf("reportListFailure returned %v, want an exit code", code)
			}
			n := inv.flush(&out, &errOut, int(exit))
			return cliResult{code: n, stdout: out.String(), stderr: errOut.String()}
		}
		walked := `{"items":[],"next_cursor":"C9"}` + "\n"
		res := report(&apiclient.BodyTooLargeError{Operation: apiclient.OpListAlertEvents, Status: 200, Limit: apiclient.MaxResponseBytes}, 100, ptr("C9"), walked)
		if res.code != exitFailure || res.stdout != walked || !strings.Contains(res.stderr, "Retry one page without --all") ||
			!strings.Contains(res.stderr, "from --after C9") {
			t.Errorf("a delivered partial walk: exit %d, stderr %q; want 1 and advice naming its last good cursor", res.code, res.stderr)
		}
		res = report(&apiclient.BodyTooLargeError{Operation: apiclient.OpListAlertEvents, Status: 502, Limit: apiclient.MaxResponseBytes}, 100, nil, "")
		if res.code != exitFailure || !strings.Contains(res.stderr, "HTTP 502") || strings.Contains(res.stderr, "--limit") ||
			strings.Contains(res.stderr, "limit=1") {
			t.Errorf("an oversized 502: exit %d, stderr %q; want 1, the status and no event-size advice", res.code, res.stderr)
		}
	})

	t.Run("a summary keeps the status of a response whose body could not be read", func(t *testing.T) {
		inv := newInvocation([]string{"CVERT_API_KEY=" + testKey}, strings.NewReader(""))
		inv.stdout.WriteString(`{"items":[],"next_cursor":"C9"}` + "\n")
		err := &apiclient.TransportError{Operation: apiclient.OpListAlertEvents, ResponseReceived: true, Status: 503, RequestID: "req-x",
			Err: errors.New("unexpected EOF reading after=C9")}
		var exit exitCodeError
		if !errors.As(inv.reportListFailure(err, eventsAdvice(true, false, testOrgID), 100, ptr("C9")), &exit) {
			t.Fatal("reportListFailure did not return an exit code")
		}
		var errOut strings.Builder
		code := inv.flush(failingWriter{}, &errOut, int(exit))
		stderr := errOut.String()
		if code != exitFailure || !strings.Contains(stderr, "HTTP 503") || strings.Contains(stderr, "C9") ||
			strings.Contains(stderr, "req-x") || strings.Contains(stderr, "unexpected EOF") {
			t.Errorf("exit %d, stderr %q; want 1 and the status without the cursor, request ID or error text", code, stderr)
		}
	})

	t.Run("a withheld first page and an oversized second one give no literal cursor", func(t *testing.T) {
		secretRule := testKey
		srv := eventsServer(t, func(w http.ResponseWriter, q url.Values) {
			if q.Get("after") == "" {
				entries := openEvents(0, 100)
				entries[3] = eventEntry(3, true, true, &secretRule)
				writeJSON(w, 200, eventsPage(ptr("C1-safe"), entries...))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			chunk := []byte(strings.Repeat(" ", 1<<16))
			for written := int64(0); written <= apiclient.MaxResponseBytes; written += int64(len(chunk)) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		})
		res := runCLI(t, srv.URL, "", "events", "list", "--all")
		if res.code != exitFailure || res.stdout != "" || strings.Contains(res.stderr, "C1-safe") ||
			!strings.Contains(res.stderr, "resume from your last committed cursor, or from the beginning if you have none") ||
			!strings.Contains(res.stderr, withheldMessage) {
			t.Errorf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
		}
	})
}
