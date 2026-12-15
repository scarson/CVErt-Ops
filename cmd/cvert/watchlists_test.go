// ABOUTME: Tests of cvert watchlists list and watchlists items list against a scripted server: flags and bounds,
// ABOUTME: refusals before whoami, --all, item rendering in tables, and pacing through the injected clock.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testWatchlistID = "1b2c3d4e-5f6a-4b7c-8d9e-0f1a2b3c4d5e"
	watchlistsPath  = "/api/v1/orgs/" + testOrgID + "/watchlists"
	itemsPath       = watchlistsPath + "/" + testWatchlistID + "/items"
)

func watchlistEntry(n int) map[string]any {
	return map[string]any{"id": fmt.Sprintf("00000000-0000-4000-9000-%012d", n), "name": fmt.Sprintf("list %d", n),
		"item_count": n, "created_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-03T04:05:06Z"}
}

// listBody is a list page of entries with cursor as next_cursor, omitted when nil.
func listBody(cursor *string, entries ...map[string]any) string {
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

// watchlistServer answers whoami with whoami and the two list routes with lists.
func watchlistServer(t *testing.T, whoami string, lists func(w http.ResponseWriter, path string, q url.Values)) *apiServer {
	t.Helper()
	return newAPIServer(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		switch r.URL.Path {
		case "/api/v1/whoami":
			writeJSON(w, 200, whoami)
		case watchlistsPath, itemsPath:
			lists(w, r.URL.Path, r.URL.Query())
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusTeapot)
		}
	})
}

func listRequests(s *apiServer, path string) []url.Values {
	var out []url.Values
	for _, r := range s.recorded() {
		if r.path == path {
			q, _ := url.ParseQuery(r.query)
			out = append(out, q)
		}
	}
	return out
}

func TestWatchlistReads(t *testing.T) {
	t.Run("watchlists list prints the page unchanged and sends its flags", func(t *testing.T) {
		body := listBody(ptr("W2"), watchlistEntry(1))
		srv := watchlistServer(t, whoamiBody, func(w http.ResponseWriter, _ string, _ url.Values) { writeJSON(w, 200, body) })
		res := runCLI(t, srv.URL, "", "watchlists", "list", "--cursor", "W1", "--limit", "5")
		if res.code != exitOK || res.stdout != body+"\n" {
			t.Fatalf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
		}
		if q := listRequests(srv, watchlistsPath); len(q) != 1 || q[0].Get("cursor") != "W1" || q[0].Get("limit") != "5" {
			t.Errorf("requests = %v", q)
		}
	})

	t.Run("watchlists items list sends its type, cursor and limit", func(t *testing.T) {
		body := listBody(nil, map[string]any{"id": "00000000-0000-4000-a000-000000000001", "item_type": "cve", "cve_id": "CVE-2026-1", "created_at": "2026-12-01T00:00:00Z"})
		srv := watchlistServer(t, whoamiBody, func(w http.ResponseWriter, _ string, _ url.Values) { writeJSON(w, 200, body) })
		res := runCLI(t, srv.URL, "", "watchlists", "items", "list", testWatchlistID, "--type", "cve", "--cursor", "I1", "--limit", "50")
		if res.code != exitOK || res.stdout != body+"\n" {
			t.Fatalf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
		}
		if q := listRequests(srv, itemsPath); len(q) != 1 || q[0].Get("item_type") != "cve" || q[0].Get("cursor") != "I1" || q[0].Get("limit") != "50" {
			t.Errorf("requests = %v", q)
		}
	})

	t.Run("usage errors are refused before whoami", func(t *testing.T) {
		srv := unusedServer(t)
		for name, args := range map[string][]string{
			"lists: --limit with --all":                                   {"watchlists", "list", "--limit", "5", "--all"},
			"lists: --limit 0":                                            {"watchlists", "list", "--limit", "0"},
			"lists: --limit 21":                                           {"watchlists", "list", "--limit", "21"},
			"items: --limit with --all":                                   {"watchlists", "items", "list", testWatchlistID, "--limit", "5", "--all"},
			"items: --limit 51":                                           {"watchlists", "items", "list", testWatchlistID, "--limit", "51"},
			"items: --limit 0":                                            {"watchlists", "items", "list", testWatchlistID, "--limit", "0"},
			"items: an ID that is not a UUID":                             {"watchlists", "items", "list", "my-list"},
			"items: an ID inside other text":                              {"watchlists", "items", "list", "x" + testWatchlistID + "y"},
			"items: no ID":                                                {"watchlists", "items", "list"},
			"items: an empty --type":                                      {"watchlists", "items", "list", testWatchlistID, "--type", ""},
			"items: an unknown --type":                                    {"watchlists", "items", "list", testWatchlistID, "--type", "purl"},
			"lists: an invalid --limit, then a valid one":                 {"watchlists", "list", "--limit", "invalid", "--limit", "10"},
			"items: --limit taking a flag as its value, then a valid one": {"watchlists", "items", "list", testWatchlistID, "--limit", "--all", "--limit", "10"},
		} {
			t.Run(name, func(t *testing.T) {
				res := runCLI(t, srv.URL, "", args...)
				if res.code != exitUsage || res.stdout != "" || !strings.HasPrefix(res.stderr, "cvert: ") {
					t.Errorf("exit %d, stdout %q, stderr %q; want 2 and a cvert: line", res.code, res.stdout, res.stderr)
				}
			})
		}
	})

	t.Run("a --limit with a leading zero is read in base 10", func(t *testing.T) {
		srv := watchlistServer(t, whoamiBody, func(w http.ResponseWriter, _ string, _ url.Values) { writeJSON(w, 200, listBody(nil)) })
		if res := runCLI(t, srv.URL, "", "watchlists", "items", "list", testWatchlistID, "--limit", "010"); res.code != exitOK {
			t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
		}
		if q := listRequests(srv, itemsPath); len(q) != 1 || q[0].Get("limit") != "10" {
			t.Errorf("requests = %v, want limit 10", q)
		}
	})

	t.Run("--all follows the cursors at the route's largest page", func(t *testing.T) {
		srv := watchlistServer(t, whoamiBody, func(w http.ResponseWriter, _ string, q url.Values) {
			if q.Get("cursor") == "" {
				writeJSON(w, 200, listBody(ptr("W1"), watchlistEntry(1), watchlistEntry(2)))
				return
			}
			writeJSON(w, 200, listBody(nil, watchlistEntry(3)))
		})
		res := runCLI(t, srv.URL, "", "watchlists", "list", "--all")
		out := decodeWalk(t, res.stdout)
		if res.code != exitOK || len(out.Items) != 3 || out.NextCursor != nil || out.Truncated != nil {
			t.Errorf("exit %d, %d items, cursor %v, truncated %v; want 3 items, no cursor, complete", res.code, len(out.Items), out.NextCursor, out.Truncated)
		}
		reqs := listRequests(srv, watchlistsPath)
		if len(reqs) != 2 || reqs[0].Get("limit") != "20" || reqs[1].Get("cursor") != "W1" {
			t.Errorf("requests = %v, want two pages of limit 20", reqs)
		}
	})

	t.Run("tables render watchlists and each item type", func(t *testing.T) {
		items := listBody(ptr("I2"),
			map[string]any{"id": "00000000-0000-4000-a000-000000000001", "item_type": "package", "ecosystem": "npm", "package_name": "left\u0007pad", "created_at": "2026-12-01T00:00:00Z"},
			map[string]any{"id": "00000000-0000-4000-a000-000000000002", "item_type": "cpe", "cpe_normalized": "cpe:2.3:a:acme:widget", "created_at": "2026-12-01T00:00:00Z"},
			map[string]any{"id": "00000000-0000-4000-a000-000000000003", "item_type": "cve", "cve_id": "CVE-2026-1", "created_at": "2026-12-01T00:00:00Z"})
		srv := watchlistServer(t, whoamiBody, func(w http.ResponseWriter, path string, _ url.Values) {
			if path == itemsPath {
				writeJSON(w, 200, items)
				return
			}
			writeJSON(w, 200, listBody(nil, watchlistEntry(4)))
		})
		res := runCLI(t, srv.URL, "", "--output", "table", "watchlists", "items", "list", testWatchlistID)
		if res.code != exitOK || res.stderr != "cvert: note: next_cursor: I2 (continue with --cursor)\n" {
			t.Fatalf("exit %d, stderr %q", res.code, res.stderr)
		}
		for first, want := range map[string]string{
			"00000000-0000-4000-a000-000000000001": "package npm/left?pad",
			"00000000-0000-4000-a000-000000000002": "cpe cpe:2.3:a:acme:widget",
			"00000000-0000-4000-a000-000000000003": "cve CVE-2026-1",
		} {
			if got := strings.Join(tableRow(t, res.stdout, first)[1:], " "); got != want {
				t.Errorf("item %s renders %q, want %q", first, got, want)
			}
		}
		res = runCLI(t, srv.URL, "", "--output", "table", "watchlists", "list")
		if got := strings.Join(tableRow(t, res.stdout, "00000000-0000-4000-9000-000000000004"), " "); res.code != exitOK ||
			got != "00000000-0000-4000-9000-000000000004 list 4 4 2026-12-03T04:05:06Z" || res.stderr != "" {
			t.Errorf("exit %d, row %q, stderr %q", res.code, got, res.stderr)
		}
	})

	t.Run("pages are paced from whoami's rate", func(t *testing.T) {
		clock := newTestClock()
		var mu sync.Mutex
		var starts []time.Duration
		srv := watchlistServer(t, whoamiWithRate(6, 1), func(w http.ResponseWriter, _ string, q url.Values) {
			mu.Lock()
			starts = append(starts, clock.since())
			mu.Unlock()
			switch q.Get("cursor") {
			case "":
				writeJSON(w, 200, listBody(ptr("W1"), watchlistEntry(1)))
			case "W1":
				writeJSON(w, 200, listBody(ptr("W2"), watchlistEntry(2)))
			default:
				writeJSON(w, 200, listBody(nil, watchlistEntry(3)))
			}
		})
		res := runPaced(t, srv.URL, "", clock, "watchlists", "list", "--all")
		if res.code != exitOK {
			t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
		}
		mu.Lock()
		got := append([]time.Duration(nil), starts...)
		mu.Unlock()
		if fmt.Sprint(got) != fmt.Sprint(seconds(20, 40, 60)) || fmt.Sprint(clock.recordedWaits()) != fmt.Sprint(seconds(20, 20, 20)) {
			t.Errorf("page starts %v, waits %v; want pages 20 s apart after whoami at 0", got, clock.recordedWaits())
		}
	})
}
