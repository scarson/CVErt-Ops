// ABOUTME: Tests of list_alert_events, list_watchlists and list_watchlist_items: projections, nulls and order,
// ABOUTME: the feed polled through pages the tool shrank, caught_up, refused refetches, and the three size cases.
package mcpserver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

var (
	testRuleID      = uuid.MustParse("2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e")
	testWatchlistID = uuid.MustParse("1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d")
)

// rateLimitedBody is the org limiter's refusal.
const rateLimitedBody = `{"type":"urn:cvert:error:rate_limited","title":"Too Many Requests","status":429,"detail":"rate limit exceeded"}`

// feedEvent is event i of a feed, with a rule expansion of matches CPE items that each
// take about 540 characters of a result.
func feedEvent(i, matches int) gen.AlertEventEntry {
	cpe := "cpe:2.3:a:vendor:" + strings.Repeat("p", 400) + ":*:*:*:*:*:*:*"
	items := make([]gen.AlertEventWatchlistMatch, 0, matches)
	for j := range matches {
		items = append(items, gen.AlertEventWatchlistMatch{ItemId: uuid.NewSHA1(uuid.NameSpaceOID, fmt.Appendf(nil, "item-%d-%d", i, j)),
			WatchlistId: testWatchlistID, ItemType: gen.AlertEventWatchlistMatchItemTypeCpe, Cpe: &cpe})
	}
	fired := time.Date(2026, 12, 1, 0, 0, i, 0, time.UTC)
	return gen.AlertEventEntry{Id: uuid.NewSHA1(uuid.NameSpaceOID, fmt.Appendf(nil, "event-%d", i)), RuleId: testRuleID,
		CveId: fmt.Sprintf("CVE-2026-%05d", i), MaterialHash: "h", LastMatchState: true, FirstFiredAt: fired, LastFiredAt: fired,
		TimesFired: 1, Rule: &gen.AlertEventRuleContext{Name: "rule", MatchedWatchlistItems: items}}
}

// fakeFeed serves the alert event feed over events as the server does: a page of limit
// events after the position its after names (p-N, read with any padding), and the canonical
// position after the page, also for an empty page that answers an after. refuse, when set,
// answers the n-th request (from 0) with the org limiter's 429.
type fakeFeed struct {
	events []gen.AlertEventEntry
	refuse func(n int) bool

	mu      sync.Mutex
	queries []url.Values
}

func (f *fakeFeed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f.mu.Lock()
	n := len(f.queries)
	f.queries = append(f.queries, q)
	f.mu.Unlock()
	if f.refuse != nil && f.refuse(n) {
		jsonResponse(http.StatusTooManyRequests, rateLimitedBody, "Retry-After", "7").ServeHTTP(w, r)
		return
	}
	after := strings.TrimRight(q.Get("after"), "=")
	start := 0
	if after != "" {
		start, _ = strconv.Atoi(strings.TrimPrefix(after, "p-"))
	}
	start = min(start, len(f.events))
	limit, _ := strconv.Atoi(q.Get("limit"))
	end := min(start+limit, len(f.events))
	// items is a list, also when empty: null would be refused.
	body := gen.SpecListAlertEventsOutputBody{Items: append([]gen.AlertEventEntry{}, f.events[start:end]...)}
	if end > start || after != "" {
		next := "p-" + strconv.Itoa(end)
		body.NextCursor = &next
	}
	b, _ := json.Marshal(body)
	jsonResponse(http.StatusOK, string(b)).ServeHTTP(w, r)
}

// take returns the queries recorded since the last take.
func (f *fakeFeed) take() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.queries
	f.queries = nil
	return out
}

// objectKeys returns the member names of the JSON object raw, in order.
func objectKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not an object: %s", raw)
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, tok.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

// eventIDs returns the ids of a list_alert_events result's entries.
func eventIDs(got map[string]any) []string {
	var ids []string
	for _, e := range got["items"].([]any) {
		ids = append(ids, e.(map[string]any)["id"].(string))
	}
	return ids
}

func testListResults(t *testing.T) {
	t.Run("an alert event's projection, its order and its nulls", func(t *testing.T) {
		t.Parallel()
		sev, epss := "HIGH", 0.31
		ns := "@scope"
		eco, pkg := "npm", "lodash"
		version, verdict, reason := "4.17.21", gen.AlertEventWatchlistMatchVerdictCannotEvaluate, "cna_cannot_clear"
		zone := time.FixedZone("x", 3600)
		withData := feedEvent(0, 0)
		withData.FirstFiredAt, withData.LastFiredAt = time.Date(2026, 12, 1, 9, 0, 0, 0, zone), time.Date(2026, 12, 2, 9, 0, 0, 0, zone)
		withData.LastMatchState, withData.SuppressDelivery, withData.TimesFired = false, true, 3
		withData.Cve = &gen.AlertEventCVEContext{Severity: &sev, InCisaKev: true, EpssScore: &epss}
		withData.Rule = &gen.AlertEventRuleContext{Name: "<b>Prod</b> [deps](https://evil.example)", Deleted: true,
			MatchedWatchlistItems: []gen.AlertEventWatchlistMatch{{ItemId: uuid.New(), WatchlistId: testWatchlistID,
				ItemType: gen.AlertEventWatchlistMatchItemTypePackage, Ecosystem: &eco, PackageName: &pkg, Namespace: &ns, Version: &version, Verdict: &verdict, Reason: &reason}}}
		bare := feedEvent(1, 0)
		bare.Rule = nil
		noMatches := feedEvent(2, 0)
		next := "p-3"
		var query url.Values
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.Query()
			jsonOK(t, gen.SpecListAlertEventsOutputBody{Items: []gen.AlertEventEntry{withData, bare, noMatches}, NextCursor: &next}).ServeHTTP(w, r)
		})
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, h)), ToolListAlertEvents, map[string]any{
			"after": "p-0", "rule_id": testRuleID.String(), "cve_id": "GHSA-xxxx-yyyy-zzzz", "state": "closed"})
		text := resultText(t, res)
		if res.IsError {
			t.Fatalf("error: %s", text)
		}
		want := url.Values{"order": {"asc"}, "expand": {"cve,rule"}, "after": {"p-0"}, "rule_id": {testRuleID.String()},
			"cve_id": {"GHSA-xxxx-yyyy-zzzz"}, "last_match_state": {"false"}, "limit": {"50"}}
		if !maps.EqualFunc(query, want, slices.Equal[[]string]) {
			t.Errorf("query = %v, want %v", query, want)
		}
		var raw struct {
			Items []json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal([]byte(text), &raw); err != nil {
			t.Fatal(err)
		}
		if keys := objectKeys(t, []byte(text)); !slices.Equal(keys, []string{"items", "next_after", "caught_up", "limit_used"}) {
			t.Errorf("result members %v", keys)
		}
		wantKeys := []string{"id", "rule_id", "rule_name", "rule_deleted", "cve_id", "url", "severity", "in_cisa_kev", "epss", "open",
			"suppress_delivery", "times_fired", "first_fired_at", "last_fired_at", "matched_watchlist_items", "matched_watchlist_items_omitted"}
		for i, e := range raw.Items {
			if keys := objectKeys(t, e); !slices.Equal(keys, wantKeys) {
				t.Errorf("entry %d members %v, want %v", i, keys, wantKeys)
			}
		}
		got := decodeObject(t, text)
		if got["next_after"] != "p-3" || got["caught_up"] != true || got["limit_used"] != float64(50) {
			t.Errorf("next_after %v, caught_up %v, limit_used %v; want p-3, true, 50", got["next_after"], got["caught_up"], got["limit_used"])
		}
		entries := got["items"].([]any)
		first := entries[0].(map[string]any)
		for k, v := range map[string]any{"id": withData.Id.String(), "rule_id": testRuleID.String(), "rule_name": "Prod deps", "rule_deleted": true,
			"cve_id": "CVE-2026-00000", "url": "https://cvert.example.test/cves/CVE-2026-00000", "severity": "HIGH", "in_cisa_kev": true,
			"epss": 0.31, "open": false, "suppress_delivery": true, "times_fired": float64(3), "first_fired_at": "2026-12-01T08:00:00Z",
			"last_fired_at": "2026-12-02T08:00:00Z", "matched_watchlist_items_omitted": float64(0)} {
			if first[k] != v {
				t.Errorf("first entry %s = %v, want %v", k, first[k], v)
			}
		}
		match := first["matched_watchlist_items"].([]any)[0].(map[string]any)
		if keys := slices.Sorted(maps.Keys(match)); !slices.Equal(keys, []string{"ecosystem", "item_id", "item_type", "namespace", "package_name", "reason", "verdict", "version", "watchlist_id"}) ||
			match["version"] != version || match["verdict"] != string(verdict) || match["reason"] != reason ||
			match["namespace"] != "@scope" || match["item_type"] != "package" {
			t.Errorf("match = %v, want the package item with its namespace and the route's names", match)
		}
		// No CVE or rule data: null, never false, zero or empty.
		second := entries[1].(map[string]any)
		for _, k := range []string{"rule_name", "rule_deleted", "severity", "in_cisa_kev", "epss", "matched_watchlist_items", "matched_watchlist_items_omitted"} {
			if v, present := second[k]; !present || v != nil {
				t.Errorf("an entry with no CVE or rule data: %s = %v (present %v), want null", k, v, present)
			}
		}
		// A rule with no matching item: [] and 0.
		third := entries[2].(map[string]any)
		if m, ok := third["matched_watchlist_items"].([]any); !ok || len(m) != 0 || third["matched_watchlist_items_omitted"] != float64(0) {
			t.Errorf("a rule with no matching item: %v and %v, want [] and 0", third["matched_watchlist_items"], third["matched_watchlist_items_omitted"])
		}
	})

	t.Run("state open is sent as last_match_state true, and no state as none", func(t *testing.T) {
		t.Parallel()
		feed := &fakeFeed{}
		c, _ := newTestCatalog(t)
		session := connect(t, c, dataCall(t, feed))
		callToolArgs(t, session, ToolListAlertEvents, map[string]any{"state": "open", "limit": 7})
		callToolArgs(t, session, ToolListAlertEvents, nil)
		queries := feed.take()
		if len(queries) != 2 || queries[0].Get("last_match_state") != "true" || queries[0].Get("limit") != "7" || queries[1].Has("last_match_state") {
			t.Errorf("queries %v, want last_match_state true with limit 7, then no last_match_state", queries)
		}
		for _, q := range queries {
			for _, absent := range []string{"since", "cursor"} {
				if q.Has(absent) {
					t.Errorf("query %v sends %s", q, absent)
				}
			}
		}
	})

	t.Run("a first poll that matches nothing has no next_after", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		got := decodeObject(t, resultText(t, callToolArgs(t, connect(t, c, dataCall(t, &fakeFeed{})), ToolListAlertEvents, nil)))
		if v, present := got["next_after"]; !present || v != nil || got["caught_up"] != true || len(got["items"].([]any)) != 0 {
			t.Errorf("result %v, want no items, next_after null and caught_up true", got)
		}
	})

	t.Run("a position longer than after accepts is an error with no page", func(t *testing.T) {
		t.Parallel()
		long := strings.Repeat("p", listMaxCursor+1)
		c, _ := newTestCatalog(t)
		h := jsonOK(t, gen.SpecListAlertEventsOutputBody{Items: []gen.AlertEventEntry{feedEvent(0, 0)}, NextCursor: &long})
		res := callToolArgs(t, connect(t, c, dataCall(t, h)), ToolListAlertEvents, nil)
		got := decodeObject(t, resultText(t, res))
		if _, hasItems := got["items"]; !res.IsError || got["kind"] != kindCursorUnusable || hasItems {
			t.Errorf("result %v, want a cursor_unusable error with no page", got)
		}
	})

	t.Run("a watchlist's projection", func(t *testing.T) {
		t.Parallel()
		desc := "SECRET-DESCRIPTION"
		next := "w-next"
		body := gen.SpecListWatchlistsOutputBody{Items: []gen.WatchlistEntry{{Id: testWatchlistID, Name: "<i>Prod</i>\u202e", ItemCount: 12,
			Description: &desc, CreatedAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.FixedZone("x", 3600)), UpdatedAt: time.Now()}}, NextCursor: &next}
		var query url.Values
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.Query()
			jsonOK(t, body).ServeHTTP(w, r)
		})
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, h)), ToolListWatchlists, map[string]any{"cursor": "w-1"})
		text := resultText(t, res)
		if res.IsError || strings.Contains(text, desc) {
			t.Fatalf("error %v or the description returned: %s", res.IsError, text)
		}
		if query.Get("cursor") != "w-1" || query.Get("limit") != "20" {
			t.Errorf("query %v, want cursor w-1 and limit 20", query)
		}
		got := decodeObject(t, text)
		e := got["items"].([]any)[0].(map[string]any)
		want := map[string]any{"id": testWatchlistID.String(), "name": "Prod", "item_count": float64(12),
			"url": "https://cvert.example.test/watchlists/" + testWatchlistID.String(), "created_at": "2026-12-01T08:00:00Z"}
		if len(e) != len(want) {
			t.Errorf("entry %v has other members than %v", e, want)
		}
		for k, v := range want {
			if e[k] != v {
				t.Errorf("%s = %v, want %v", k, e[k], v)
			}
		}
		if got["next_cursor"] != "w-next" {
			t.Errorf("next_cursor %v, want w-next", got["next_cursor"])
		}
	})

	t.Run("watchlist items by type, and one of a type the client does not know", func(t *testing.T) {
		t.Parallel()
		eco, pkg, ns := "Maven", "org.apache.logging.log4j:log4j-core", "ns"
		cpe, cve := "cpe:2.3:a:apache:http_server", "CVE-2021-44228"
		created := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		version := "2.14.1"
		body := gen.SpecListWatchlistItemsOutputBody{Items: []gen.WatchlistItemEntry{
			{Id: uuid.New(), ItemType: "package", Ecosystem: &eco, PackageName: &pkg, Namespace: &ns, CreatedAt: created},
			{Id: uuid.New(), ItemType: "cpe", CpeNormalized: &cpe, CreatedAt: created},
			{Id: uuid.New(), ItemType: "cve", CveId: &cve, CreatedAt: created},
			{Id: uuid.New(), ItemType: "repository", CreatedAt: created},
			{Id: uuid.New(), ItemType: "package", Ecosystem: &eco, PackageName: &pkg, Version: &version, CreatedAt: created},
		}}
		var path string
		var query url.Values
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path, query = r.URL.Path, r.URL.Query()
			jsonOK(t, body).ServeHTTP(w, r)
		})
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, h)), ToolListWatchlistItems, map[string]any{"watchlist_id": testWatchlistID.String(), "item_type": "cve"})
		got := decodeObject(t, resultText(t, res))
		if res.IsError {
			t.Fatalf("error: %v", got)
		}
		if path != "/api/v1/orgs/"+testOrgID.String()+"/watchlists/"+testWatchlistID.String()+"/items" || query.Get("item_type") != "cve" || query.Get("limit") != "50" {
			t.Errorf("path %s query %v", path, query)
		}
		items := got["items"].([]any)
		wantValues := []any{"Maven/org.apache.logging.log4j:log4j-core", cpe, cve, nil, "Maven/org.apache.logging.log4j:log4j-core@2.14.1"}
		for i, e := range items {
			if v, present := e.(map[string]any)["value"]; !present || v != wantValues[i] {
				t.Errorf("item %d value %v (present %v), want %v", i, v, present, wantValues[i])
			}
		}
		pkgItem := items[0].(map[string]any)
		if pkgItem["ecosystem"] != eco || pkgItem["package_name"] != pkg || pkgItem["namespace"] != ns {
			t.Errorf("package item %v, want its fields as stored beside value", pkgItem)
		}
		if versioned := items[4].(map[string]any); versioned["version"] != version || pkgItem["version"] != nil {
			t.Errorf("versions %v and %v, want %s and none", versioned["version"], pkgItem["version"], version)
		}
		if items[1].(map[string]any)["cpe_normalized"] != cpe {
			t.Errorf("cpe item %v, want cpe_normalized", items[1])
		}
		unknown := items[3].(map[string]any)
		if keys := slices.Sorted(maps.Keys(unknown)); unknown["item_type"] != "repository" || !slices.Equal(keys, []string{"created_at", "id", "item_type", "value"}) {
			t.Errorf("unknown item %v, want it as received with value null", unknown)
		}
		if got["unsupported_values"] != float64(1) {
			t.Errorf("unsupported_values %v, want 1", got["unsupported_values"])
		}
	})

	t.Run("a server cursor longer than the watchlist tools accept is not returned", func(t *testing.T) {
		t.Parallel()
		long := strings.Repeat("c", listMaxCursor+1)
		watchlists := jsonOK(t, gen.SpecListWatchlistsOutputBody{Items: []gen.WatchlistEntry{{Id: testWatchlistID, Name: "w",
			CreatedAt: time.Now(), UpdatedAt: time.Now()}}, NextCursor: &long})
		cve := "CVE-2021-44228"
		items := jsonOK(t, gen.SpecListWatchlistItemsOutputBody{Items: []gen.WatchlistItemEntry{{Id: uuid.New(), ItemType: "cve",
			CveId: &cve, CreatedAt: time.Now()}}, NextCursor: &long})
		c, _ := newTestCatalog(t)
		for _, tc := range []struct {
			tool string
			h    http.Handler
			args map[string]any
		}{
			{ToolListWatchlists, watchlists, nil},
			{ToolListWatchlistItems, items, map[string]any{"watchlist_id": testWatchlistID.String()}},
		} {
			res := callToolArgs(t, connect(t, c, dataCall(t, tc.h)), tc.tool, tc.args)
			got := decodeObject(t, resultText(t, res))
			_, hasNext := got["next_cursor"]
			if res.IsError || hasNext || got["continuation_unavailable"] != true || len(got["items"].([]any)) != 1 {
				t.Errorf("%s: %v, want the page shown, continuation_unavailable true and no next_cursor", tc.tool, got)
			}
		}
	})

	t.Run("a watchlist that does not exist is the route's 404", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		h := jsonResponse(http.StatusNotFound, `{"title":"Not Found","status":404,"detail":"not found"}`)
		res := callToolArgs(t, connect(t, c, dataCall(t, h)), ToolListWatchlistItems, map[string]any{"watchlist_id": testWatchlistID.String()})
		if got := decodeObject(t, resultText(t, res)); !res.IsError || got["kind"] != kindProblem || got["status"] != float64(404) {
			t.Errorf("result %v, want a problem 404", got)
		}
	})
}

func testEventContinuation(t *testing.T) {
	t.Run("a shrunk page that is full is not caught up, and the rest follows", func(t *testing.T) {
		t.Parallel()
		// Three events of about 25,000 characters each: one fits the budget, two do not.
		feed := &fakeFeed{}
		for i := range 3 {
			feed.events = append(feed.events, feedEvent(i, 45))
		}
		c, _ := newTestCatalog(t)
		session := connect(t, c, dataCall(t, feed))
		args := map[string]any{"limit": 4, "rule_id": testRuleID.String()}
		var seen []string
		var caughtUp []any
		for call := 0; ; call++ {
			if call > 5 {
				t.Fatal("polling did not catch up")
			}
			got := decodeObject(t, resultText(t, callToolArgs(t, session, ToolListAlertEvents, args)))
			var limits []string
			for _, q := range feed.take() {
				limits = append(limits, q.Get("limit"))
				if q.Get("after") != fmt.Sprint(valueOr(args["after"], "")) || q.Get("rule_id") != testRuleID.String() {
					t.Errorf("call %d: query %v, want after %v and the same filters on every fetch", call, q, args["after"])
				}
			}
			// The first fetch held three events, fewer than the four asked for, and did not fit:
			// the page shown is one event, which is full for the limit that produced it.
			if call == 0 && (!slices.Equal(limits, []string{"4", "1"}) || len(eventIDs(got)) != 1 || got["caught_up"] != false ||
				got["limit_used"] != float64(1) || got["next_after"] != "p-1") {
				t.Fatalf("first call: limits %v, %d entries, caught_up %v, limit_used %v, next_after %v; want 4 then 1, one entry, not caught up, p-1",
					limits, len(eventIDs(got)), got["caught_up"], got["limit_used"], got["next_after"])
			}
			seen = append(seen, eventIDs(got)...)
			caughtUp = append(caughtUp, got["caught_up"])
			if got["caught_up"] == true {
				if got["next_after"] != "p-3" {
					t.Errorf("caught up at next_after %v, want p-3", got["next_after"])
				}
				break
			}
			args["after"] = got["next_after"]
		}
		var want []string
		for _, e := range feed.events {
			want = append(want, e.Id.String())
		}
		if !slices.Equal(seen, want) || !slices.Equal(caughtUp, []any{false, false, true}) {
			t.Errorf("polling returned %v with caught_up %v, want every event once in feed order %v, caught up only on the last", seen, caughtUp, want)
		}
	})

	t.Run("an exactly full last page, then an empty resumed page with the server's position", func(t *testing.T) {
		t.Parallel()
		feed := &fakeFeed{events: []gen.AlertEventEntry{feedEvent(0, 1), feedEvent(1, 1)}}
		c, _ := newTestCatalog(t)
		session := connect(t, c, dataCall(t, feed))
		got := decodeObject(t, resultText(t, callToolArgs(t, session, ToolListAlertEvents, map[string]any{"limit": 2})))
		if len(eventIDs(got)) != 2 || got["caught_up"] != false || got["next_after"] != "p-2" {
			t.Fatalf("full page: %v, want two entries, not caught up, next_after p-2", got)
		}
		// The server reads a padded position and answers with its canonical form.
		got = decodeObject(t, resultText(t, callToolArgs(t, session, ToolListAlertEvents, map[string]any{"limit": 2, "after": "p-2=="})))
		if len(eventIDs(got)) != 0 || got["caught_up"] != true || got["next_after"] != "p-2" || got["limit_used"] != float64(2) {
			t.Errorf("empty resumed page: %v, want no entries, caught up, the server's next_after p-2, limit_used 2", got)
		}
	})

	t.Run("a refetch the server refuses is the error, with no page", func(t *testing.T) {
		t.Parallel()
		feed := &fakeFeed{refuse: func(n int) bool { return n == 1 }}
		for i := range 3 {
			feed.events = append(feed.events, feedEvent(i, 45))
		}
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, feed)), ToolListAlertEvents, map[string]any{"after": "p-0"})
		got := decodeObject(t, resultText(t, res))
		if n := len(feed.take()); n != 2 {
			t.Errorf("%d requests, want the first and the refused refetch", n)
		}
		_, hasItems := got["items"]
		_, hasNext := got["next_after"]
		if !res.IsError || got["kind"] != kindProblem || got["status"] != float64(429) || got["type"] != "urn:cvert:error:rate_limited" ||
			got["retry_after_seconds"] != float64(7) || hasItems || hasNext {
			t.Errorf("result %v, want a 429 rate_limited problem with retry_after_seconds 7 and no page", got)
		}
	})

	t.Run("one event too large for the budget has its matched items cut from the end", func(t *testing.T) {
		t.Parallel()
		event := feedEvent(0, 200)
		feed := &fakeFeed{events: []gen.AlertEventEntry{event}}
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, feed)), ToolListAlertEvents, nil)
		text := resultText(t, res)
		got := decodeObject(t, text)
		if res.IsError || utf16Len(text) > ResultBudget {
			t.Fatalf("error %v, %d characters", res.IsError, utf16Len(text))
		}
		e := got["items"].([]any)[0].(map[string]any)
		kept := e["matched_watchlist_items"].([]any)
		omitted, _ := e["matched_watchlist_items_omitted"].(float64)
		if len(kept) == 0 || len(kept)+int(omitted) != 200 || got["next_after"] != "p-1" {
			t.Fatalf("kept %d + omitted %v, next_after %v; want 200 and p-1", len(kept), omitted, got["next_after"])
		}
		for i, m := range kept {
			if m.(map[string]any)["item_id"] != event.Rule.MatchedWatchlistItems[i].ItemId.String() {
				t.Errorf("kept item %d is not the event's item %d: items are cut from the end", i, i)
			}
		}
		// One more item would not fit: each adds its JSON and a comma.
		one, _ := json.Marshal(kept[0])
		if utf16Len(text)+len(one)+1 <= ResultBudget {
			t.Errorf("result is %d characters: another item would have fit", utf16Len(text))
		}
	})

	t.Run("one event too large without its matched items is an error", func(t *testing.T) {
		t.Parallel()
		event := feedEvent(0, 3)
		event.CveId = strings.Repeat("C", 25_000)
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, &fakeFeed{events: []gen.AlertEventEntry{event}})), ToolListAlertEvents, nil)
		got := decodeObject(t, resultText(t, res))
		if _, hasNext := got["next_after"]; !res.IsError || got["kind"] != kindResultTooLarge || hasNext {
			t.Errorf("result %v, want result_too_large with no next_after", got)
		}
		// A smaller page cannot help, so the error names the way out.
		msg, _ := got["message"].(string)
		for _, want := range []string{"keep the after you sent", "A smaller page cannot remove any more events. Use REST to recover this event",
			"limit=1 and no expand", "report it to the operator", "Never store a position past an event you have not processed"} {
			if !strings.Contains(msg, want) {
				t.Errorf("message %q lacks %q", msg, want)
			}
		}
	})

	t.Run("a response over the client's byte limit is the size error", func(t *testing.T) {
		t.Parallel()
		huge := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(strings.Repeat(" ", 16<<20+1)))
		})
		c, _ := newTestCatalog(t)
		session := connect(t, c, dataCall(t, huge))
		// At more than one event a page, a smaller limit is the way out.
		res := callToolArgs(t, session, ToolListAlertEvents, nil)
		got := decodeObject(t, resultText(t, res))
		if !res.IsError || got["kind"] != kindBodyTooLarge {
			t.Errorf("result %v, want body_too_large", got)
		}
		if msg, _ := got["message"].(string); !strings.Contains(msg, "Call again from the same after, with the same filters and a smaller limit, down to 1") {
			t.Errorf("message %q does not say to call again with a smaller limit", msg)
		}
		// At one event a page, the limit cannot shrink: one event's data is over the limit.
		res = callToolArgs(t, session, ToolListAlertEvents, map[string]any{"limit": 1})
		got = decodeObject(t, resultText(t, res))
		msg, _ := got["message"].(string)
		if !res.IsError || got["kind"] != kindBodyTooLarge {
			t.Errorf("limit 1: result %v, want body_too_large", got)
		}
		for _, want := range []string{"A smaller page cannot remove any more events. Use REST to recover this event",
			"limit=1 and no expand", "report it to the operator", "Never store a position past an event you have not processed"} {
			if !strings.Contains(msg, want) {
				t.Errorf("limit 1: message %q lacks %q", msg, want)
			}
		}
		if strings.Contains(msg, "smaller limit") {
			t.Errorf("limit 1: message %q advises a smaller limit", msg)
		}
	})

	t.Run("watchlist items too large for one page are fetched smaller from the same cursor", func(t *testing.T) {
		t.Parallel()
		// CPE items whose CPE escapes to about 1,450 characters and is shown twice, as value and
		// cpe_normalized: 12 fit the budget, 25 do not.
		cpe := "cpe:2.3:a:" + strings.Repeat("<", 240)
		var queries []url.Values
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			queries = append(queries, q)
			limit, _ := strconv.Atoi(q.Get("limit"))
			body := gen.SpecListWatchlistItemsOutputBody{}
			for i := range limit {
				body.Items = append(body.Items, gen.WatchlistItemEntry{Id: uuid.NewSHA1(uuid.NameSpaceOID, []byte(strconv.Itoa(i))),
					ItemType: "cpe", CpeNormalized: &cpe, CreatedAt: time.Now()})
			}
			next := "after-" + q.Get("limit")
			body.NextCursor = &next
			jsonOK(t, body).ServeHTTP(w, r)
		})
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, h)), ToolListWatchlistItems, map[string]any{"watchlist_id": testWatchlistID.String(), "cursor": "c0"})
		got := decodeObject(t, resultText(t, res))
		var limits []string
		for _, q := range queries {
			limits = append(limits, q.Get("limit"))
			if q.Get("cursor") != "c0" {
				t.Errorf("query %v, want cursor c0 on every fetch", q)
			}
		}
		if res.IsError || !slices.Equal(limits, []string{"50", "25", "12"}) || len(got["items"].([]any)) != 12 || got["next_cursor"] != "after-12" {
			t.Errorf("error %v, limits %v, %d items, next_cursor %v; want 50, 25, 12 and the cursor of the page of 12",
				res.IsError, limits, len(got["items"].([]any)), got["next_cursor"])
		}
	})
}
