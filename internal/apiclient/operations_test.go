// ABOUTME: Tests of the operation methods: each sends its own method, path, query and body; replace lists, rule bodies,
// ABOUTME: whoami validation, which operations are resent after a connection failure, and concurrent calls on one client.
package apiclient_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

var (
	orgID       = uuid.MustParse("6f1c2b0e-3d4a-4e5f-8a9b-0c1d2e3f4a5b")
	watchlistID = uuid.MustParse("1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d")
	itemID      = uuid.MustParse("9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b")
	ruleID      = uuid.MustParse("2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e")
)

// seen is one request a recorder saw.
type seen struct {
	method string
	path   string
	query  string
	body   string
}

// recorder answers every request with status and body and records it.
type recorder struct {
	mu       sync.Mutex
	requests []seen
	status   int
	body     string
}

func (rc *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	rc.mu.Lock()
	rc.requests = append(rc.requests, seen{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, string(raw)})
	status, body := rc.status, rc.body
	rc.mu.Unlock()
	if status == 0 {
		status = http.StatusOK
	}
	if body != "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (rc *recorder) all() []seen {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]seen(nil), rc.requests...)
}

func recordingClient(t *testing.T, status int, body string) (*apiclient.Client, *recorder) {
	t.Helper()
	rc := &recorder{status: status, body: body}
	return inProcessClient(t, handlerTransport(rc)), rc
}

func TestEachOperationSendsItsRequest(t *testing.T) {
	org := "/api/v1/orgs/" + orgID.String()
	wl := org + "/watchlists/" + watchlistID.String()
	cases := []struct {
		name   string
		status int
		body   string
		call   func(c *apiclient.Client, e *apiclient.Execution) error
		want   seen
	}{
		{"whoami", 200, whoamiBody, func(c *apiclient.Client, e *apiclient.Execution) error { _, err := c.Whoami(e); return err },
			seen{"GET", "/api/v1/whoami", "", ""}},
		{"list-cves", 200, `{"items":[],"next_cursor":null}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.ListCVEs(e, &gen.ListCvesParams{Q: ptr("log4j"), Limit: ptr(int64(5))})
			return err
		}, seen{"GET", "/api/v1/cves", "q=log4j&limit=5", ""}},
		{"get-cve", 200, `{"cve_id":"GHSA-xxxx-yyyy-zzzz"}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			res, err := c.GetCVE(e, "GHSA-xxxx-yyyy-zzzz")
			if err == nil && res.Value.CveId != "GHSA-xxxx-yyyy-zzzz" {
				return fmt.Errorf("decoded cve_id %q", res.Value.CveId)
			}
			return err
		}, seen{"GET", "/api/v1/cves/GHSA-xxxx-yyyy-zzzz", "", ""}},
		{"get-cve-sources", 200, `{"sources":[]}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.GetCVESources(e, "CVE-2026-1")
			return err
		}, seen{"GET", "/api/v1/cves/CVE-2026-1/sources", "", ""}},
		{"get-cve-fix-status", 200, `{"cve_id":"CVE-2026-1","releases":[],"sources_unavailable":[]}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.GetCVEFixStatus(e, "CVE-2026-1")
			return err
		}, seen{"GET", "/api/v1/cves/CVE-2026-1/fix-status", "", ""}},
		// A resumed poll with nothing new still carries the position to resume from.
		{"list-alert-events", 200, `{"items":[],"next_cursor":"c1"}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			order := gen.ListAlertEventsParamsOrder("asc")
			_, err := c.ListAlertEvents(e, orgID, &gen.ListAlertEventsParams{Order: &order, After: ptr("c1")})
			return err
		}, seen{"GET", org + "/alert-events", "order=asc&after=c1", ""}},
		{"list-alert-rules", 200, `{"items":[]}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.ListAlertRules(e, orgID, nil)
			return err
		}, seen{"GET", org + "/alert-rules", "", ""}},
		{"validate-alert-rule", 200, `{"valid":true,"errors":[],"warnings":[],"is_epss_only":false,"has_epss_condition":false}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.ValidateAlertRule(e, orgID, apiclient.Rule{Logic: "and", Conditions: json.RawMessage(`[]`)})
			return err
		}, seen{"POST", org + "/alert-rules/validate", "", `{"logic":"and","conditions":[],"watchlist_ids":[]}`}},
		{"dry-run-unsaved-alert-rule", 200, `{"match_count":0,"candidates_evaluated":0,"partial":false,"sample_cves":[],"lookback":{"days":30,"since":"2026-11-01T00:00:00Z","basis":"current_data_published_in_window","partial":false,"total":0,"by_severity":{"critical":0,"high":0,"medium":0,"low":0,"none":0,"unknown":0},"in_cisa_kev":0,"per_week":[{"week_start":"2026-10-26","count":0}],"samples":[]}}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.DryRunUnsavedAlertRule(e, orgID, apiclient.Rule{Logic: "or", Conditions: json.RawMessage(`[]`), WatchlistIDs: []string{"a"}}, ptr(int64(30)))
			return err
		}, seen{"POST", org + "/alert-rules/dry-run", "", `{"logic":"or","conditions":[],"watchlist_ids":["a"],"lookback_days":30}`}},
		{"dry-run-alert-rule", 200, `{"match_count":0,"candidates_evaluated":0,"partial":false,"sample_cves":[],"lookback":{"days":7,"since":"2026-11-01T00:00:00Z","basis":"current_data_published_in_window","partial":false,"total":0,"by_severity":{"critical":0,"high":0,"medium":0,"low":0,"none":0,"unknown":0},"in_cisa_kev":0,"per_week":[{"week_start":"2026-10-26","count":0}],"samples":[]}}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.DryRunAlertRule(e, orgID, ruleID, ptr(int64(7)))
			return err
		}, seen{"POST", org + "/alert-rules/" + ruleID.String() + "/dry-run", "", `{"lookback_days":7}`}},
		{"list-watchlists", 200, `{"items":[]}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.ListWatchlists(e, orgID, &gen.ListWatchlistsParams{Limit: ptr(int64(20))})
			return err
		}, seen{"GET", org + "/watchlists", "limit=20", ""}},
		{"get-watchlist", 200, `{"name":"w"}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.GetWatchlist(e, orgID, watchlistID)
			return err
		}, seen{"GET", wl, "", ""}},
		{"list-watchlist-items", 200, `{"items":[]}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.ListWatchlistItems(e, orgID, watchlistID, &gen.ListWatchlistItemsParams{Cursor: ptr("x")})
			return err
		}, seen{"GET", wl + "/items", "cursor=x", ""}},
		{"create-watchlist-item", 201, `{"id":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b","item_type":"cve","cve_id":"CVE-2026-0001","created_at":"2026-12-01T00:00:00Z"}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.CreateWatchlistItem(e, orgID, watchlistID, gen.CreateWatchlistItemBody{ItemType: "cve", CveId: ptr("CVE-2026-0001")})
			return err
		}, seen{"POST", wl + "/items", "", `{"cve_id":"CVE-2026-0001","item_type":"cve"}`}},
		{"replace-watchlist-items", 200, `{"added":1,"removed":0,"unchanged":0}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.ReplaceWatchlistItems(e, orgID, watchlistID, []gen.CreateWatchlistItemBody{{ItemType: "cve", CveId: ptr("CVE-2026-0001")}})
			return err
		}, seen{"PUT", wl + "/items", "", `{"items":[{"cve_id":"CVE-2026-0001","item_type":"cve"}]}`}},
		{"replace-watchlist-cve-items", 200, `{"added":1,"removed":0,"unchanged":0}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.ReplaceWatchlistCVEItems(e, orgID, watchlistID, []string{"CVE-2026-0001"})
			return err
		}, seen{"PUT", wl + "/cve-items", "", `{"cve_ids":["CVE-2026-0001"]}`}},
		{"delete-watchlist-item", 204, "", func(c *apiclient.Client, e *apiclient.Execution) error {
			res, err := c.DeleteWatchlistItem(e, orgID, watchlistID, itemID)
			if err == nil && res.Status != http.StatusNoContent {
				return fmt.Errorf("status %d", res.Status)
			}
			return err
		}, seen{"DELETE", wl + "/items/" + itemID.String(), "", ""}},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		c, rc := recordingClient(t, tc.status, tc.body)
		if err := tc.call(c, exec(t)); err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		got := rc.all()
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("%s: requests = %+v, want [%+v]", tc.name, got, tc.want)
		}
		covered[tc.name] = true
	}
	for _, op := range apiclient.Operations() {
		if op != apiclient.OpCheckComponents && !covered[string(op)] {
			t.Errorf("operation %s has no case", op)
		}
	}
}

func TestReplaceListsNilRefusedEmptySent(t *testing.T) {
	c, rc := recordingClient(t, 200, `{"added":0,"removed":3,"unchanged":0}`)
	_, err := c.ReplaceWatchlistItems(exec(t), orgID, watchlistID, nil)
	var ie *apiclient.InputError
	if !errors.As(err, &ie) || ie.Field != "items" || !strings.Contains(err.Error(), "explicitly empty") {
		t.Fatalf("nil items: err = %v, want an InputError saying an explicitly empty list clears", err)
	}
	_, err = c.ReplaceWatchlistCVEItems(exec(t), orgID, watchlistID, nil)
	if !errors.As(err, &ie) || ie.Field != "cve_ids" || !strings.Contains(err.Error(), "explicitly empty") {
		t.Fatalf("nil cve_ids: err = %v, want an InputError saying an explicitly empty list clears", err)
	}
	if n := len(rc.all()); n != 0 {
		t.Fatalf("a refused replace sent %d requests", n)
	}

	if _, err := c.ReplaceWatchlistItems(exec(t), orgID, watchlistID, []gen.CreateWatchlistItemBody{}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReplaceWatchlistCVEItems(exec(t), orgID, watchlistID, []string{}); err != nil {
		t.Fatal(err)
	}
	got := rc.all()
	if len(got) != 2 || got[0].body != `{"items":[]}` || got[1].body != `{"cve_ids":[]}` {
		t.Fatalf("empty replaces sent %+v, want items [] and cve_ids []", got)
	}
}

func TestRuleConditionsSentByteForByte(t *testing.T) {
	const conditions = "[ {\"field\": \"epss_score\",\n \"operator\": \"gt\", \"value\": 123456789012345678901234567890} , {\"field\":\"description\",\"operator\":\"regex\",\"value\":\"<a&b>\"}]"
	rule := apiclient.Rule{Logic: "and", Conditions: json.RawMessage(conditions)}
	validator, validated := recordingClient(t, 200, `{"valid":true,"errors":[],"warnings":[],"is_epss_only":false,"has_epss_condition":false}`)
	if _, err := validator.ValidateAlertRule(exec(t), orgID, rule); err != nil {
		t.Fatal(err)
	}
	dryRunner, dryRun := recordingClient(t, 200, `{"match_count":0,"candidates_evaluated":0,"partial":false,"sample_cves":[]}`)
	if _, err := dryRunner.DryRunUnsavedAlertRule(exec(t), orgID, rule, nil); err != nil {
		t.Fatal(err)
	}
	for i, r := range append(validated.all(), dryRun.all()...) {
		if !strings.Contains(r.body, `"conditions":`+conditions+`,`) {
			t.Errorf("request %d body %s does not carry the conditions byte for byte", i, r.body)
		}
		if !strings.Contains(r.body, `"watchlist_ids":[]`) {
			t.Errorf("request %d body %s: a nil watchlist_ids is not sent as []", i, r.body)
		}
		if strings.Contains(r.body, "lookback_days") {
			t.Errorf("request %d body %s has lookback_days, which was not given", i, r.body)
		}
		if !json.Valid([]byte(r.body)) {
			t.Errorf("request %d body is not valid JSON: %s", i, r.body)
		}
	}
}

func TestRuleConditionsInvalidRefused(t *testing.T) {
	c, rc := recordingClient(t, 200, `{}`)
	for _, cond := range []string{"", "[1,", "not json", "[] []"} {
		_, err := c.ValidateAlertRule(exec(t), orgID, apiclient.Rule{Logic: "and", Conditions: json.RawMessage(cond)})
		var ie *apiclient.InputError
		if !errors.As(err, &ie) || ie.Field != "conditions" {
			t.Errorf("conditions %q: err = %v, want an InputError", cond, err)
		}
	}
	if n := len(rc.all()); n != 0 {
		t.Fatalf("refused rules sent %d requests", n)
	}
}

func TestSavedRuleDryRunWithoutLookbackSendsNoBody(t *testing.T) {
	c, rc := recordingClient(t, 200, `{"match_count":0,"candidates_evaluated":0,"partial":false,"sample_cves":[]}`)
	if _, err := c.DryRunAlertRule(exec(t), orgID, ruleID, nil); err != nil {
		t.Fatal(err)
	}
	if got := rc.all(); len(got) != 1 || got[0].body != "" {
		t.Fatalf("requests = %+v, want one with no body", got)
	}
}

func TestConnectionRetryOnlyForReplayableOperations(t *testing.T) {
	cases := []struct {
		name  string
		body  string
		call  func(c *apiclient.Client, e *apiclient.Execution) error
		sends int
	}{
		{"create item", `{"item_type":"cve"}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.CreateWatchlistItem(e, orgID, watchlistID, gen.CreateWatchlistItemBody{ItemType: "cve", CveId: ptr("CVE-1")})
			return err
		}, 1},
		{"delete item", "", func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.DeleteWatchlistItem(e, orgID, watchlistID, itemID)
			return err
		}, 1},
		{"replace items", `{"added":0,"removed":0,"unchanged":0}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.ReplaceWatchlistItems(e, orgID, watchlistID, []gen.CreateWatchlistItemBody{})
			return err
		}, 2},
		{"validate rule", `{"valid":true,"errors":[],"warnings":[],"is_epss_only":false,"has_epss_condition":false}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.ValidateAlertRule(e, orgID, apiclient.Rule{Logic: "and", Conditions: json.RawMessage(`[]`)})
			return err
		}, 2},
		{"dry-run unsaved", `{"match_count":0,"candidates_evaluated":0,"partial":false,"sample_cves":[]}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.DryRunUnsavedAlertRule(e, orgID, apiclient.Rule{Logic: "and", Conditions: json.RawMessage(`[]`)}, nil)
			return err
		}, 2},
		{"dry-run saved", `{"match_count":0,"candidates_evaluated":0,"partial":false,"sample_cves":[],"lookback":{"days":3,"since":"2026-11-01T00:00:00Z","basis":"current_data_published_in_window","partial":false,"total":0,"by_severity":{"critical":0,"high":0,"medium":0,"low":0,"none":0,"unknown":0},"in_cisa_kev":0,"per_week":[{"week_start":"2026-10-26","count":0}],"samples":[]}}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.DryRunAlertRule(e, orgID, ruleID, ptr(int64(3)))
			return err
		}, 2},
		{"get", `{}`, func(c *apiclient.Client, e *apiclient.Execution) error {
			_, err := c.GetWatchlist(e, orgID, watchlistID)
			return err
		}, 2},
	}
	for _, tc := range cases {
		var bodies []string
		rt := &scripted{respond: func(n int, r *http.Request) (*http.Response, error) {
			var raw []byte
			if r.Body != nil {
				raw, _ = io.ReadAll(r.Body)
			}
			bodies = append(bodies, string(raw))
			if n == 0 {
				return refused()(r)
			}
			return jsonResponse(r, http.StatusOK, tc.body), nil
		}}
		c := inProcessClient(t, rt)
		err := tc.call(c, exec(t))
		if rt.count() != tc.sends {
			t.Errorf("%s: %d requests, want %d (err %v)", tc.name, rt.count(), tc.sends, err)
		}
		if tc.sends == 2 && (err != nil || bodies[0] != bodies[1]) {
			t.Errorf("%s: retry err %v, bodies %q: want success with the body replayed", tc.name, err, bodies)
		}
	}
}

func TestRetriedReplaceReportsLastCounts(t *testing.T) {
	rt := &scripted{respond: func(n int, r *http.Request) (*http.Response, error) {
		if n == 0 {
			return refused()(r)
		}
		return jsonResponse(r, http.StatusOK, `{"added":0,"removed":0,"unchanged":4}`), nil
	}}
	c := inProcessClient(t, rt)
	res, err := c.ReplaceWatchlistCVEItems(exec(t), orgID, watchlistID, []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Retried || res.Value.Unchanged != 4 || res.Value.Added != 0 {
		t.Fatalf("result = retried %v, %+v; want the retry flagged with the last response's counts", res.Retried, res.Value)
	}
}

func TestWriteWithUndecodableResponseNotResent(t *testing.T) {
	rt := &scripted{respond: func(_ int, r *http.Request) (*http.Response, error) {
		return jsonResponse(r, http.StatusCreated, `{"item_type":`), nil
	}}
	c := inProcessClient(t, rt)
	_, err := c.CreateWatchlistItem(exec(t), orgID, watchlistID, gen.CreateWatchlistItemBody{ItemType: "cve", CveId: ptr("CVE-1")})
	var de *apiclient.DecodeError
	if !errors.As(err, &de) || rt.count() != 1 {
		t.Fatalf("err %v after %d requests, want a DecodeError after 1", err, rt.count())
	}
}

func TestWhoamiValidation(t *testing.T) {
	mutate := func(f func(m map[string]any)) string {
		var m map[string]any
		_ = json.Unmarshal([]byte(whoamiBody), &m)
		f(m)
		raw, _ := json.Marshal(m)
		return string(raw)
	}
	sub := func(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }
	invalid := map[string]string{
		"no principal":    mutate(func(m map[string]any) { delete(m, "principal") }),
		"no user":         mutate(func(m map[string]any) { delete(m, "user_id") }),
		"no server":       mutate(func(m map[string]any) { delete(m, "server") }),
		"no api_key":      mutate(func(m map[string]any) { delete(m, "api_key") }),
		"no scope":        mutate(func(m map[string]any) { delete(sub(m, "api_key"), "scope") }),
		"null role":       mutate(func(m map[string]any) { sub(m, "api_key")["role"] = nil }),
		"no org":          mutate(func(m map[string]any) { delete(m, "org") }),
		"no org id":       mutate(func(m map[string]any) { delete(sub(m, "org"), "id") }),
		"no org role":     mutate(func(m map[string]any) { delete(sub(m, "org"), "role") }),
		"no suspended":    mutate(func(m map[string]any) { delete(sub(m, "org"), "suspended") }),
		"no rate limit":   mutate(func(m map[string]any) { delete(sub(m, "org"), "rate_limit") }),
		"no rate per min": mutate(func(m map[string]any) { delete(sub(sub(m, "org"), "rate_limit"), "requests_per_minute") }),
		"no burst":        mutate(func(m map[string]any) { delete(sub(sub(m, "org"), "rate_limit"), "burst") }),
		"not an object":   `[]`,
	}
	for name, body := range invalid {
		c, _ := recordingClient(t, 200, body)
		_, err := c.Whoami(exec(t))
		var de *apiclient.DecodeError
		if !errors.As(err, &de) {
			t.Errorf("%s: err = %v, want a DecodeError", name, err)
		}
	}

	body := mutate(func(m map[string]any) {
		sub(m, "api_key")["scope"] = "everything"
		sub(m, "org")["role"] = "superuser"
	})
	c, _ := recordingClient(t, 200, body)
	res, err := c.Whoami(exec(t))
	if err != nil {
		t.Fatalf("unknown enum values: %v", err)
	}
	if string(res.Value.ApiKey.Scope) != "everything" || string(res.Value.Org.Role) != "superuser" {
		t.Fatalf("unknown values not kept as received: %+v %+v", res.Value.ApiKey, res.Value.Org)
	}
	want := map[string]string{"api_key.scope": "everything", "org.role": "superuser"}
	if len(res.Unsupported) != len(want) {
		t.Fatalf("Unsupported = %v, want %v", res.Unsupported, want)
	}
	for _, u := range res.Unsupported {
		if want[u.Path] != u.Value {
			t.Errorf("Unsupported has %v, want %v", u, want)
		}
	}

	c, _ = recordingClient(t, 200, whoamiBody)
	res, err = c.Whoami(exec(t))
	if err != nil || len(res.Unsupported) != 0 {
		t.Fatalf("valid whoami: err %v, unsupported %v", err, res.Unsupported)
	}
}

func TestConcurrentCallsGetTheirOwnResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		w.Header().Set("X-Request-Id", "req-"+id)
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(id, "7") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, `{"status":404,"detail":"no %s"}`, id) //nolint:gosec // G705: a test server echoing a test ID as JSON
			return
		}
		_, _ = fmt.Fprintf(w, `{"cve_id":%q}`, id) //nolint:gosec // G705: a test server echoing a test ID as JSON
	}))
	t.Cleanup(srv.Close)
	c, err := apiclient.New(apiclient.Config{URL: srv.URL, APIKey: testKey})
	if err != nil {
		t.Fatal(err)
	}
	e := exec(t)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := fmt.Sprintf("CVE-2026-%d", 1000+i)
			res, err := c.GetCVE(e, id)
			if strings.HasSuffix(id, "7") {
				var p *apiclient.Problem
				if !errors.As(err, &p) || p.Status != 404 || p.RequestID != "req-"+id || !bytes.Contains(p.RawBody(), []byte(id)) {
					errs <- fmt.Errorf("%s: got %v", id, err)
				}
				return
			}
			if err != nil {
				errs <- fmt.Errorf("%s: %v", id, err)
				return
			}
			if res.Value.CveId != id || res.RequestID != "req-"+id || res.Status != 200 || !bytes.Contains(res.Raw, []byte(id)) {
				errs <- fmt.Errorf("%s: got cve %q request %q status %d raw %s", id, res.Value.CveId, res.RequestID, res.Status, res.Raw)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestWhoamiAmbiguousMemberNamesRefused(t *testing.T) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(whoamiBody), "}")
	cases := map[string]string{
		"api_key then null in another case": trimmed + `,"API_KEY":null}`,
		"org then null in another case":     trimmed + `,"Org":null}`,
		"scope in two cases":                strings.Replace(whoamiBody, `"scope": "full"`, `"scope": "full", "Scope": "watch"`, 1),
		"api_key only in another case":      strings.Replace(whoamiBody, `"api_key":`, `"Api_Key":`, 1),
	}
	for name, body := range cases {
		c, _ := recordingClient(t, 200, body)
		_, err := c.Whoami(exec(t))
		var de *apiclient.DecodeError
		if !errors.As(err, &de) {
			t.Errorf("%s: err = %v, want a DecodeError", name, err)
		}
	}
}

func TestUnknownEnumsReportedForEveryOperation(t *testing.T) {
	cases := []struct {
		name string
		op   apiclient.Operation
		body string
		want []apiclient.UnsupportedValue
	}{
		{"fix status", apiclient.OpGetCVEFixStatus,
			`{"cve_id":"CVE-1","cve_status":null,"published":null,"sources_unavailable":["osv","debian_tracker_x"],"releases":[{"distribution":"Debian","release":"12","ecosystem":"Debian:12","status":"patched_upstream","lists_fixes_only":false,"days_unfixed":null,"packages":[{"name":"p","package_kind":"binary_maybe","source":"osv","status":"fixed","fixed_version":"1","fixed_at":null,"fixed_at_source":"guessed","advisory_ids":[]}]}]}`,
			[]apiclient.UnsupportedValue{
				{Path: "releases[0].packages[0].fixed_at_source", Value: "guessed"},
				{Path: "releases[0].packages[0].package_kind", Value: "binary_maybe"},
				{Path: "releases[0].status", Value: "patched_upstream"},
				{Path: "sources_unavailable[1]", Value: "debian_tracker_x"},
			}},
		{"alert rules", apiclient.OpListAlertRules,
			`{"items":[{"id":"2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e","name":"r","logic":"xor","status":"paused","conditions":[],"watchlist_ids":[],"created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z","has_epss_condition":false,"is_epss_only":false}]}`,
			[]apiclient.UnsupportedValue{{Path: "items[0].logic", Value: "xor"}, {Path: "items[0].status", Value: "paused"}}},
		{"watchlist items", apiclient.OpListWatchlistItems,
			`{"items":[{"id":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b","item_type":"repository","created_at":"2026-12-01T00:00:00Z"}]}`,
			[]apiclient.UnsupportedValue{{Path: "items[0].item_type", Value: "repository"}}},
		{"alert events", apiclient.OpListAlertEvents,
			`{"items":[{"id":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b","rule_id":"2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e","cve_id":"CVE-1","material_hash":"h","first_fired_at":"2026-12-01T00:00:00Z","last_fired_at":"2026-12-01T00:00:00Z","last_match_state":true,"suppress_delivery":false,"times_fired":1,"rule":{"name":"r","deleted":false,"matched_watchlist_items":[{"item_id":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b","watchlist_id":"1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d","item_type":"image"}]}}]}`,
			[]apiclient.UnsupportedValue{{Path: "items[0].rule.matched_watchlist_items[0].item_type", Value: "image"}}},
		{"validate rule", apiclient.OpValidateAlertRule,
			`{"valid":false,"errors":[{"index":0,"field":"x","message":"m","severity":"fatal"}],"warnings":[],"has_epss_condition":false,"is_epss_only":false}`,
			[]apiclient.UnsupportedValue{{Path: "errors[0].severity", Value: "fatal"}}},
		{"dry run", apiclient.OpDryRunAlertRule,
			`{"match_count":0,"candidates_evaluated":0,"partial":false,"sample_cves":[],"lookback":{"days":7,"since":"2026-11-01T00:00:00Z","basis":"replay","partial":false,"total":0,"by_severity":{"critical":0,"high":0,"medium":0,"low":0,"none":0,"unknown":0},"in_cisa_kev":0,"per_week":[{"week_start":"2026-10-26","count":0}],"samples":[]}}`,
			[]apiclient.UnsupportedValue{{Path: "lookback.basis", Value: "replay"}}},
		{"create item", apiclient.OpCreateWatchlistItem,
			`{"id":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b","item_type":"repository","created_at":"2026-12-01T00:00:00Z"}`,
			[]apiclient.UnsupportedValue{{Path: "item_type", Value: "repository"}}},
	}
	for _, tc := range cases {
		status := http.StatusOK
		if tc.op == apiclient.OpCreateWatchlistItem {
			status = http.StatusCreated
		}
		c, _ := recordingClient(t, status, tc.body)
		var got []apiclient.UnsupportedValue
		var err error
		e := exec(t)
		switch tc.op {
		case apiclient.OpGetCVEFixStatus:
			var res *apiclient.Result[gen.CVEFixStatus]
			if res, err = c.GetCVEFixStatus(e, "CVE-1"); err == nil {
				got = res.Unsupported
				if string(res.Value.Releases[0].Status) != "patched_upstream" {
					t.Errorf("fix status: unknown value not kept as received")
				}
			}
		case apiclient.OpListAlertRules:
			var res *apiclient.Result[gen.SpecListAlertRulesOutputBody]
			if res, err = c.ListAlertRules(e, orgID, nil); err == nil {
				got = res.Unsupported
			}
		case apiclient.OpListWatchlistItems:
			var res *apiclient.Result[gen.SpecListWatchlistItemsOutputBody]
			if res, err = c.ListWatchlistItems(e, orgID, watchlistID, nil); err == nil {
				got = res.Unsupported
			}
		case apiclient.OpListAlertEvents:
			var res *apiclient.Result[gen.SpecListAlertEventsOutputBody]
			if res, err = c.ListAlertEvents(e, orgID, nil); err == nil {
				got = res.Unsupported
			}
		case apiclient.OpValidateAlertRule:
			var res *apiclient.Result[gen.ValidateRuleResponse]
			if res, err = c.ValidateAlertRule(e, orgID, apiclient.Rule{Logic: "and", Conditions: json.RawMessage(`[]`)}); err == nil {
				got = res.Unsupported
			}
		case apiclient.OpDryRunAlertRule:
			var res *apiclient.Result[gen.DryRunResponse]
			if res, err = c.DryRunAlertRule(e, orgID, ruleID, ptr(int64(7))); err == nil {
				got = res.Unsupported
			}
		case apiclient.OpCreateWatchlistItem:
			var res *apiclient.Result[gen.WatchlistItemEntry]
			// The same unknown type requested and answered: a newer server's item
			// type stays usable, and is reported.
			if res, err = c.CreateWatchlistItem(e, orgID, watchlistID, gen.CreateWatchlistItemBody{ItemType: "repository"}); err == nil {
				got = res.Unsupported
			}
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if !slices.Equal(sortedUnsupported(got), sortedUnsupported(tc.want)) {
			t.Errorf("%s: Unsupported = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func sortedUnsupported(u []apiclient.UnsupportedValue) []apiclient.UnsupportedValue {
	out := slices.Clone(u)
	slices.SortFunc(out, func(a, b apiclient.UnsupportedValue) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// alertEventJSON is one alert event entry; extra holds more members, such as an expansion.
func alertEventJSON(extra string) string {
	return `{"id":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b","rule_id":"2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e","cve_id":"CVE-2026-1",` +
		`"material_hash":"h","first_fired_at":"2026-12-01T00:00:00Z","last_fired_at":"2026-12-01T00:00:00Z",` +
		`"last_match_state":true,"suppress_delivery":false,"times_fired":1` + extra + `}`
}

// eventMatchJSON is a rule expansion whose one matched item is match's members.
func eventMatchJSON(match string) string {
	return `,"rule":{"name":"r","deleted":false,"matched_watchlist_items":[{"item_id":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b",` +
		`"watchlist_id":"1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"` + match + `}]}`
}

// watchlistItemJSON is one watchlist item entry with fields' members.
func watchlistItemJSON(fields string) string {
	return `{"id":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b","created_at":"2026-12-01T00:00:00Z"` + fields + `}`
}

func TestListResponsesHeldToTheirShape(t *testing.T) {
	asc := gen.ListAlertEventsParamsOrderAsc
	firstPoll := &gen.ListAlertEventsParams{Order: &asc}
	resumed := &gen.ListAlertEventsParams{Order: &asc, After: ptr("c1")}
	events := func(params *gen.ListAlertEventsParams) func(c *apiclient.Client) error {
		return func(c *apiclient.Client) error {
			_, err := c.ListAlertEvents(exec(t), orgID, params)
			return err
		}
	}
	watchlists := func(c *apiclient.Client) error {
		_, err := c.ListWatchlists(exec(t), orgID, nil)
		return err
	}
	items := func(c *apiclient.Client) error {
		_, err := c.ListWatchlistItems(exec(t), orgID, watchlistID, nil)
		return err
	}
	page := func(entry string) string { return `{"items":[` + entry + `],"next_cursor":"c2"}` }
	cases := []struct {
		name     string
		call     func(c *apiclient.Client) error
		body     string
		accepted bool
	}{
		{"events without items", events(firstPoll), `{"next_cursor":"c2"}`, false},
		{"events with null items", events(firstPoll), `{"items":null,"next_cursor":"c2"}`, false},
		{"watchlists without items", watchlists, `{}`, false},
		{"watchlist items without items", items, `{}`, false},
		{"an event without last_match_state", events(firstPoll), page(strings.Replace(alertEventJSON(""), `"last_match_state":true,`, "", 1)), false},
		{"an event without suppress_delivery", events(firstPoll), page(strings.Replace(alertEventJSON(""), `"suppress_delivery":false,`, "", 1)), false},
		{"an event with no expansions", events(firstPoll), page(alertEventJSON("")), true},
		{"an event with null expansions", events(firstPoll), page(alertEventJSON(`,"cve":null,"rule":null`)), true},
		{"an event whose rule expansion lacks deleted", events(firstPoll),
			page(alertEventJSON(`,"rule":{"name":"r","matched_watchlist_items":[]}`)), false},
		{"an event whose rule expansion lacks its matches", events(firstPoll), page(alertEventJSON(`,"rule":{"name":"r","deleted":false}`)), false},
		{"an event whose CVE expansion lacks in_cisa_kev", events(firstPoll),
			page(alertEventJSON(`,"cve":{"status":null,"severity":null,"cvss_v3_score":null,"cvss_v4_score":null,"epss_score":null}`)), false},
		{"an event whose match lacks item_type", events(firstPoll), page(alertEventJSON(eventMatchJSON(`,"cve_id":"CVE-2026-1"`))), false},
		{"a feed page with entries and no cursor", events(firstPoll), `{"items":[` + alertEventJSON("") + `]}`, false},
		{"a feed page with entries and a null cursor", events(firstPoll), `{"items":[` + alertEventJSON("") + `],"next_cursor":null}`, false},
		{"a feed page with entries and an empty cursor", events(firstPoll), `{"items":[` + alertEventJSON("") + `],"next_cursor":""}`, false},
		{"a resumed poll with nothing new and no cursor", events(resumed), `{"items":[]}`, false},
		{"a resumed poll with nothing new and its cursor", events(resumed), `{"items":[],"next_cursor":"c1"}`, true},
		{"a first poll that matches nothing, without a cursor", events(firstPoll), `{"items":[]}`, true},
		// The cursor requirement is the ascending feed's: the last page of the descending
		// order has entries and no cursor.
		{"a descending last page with an entry and no cursor", events(&gen.ListAlertEventsParams{Order: ptr(gen.ListAlertEventsParamsOrderDesc)}),
			`{"items":[` + alertEventJSON("") + `]}`, true},
		{"a default-order last page with an entry and no cursor", events(nil), `{"items":[` + alertEventJSON("") + `]}`, true},
		{"a package match without package_name", events(firstPoll),
			page(alertEventJSON(eventMatchJSON(`,"item_type":"package","ecosystem":"npm"`))), false},
		{"a package match without ecosystem", events(firstPoll),
			page(alertEventJSON(eventMatchJSON(`,"item_type":"package","package_name":"lodash"`))), false},
		{"a cpe match without its CPE", events(firstPoll), page(alertEventJSON(eventMatchJSON(`,"item_type":"cpe"`))), false},
		{"a cve match without cve_id", events(firstPoll), page(alertEventJSON(eventMatchJSON(`,"item_type":"cve"`))), false},
		{"a package match with its fields", events(firstPoll),
			page(alertEventJSON(eventMatchJSON(`,"item_type":"package","ecosystem":"npm","package_name":"lodash"`))), true},
		{"a match of a type the client does not know", events(firstPoll), page(alertEventJSON(eventMatchJSON(`,"item_type":"image"`))), true},
		{"a watchlist without item_count", watchlists,
			`{"items":[{"id":"1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d","name":"w","created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z"}]}`, false},
		{"a package item without ecosystem", items, page(watchlistItemJSON(`,"item_type":"package","package_name":"lodash"`)), false},
		{"a package item without package_name", items, page(watchlistItemJSON(`,"item_type":"package","ecosystem":"npm"`)), false},
		{"a cpe item without cpe_normalized", items, page(watchlistItemJSON(`,"item_type":"cpe"`)), false},
		{"a cve item without cve_id", items, page(watchlistItemJSON(`,"item_type":"cve"`)), false},
		{"an item without created_at", items, page(`{"id":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b","item_type":"cve","cve_id":"CVE-2026-1"}`), false},
		{"a cve item with cve_id", items, page(watchlistItemJSON(`,"item_type":"cve","cve_id":"CVE-2026-1"`)), true},
		{"an item of a type the client does not know", items, page(watchlistItemJSON(`,"item_type":"repository"`)), true},
	}
	for _, tc := range cases {
		c, _ := recordingClient(t, 200, tc.body)
		err := tc.call(c)
		var de *apiclient.DecodeError
		switch {
		case tc.accepted && err != nil:
			t.Errorf("%s: err = %v, want the page", tc.name, err)
		case !tc.accepted && !errors.As(err, &de):
			t.Errorf("%s: err = %v, want a DecodeError", tc.name, err)
		}
	}
}

func TestWhoamiNullObjectsRefused(t *testing.T) {
	cases := map[string]string{
		"null body":     `null`,
		"array body":    `[]`,
		"null org":      strings.Replace(whoamiBody, `"org": {`, `"org": null, "x": {`, 1),
		"string server": strings.Replace(whoamiBody, `"server": {"version": "1.4.2"}`, `"server": "1.4.2"`, 1),
	}
	for name, body := range cases {
		c, _ := recordingClient(t, 200, body)
		_, err := c.Whoami(exec(t))
		var de *apiclient.DecodeError
		if !errors.As(err, &de) {
			t.Errorf("%s: err = %v, want a DecodeError", name, err)
		}
	}
}

// TestLookupIDs sends record lookups by ID: one that a URL would resolve to another path, or a blank one,
// is refused with nothing sent, and any other reaches the server as one path segment that decodes to it.
func TestLookupIDs(t *testing.T) {
	t.Parallel()
	lookups := map[string]func(*apiclient.Client, *apiclient.Execution, string) error{
		"": func(c *apiclient.Client, e *apiclient.Execution, id string) error {
			_, err := c.GetCVE(e, id)
			return err
		},
		"/sources": func(c *apiclient.Client, e *apiclient.Execution, id string) error {
			_, err := c.GetCVESources(e, id)
			return err
		},
		"/fix-status": func(c *apiclient.Client, e *apiclient.Execution, id string) error {
			_, err := c.GetCVEFixStatus(e, id)
			return err
		},
	}
	for suffix, lookup := range lookups {
		for _, id := range []string{"", " ", "\u00a0", ".", "..", " .. "} {
			c, rc := recordingClient(t, 200, `{}`)
			err := lookup(c, apiclient.NewExecution(t.Context(), apiclient.MCPPolicy()), id)
			var ie *apiclient.InputError
			if !errors.As(err, &ie) || ie.Field != "id" || len(rc.all()) != 0 {
				t.Errorf("lookup%s of %q: err = %v with %d requests, want an InputError on id and none", suffix, id, err, len(rc.all()))
			}
		}
		for _, id := range []string{"RHSA-2026:0001", "a/b", "a/../b", "..a", "a?b=c", "a#b", "a%2Fb", "%2e%2e", "a;b,c", "a b", "a+b&c", `a\b`, "é"} {
			c, rc := recordingClient(t, 200, `{}`)
			_ = lookup(c, apiclient.NewExecution(t.Context(), apiclient.MCPPolicy()), id)
			got := rc.all()
			if len(got) != 1 {
				t.Errorf("lookup%s of %q: %d requests, want 1", suffix, id, len(got))
				continue
			}
			segment := strings.TrimSuffix(strings.TrimPrefix(got[0].path, "/api/v1/cves/"), suffix)
			if decoded, err := url.PathUnescape(segment); err != nil || decoded != id || strings.Contains(segment, "/") || got[0].query != "" {
				t.Errorf("lookup%s of %q: sent path %q, query %q; want the ID as one escaped segment", suffix, id, got[0].path, got[0].query)
			}
		}
	}
}
