// ABOUTME: Tests for the cursor problem type and the limit parameter of the watchlist, watchlist item and alert rule lists.
// ABOUTME: Refusals answer before the store is read and run without a database; paging at the requested size needs one.
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// refusedRouteProblem calls handler with query in an org's context, with the chi URL
// parameter id set to a watchlist ID, and returns the response status and problem body.
// The server has no store, so a handler that accepts the query panics when it reads one;
// that fails the test.
func refusedRouteProblem(t *testing.T, handler http.HandlerFunc, query string) (int, huma.ErrorModel) {
	t.Helper()
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", uuid.NewString())
	ctx := context.WithValue(t.Context(), ctxOrgID, uuid.New())
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/list"+query, nil)
	rec := httptest.NewRecorder()
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("%s: the handler accepted the query and read the store (%v)", query, p)
			}
		}()
		handler(rec, req)
	}()
	var problem huma.ErrorModel
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("%s: decode problem (status %d): %v", query, rec.Code, err)
	}
	return rec.Code, problem
}

// TestListHandlers_InvalidCursorHasProblemType checks that the watchlist, watchlist item
// and alert rule lists refuse each kind of cursor they cannot decode with 400 and the
// invalid_cursor problem type.
func TestListHandlers_InvalidCursorHasProblemType(t *testing.T) {
	t.Parallel()
	srv := &Server{}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	timeIDCursors := []string{
		"not-a-cursor",
		encodePageCursor(map[string]string{"t": "yesterday", "id": uuid.NewString()}),
		encodePageCursor(map[string]string{"t": now, "id": "x"}),
	}
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		cursors []string
	}{
		{"watchlists", srv.listWatchlistsHandler, timeIDCursors},
		{"alert rules", srv.listAlertRulesHandler, timeIDCursors},
		{"watchlist items", srv.listWatchlistItemsHandler, []string{"not-a-cursor", encodePageCursor(map[string]string{"id": "x"})}},
	} {
		for _, c := range tc.cursors {
			status, problem := refusedRouteProblem(t, tc.handler, "?cursor="+url.QueryEscape(c))
			if status != http.StatusBadRequest || problem.Type != problemTypeInvalidCursor {
				t.Errorf("%s, cursor %q: got %d with type %q, want 400 with type %q", tc.name, c, status, problem.Type, problemTypeInvalidCursor)
			}
		}
	}
}

// TestListCVEsHandler_InvalidCursorHasProblemType checks that CVE search refuses a cursor
// it cannot decode, or whose position is not a time, with 400 and the invalid_cursor
// problem type. The store is never read.
func TestListCVEsHandler_InvalidCursorHasProblemType(t *testing.T) {
	t.Parallel()
	handler := listCVEsHandler(&store.Store{})
	for _, c := range []string{
		"not-valid-base64!!!",
		base64.RawURLEncoding.EncodeToString([]byte(`{"d":"yesterday","id":"CVE-2024-99999"}`)),
	} {
		_, err := handler(t.Context(), &ListCVEsInput{Cursor: c, Limit: 25})
		problem, ok := errors.AsType[*huma.ErrorModel](err)
		if !ok {
			t.Errorf("cursor %q: error = %v, want a *huma.ErrorModel", c, err)
			continue
		}
		if problem.Status != http.StatusBadRequest || problem.Type != problemTypeInvalidCursor {
			t.Errorf("cursor %q: got %d with type %q, want 400 with type %q", c, problem.Status, problem.Type, problemTypeInvalidCursor)
		}
	}
}

// TestListHandlers_RefuseInvalidLimit checks that the watchlist, watchlist item and alert
// rule lists refuse a limit that is not an integer from 1 to the route's page size, or is
// repeated, with 422 at query.limit.
func TestListHandlers_RefuseInvalidLimit(t *testing.T) {
	t.Parallel()
	srv := &Server{}
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		max     int
	}{
		{"watchlists", srv.listWatchlistsHandler, 20},
		{"alert rules", srv.listAlertRulesHandler, 20},
		{"watchlist items", srv.listWatchlistItemsHandler, 50},
	} {
		for _, q := range []string{
			"?limit=0", "?limit=-1", fmt.Sprintf("?limit=%d", tc.max+1), "?limit=abc", "?limit=1.5",
			"?limit=99999999999999999999", "?limit=5&limit=5",
		} {
			status, problem := refusedRouteProblem(t, tc.handler, q)
			if status != http.StatusUnprocessableEntity || len(problem.Errors) != 1 || problem.Errors[0].Location != "query.limit" {
				t.Errorf("%s %s: got %d with errors %+v, want 422 with one error at query.limit", tc.name, q, status, problem.Errors)
			}
		}
	}
}

// TestListHandlers_EmptyLimitIsAccepted checks that a single empty limit (?limit=) is not
// refused, as the spec says: it counts as absent. A bad cursor in the same query stops the
// handler before it reads the store, so the answer is the cursor's 400, not limit's 422.
func TestListHandlers_EmptyLimitIsAccepted(t *testing.T) {
	t.Parallel()
	srv := &Server{}
	for name, handler := range map[string]http.HandlerFunc{
		"watchlists":      srv.listWatchlistsHandler,
		"alert rules":     srv.listAlertRulesHandler,
		"watchlist items": srv.listWatchlistItemsHandler,
	} {
		status, problem := refusedRouteProblem(t, handler, "?limit=&cursor=not-a-cursor")
		if status != http.StatusBadRequest || problem.Type != problemTypeInvalidCursor {
			t.Errorf("%s ?limit=: got %d with type %q and errors %+v, want the cursor's 400 with type %q",
				name, status, problem.Type, problem.Errors, problemTypeInvalidCursor)
		}
	}
}

// TestParsePageLimit_AbsentAndEmptyGiveTheMaximum checks that an absent limit and a single
// empty one (?limit=) both select the list's largest page size, for each size the three
// lists use, and write no response.
func TestParsePageLimit_AbsentAndEmptyGiveTheMaximum(t *testing.T) {
	t.Parallel()
	for _, maxLimit := range []int{maxWatchlistPage, maxAlertRulePage, maxWatchlistItemPage} {
		for _, rawQuery := range []string{"", "limit=", "cursor=abc&limit="} {
			query, err := url.ParseQuery(rawQuery)
			if err != nil {
				t.Fatalf("parse %q: %v", rawQuery, err)
			}
			rec := httptest.NewRecorder()
			got, ok := parsePageLimit(rec, query, maxLimit)
			if !ok || got != maxLimit {
				t.Errorf("max %d, query %q: got %d, %v; want %d, true", maxLimit, rawQuery, got, ok, maxLimit)
			}
			if rec.Body.Len() != 0 {
				t.Errorf("max %d, query %q: wrote a response: %s", maxLimit, rawQuery, rec.Body.Bytes())
			}
		}
	}
}

// TestListRoutes_LimitPagesAtRequestedSize checks, through the full stack, that the
// watchlist, watchlist item and alert rule lists return at most limit entries, give a
// cursor only when another entry follows, and give none when the last page is exactly
// limit entries long.
func TestListRoutes_LimitPagesAtRequestedSize(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	reg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	login := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	login.Body.Close() //nolint:errcheck,gosec // G104
	token, orgID := cookieValue(login, "access_token"), reg.OrgID
	// The enterprise tier lifts the watchlist and rule counts and lets the test send a
	// few dozen requests at once; it is set before the first org request reads the tier.
	if err := db.UpdateOrgTier(ctx, mustParseUUID(t, orgID), "enterprise"); err != nil {
		t.Fatalf("set enterprise tier: %v", err)
	}

	// Three watchlists, three items on the first, three rules.
	var wlID string
	for _, name := range []string{"First", "Second", "Third"} {
		resp := doCreateWatchlist(t, ctx, ts, token, orgID, `{"name":"`+name+`"}`)
		var wl struct {
			ID string `json:"id"`
		}
		err := json.NewDecoder(resp.Body).Decode(&wl)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusCreated || err != nil {
			t.Fatalf("create watchlist %s: got %d (%v), want 201", name, resp.StatusCode, err)
		}
		if wlID == "" {
			wlID = wl.ID
		}
	}
	mustReplaceItems(t, ctx, ts, token, orgID, wlID, cveItemsBody("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"))
	for i := range 3 {
		body := fmt.Sprintf(`{"name":"Rule %d","logic":"and","conditions":[{"field":"in_cisa_kev","operator":"eq","value":true}],"watchlist_ids":[],"enabled":false}`, i)
		resp := doCreateAlertRule(t, ctx, ts, token, orgID, body)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create rule %d: got %d, want 201", i, resp.StatusCode)
		}
	}

	list := func(t *testing.T, path, query string) (ids []string, cursor string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+path+query, nil)
		req.Header.Set("Cookie", "access_token="+token)
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
		if err != nil {
			t.Fatalf("GET %s%s: %v", path, query, err)
		}
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s%s: got %d, want 200", path, query, resp.StatusCode)
		}
		var page struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		for _, item := range page.Items {
			ids = append(ids, item.ID)
		}
		return ids, page.NextCursor
	}

	// Each subtest is named by its route, with the generated watchlist ID replaced by
	// {id}, so its name is the same in every run.
	routes := []struct{ name, path string }{
		{"/watchlists", "/watchlists"},
		{"/watchlists/{id}/items", "/watchlists/" + wlID + "/items"},
		{"/alert-rules", "/alert-rules"},
	}
	for _, route := range routes {
		path := route.path
		t.Run(route.name, func(t *testing.T) {
			first, cursor := list(t, path, "?limit=2")
			if len(first) != 2 || cursor == "" {
				t.Fatalf("limit=2: got %d entries and cursor %q, want 2 and a cursor", len(first), cursor)
			}
			rest, cursor := list(t, path, "?limit=2&cursor="+url.QueryEscape(cursor))
			if len(rest) != 1 || cursor != "" {
				t.Errorf("second page: got %d entries and cursor %q, want 1 and none", len(rest), cursor)
			}
			if len(rest) == 1 && (rest[0] == first[0] || rest[0] == first[1]) {
				t.Errorf("second page repeats %s from the first", rest[0])
			}
			if all, cursor := list(t, path, "?limit=3"); len(all) != 3 || cursor != "" {
				t.Errorf("limit=3: got %d entries and cursor %q, want 3 and none: the page is exactly the last one", len(all), cursor)
			}
			if all, cursor := list(t, path, ""); len(all) != 3 || cursor != "" {
				t.Errorf("no limit: got %d entries and cursor %q, want 3 and none", len(all), cursor)
			}
		})
	}

	// Twenty rules, the default and largest page, fill one page with no cursor.
	for i := 3; i < 20; i++ {
		body := fmt.Sprintf(`{"name":"Rule %d","logic":"and","conditions":[{"field":"in_cisa_kev","operator":"eq","value":true}],"watchlist_ids":[],"enabled":false}`, i)
		resp := doCreateAlertRule(t, ctx, ts, token, orgID, body)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create rule %d: got %d, want 201", i, resp.StatusCode)
		}
	}
	for _, query := range []string{"?limit=20", ""} {
		if all, cursor := list(t, "/alert-rules", query); len(all) != 20 || cursor != "" {
			t.Errorf("20 rules, query %q: got %d entries and cursor %q, want 20 and none", query, len(all), cursor)
		}
	}
}
