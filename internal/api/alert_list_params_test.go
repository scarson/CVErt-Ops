// ABOUTME: Unit tests for the query parameters the alert-event and alert-rule list handlers refuse.
// ABOUTME: Each refusal answers before the store is read, so these run without a database.
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// refusedListProblem calls handler with query in an org's context and returns the
// response status and the problem's type and detail members. The server has no store,
// so a handler that accepts the query panics when it reads one; that fails the test.
func refusedListProblem(t *testing.T, handler http.HandlerFunc, query string) (status int, problemType, detail string) {
	t.Helper()
	ctx := context.WithValue(t.Context(), ctxOrgID, uuid.New())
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
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("%s: Content-Type = %q, want application/problem+json (body %s)", query, ct, rec.Body.Bytes())
	}
	var problem struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("%s: decode problem: %v", query, err)
	}
	if problem.Detail == "" {
		t.Errorf("%s: problem has no detail", query)
	}
	return rec.Code, problem.Type, problem.Detail
}

// malformedListQueries are query strings url.ParseQuery refuses. r.URL.Query() drops
// the malformed pair instead, so a handler that reads it would lose the filter or
// keep only the well-formed one of two values.
func malformedListQueries(param, value string) []string {
	return []string{
		"?" + param + "=" + value + ";" + value,
		"?" + param + "=" + value + "&" + param + "=%ZZ",
		"?order=asc&after=%ZZ",
	}
}

// assertMalformedQueryRefused checks that handler, behind the rejectMalformedQuery
// middleware every /api/v1 route has, answers each malformed query string with an
// untyped 400 whose detail says the query string is malformed.
func assertMalformedQueryRefused(t *testing.T, handler http.HandlerFunc, queries []string) {
	t.Helper()
	guarded := rejectMalformedQuery(handler).ServeHTTP
	for _, q := range queries {
		status, problemType, detail := refusedListProblem(t, guarded, q)
		if status != http.StatusBadRequest || problemType != "" || !strings.Contains(detail, "malformed query string") {
			t.Errorf("%s: got %d with type %q, detail %q; want 400 with no type and a malformed query string detail",
				q, status, problemType, detail)
		}
	}
}

// TestListAlertEventsHandler_RefusedParameters checks that last_match_state accepts
// only true and false, and that a feed or page cursor the server cannot decode is
// refused with the invalid_cursor problem type.
func TestListAlertEventsHandler_RefusedParameters(t *testing.T) {
	t.Parallel()
	srv := &Server{}
	ruleID := uuid.NewString()
	descCursor := encodePageCursor(alertEventCursor{T: time.Now().UTC().Format(time.RFC3339Nano), ID: ruleID})
	for _, tc := range []struct {
		query    string
		wantType string
	}{
		{"?last_match_state=open", ""},
		{"?last_match_state=TRUE", ""},
		{"?last_match_state=1", ""},
		{"?order=asc&last_match_state=closed", ""},
		{"?last_match_state=", ""},
		{"?last_match_state=true&last_match_state=false", ""},
		{"?last_match_state=true&last_match_state=true", ""},
		{"?order=asc&after=not-a-cursor", problemTypeInvalidCursor},
		{"?order=asc&after=" + url.QueryEscape(descCursor), problemTypeInvalidCursor},
		{"?order=asc&after=" + url.QueryEscape(encodePageCursor(alertEventFeedCursor{V: 2, Seq: 5})), problemTypeInvalidCursor},
		{"?order=asc&after=" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":1}`)), problemTypeInvalidCursor},
		{"?cursor=not-a-cursor", problemTypeInvalidCursor},
		{"?cursor=" + url.QueryEscape(encodePageCursor(alertEventCursor{T: "yesterday", ID: ruleID})), problemTypeInvalidCursor},
		{"?cursor=" + url.QueryEscape(encodePageCursor(alertEventCursor{T: time.Now().UTC().Format(time.RFC3339Nano), ID: "x"})), problemTypeInvalidCursor},
		// Parameter combinations are not cursor failures.
		{"?order=asc&cursor=" + url.QueryEscape(descCursor), ""},
		{"?after=" + url.QueryEscape(encodeAlertEventFeedCursor(3)), ""},
	} {
		status, problemType, _ := refusedListProblem(t, srv.listAlertEventsHandler, tc.query)
		if status != http.StatusBadRequest || problemType != tc.wantType {
			t.Errorf("%s: got %d with type %q, want 400 with type %q", tc.query, status, problemType, tc.wantType)
		}
	}
	assertMalformedQueryRefused(t, srv.listAlertEventsHandler, malformedListQueries("last_match_state", "true"))
}

// TestListAlertRulesHandler_RefusedStatus checks that the status filter accepts only
// the statuses a rule can have.
func TestListAlertRulesHandler_RefusedStatus(t *testing.T) {
	t.Parallel()
	srv := &Server{}
	for _, q := range []string{
		"?status=enabled", "?status=ACTIVE", "?status=deleted", "?status=active,draft",
		"?status=", "?status=active&status=draft", "?status=active&status=active",
	} {
		status, problemType, _ := refusedListProblem(t, srv.listAlertRulesHandler, q)
		if status != http.StatusBadRequest || problemType != "" {
			t.Errorf("%s: got %d with type %q, want 400 with no type", q, status, problemType)
		}
	}
	assertMalformedQueryRefused(t, srv.listAlertRulesHandler, malformedListQueries("status", "active"))
}
