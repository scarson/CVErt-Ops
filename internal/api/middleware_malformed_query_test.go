// ABOUTME: Tests for the refusal of a malformed query string on every /api/v1 route.
// ABOUTME: Runs requests through the full router with no database: the refusal answers before authentication.
package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// TestMalformedQueryRefusedOnAPIRoutes checks that an /api/v1 request whose query string
// does not parse (a semicolon separator, a bad percent escape) is answered 400 with an
// untyped problem, on huma and chi routes alike, and that a percent-encoded semicolon is
// a well-formed value that reaches the route (here its authentication, 401).
func TestMalformedQueryRefusedOnAPIRoutes(t *testing.T) {
	t.Parallel()
	handler := newDBFreeTestServer(t).Handler()
	org := uuid.NewString()

	for _, path := range []string{
		"/api/v1/cves?severity=high;critical",
		"/api/v1/cves?severity=high&q=%ZZ",
		"/api/v1/orgs/" + org + "/watchlists?cursor=%ZZ",
		"/api/v1/orgs/" + org + "/alert-rules?status=active;draft",
		"/api/v1/orgs/" + org + "/alert-events?order=asc&after=%Z",
		"/api/v1/whoami?x=1;y=2",
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var problem struct {
			Type   string `json:"type"`
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &problem)
		if rec.Code != http.StatusBadRequest || problem.Type != "" || !strings.Contains(problem.Detail, "malformed query string") {
			t.Errorf("GET %s: got %d %s, want 400 with no type and a malformed query string detail", path, rec.Code, rec.Body.Bytes())
		}
	}

	for _, path := range []string{
		"/api/v1/cves?severity=high%3Bcritical",
		"/api/v1/orgs/" + org + "/alert-rules?status=active%3Bdraft",
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s: got %d %s, want 401 from the route's authentication", path, rec.Code, rec.Body.Bytes())
		}
	}
}
