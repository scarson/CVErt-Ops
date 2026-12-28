// ABOUTME: Unit tests for the API key scope check: route pattern normalisation, the patterns chi
// ABOUTME: reports for the production router, and the decision for full, watch and unknown scopes.
package api

import (
	"net/http"
	"testing"

	"github.com/go-chi/chi/v5"
)

// newScopeTestRequest builds a request for the scope decision. Only the method and URL matter.
func newScopeTestRequest(t *testing.T, method, target string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, "http://scope.test"+target, nil)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, target, err)
	}
	return req
}

func TestNormaliseRoutePattern(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in, want string
	}{
		{"/", "/"},
		{"", "/"},
		{"/*", "/"},
		{"/healthz", "/healthz"},
		{"/api/v1/orgs/{org_id}/watchlists/{id}/", "/api/v1/orgs/{org_id}/watchlists/{id}"},
		{"/api/v1/orgs/{org_id}/watchlists", "/api/v1/orgs/{org_id}/watchlists"},
		{"/api/v1/*/orgs/*/{org_id}/*/watchlists/*/", "/api/v1/orgs/{org_id}/watchlists"},
		{"/api/v1/*/*/whoami", "/api/v1/whoami"},
		{"/api/v1//whoami", "/api/v1/whoami"},
		{"/api/v1/files/*", "/api/v1/files"},
	}
	for _, tc := range cases {
		if got := normaliseRoutePattern(tc.in); got != tc.want {
			t.Errorf("normaliseRoutePattern(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestRootRouterPatterns records what chi v5.5.0 reports for the production router, so the
// normalisation is grounded in observed patterns. The watchlist routes are registered as
// Get("/") inside Route("/{id}"): Find returns the sub-router's root with a trailing slash when
// the request has one, and the mount's own pattern without it, and chi.Walk reports the
// trailing-slash form. All of them normalise to the same key.
func TestRootRouterPatterns(t *testing.T) {
	t.Parallel()
	srv := newDBFreeTestServer(t)
	srv.Handler()
	root := srv.rootRouter
	if root == nil {
		t.Fatal("Handler did not set rootRouter")
	}

	finds := []struct {
		method, path, raw, normalised string
	}{
		{"GET", "/api/v1/orgs/o/watchlists", "/api/v1/orgs/{org_id}/watchlists", "/api/v1/orgs/{org_id}/watchlists"},
		{"GET", "/api/v1/orgs/o/watchlists/", "/api/v1/orgs/{org_id}/watchlists/", "/api/v1/orgs/{org_id}/watchlists"},
		{"GET", "/api/v1/orgs/o/watchlists/w", "/api/v1/orgs/{org_id}/watchlists/{id}", "/api/v1/orgs/{org_id}/watchlists/{id}"},
		{"GET", "/api/v1/orgs/o/watchlists/w/", "/api/v1/orgs/{org_id}/watchlists/{id}/", "/api/v1/orgs/{org_id}/watchlists/{id}"},
		{"PUT", "/api/v1/orgs/o/watchlists/w/items", "/api/v1/orgs/{org_id}/watchlists/{id}/items", "/api/v1/orgs/{org_id}/watchlists/{id}/items"},
		{"POST", "/api/v1/orgs/o/watchlists/w/items/", "/api/v1/orgs/{org_id}/watchlists/{id}/items/", "/api/v1/orgs/{org_id}/watchlists/{id}/items"},
		{"DELETE", "/api/v1/orgs/o/watchlists/w/items/i", "/api/v1/orgs/{org_id}/watchlists/{id}/items/{item_id}", "/api/v1/orgs/{org_id}/watchlists/{id}/items/{item_id}"},
		{"GET", "/api/v1/whoami", "/api/v1/whoami", "/api/v1/whoami"},
		{"GET", "/api/v1/cves/CVE-2024-0001/sources", "/api/v1/cves/{cve_id}/sources", "/api/v1/cves/{cve_id}/sources"},
		{"POST", "/api/v1/orgs/o/check", "/api/v1/orgs/{org_id}/check", "/api/v1/orgs/{org_id}/check"},
		{"GET", "/", "/*", "/"},
		{"GET", "/some/page", "/*", "/"},
		// The orgs mount answers for its own pattern whatever the method; chi then routes
		// into the sub-router, which has no GET "/" and answers 405.
		{"GET", "/api/v1/orgs", "/api/v1/orgs", "/api/v1/orgs"},
		// No route: the item path has DELETE only, and the org sub-router has no "nope".
		{"GET", "/api/v1/orgs/o/watchlists/w/items/i", "", ""},
		{"GET", "/api/v1/orgs/o/nope", "", ""},
	}
	for _, tc := range finds {
		raw := root.Find(chi.NewRouteContext(), tc.method, tc.path)
		if raw != tc.raw {
			t.Errorf("Find(%s %s) = %q, want %q", tc.method, tc.path, raw, tc.raw)
		}
		got, ok := matchedRoutePattern(root, newScopeTestRequest(t, tc.method, tc.path))
		if ok != (tc.normalised != "") || got != tc.normalised {
			t.Errorf("matchedRoutePattern(%s %s) = %q, %v; want %q", tc.method, tc.path, got, ok, tc.normalised)
		}
	}

	walked := map[string]bool{}
	if err := chi.Walk(root, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		walked[method+" "+route] = true
		return nil
	}); err != nil {
		t.Fatalf("walk: %v", err)
	}
	for _, want := range []string{
		"GET /api/v1/orgs/{org_id}/watchlists/",
		"GET /api/v1/orgs/{org_id}/watchlists/{id}/",
		"PUT /api/v1/orgs/{org_id}/watchlists/{id}/items/",
		"DELETE /api/v1/orgs/{org_id}/watchlists/{id}/items/{item_id}",
		"GET /api/v1/cves/{cve_id}",
		"GET /*",
	} {
		if !walked[want] {
			t.Errorf("chi.Walk did not report %q", want)
		}
	}
}

// TestKeyScopeAllows_Decision covers the scope values and the fail-closed cases.
func TestKeyScopeAllows_Decision(t *testing.T) {
	t.Parallel()
	srv := newDBFreeTestServer(t)
	srv.Handler()
	root := srv.rootRouter

	allowed := newScopeTestRequest(t, http.MethodGet, "/api/v1/orgs/o/watchlists/w/items")
	refused := newScopeTestRequest(t, http.MethodPost, "/api/v1/orgs/o/alert-rules")
	unmatched := newScopeTestRequest(t, http.MethodGet, "/api/v1/orgs/o/nope")
	wrongMethod := newScopeTestRequest(t, http.MethodGet, "/api/v1/orgs/o/watchlists/w/items/i")

	cases := []struct {
		name  string
		root  *chi.Mux
		scope string
		req   *http.Request
		want  bool
	}{
		{"full key, refused route", root, apiKeyScopeFull, refused, true},
		{"full key, no root router", nil, apiKeyScopeFull, refused, true},
		{"watch key, listed route", root, apiKeyScopeWatch, allowed, true},
		{"watch key, unlisted route", root, apiKeyScopeWatch, refused, false},
		{"watch key, no route passes to 404", root, apiKeyScopeWatch, unmatched, true},
		{"watch key, no route for method passes to 405", root, apiKeyScopeWatch, wrongMethod, true},
		{"watch key, no root router", nil, apiKeyScopeWatch, allowed, false},
		{"empty scope", root, "", allowed, false},
		{"unknown scope", root, "admin", allowed, false},
		{"scope differing in case", root, "Watch", allowed, false},
	}
	for _, tc := range cases {
		if got := keyScopeAllows(tc.root, tc.scope, tc.req); got != tc.want {
			t.Errorf("%s: keyScopeAllows = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestKeyScopeAllows_RawPath shows the decision matches on r.URL.RawPath, as chi routes: an
// escaped slash keeps "a%2Fitems%2Fb" as one segment, so the request is a watchlist DELETE
// (refused), not a watchlist item DELETE (allowed), which the decoded Path would suggest.
func TestKeyScopeAllows_RawPath(t *testing.T) {
	t.Parallel()
	srv := newDBFreeTestServer(t)
	srv.Handler()
	root := srv.rootRouter

	req := newScopeTestRequest(t, http.MethodDelete, "/api/v1/orgs/o/watchlists/a%2Fitems%2Fb")
	if req.URL.RawPath == "" {
		t.Fatalf("RawPath not set for %q", req.URL.String())
	}
	got, ok := matchedRoutePattern(root, req)
	if !ok || got != "/api/v1/orgs/{org_id}/watchlists/{id}" {
		t.Errorf("matchedRoutePattern = %q, %v; want the watchlist route", got, ok)
	}
	if keyScopeAllows(root, apiKeyScopeWatch, req) {
		t.Error("watch key allowed a watchlist DELETE reached through an escaped slash")
	}
}
