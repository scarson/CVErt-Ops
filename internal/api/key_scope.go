// ABOUTME: API key scope check: the routes a watch-scoped key may call, keyed on the route
// ABOUTME: pattern the root router matches, and the deny-by-default decision for each request.
package api

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
)

// problemTypeKeyScope is the problem type of a 403 for a route the API key's scope does not allow.
const problemTypeKeyScope = "urn:cvert:error:key_scope"

// watchScopeRoutes is every route a watch-scoped API key may call, as method and normalised
// route pattern (see normaliseRoutePattern). Every other matched route is refused. The key's
// role cap still applies on these routes.
var watchScopeRoutes = map[string]struct{}{
	"GET /api/v1/whoami":                                           {},
	"GET /api/v1/cves":                                             {},
	"GET /api/v1/cves/{cve_id}":                                    {},
	"GET /api/v1/cves/{cve_id}/sources":                            {},
	"GET /api/v1/cves/{cve_id}/fix-status":                         {},
	"GET /api/v1/orgs/{org_id}/watchlists":                         {},
	"GET /api/v1/orgs/{org_id}/watchlists/{id}":                    {},
	"GET /api/v1/orgs/{org_id}/watchlists/{id}/items":              {},
	"POST /api/v1/orgs/{org_id}/watchlists/{id}/items":             {},
	"PUT /api/v1/orgs/{org_id}/watchlists/{id}/items":              {},
	"DELETE /api/v1/orgs/{org_id}/watchlists/{id}/items/{item_id}": {},
	"PUT /api/v1/orgs/{org_id}/watchlists/{id}/cve-items":          {},
	"GET /api/v1/orgs/{org_id}/alert-events":                       {},
	"POST /api/v1/orgs/{org_id}/check":                             {},
	"POST /api/v1/mcp":                                             {},
}

// normaliseRoutePattern turns a route pattern as chi reports it into the form the allow-list
// uses. chi reports a route inside a sub-router's Route("/x") block registered as Get("/")
// with a trailing slash ("/x/"), and joins mounted routers with "/*" ("/a/*/x"). Both the
// request-time match and the route inventory test normalise with this function:
//   - "/*/" becomes "/", and a trailing "/*" is removed;
//   - duplicate slashes collapse to one;
//   - a trailing "/" is removed, except from the root "/" (an empty result is "/").
func normaliseRoutePattern(pattern string) string {
	for strings.Contains(pattern, "/*/") {
		pattern = strings.ReplaceAll(pattern, "/*/", "/")
	}
	pattern = strings.TrimSuffix(pattern, "/*")
	for strings.Contains(pattern, "//") {
		pattern = strings.ReplaceAll(pattern, "//", "/")
	}
	if len(pattern) > 1 {
		pattern = strings.TrimSuffix(pattern, "/")
	}
	if pattern == "" {
		return "/"
	}
	return pattern
}

// matchedRoutePattern returns the normalised pattern of the route the root router matches
// for r, and false if no route matches the method and path.
//
// It matches against the root router, not the sub-router the request has reached, so the
// pattern is the full one from "/" whichever middleware stack calls it. It routes on
// r.URL.RawPath when set, else r.URL.Path, as chi does, so an escaped "/" stays inside one
// path segment here just as it does when chi picks the handler.
//
// It uses (*chi.Mux).Find with a fresh route context: Find returns the pattern joined across
// mounted sub-routers from the same tree walk that routing uses, and the fresh context keeps
// the request's own routing state untouched. (Match followed by RoutePattern would read the
// same walk through the RoutePatterns the context accumulates.) For a request to a mounted
// sub-router's own path (such as "/api/v1/orgs"), Find returns the mount's pattern whatever
// the method; that pattern normalises to the key of the sub-router's "/" route with the same
// method, so the decision is the one for the handler chi then runs, and a method the
// sub-router lacks is refused by the allow-list rather than reaching chi's 405.
func matchedRoutePattern(root *chi.Mux, r *http.Request) (string, bool) {
	path := r.URL.RawPath
	if path == "" {
		path = r.URL.Path
	}
	if path == "" {
		path = "/"
	}
	pattern := root.Find(chi.NewRouteContext(), r.Method, path)
	if pattern == "" {
		return "", false
	}
	return normaliseRoutePattern(pattern), true
}

// keyScopeAllows reports whether an API key with the given scope may make request r.
// A full key may make any request. A watch key may make a request whose matched route is in
// watchScopeRoutes; a request that matches no route passes, so chi answers it with its usual
// 404 or 405. Any other scope, and a watch key with no root router to match against, is
// refused.
func keyScopeAllows(root *chi.Mux, scope string, r *http.Request) bool {
	switch scope {
	case apiKeyScopeFull:
		return true
	case apiKeyScopeWatch:
		if root == nil {
			return false
		}
		pattern, ok := matchedRoutePattern(root, r)
		if !ok {
			return true
		}
		_, allowed := watchScopeRoutes[r.Method+" "+pattern]
		return allowed
	default:
		return false
	}
}
