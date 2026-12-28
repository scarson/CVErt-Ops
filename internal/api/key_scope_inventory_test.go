// ABOUTME: Route inventory for the watch API key scope: every registered route with an allow or
// ABOUTME: deny decision, checked against chi.Walk of the production router and the scope check.
package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

type scopeDisposition bool

const (
	scopeAllow scopeDisposition = true
	scopeDeny  scopeDisposition = false
)

// keyScopeRouteInventory lists every route the production router registers, by method and
// normalised pattern, with what a watch-scoped API key may do there. It is written out by hand
// and not derived from watchScopeRoutes, so a change to either one is a visible decision.
//
// A route added to the server without an entry here fails TestKeyScopeRouteInventory. Whoever
// adds a route adds its entry here, with an allow or deny decision for watch keys.
var keyScopeRouteInventory = []struct {
	method      string
	pattern     string
	disposition scopeDisposition
}{
	// Infrastructure.
	{"GET", "/healthz", scopeDeny},
	{"GET", "/readyz", scopeDeny},

	// SPA fallback: r.Handle("/*", ...) registers it for every method chi knows, and its
	// pattern normalises to "/". It needs no credentials, so the scope check never runs there.
	{"CONNECT", "/", scopeDeny},
	{"DELETE", "/", scopeDeny},
	{"GET", "/", scopeDeny},
	{"HEAD", "/", scopeDeny},
	{"OPTIONS", "/", scopeDeny},
	{"PATCH", "/", scopeDeny},
	{"POST", "/", scopeDeny},
	{"PUT", "/", scopeDeny},
	{"QUERY", "/", scopeDeny},
	{"TRACE", "/", scopeDeny},

	// Credential self-description.
	{"GET", "/api/v1/whoami", scopeAllow},

	// MCP endpoint, registered when MCP_ENABLED is true; the inventory's server enables it.
	{"POST", "/api/v1/mcp", scopeAllow},

	// CVE corpus (huma operations).
	{"GET", "/api/v1/cves", scopeAllow},
	{"GET", "/api/v1/cves/{cve_id}", scopeAllow},
	{"GET", "/api/v1/cves/{cve_id}/sources", scopeAllow},
	{"GET", "/api/v1/cves/{cve_id}/fix-status", scopeAllow},

	// OpenAPI documents and the docs page (huma), and the agent guide. All public: the scope
	// check never runs there.
	{"GET", "/api/v1/docs", scopeDeny},
	{"GET", "/api/v1/openapi-3.0.json", scopeDeny},
	{"GET", "/api/v1/openapi-3.0.yaml", scopeDeny},
	{"GET", "/api/v1/openapi.json", scopeDeny},
	{"GET", "/api/v1/openapi.yaml", scopeDeny},
	{"GET", "/api/v1/schemas/{schema}", scopeDeny},
	{"GET", "/api/v1/agents.md", scopeDeny},

	// Sign-in, sessions, MFA, OAuth and OIDC (huma and chi).
	{"POST", "/api/v1/auth/change-password", scopeDeny},
	{"POST", "/api/v1/auth/dbsc/refresh", scopeDeny},
	{"POST", "/api/v1/auth/dbsc/register", scopeDeny},
	{"POST", "/api/v1/auth/discover", scopeDeny},
	{"POST", "/api/v1/auth/forgot-password", scopeDeny},
	{"GET", "/api/v1/auth/invitations/{token}", scopeDeny},
	{"POST", "/api/v1/auth/invitations/{token}/accept", scopeDeny},
	{"POST", "/api/v1/auth/login", scopeDeny},
	{"POST", "/api/v1/auth/logout", scopeDeny},
	{"GET", "/api/v1/auth/me", scopeDeny},
	{"POST", "/api/v1/auth/mfa/challenge", scopeDeny},
	{"POST", "/api/v1/auth/mfa/email-otp/confirm", scopeDeny},
	{"POST", "/api/v1/auth/mfa/email-otp/setup", scopeDeny},
	{"GET", "/api/v1/auth/mfa/methods", scopeDeny},
	{"DELETE", "/api/v1/auth/mfa/methods/{method}", scopeDeny},
	{"POST", "/api/v1/auth/mfa/recovery-codes/regenerate", scopeDeny},
	{"POST", "/api/v1/auth/mfa/totp/confirm", scopeDeny},
	{"POST", "/api/v1/auth/mfa/totp/setup", scopeDeny},
	{"POST", "/api/v1/auth/mfa/verify", scopeDeny},
	{"GET", "/api/v1/auth/oauth/github", scopeDeny},
	{"GET", "/api/v1/auth/oauth/github/callback", scopeDeny},
	{"GET", "/api/v1/auth/oauth/google", scopeDeny},
	{"GET", "/api/v1/auth/oauth/google/callback", scopeDeny},
	{"GET", "/api/v1/auth/oidc/{org_id}/callback", scopeDeny},
	{"GET", "/api/v1/auth/oidc/{org_id}/link-callback", scopeDeny},
	{"GET", "/api/v1/auth/oidc/{connection_id}/login", scopeDeny},
	{"GET", "/api/v1/auth/providers", scopeDeny},
	{"POST", "/api/v1/auth/refresh", scopeDeny},
	{"POST", "/api/v1/auth/register", scopeDeny},
	{"POST", "/api/v1/auth/resend-verification", scopeDeny},
	{"POST", "/api/v1/auth/reset-password", scopeDeny},
	{"GET", "/api/v1/auth/sign-in-state", scopeDeny},
	{"POST", "/api/v1/auth/verify-email", scopeDeny},

	// Site administration.
	{"GET", "/api/v1/admin/audit-log", scopeDeny},
	{"GET", "/api/v1/admin/config", scopeDeny},
	{"GET", "/api/v1/admin/deliveries", scopeDeny},
	{"POST", "/api/v1/admin/deliveries/retry-failed", scopeDeny},
	{"POST", "/api/v1/admin/deliveries/{id}/retry", scopeDeny},
	{"GET", "/api/v1/admin/doctor", scopeDeny},
	{"GET", "/api/v1/admin/feeds", scopeDeny},
	{"GET", "/api/v1/admin/feeds/{feed}/logs", scopeDeny},
	{"POST", "/api/v1/admin/feeds/{feed}/pause", scopeDeny},
	{"POST", "/api/v1/admin/feeds/{feed}/resume", scopeDeny},
	{"POST", "/api/v1/admin/feeds/{feed}/run", scopeDeny},
	{"GET", "/api/v1/admin/orgs", scopeDeny},
	{"PATCH", "/api/v1/admin/orgs/{org_id}", scopeDeny},
	{"GET", "/api/v1/admin/orgs/{org_id}/usage", scopeDeny},
	{"POST", "/api/v1/admin/reindex", scopeDeny},
	{"POST", "/api/v1/admin/reload-config", scopeDeny},
	{"GET", "/api/v1/admin/security-events", scopeDeny},
	{"GET", "/api/v1/admin/users", scopeDeny},
	{"POST", "/api/v1/admin/users/{user_id}/disable", scopeDeny},
	{"POST", "/api/v1/admin/users/{user_id}/enable", scopeDeny},
	{"POST", "/api/v1/admin/users/{user_id}/reset-password", scopeDeny},
	{"POST", "/api/v1/admin/users/{user_id}/unlock", scopeDeny},
	{"GET", "/api/v1/admin/version", scopeDeny},

	// Orgs, settings and members.
	{"POST", "/api/v1/orgs", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/tier", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}/mfa-settings", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/members", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/members/{user_id}", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}/members/{user_id}", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/members/{user_id}/force-password-reset", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/members/{user_id}/require-mfa", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/members/{user_id}/require-mfa", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/members/{user_id}/reset-mfa", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/invitations", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/invitations", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/invitations/{id}", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/invitations/{id}/resend", scopeDeny},

	// API keys: a watch key can never mint, list or revoke keys.
	{"GET", "/api/v1/orgs/{org_id}/api-keys", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/api-keys", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/api-keys/{id}", scopeDeny},

	// Watchlists: read, and upkeep of items; not create, rename or delete a watchlist.
	{"GET", "/api/v1/orgs/{org_id}/watchlists", scopeAllow},
	{"POST", "/api/v1/orgs/{org_id}/watchlists", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/watchlists/{id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/watchlists/{id}", scopeAllow},
	{"PATCH", "/api/v1/orgs/{org_id}/watchlists/{id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/watchlists/{id}/items", scopeAllow},
	{"POST", "/api/v1/orgs/{org_id}/watchlists/{id}/items", scopeAllow},
	{"PUT", "/api/v1/orgs/{org_id}/watchlists/{id}/items", scopeAllow},
	{"DELETE", "/api/v1/orgs/{org_id}/watchlists/{id}/items/{item_id}", scopeAllow},
	{"PUT", "/api/v1/orgs/{org_id}/watchlists/{id}/cve-items", scopeAllow},

	// Notification channels.
	{"GET", "/api/v1/orgs/{org_id}/channels", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/channels", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/channels/{id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/channels/{id}", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}/channels/{id}", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/channels/{id}/clear-secondary", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/channels/{id}/rotate-secret", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/channels/{id}/test", scopeDeny},

	// Alert events.
	{"GET", "/api/v1/orgs/{org_id}/alert-events", scopeAllow},

	// SSO and SCIM configuration.
	{"DELETE", "/api/v1/orgs/{org_id}/sso", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/sso", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}/sso", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/sso", scopeDeny},
	{"PUT", "/api/v1/orgs/{org_id}/sso/domains", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/sso/domains/{domain}/verify", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/sso/link", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/sso/link", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/sso/scim", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/sso/scim", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}/sso/scim", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/sso/scim", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/sso/scim/groups", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}/sso/scim/groups/{id}/mapping", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/sso/scim/rotate-token", scopeDeny},

	// Org audit log.
	{"GET", "/api/v1/orgs/{org_id}/audit-log", scopeDeny},

	// Delivery history.
	{"GET", "/api/v1/orgs/{org_id}/deliveries", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/deliveries/{id}", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/deliveries/{id}/replay", scopeDeny},

	// Alert rules.
	{"GET", "/api/v1/orgs/{org_id}/alert-rules", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/alert-rules", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/alert-rules/validate", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/alert-rules/dry-run", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/alert-rules/{id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/alert-rules/{id}", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}/alert-rules/{id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/alert-rules/{id}/channels", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/alert-rules/{id}/channels/{channel_id}", scopeDeny},
	{"PUT", "/api/v1/orgs/{org_id}/alert-rules/{id}/channels/{channel_id}", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/alert-rules/{id}/dry-run", scopeDeny},

	// Reports.
	{"GET", "/api/v1/orgs/{org_id}/reports", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/reports", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/reports/{id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/reports/{id}", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}/reports/{id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/reports/{id}/channels", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/reports/{id}/channels/{channel_id}", scopeDeny},
	{"PUT", "/api/v1/orgs/{org_id}/reports/{id}/channels/{channel_id}", scopeDeny},

	// Ingest, version check and AI.
	{"POST", "/api/v1/orgs/{org_id}/ingest", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/check", scopeAllow},
	{"POST", "/api/v1/orgs/{org_id}/ai/nl-search", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/ai/summarize/{cve_id}", scopeDeny},

	// Saved searches.
	{"GET", "/api/v1/orgs/{org_id}/saved-searches", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/saved-searches", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/saved-searches/{id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/saved-searches/{id}", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}/saved-searches/{id}", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/saved-searches/{id}/execute", scopeDeny},

	// Groups.
	{"GET", "/api/v1/orgs/{org_id}/groups", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/groups", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/groups/{group_id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/groups/{group_id}", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}/groups/{group_id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/groups/{group_id}/members", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/groups/{group_id}/members", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/groups/{group_id}/members/{user_id}", scopeDeny},

	// SCIM v2 provisioning: SCIM tokens authenticate these, never API keys.
	{"GET", "/api/v1/orgs/{org_id}/scim/v2/Groups", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/scim/v2/Groups", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/scim/v2/Groups/{id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/scim/v2/Groups/{id}", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}/scim/v2/Groups/{id}", scopeDeny},
	{"PUT", "/api/v1/orgs/{org_id}/scim/v2/Groups/{id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/scim/v2/ResourceTypes", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/scim/v2/Schemas", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/scim/v2/ServiceProviderConfig", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/scim/v2/Users", scopeDeny},
	{"POST", "/api/v1/orgs/{org_id}/scim/v2/Users", scopeDeny},
	{"DELETE", "/api/v1/orgs/{org_id}/scim/v2/Users/{id}", scopeDeny},
	{"GET", "/api/v1/orgs/{org_id}/scim/v2/Users/{id}", scopeDeny},
	{"PATCH", "/api/v1/orgs/{org_id}/scim/v2/Users/{id}", scopeDeny},
	{"PUT", "/api/v1/orgs/{org_id}/scim/v2/Users/{id}", scopeDeny},
}

// routeParamPattern matches a chi path parameter such as {org_id}.
var routeParamPattern = regexp.MustCompile(`\{([^}]+)\}`)

// concreteRoutePath fills each path parameter of a pattern with a value no literal segment
// uses ("x-" and the parameter name), so the request routes to that pattern and no sibling.
func concreteRoutePath(pattern string) string {
	return routeParamPattern.ReplaceAllString(pattern, "x-$1")
}

// walkRouteKeys walks router with chi.Walk and returns, for each method and normalised pattern
// ("GET /api/v1/whoami"), the pattern chi.Walk reported for it.
//
// chi.Walk reports each method of each registered route, with mount joins already joined
// ("/*/" replaced by "/"), sub-router roots with a trailing slash, and Mount's stub handlers
// hidden. A handler registered with Handle (the SPA fallback) is reported once for every method
// chi knows. Two walked routes with the same key would share one scope decision, so every
// walked route whose key was already seen is described in duplicates.
func walkRouteKeys(router chi.Routes) (walked map[string]string, duplicates []string, err error) {
	walked = map[string]string{}
	err = chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		key := method + " " + normaliseRoutePattern(route)
		if prev, dup := walked[key]; dup {
			duplicates = append(duplicates, fmt.Sprintf("walked patterns %q and %q both normalise to %s", prev, route, key))
		}
		walked[key] = route
		return nil
	})
	return walked, duplicates, err
}

// TestWalkRouteKeys_Duplicates shows walkRouteKeys reports a direct route registered on the API
// router that shadows a route of a mounted sub-router, whether chi.Walk reports the two with
// the same pattern or with patterns that only normalise to the same key. Without the report the
// direct route would take the mounted route's scope decision.
func TestWalkRouteKeys_Duplicates(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	cases := []struct {
		name, direct, wantKey string
	}{
		{"same walked pattern", "/orgs/{org_id}/watchlists/", "GET /api/v1/orgs/{org_id}/watchlists"},
		{"pattern differing by trailing slash", "/orgs/{org_id}/watchlists", "GET /api/v1/orgs/{org_id}/watchlists"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			apiRouter := chi.NewRouter()
			apiRouter.Route("/orgs/{org_id}", func(r chi.Router) {
				r.Route("/watchlists", func(r chi.Router) {
					r.Get("/", h)
				})
			})
			apiRouter.Get(tc.direct, h)
			root := chi.NewRouter()
			root.Mount("/api/v1", apiRouter)

			walked, duplicates, err := walkRouteKeys(root)
			if err != nil {
				t.Fatalf("walk: %v", err)
			}
			if _, ok := walked[tc.wantKey]; !ok {
				t.Fatalf("walked keys %v do not include %s", walked, tc.wantKey)
			}
			if len(duplicates) != 1 || !strings.Contains(duplicates[0], tc.wantKey) {
				t.Errorf("duplicates = %q, want one report naming %s", duplicates, tc.wantKey)
			}
		})
	}
}

// mountNodeHandlers walks routes recursively and describes every method handler registered
// on a mount node, that is a route with SubRoutes.
//
// In chi v5.5.0 a handler registered on a mount's wildcard pattern after the mount (such as
// Get("/orgs/*", h) after Route("/orgs", ...)) replaces the mount handler for its method, so
// chi dispatches to it. chi.Walk recurses into the sub-router and never reports it, and
// (*Mux).Find descends into the sub-router and returns a child's pattern, so the scope check
// would apply the child's decision while the direct handler runs. For a mount, Routes()
// reports only the "*" entry chi installs itself and hides the per-method stubs, so any other
// key is a direct handler.
func mountNodeHandlers(routes chi.Routes, parent string) []string {
	var found []string
	for _, route := range routes.Routes() {
		if route.SubRoutes == nil {
			continue
		}
		pattern := parent + route.Pattern
		for method := range route.Handlers {
			if method != "*" {
				found = append(found, fmt.Sprintf("%s %s: handler registered on a mount node, which chi.Walk and Find do not see", method, pattern))
			}
		}
		found = append(found, mountNodeHandlers(route.SubRoutes, pattern)...)
	}
	slices.Sort(found)
	return found
}

// TestMountNodeHandlers_DirectHandlerOnMount shows, on a synthetic router, how chi v5.5.0
// treats a handler registered on a mount's wildcard pattern (dispatch runs it, Find returns the
// mounted child's pattern, chi.Walk does not report it), and that mountNodeHandlers reports it,
// whether the mount comes from Route or from Mount.
func TestMountNodeHandlers_DirectHandlerOnMount(t *testing.T) {
	t.Parallel()
	child := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("X-Handler", "child") })
	direct := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("X-Handler", "direct") })
	newOrgsRouter := func() chi.Router {
		r := chi.NewRouter()
		r.Get("/{org_id}/watchlists", child)
		return r
	}
	cases := []struct {
		name  string
		mount func(apiRouter chi.Router)
	}{
		{"Route", func(apiRouter chi.Router) {
			apiRouter.Route("/orgs", func(r chi.Router) { r.Get("/{org_id}/watchlists", child) })
		}},
		{"Mount", func(apiRouter chi.Router) { apiRouter.Mount("/orgs", newOrgsRouter()) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			apiRouter := chi.NewRouter()
			tc.mount(apiRouter)
			apiRouter.Get("/orgs/*", direct)
			root := chi.NewRouter()
			root.Mount("/api/v1", apiRouter)

			rec := httptest.NewRecorder()
			root.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/orgs/o/watchlists", nil))
			if got := rec.Header().Get("X-Handler"); got != "direct" {
				t.Errorf("GET /api/v1/orgs/o/watchlists ran %q, want the direct handler", got)
			}
			if got := root.Find(chi.NewRouteContext(), http.MethodGet, "/api/v1/orgs/o/watchlists"); got != "/api/v1/orgs/{org_id}/watchlists" {
				t.Errorf("Find = %q, want the child's pattern", got)
			}
			walked, _, err := walkRouteKeys(root)
			if err != nil {
				t.Fatalf("walk: %v", err)
			}
			for key := range walked {
				if strings.HasPrefix(key, "GET /api/v1/orgs") && key != "GET /api/v1/orgs/{org_id}/watchlists" {
					t.Errorf("chi.Walk reported %s, want only the child route", key)
				}
			}

			want := []string{"GET /api/v1/*/orgs/*: handler registered on a mount node, which chi.Walk and Find do not see"}
			if got := mountNodeHandlers(root, ""); !slices.Equal(got, want) {
				t.Errorf("mountNodeHandlers = %q, want %q", got, want)
			}
		})
	}
}

// TestKeyScopeRouteInventory checks the inventory against the routes the production router
// registers, and the scope check's decision against each entry's disposition.
func TestKeyScopeRouteInventory(t *testing.T) {
	t.Parallel()
	srv := newDBFreeTestServer(t)
	srv.cfg.MCPEnabled = true
	srv.Handler()
	root := srv.rootRouter
	if root == nil {
		t.Fatal("Handler did not set rootRouter")
	}

	inventory := map[string]scopeDisposition{}
	for _, e := range keyScopeRouteInventory {
		key := e.method + " " + e.pattern
		if _, dup := inventory[key]; dup {
			t.Errorf("inventory lists %s twice", key)
		}
		inventory[key] = e.disposition
	}

	walked, duplicates, err := walkRouteKeys(root)
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	for _, d := range duplicates {
		t.Error(d)
	}
	for _, d := range mountNodeHandlers(root, "") {
		t.Error(d)
	}

	for key, route := range walked {
		if _, ok := inventory[key]; !ok {
			t.Errorf("registered route %s (walked as %q) has no entry in keyScopeRouteInventory: add it with an allow or deny decision for watch keys", key, route)
		}
	}
	for key := range inventory {
		if _, ok := walked[key]; !ok {
			t.Errorf("inventory entry %s is not a registered route", key)
		}
	}
	for key := range watchScopeRoutes {
		if _, ok := walked[key]; !ok {
			t.Errorf("watchScopeRoutes entry %s is not a registered route", key)
		}
	}

	for _, e := range keyScopeRouteInventory {
		req := newScopeTestRequest(t, e.method, concreteRoutePath(e.pattern))
		matched, ok := matchedRoutePattern(root, req)
		if !ok || matched != e.pattern {
			t.Errorf("%s %s: request %s matched %q (found %v), want the entry's own pattern",
				e.method, e.pattern, req.URL.Path, matched, ok)
			continue
		}
		if got := keyScopeAllows(root, apiKeyScopeWatch, req); got != bool(e.disposition) {
			t.Errorf("%s %s: watch key allowed = %v, inventory says %v", e.method, e.pattern, got, bool(e.disposition))
		}
		if !keyScopeAllows(root, apiKeyScopeFull, req) {
			t.Errorf("%s %s: full key refused", e.method, e.pattern)
		}
	}
}
