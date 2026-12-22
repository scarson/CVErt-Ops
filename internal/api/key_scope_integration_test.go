// ABOUTME: Integration tests for API key scopes through the full server with real keys: a watch
// ABOUTME: key on allowed and refused chi, huma and mounted watchlist routes, with full-key and session controls,
// ABOUTME: and the org and role checks still refusing a watch key in another org or after its creator's demotion.
package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
)

// scopeCall sends one request with an API key (key) or a session cookie (session), and returns
// the status and body. A 429 fails the test: it answers before the checks under test.
func scopeCall(t *testing.T, f *securityFixture, method, path, key, session, body string) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, f.server.URL+path, reader)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if session != "" {
		req.AddCookie(requestCookie("access_token", session))
		req.Header.Set("X-Requested-By", "CVErt-Ops")
	}
	resp, err := f.server.Client().Do(req) //nolint:gosec // G704: httptest server URL
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s: %v", method, path, err)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		t.Fatalf("%s %s: rate limited, so the scope check was not exercised", method, path)
	}
	return resp.StatusCode, respBody
}

// mustScopeCall is scopeCall that fails the test unless the status is want.
func mustScopeCall(t *testing.T, f *securityFixture, method, path, key, session, body string, want int) []byte {
	t.Helper()
	status, respBody := scopeCall(t, f, method, path, key, session, body)
	if status != want {
		t.Fatalf("%s %s: got %d, want %d (body %s)", method, path, status, want, respBody)
	}
	return respBody
}

// decodeID returns the "id" member of a JSON response body.
func decodeID(t *testing.T, body []byte) string {
	t.Helper()
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.ID == "" {
		t.Fatalf("decode id from %s: %v", body, err)
	}
	return out.ID
}

// assertKeyScopeRefusal checks that a response is the 403 key-scope problem naming the watch scope.
func assertKeyScopeRefusal(t *testing.T, label string, status int, body []byte) {
	t.Helper()
	if status != http.StatusForbidden {
		t.Errorf("%s: got %d, want 403 (body %s)", label, status, body)
		return
	}
	var problem struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Errorf("%s: decode problem: %v (body %s)", label, err, body)
		return
	}
	if problem.Type != "urn:cvert:error:key_scope" {
		t.Errorf("%s: problem type = %q, want urn:cvert:error:key_scope (body %s)", label, problem.Type, body)
	}
	if !strings.Contains(problem.Detail, "watch") {
		t.Errorf("%s: detail = %q, want it to name the key's scope", label, problem.Detail)
	}
}

// newFixtureMember creates a user, adds them to the fixture's org with role member, and returns
// the user's ID and an access token for them.
func newFixtureMember(t *testing.T, f *securityFixture, email string) (uuid.UUID, string) {
	t.Helper()
	ctx := context.Background()
	member, err := f.db.CreateUser(ctx, email, "Member", "fakehash", 1)
	if err != nil {
		t.Fatalf("create member: %v", err)
	}
	if err := f.db.CreateOrgMember(ctx, f.orgID, member.ID, "member"); err != nil {
		t.Fatalf("add member: %v", err)
	}
	session, err := auth.IssueAccessToken([]byte(f.api.cfg.JWTSecret), member.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue member token: %v", err)
	}
	return member.ID, session
}

// createKeyThroughAPI creates an API key in the fixture's org with a session, checks the
// created key's scope, and returns the raw key.
func createKeyThroughAPI(t *testing.T, f *securityFixture, session, body, wantScope string) string {
	t.Helper()
	created := mustScopeCall(t, f, http.MethodPost, "/api/v1/orgs/"+f.orgID.String()+"/api-keys", "", session, body, http.StatusCreated)
	var out struct {
		RawKey string `json:"raw_key"`
		Scope  string `json:"scope"`
	}
	if err := json.Unmarshal(created, &out); err != nil || out.RawKey == "" {
		t.Fatalf("decode raw_key from %s: %v", created, err)
	}
	if out.Scope != wantScope {
		t.Fatalf("created key scope = %q, want %q", out.Scope, wantScope)
	}
	return out.RawKey
}

// watchlistPackages reads a watchlist's items with a session and returns their package names,
// sorted.
func watchlistPackages(t *testing.T, f *securityFixture, watchlist, session string) []string {
	t.Helper()
	body := mustScopeCall(t, f, http.MethodGet, watchlist+"/items", "", session, "", http.StatusOK)
	var listed struct {
		Items []struct {
			PackageName string `json:"package_name"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &listed); err != nil {
		t.Fatalf("decode items of %s: %v (body %s)", watchlist, err, body)
	}
	names := make([]string, 0, len(listed.Items))
	for _, item := range listed.Items {
		names = append(names, item.PackageName)
	}
	slices.Sort(names)
	return names
}

// assertForbiddenDetail checks that a response is a 403 problem with the given detail.
func assertForbiddenDetail(t *testing.T, label string, status int, body []byte, detail string) {
	t.Helper()
	var problem struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	if status != http.StatusForbidden || json.Unmarshal(body, &problem) != nil || problem.Detail != detail {
		t.Errorf("%s: got %d %s, want 403 %q", label, status, body, detail)
		return
	}
	if problem.Type == "urn:cvert:error:key_scope" {
		t.Errorf("%s: refused by key scope, want the org check to refuse it (body %s)", label, body)
	}
}

// TestKeyScope_ThroughServer sends real requests through the full server: a member's watch key
// on every allowed route family and on refused chi routes, full keys and a session on the
// refused calls, escaped paths, and an unmatched path.
func TestKeyScope_ThroughServer(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	org := "/api/v1/orgs/" + f.orgID.String()

	// A member of the org, signed in, creates a watch key and a full key through the API.
	_, memberSession := newFixtureMember(t, f, "scope-member@example.test")
	watchKey := createKeyThroughAPI(t, f, memberSession,
		`{"name":"patch agent","role":"member","scope":"watch"}`, apiKeyScopeWatch)
	memberFullKey := createKeyThroughAPI(t, f, memberSession,
		`{"name":"member full","role":"member"}`, apiKeyScopeFull)
	adminFullKey := f.keys["admin"]

	f.db.SeedTestCVE(t, "CVE-2026-7001", "HIGH", nil)
	watchlistID := decodeID(t, mustScopeCall(t, f, http.MethodPost, org+"/watchlists", "", f.session,
		`{"name":"Scope Watchlist"}`, http.StatusCreated))
	watchlist := org + "/watchlists/" + watchlistID

	t.Run("watch key on allowed routes", func(t *testing.T) {
		mustScopeCall(t, f, http.MethodPost, watchlist+"/items", watchKey, "",
			`{"item_type":"package","ecosystem":"npm","package_name":"express"}`, http.StatusCreated)
		mustScopeCall(t, f, http.MethodPut, watchlist+"/items", watchKey, "",
			`{"items":[{"item_type":"package","ecosystem":"npm","package_name":"express"},{"item_type":"cve","cve_id":"CVE-2026-7001"}]}`,
			http.StatusOK)
		items := mustScopeCall(t, f, http.MethodGet, watchlist+"/items", watchKey, "", "", http.StatusOK)
		var listed struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		if err := json.Unmarshal(items, &listed); err != nil || len(listed.Items) != 2 {
			t.Fatalf("list items: got %s (%v), want 2 items", items, err)
		}
		mustScopeCall(t, f, http.MethodDelete, watchlist+"/items/"+listed.Items[0].ID, watchKey, "", "", http.StatusNoContent)
		mustScopeCall(t, f, http.MethodGet, watchlist, watchKey, "", "", http.StatusOK)
		mustScopeCall(t, f, http.MethodGet, org+"/watchlists", watchKey, "", "", http.StatusOK)
		mustScopeCall(t, f, http.MethodGet, org+"/alert-events", watchKey, "", "", http.StatusOK)
		mustScopeCall(t, f, http.MethodPost, org+"/check", watchKey, "",
			`{"items":[{"ecosystem":"npm","name":"express","version":"4.0.0"}]}`, http.StatusOK)
		// huma operations: every huma route that accepts API keys (/cves) is allowed.
		mustScopeCall(t, f, http.MethodGet, "/api/v1/cves/CVE-2026-7001", watchKey, "", "", http.StatusOK)
		mustScopeCall(t, f, http.MethodGet, "/api/v1/cves/CVE-2026-7001/sources", watchKey, "", "", http.StatusOK)
		mustScopeCall(t, f, http.MethodGet, "/api/v1/cves", watchKey, "", "", http.StatusOK)
		who := mustScopeCall(t, f, http.MethodGet, "/api/v1/whoami", watchKey, "", "", http.StatusOK)
		if body := decodeWhoami(t, who); body.APIKey == nil || body.APIKey.Scope != "watch" {
			t.Errorf("whoami api_key = %+v, want scope watch", body.APIKey)
		}
	})

	t.Run("watch key on refused routes", func(t *testing.T) {
		refused := []struct {
			label, method, path, body string
		}{
			{"create alert rule", http.MethodPost, org + "/alert-rules", validRuleDSL},
			// Viewer+ by role: only the scope check refuses it.
			{"dry-run unsaved alert rule", http.MethodPost, org + "/alert-rules/dry-run",
				`{"logic":"and","conditions":[{"field":"cvss_v3_score","operator":"gte","value":7.0}]}`},
			// Channel create is admin+: the scope check answers before RBAC would.
			{"create channel", http.MethodPost, org + "/channels", validChannelBody},
			{"create API key", http.MethodPost, org + "/api-keys", `{"name":"minted","role":"member","scope":"watch"}`},
			{"list API keys", http.MethodGet, org + "/api-keys", ""},
			{"create watchlist", http.MethodPost, org + "/watchlists", `{"name":"Another"}`},
			{"patch watchlist", http.MethodPatch, watchlist, `{"name":"Renamed"}`},
			{"delete watchlist", http.MethodDelete, watchlist, ""},
			{"read org", http.MethodGet, org, ""},
			// Site admin routes: the scope check answers before the site-admin check would.
			{"admin feeds", http.MethodGet, "/api/v1/admin/feeds", ""},
		}
		for _, tc := range refused {
			status, body := scopeCall(t, f, tc.method, tc.path, watchKey, "", tc.body)
			assertKeyScopeRefusal(t, tc.label, status, body)
		}
		// Nothing the refused calls asked for happened.
		got := mustScopeCall(t, f, http.MethodGet, watchlist, "", f.session, "", http.StatusOK)
		var wl struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(got, &wl); err != nil || wl.Name != "Scope Watchlist" {
			t.Errorf("watchlist after refused calls = %s, want it unchanged", got)
		}
		keys := mustScopeCall(t, f, http.MethodGet, org+"/api-keys", "", f.session, "", http.StatusOK)
		if strings.Contains(string(keys), "minted") {
			t.Errorf("api key list contains the key a watch key tried to create: %s", keys)
		}
	})

	t.Run("full keys on the same calls", func(t *testing.T) {
		mustScopeCall(t, f, http.MethodPost, org+"/channels", adminFullKey, "", validChannelBody, http.StatusCreated)
		mustScopeCall(t, f, http.MethodPost, org+"/alert-rules", memberFullKey, "", validRuleDSL, http.StatusAccepted)
		mustScopeCall(t, f, http.MethodPost, org+"/api-keys", memberFullKey, "", `{"name":"from full key","role":"member"}`, http.StatusCreated)
		mustScopeCall(t, f, http.MethodGet, org+"/api-keys", memberFullKey, "", "", http.StatusOK)
		otherID := decodeID(t, mustScopeCall(t, f, http.MethodPost, org+"/watchlists", memberFullKey, "",
			`{"name":"Full Key Watchlist"}`, http.StatusCreated))
		mustScopeCall(t, f, http.MethodPatch, org+"/watchlists/"+otherID, memberFullKey, "", `{"name":"Full Key Renamed"}`, http.StatusOK)
		mustScopeCall(t, f, http.MethodDelete, org+"/watchlists/"+otherID, memberFullKey, "", "", http.StatusNoContent)
	})

	t.Run("session unaffected", func(t *testing.T) {
		mustScopeCall(t, f, http.MethodPost, org+"/alert-rules", "", f.session,
			strings.Replace(validRuleDSL, "High CVSS Rule", "Session Rule", 1), http.StatusAccepted)
	})

	t.Run("huma operation outside the allow-list", func(t *testing.T) {
		// Every production huma operation behind requireAuthHuma is allowed for watch keys, so
		// this registers a test-only one on this fixture's huma API (the production route
		// inventory builds its own server and never sees it) to prove the check runs there.
		huma.Register(f.api.humaAPI, huma.Operation{
			OperationID: "test-scope-probe",
			Method:      http.MethodGet,
			Path:        "/scope-probe",
			Middlewares: huma.Middlewares{f.api.requireAuthHuma(f.api.corpusRateLimitMiddleware)},
		}, func(_ context.Context, _ *struct{}) (*struct{}, error) {
			return nil, nil
		})
		status, body := scopeCall(t, f, http.MethodGet, "/api/v1/scope-probe", watchKey, "", "")
		assertKeyScopeRefusal(t, "watch key on huma probe", status, body)
		mustScopeCall(t, f, http.MethodGet, "/api/v1/scope-probe", memberFullKey, "", "", http.StatusNoContent)
	})

	t.Run("escaped path routes as chi routes it", func(t *testing.T) {
		// The decoded path would be a watchlist item DELETE (allowed); chi routes the raw path,
		// where "%2F" keeps one segment, to the watchlist DELETE. A full key reaches that
		// handler, which refuses the id; a watch key is refused by scope for the same route.
		escaped := watchlist + "%2Fitems%2F" + uuid.NewString()
		status, body := scopeCall(t, f, http.MethodDelete, escaped, memberFullKey, "", "")
		if status != http.StatusBadRequest || !strings.Contains(string(body), "invalid id") {
			t.Fatalf("full key DELETE %s: got %d %s, want the watchlist handler's 400 invalid id", escaped, status, body)
		}
		status, body = scopeCall(t, f, http.MethodDelete, escaped, watchKey, "", "")
		assertKeyScopeRefusal(t, "escaped watchlist DELETE", status, body)

		// An escaped CVE id stays one segment of an allowed route: the CVE handler answers
		// with its own problem, not chi's plain-text 404 for an unrouted path.
		status, body = scopeCall(t, f, http.MethodGet, "/api/v1/cves/CVE-2026-7001%2Fsources", watchKey, "", "")
		var problem struct {
			Detail string `json:"detail"`
		}
		if status != http.StatusNotFound || json.Unmarshal(body, &problem) != nil || problem.Detail != "CVE not found" {
			t.Errorf("watch key GET escaped CVE id: got %d %s, want the CVE handler's 404 \"CVE not found\"", status, body)
		}
	})

	t.Run("unmatched path is 404 not 403", func(t *testing.T) {
		status, body := scopeCall(t, f, http.MethodGet, org+"/nope", watchKey, "", "")
		if status != http.StatusNotFound {
			t.Errorf("watch key GET %s/nope: got %d, want 404 (body %s)", org, status, body)
		}
		status, body = scopeCall(t, f, http.MethodGet, watchlist+"/items/"+uuid.NewString(), watchKey, "", "")
		if status != http.StatusMethodNotAllowed {
			t.Errorf("watch key GET on a DELETE-only item route: got %d, want 405 (body %s)", status, body)
		}
	})
}

// TestKeyScope_WatchKeyLimitedToItsOrgAndCreatorRole sends real requests through the full
// server to show that the scope allow-list grants nothing past the org and role checks: a watch
// key cannot reach a second org its creator belongs to, and after its creator is demoted to
// viewer it can still read items but no longer add them.
func TestKeyScope_WatchKeyLimitedToItsOrgAndCreatorRole(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	ctx := context.Background()
	org := "/api/v1/orgs/" + f.orgID.String()
	const newItem = `{"item_type":"package","ecosystem":"npm","package_name":"lodash"}`

	memberID, memberSession := newFixtureMember(t, f, "scope-two-orgs@example.test")
	watchKey := createKeyThroughAPI(t, f, memberSession,
		`{"name":"patch agent","role":"member","scope":"watch"}`, apiKeyScopeWatch)

	watchlist := org + "/watchlists/" + decodeID(t, mustScopeCall(t, f, http.MethodPost, org+"/watchlists", "", f.session,
		`{"name":"Home Watchlist"}`, http.StatusCreated))
	mustScopeCall(t, f, http.MethodPost, watchlist+"/items", "", f.session,
		`{"item_type":"package","ecosystem":"npm","package_name":"express"}`, http.StatusCreated)

	t.Run("second org of the key's creator", func(t *testing.T) {
		other, err := f.db.CreateOrg(ctx, "Second Org")
		if err != nil {
			t.Fatalf("create second org: %v", err)
		}
		if err := f.db.CreateOrgMember(ctx, other.ID, memberID, "member"); err != nil {
			t.Fatalf("add member to second org: %v", err)
		}
		otherOrg := "/api/v1/orgs/" + other.ID.String()
		otherWatchlist := otherOrg + "/watchlists/" + decodeID(t, mustScopeCall(t, f, http.MethodPost, otherOrg+"/watchlists", "", memberSession,
			`{"name":"Second Org Watchlist"}`, http.StatusCreated))
		mustScopeCall(t, f, http.MethodPost, otherWatchlist+"/items", "", memberSession,
			`{"item_type":"package","ecosystem":"npm","package_name":"second-org-secret"}`, http.StatusCreated)

		const wrongOrg = "api key not valid for this organization"
		status, body := scopeCall(t, f, http.MethodGet, otherWatchlist+"/items", watchKey, "", "")
		assertForbiddenDetail(t, "watch key reads second org's items", status, body, wrongOrg)
		if strings.Contains(string(body), "second-org-secret") {
			t.Errorf("refusal body contains the second org's item: %s", body)
		}
		status, body = scopeCall(t, f, http.MethodPost, otherWatchlist+"/items", watchKey, "", newItem)
		assertForbiddenDetail(t, "watch key adds to second org's watchlist", status, body, wrongOrg)
		status, body = scopeCall(t, f, http.MethodGet, otherOrg+"/watchlists", watchKey, "", "")
		assertForbiddenDetail(t, "watch key lists second org's watchlists", status, body, wrongOrg)

		if got := watchlistPackages(t, f, otherWatchlist, memberSession); !slices.Equal(got, []string{"second-org-secret"}) {
			t.Errorf("second org's watchlist packages after the refused add = %q, want [second-org-secret]", got)
		}
	})

	t.Run("creator demoted to viewer", func(t *testing.T) {
		mustScopeCall(t, f, http.MethodPatch, org+"/members/"+memberID.String(), "", f.session,
			`{"role":"viewer"}`, http.StatusOK)

		mustScopeCall(t, f, http.MethodGet, watchlist+"/items", watchKey, "", "", http.StatusOK)
		mustScopeCall(t, f, http.MethodGet, watchlist, watchKey, "", "", http.StatusOK)

		status, body := scopeCall(t, f, http.MethodPost, watchlist+"/items", watchKey, "", newItem)
		assertForbiddenDetail(t, "demoted creator's watch key adds an item", status, body, "forbidden")
		status, body = scopeCall(t, f, http.MethodPut, watchlist+"/items", watchKey, "",
			`{"items":[`+newItem+`]}`)
		assertForbiddenDetail(t, "demoted creator's watch key replaces items", status, body, "forbidden")

		if got := watchlistPackages(t, f, watchlist, f.session); !slices.Equal(got, []string{"express"}) {
			t.Errorf("watchlist packages after the refused writes = %q, want [express]", got)
		}
	})
}
