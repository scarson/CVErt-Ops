// ABOUTME: Integration tests for API key scopes through the full server with real keys: a watch
// ABOUTME: key on allowed and refused chi, huma and mounted watchlist routes, with full-key and session controls.
package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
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

// TestKeyScope_ThroughServer sends real requests through the full server: a member's watch key
// on every allowed route family and on refused chi routes, full keys and a session on the
// refused calls, escaped paths, and an unmatched path.
func TestKeyScope_ThroughServer(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	ctx := context.Background()
	org := "/api/v1/orgs/" + f.orgID.String()

	// A member of the org, signed in, creates a watch key and a full key through the API.
	member, err := f.db.CreateUser(ctx, "scope-member@example.test", "Member", "fakehash", 1)
	if err != nil {
		t.Fatalf("create member: %v", err)
	}
	if err := f.db.CreateOrgMember(ctx, f.orgID, member.ID, "member"); err != nil {
		t.Fatalf("add member: %v", err)
	}
	memberSession, err := auth.IssueAccessToken([]byte(f.api.cfg.JWTSecret), member.ID, 1, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue member token: %v", err)
	}
	rawKey := func(body []byte, wantScope string) string {
		var out struct {
			RawKey string `json:"raw_key"`
			Scope  string `json:"scope"`
		}
		if err := json.Unmarshal(body, &out); err != nil || out.RawKey == "" {
			t.Fatalf("decode raw_key from %s: %v", body, err)
		}
		if out.Scope != wantScope {
			t.Fatalf("created key scope = %q, want %q", out.Scope, wantScope)
		}
		return out.RawKey
	}
	watchKey := rawKey(mustScopeCall(t, f, http.MethodPost, org+"/api-keys", "", memberSession,
		`{"name":"patch agent","role":"member","scope":"watch"}`, http.StatusCreated), apiKeyScopeWatch)
	memberFullKey := rawKey(mustScopeCall(t, f, http.MethodPost, org+"/api-keys", "", memberSession,
		`{"name":"member full","role":"member"}`, http.StatusCreated), apiKeyScopeFull)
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
			Middlewares: huma.Middlewares{f.api.requireAuthHuma()},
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
