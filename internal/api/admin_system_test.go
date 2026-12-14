// ABOUTME: Tests for admin system endpoints (config, reindex, audit log).
// ABOUTME: Verifies secret redaction in config endpoint and admin auth enforcement.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestAdminConfigHandler_SecretsRedacted(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "config-admin@example.com", "ConfigAdmin", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.SetFirstSiteAdmin(ctx, user.ID); err != nil {
		t.Fatalf("set site admin: %v", err)
	}

	jwtSecret := "test-jwt-secret-for-config-redaction"
	token, err := auth.IssueAccessToken([]byte(jwtSecret), user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	cfg := &config.Config{ //nolint:exhaustruct,gosec // test: only fields needed for redaction; G101 false positive on test fixture URLs
		JWTSecret:          jwtSecret,
		DatabaseURL:        "postgres://user:pass@localhost/db",
		DatabaseURLMigrate: "postgres://admin:secret@localhost/db",
		SMTPPassword:       "smtp-secret-password",
		SSOEncryptionKey:   "0123456789abcdef0123456789abcdef",
		GeminiAPIKey:       "gemini-api-key-value",
		NVDAPIKey:          "nvd-api-key-value",
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/admin/config", nil)
	req.AddCookie(requestCookie("access_token", token))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}

	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	// Every secret field must be redacted to "***", not the actual value.
	secretFields := map[string]string{
		"jwt_secret":           cfg.JWTSecret,
		"database_url":         cfg.DatabaseURL,
		"database_url_migrate": cfg.DatabaseURLMigrate,
		"smtp_password":        cfg.SMTPPassword,
		"sso_encryption_key":   cfg.SSOEncryptionKey,
		"gemini_api_key":       cfg.GeminiAPIKey,
		"nvd_api_key":          cfg.NVDAPIKey,
	}
	for field, realValue := range secretFields {
		val, ok := body[field].(string)
		if !ok {
			t.Errorf("secret field %q missing from response", field)
			continue
		}
		if val == realValue {
			t.Errorf("secret field %q contains actual secret value — not redacted", field)
		}
		if val != "***" {
			t.Errorf("secret field %q = %q, want %q", field, val, "***")
		}
	}
}

func TestAdminConfigHandler_EmptySecrets_EmptyString(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "config-empty@example.com", "ConfigEmpty", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.SetFirstSiteAdmin(ctx, user.ID); err != nil {
		t.Fatalf("set site admin: %v", err)
	}

	jwtSecret := "test-jwt-secret-for-config-empty"
	token, err := auth.IssueAccessToken([]byte(jwtSecret), user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	// Config with empty optional secrets.
	cfg := &config.Config{ //nolint:exhaustruct // test: minimal config
		JWTSecret: jwtSecret,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/admin/config", nil)
	req.AddCookie(requestCookie("access_token", token))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}

	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	// Empty secrets should be empty strings, not "***".
	emptyFields := []string{"database_url", "smtp_password", "sso_encryption_key", "gemini_api_key", "nvd_api_key"}
	for _, field := range emptyFields {
		val, ok := body[field].(string)
		if ok && val != "" {
			t.Errorf("empty secret field %q = %q, want empty string", field, val)
		}
	}
}

// TestAdminConfigHandler_ShowsCookieSecureAndDBSCEnabled verifies that the
// config endpoint reports COOKIE_SECURE and DBSC_ENABLED as configured, so an
// operator can see whether DBSC is offered (it needs both).
func TestAdminConfigHandler_ShowsCookieSecureAndDBSCEnabled(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "config-dbsc@example.com", "ConfigDBSC", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.SetFirstSiteAdmin(ctx, user.ID); err != nil {
		t.Fatalf("set site admin: %v", err)
	}
	jwtSecret := "test-jwt-secret-for-config-dbsc"
	token, err := auth.IssueAccessToken([]byte(jwtSecret), user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	for _, tc := range []struct{ cookieSecure, dbscEnabled bool }{{true, false}, {false, true}} {
		cfg := &config.Config{ //nolint:exhaustruct // test: minimal config
			JWTSecret:    jwtSecret,
			CookieSecure: tc.cookieSecure,
			DBSCEnabled:  tc.dbscEnabled,
		}
		srv, err := NewServer(db.Store, cfg, ServerDeps{})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		t.Cleanup(srv.Close)
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)

		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/admin/config", nil)
		req.AddCookie(requestCookie("access_token", token))
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		var body map[string]any
		decodeErr := json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK || decodeErr != nil {
			t.Fatalf("got %d (decode error %v), want 200 with a JSON body", resp.StatusCode, decodeErr)
		}
		if body["cookie_secure"] != tc.cookieSecure || body["dbsc_enabled"] != tc.dbscEnabled {
			t.Errorf("cookie_secure=%v dbsc_enabled=%v, want %v and %v", body["cookie_secure"], body["dbsc_enabled"], tc.cookieSecure, tc.dbscEnabled)
		}
	}
}

func TestAdminConfigHandler_NonAdmin_403(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "config-nonadmin@example.com", "Regular", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	jwtSecret := "test-jwt-secret-for-config-nonadmin"
	token, err := auth.IssueAccessToken([]byte(jwtSecret), user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, jwtSecret, db)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/admin/config", nil)
	req.AddCookie(requestCookie("access_token", token))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("non-admin: got %d, want 403", resp.StatusCode)
	}
}

func TestRedactSecret(t *testing.T) {
	t.Parallel()
	if got := redactSecret("my-secret"); got != "***" {
		t.Errorf("redactSecret(non-empty) = %q, want %q", got, "***")
	}
	if got := redactSecret(""); got != "" {
		t.Errorf("redactSecret(empty) = %q, want empty", got)
	}
}

func TestAdminAuditLog_BasicList(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	admin, err := db.CreateUser(ctx, "audit-admin@example.com", "AuditAdmin", "fakehash", 1)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	if err := db.SetFirstSiteAdmin(ctx, admin.ID); err != nil {
		t.Fatalf("set site admin: %v", err)
	}

	secret := "test-jwt-secret-admin-audit"
	token, err := auth.IssueAccessToken([]byte(secret), admin.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, secret, db)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/admin/audit-log", nil)
	req.AddCookie(requestCookie("access_token", token))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}

	var body struct {
		Items      []json.RawMessage `json:"items"`
		NextCursor string            `json:"next_cursor"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// Fresh DB may have 0 entries — just verify the response structure is valid.
	if body.Items == nil {
		t.Error("items should not be nil (expected empty array)")
	}
}

func TestAdminAuditLog_FilterByEntityType(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	admin, err := db.CreateUser(ctx, "audit-filter-admin@example.com", "AuditFilterAdmin", "fakehash", 1)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	if err := db.SetFirstSiteAdmin(ctx, admin.ID); err != nil {
		t.Fatalf("set site admin: %v", err)
	}

	secret := "test-jwt-secret-admin-audit-filter"
	token, err := auth.IssueAccessToken([]byte(secret), admin.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, secret, db)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// Filter by a specific entity type.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		ts.URL+"/api/v1/admin/audit-log?entity_type=channel", nil)
	req.AddCookie(requestCookie("access_token", token))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}
}

func TestAdminAuditLog_RequiresSiteAdmin(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "nonadmin-audit@example.com", "Regular", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	secret := "test-jwt-secret-admin-audit-nonadmin"
	token, err := auth.IssueAccessToken([]byte(secret), user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, secret, db)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/admin/audit-log", nil)
	req.AddCookie(requestCookie("access_token", token))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("non-admin: got %d, want 403", resp.StatusCode)
	}
}

func TestAdminDeliveries_BasicList(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	admin, err := db.CreateUser(ctx, "deliveries-admin@example.com", "DeliveriesAdmin", "fakehash", 1)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	if err := db.SetFirstSiteAdmin(ctx, admin.ID); err != nil {
		t.Fatalf("set site admin: %v", err)
	}

	secret := "test-jwt-secret-admin-deliveries-list"
	token, err := auth.IssueAccessToken([]byte(secret), admin.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, secret, db)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/admin/deliveries", nil)
	req.AddCookie(requestCookie("access_token", token))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}

	var body struct {
		Items      []json.RawMessage `json:"items"`
		NextCursor string            `json:"next_cursor"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Items == nil {
		t.Error("items should not be nil")
	}
}

func TestAdminDeliveries_RequiresSiteAdmin(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "nonadmin-deliveries@example.com", "Regular", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	secret := "test-jwt-secret-deliveries-nonadmin"
	token, err := auth.IssueAccessToken([]byte(secret), user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, secret, db)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/admin/deliveries", nil)
	req.AddCookie(requestCookie("access_token", token))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("non-admin: got %d, want 403", resp.StatusCode)
	}
}

func TestAdminReindex_EnqueuesSearchReindexJob(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "reindex-admin@example.com", "ReindexAdmin", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.SetFirstSiteAdmin(ctx, user.ID); err != nil {
		t.Fatalf("set site admin: %v", err)
	}

	secret := "test-jwt-secret-for-admin-reindex"
	token, err := auth.IssueAccessToken([]byte(secret), user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, secret, db)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	postReindex := func() *http.Response {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/admin/reindex", nil)
		req.AddCookie(requestCookie("access_token", token))
		req.Header.Set("X-Requested-By", "CVErt-Ops")
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		return resp
	}

	resp := postReindex()
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("first reindex: got %d, want 202", resp.StatusCode)
	}
	var body struct {
		JobID string `json:"job_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	// The job must land on the queue the worker consumes.
	var queue, status string
	if err := db.DB().QueryRowContext(ctx,
		"SELECT queue, status FROM job_queue WHERE id = $1", body.JobID,
	).Scan(&queue, &status); err != nil {
		t.Fatalf("read job %q: %v", body.JobID, err)
	}
	if queue != merge.SearchReindexQueue {
		t.Errorf("job queue = %q, want %q", queue, merge.SearchReindexQueue)
	}
	if status != "pending" {
		t.Errorf("job status = %q, want pending", status)
	}

	// A second request while the first job is pending is rejected.
	resp2 := postReindex()
	defer resp2.Body.Close() //nolint:errcheck
	if resp2.StatusCode != http.StatusConflict {
		t.Errorf("second reindex: got %d, want 409", resp2.StatusCode)
	}
}

func TestAdminReindex_RequiresSiteAdmin(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "reindex-nonadmin@example.com", "Regular", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	secret := "test-jwt-secret-reindex-nonadmin"
	token, err := auth.IssueAccessToken([]byte(secret), user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, secret, db)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/admin/reindex", nil)
	req.AddCookie(requestCookie("access_token", token))
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("non-admin: got %d, want 403", resp.StatusCode)
	}
}
